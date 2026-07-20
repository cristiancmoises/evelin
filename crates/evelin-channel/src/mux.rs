// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Channel multiplexer.
//
// One `Mux` runs per Evelin connection. It owns:
//   - the outbound RecordSender (writer half of the secure stream)
//   - the inbound RecordReceiver (reader half) running in a task
//   - a table of per-channel inbound queues (mpsc::Sender<Vec<u8>>)
//   - a global mpsc to receive new "open channel" requests from
//     the peer (when the peer opens a channel into us)
//
// Channels are identified by two ids:
//   - the *local id* the side that opened picks
//   - the *remote id* the other side assigns in OpenOk
// Each side sends with the *recipient_id* in the message body.
// We rebind in the mux table: when receiving, recipient_id is
// our local id; when sending, recipient_id is the remote id.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use evelin_core::Error as EveError;
use evelin_record::{RecordReceiver, RecordSender};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;

use crate::wire::{request_encoded_len, ChannelMsg, DATA_OVERHEAD, MAX_DATA_LEN};

/// User-visible channel handle (one half of an opened channel).
///
/// Use `data_rx` to read inbound bytes from the peer, and the
/// `Mux::send_*` methods (looked up by `local_id`) to send.
#[derive(Debug)]
pub struct ChannelHandle {
    pub local_id: u32,
    /// The id the peer assigned. None until OpenOk arrives.
    pub remote_id: Option<u32>,
    pub data_rx: mpsc::Receiver<Vec<u8>>,
    /// Inbound channel requests from the peer (exec, exit-status, etc.).
    pub request_rx: mpsc::Receiver<InboundRequest>,
    /// Reply queue for our outbound `Request{want_reply=true}`.
    pub reply_rx: mpsc::Receiver<bool>,
    /// One-shot signaled when the channel is closed by the peer
    /// (Close received) or torn down locally.
    pub closed_rx: oneshot::Receiver<()>,
}

/// A request the peer sent on a channel.
#[derive(Debug, Clone)]
pub struct InboundRequest {
    pub request_type: String,
    pub want_reply: bool,
    pub params: Vec<u8>,
}

/// Per-channel state held by the mux.
struct ChannelEntry {
    remote_id: Option<u32>,
    data_tx: mpsc::Sender<Vec<u8>>,
    request_tx: mpsc::Sender<InboundRequest>,
    reply_tx: Option<mpsc::Sender<bool>>,
    closed_tx: Option<oneshot::Sender<()>>,
    /// Pending Open: returns the assigned remote_id (or rejection).
    open_waiter: Option<oneshot::Sender<Result<u32, OpenFailure>>>,
}

#[derive(Debug, Clone)]
pub struct OpenFailure {
    pub reason_code: u32,
    pub reason: String,
}

/// Inbound channel-open request from the peer.
#[derive(Debug)]
pub struct InboundOpen {
    pub channel_type: String,
    pub params: Vec<u8>,
    /// Reply with the local id we assign (Ok) or a rejection.
    pub reply: oneshot::Sender<Result<ChannelHandle, OpenFailure>>,
    /// The peer's id we should use as recipient_id when sending.
    pub peer_id: u32,
}

#[derive(Clone)]
pub struct Mux {
    inner: Arc<MuxInner>,
}

impl std::fmt::Debug for Mux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mux").finish_non_exhaustive()
    }
}

struct MuxInner {
    state: Mutex<MuxState>,
    /// Outbound message queue. The writer task pulls messages
    /// from here and serializes via the RecordSender.
    out_tx: mpsc::Sender<ChannelMsg>,
    /// v4.1: largest plaintext one record can carry on THIS
    /// connection — `sender.max_frame_len() - AEAD_TAG_LEN`,
    /// captured at spawn (after any v2-negotiated
    /// `set_max_frame_len`). Used to pre-flight Requests so an
    /// oversized one fails its own call instead of killing the
    /// connection in the writer task.
    max_record_plaintext: usize,
    /// v4.1: largest Data payload per record on THIS connection —
    /// `min(max_record_plaintext - DATA_OVERHEAD, MAX_DATA_LEN)`.
    /// Replaces the static `MAX_DATA_LEN` chunking in `send_data`,
    /// which silently assumed the build-default 1 MiB frame: under a
    /// v2-negotiated smaller frame (e.g. 16 KiB), a 1020 KiB chunk
    /// would exceed the record limit and the writer task would kill
    /// the connection mid-transfer.
    max_data_chunk: usize,
}

struct MuxState {
    next_local_id: u32,
    channels: HashMap<u32, ChannelEntry>,
}

impl Mux {
    /// Build a multiplexer. Spawns a reader task and a writer
    /// task on the current Tokio runtime.
    ///
    /// Returns the mux plus an `mpsc::Receiver<InboundOpen>`
    /// that yields each time the peer opens a channel into us.
    pub fn spawn<R, W>(
        sender: RecordSender<W>,
        receiver: RecordReceiver<R>,
    ) -> (Mux, mpsc::Receiver<InboundOpen>, MuxTasks)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (out_tx, out_rx) = mpsc::channel::<ChannelMsg>(64);
        let (open_tx, open_rx) = mpsc::channel::<InboundOpen>(16);

        // v4.1: capture the LIVE frame budget. The binaries apply
        // any v2-negotiated frame size via `set_max_frame_len`
        // *before* spawning the mux, so this reflects the negotiated
        // value (or the build default on v1). The record layer
        // refuses plaintexts above `max_frame_len - AEAD_TAG_LEN`;
        // size everything against that, not against constants.
        let max_record_plaintext = sender.max_plaintext_len();
        let max_data_chunk = max_record_plaintext
            .saturating_sub(DATA_OVERHEAD)
            .clamp(1, MAX_DATA_LEN);

        let inner = Arc::new(MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: 1,
                channels: HashMap::new(),
            }),
            out_tx,
            max_record_plaintext,
            max_data_chunk,
        });

        let writer_task = tokio::spawn(writer_loop(sender, out_rx));
        let reader_task = tokio::spawn(reader_loop(
            receiver,
            inner.clone(),
            open_tx,
        ));

        (Mux { inner }, open_rx, MuxTasks {
            reader: reader_task,
            writer: writer_task,
        })
    }

    /// Open a channel of the given type with the given params.
    /// Awaits the peer's OpenOk/OpenFail. Returns a handle.
    pub async fn open(
        &self,
        channel_type: &str,
        params: Vec<u8>,
    ) -> Result<ChannelHandle, MuxError> {
        let (open_done_tx, open_done_rx) =
            oneshot::channel::<Result<u32, OpenFailure>>();
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(32);
        let (request_tx, request_rx) = mpsc::channel::<InboundRequest>(8);
        let (reply_tx, reply_rx) = mpsc::channel::<bool>(8);
        let (closed_tx, closed_rx) = oneshot::channel::<()>();

        let local_id = {
            let mut st = self.inner.state.lock().await;
            let id = st.next_local_id;
            st.next_local_id = st.next_local_id.checked_add(1).ok_or(MuxError::IdSpaceExhausted)?;
            st.channels.insert(
                id,
                ChannelEntry {
                    remote_id: None,
                    data_tx,
                    request_tx,
                    reply_tx: Some(reply_tx),
                    closed_tx: Some(closed_tx),
                    open_waiter: Some(open_done_tx),
                },
            );
            id
        };

        self.inner
            .out_tx
            .send(ChannelMsg::Open {
                sender_id: local_id,
                channel_type: channel_type.to_string(),
                params,
            })
            .await
            .map_err(|_| MuxError::WriterDead)?;

        match open_done_rx.await.map_err(|_| MuxError::WriterDead)? {
            Ok(remote_id) => Ok(ChannelHandle {
                local_id,
                remote_id: Some(remote_id),
                data_rx,
                request_rx,
                reply_rx,
                closed_rx,
            }),
            Err(of) => {
                self.inner.state.lock().await.channels.remove(&local_id);
                Err(MuxError::OpenRejected(of))
            }
        }
    }

    /// Send raw data on a channel. Splits into chunks sized to the
    /// connection's live record frame budget (v4.1: the
    /// v2-negotiated frame size when present, else the build
    /// default), never exceeding `MAX_DATA_LEN`. Order and stream
    /// semantics are unchanged by splitting — a channel's byte
    /// stream is the concatenation of its Data payloads.
    pub async fn send_data(&self, local_id: u32, data: &[u8]) -> Result<(), MuxError> {
        let remote_id = self.lookup_remote_id(local_id).await?;
        for chunk in data.chunks(self.inner.max_data_chunk) {
            self.inner
                .out_tx
                .send(ChannelMsg::Data {
                    recipient_id: remote_id,
                    data: chunk.to_vec(),
                })
                .await
                .map_err(|_| MuxError::WriterDead)?;
        }
        Ok(())
    }

    /// Send a Request. If `want_reply` is true the caller must
    /// drain `ChannelHandle.reply_rx` to learn success/failure.
    ///
    /// v4.1: a Request is one semantic message and cannot be
    /// fragmented, so its encoded size must fit one record. Under a
    /// v2-negotiated frame smaller than `MAX_PARAM_LEN`, a legal
    /// (≤ 64 KiB-param) request can exceed the frame budget; that
    /// now fails THIS call with `RequestTooLarge` instead of
    /// erroring in the writer task and killing the whole
    /// connection.
    pub async fn send_request(
        &self,
        local_id: u32,
        request_type: &str,
        want_reply: bool,
        params: Vec<u8>,
    ) -> Result<(), MuxError> {
        let encoded = request_encoded_len(request_type.len(), params.len());
        if encoded > self.inner.max_record_plaintext {
            return Err(MuxError::RequestTooLarge {
                encoded,
                limit: self.inner.max_record_plaintext,
            });
        }
        let remote_id = self.lookup_remote_id(local_id).await?;
        self.inner
            .out_tx
            .send(ChannelMsg::Request {
                recipient_id: remote_id,
                request_type: request_type.to_string(),
                want_reply,
                params,
            })
            .await
            .map_err(|_| MuxError::WriterDead)?;
        Ok(())
    }

    /// Reply success to a peer's Request.
    pub async fn reply_success(&self, peer_id: u32) -> Result<(), MuxError> {
        self.inner
            .out_tx
            .send(ChannelMsg::Success {
                recipient_id: peer_id,
            })
            .await
            .map_err(|_| MuxError::WriterDead)
    }

    /// Reply failure to a peer's Request.
    pub async fn reply_failure(&self, peer_id: u32) -> Result<(), MuxError> {
        self.inner
            .out_tx
            .send(ChannelMsg::Failure {
                recipient_id: peer_id,
            })
            .await
            .map_err(|_| MuxError::WriterDead)
    }

    /// Send EOF (no more data).
    pub async fn send_eof(&self, local_id: u32) -> Result<(), MuxError> {
        let remote_id = self.lookup_remote_id(local_id).await?;
        self.inner
            .out_tx
            .send(ChannelMsg::Eof {
                recipient_id: remote_id,
            })
            .await
            .map_err(|_| MuxError::WriterDead)
    }

    /// Send Close.
    pub async fn send_close(&self, local_id: u32) -> Result<(), MuxError> {
        let remote_id_opt = {
            let st = self.inner.state.lock().await;
            st.channels.get(&local_id).and_then(|e| e.remote_id)
        };
        // If we never got OpenOk, just drop locally.
        if let Some(remote_id) = remote_id_opt {
            let _ = self
                .inner
                .out_tx
                .send(ChannelMsg::Close {
                    recipient_id: remote_id,
                })
                .await;
        }
        // Tear down local state.
        let mut st = self.inner.state.lock().await;
        if let Some(mut e) = st.channels.remove(&local_id) {
            if let Some(t) = e.closed_tx.take() {
                let _ = t.send(());
            }
        }
        Ok(())
    }

    /// Accept an inbound channel open request. Returns a
    /// ChannelHandle for the new channel. peer_id is the
    /// sender_id field from the peer's Open message.
    pub async fn accept_inbound(
        &self,
        peer_id: u32,
        params: Vec<u8>,
    ) -> Result<ChannelHandle, MuxError> {
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(32);
        let (request_tx, request_rx) = mpsc::channel::<InboundRequest>(8);
        let (reply_tx, reply_rx) = mpsc::channel::<bool>(8);
        let (closed_tx, closed_rx) = oneshot::channel::<()>();

        let local_id = {
            let mut st = self.inner.state.lock().await;
            let id = st.next_local_id;
            st.next_local_id = st.next_local_id.checked_add(1).ok_or(MuxError::IdSpaceExhausted)?;
            st.channels.insert(
                id,
                ChannelEntry {
                    remote_id: Some(peer_id),
                    data_tx,
                    request_tx,
                    reply_tx: Some(reply_tx),
                    closed_tx: Some(closed_tx),
                    open_waiter: None,
                },
            );
            id
        };

        self.inner
            .out_tx
            .send(ChannelMsg::OpenOk {
                sender_id: peer_id,
                recipient_id: local_id,
                params,
            })
            .await
            .map_err(|_| MuxError::WriterDead)?;

        Ok(ChannelHandle {
            local_id,
            remote_id: Some(peer_id),
            data_rx,
            request_rx,
            reply_rx,
            closed_rx,
        })
    }

    /// Reject an inbound channel open request.
    pub async fn reject_inbound(
        &self,
        peer_id: u32,
        reason_code: u32,
        reason: &str,
    ) -> Result<(), MuxError> {
        self.inner
            .out_tx
            .send(ChannelMsg::OpenFail {
                sender_id: peer_id,
                reason_code,
                reason: reason.to_string(),
            })
            .await
            .map_err(|_| MuxError::WriterDead)
    }

    async fn lookup_remote_id(&self, local_id: u32) -> Result<u32, MuxError> {
        let st = self.inner.state.lock().await;
        let entry = st.channels.get(&local_id).ok_or(MuxError::UnknownChannel(local_id))?;
        entry.remote_id.ok_or(MuxError::ChannelNotOpen(local_id))
    }
}

#[derive(Debug)]
pub struct MuxTasks {
    pub reader: JoinHandle<Result<(), MuxError>>,
    pub writer: JoinHandle<Result<(), MuxError>>,
}

#[derive(Debug, thiserror::Error)]
pub enum MuxError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("evelin error: {0}")]
    Evelin(#[from] EveError),
    #[error("unknown channel id {0}")]
    UnknownChannel(u32),
    #[error("channel {0} not yet open")]
    ChannelNotOpen(u32),
    #[error("channel id space exhausted")]
    IdSpaceExhausted,
    #[error(
        "request too large for the negotiated frame ({encoded} > {limit} bytes); \
         requests cannot be fragmented"
    )]
    RequestTooLarge { encoded: usize, limit: usize },
    #[error("writer task is dead")]
    WriterDead,
    #[error("open rejected by peer: {0:?}")]
    OpenRejected(OpenFailure),
}

async fn writer_loop<W>(
    mut sender: RecordSender<W>,
    mut out_rx: mpsc::Receiver<ChannelMsg>,
) -> Result<(), MuxError>
where
    W: AsyncWrite + Unpin,
{
    // v3.1: coalesce writes. When the application queues several
    // channel messages back-to-back (the common streaming case —
    // e.g. a multi-MiB filecopy split into 1 MiB records), we push
    // each into the writer's buffer without flushing, then flush
    // once when the queue drains. Previously every record forced a
    // flush → one syscall + one TCP segment per record, which
    // throttled throughput well below the AEAD's capacity.
    //
    // Correctness: the bytes written are identical to the old
    // path; only the flush timing changes. We always flush before
    // blocking on an empty channel, so a lone message is never
    // left stuck in the buffer waiting for a second message that
    // may never come (no added latency for request/response use).
    while let Some(first) = out_rx.recv().await {
        // v3.2: hand the owned encode() buffer to the record layer,
        // which seals it in place — no fresh full-frame ciphertext
        // allocation/copy per record.
        let body = first.encode()?;
        sender.send_owned_no_flush(body).await?;

        // Drain any messages already queued without blocking, so a
        // burst becomes one flush instead of N.
        loop {
            match out_rx.try_recv() {
                Ok(msg) => {
                    let body = msg.encode()?;
                    sender.send_owned_no_flush(body).await?;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    // Senders gone; flush what we have and exit.
                    sender.flush().await?;
                    return Ok(());
                }
            }
        }

        // Queue momentarily empty → put the burst on the wire.
        sender.flush().await?;
    }
    Ok(())
}

async fn reader_loop<R>(
    mut receiver: RecordReceiver<R>,
    inner: Arc<MuxInner>,
    open_tx: mpsc::Sender<InboundOpen>,
) -> Result<(), MuxError>
where
    R: AsyncRead + Unpin,
{
    loop {
        let plaintext = match receiver.recv().await {
            Ok(p) => p,
            Err(EveError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(());
            }
            Err(e) => return Err(MuxError::Evelin(e)),
        };
        let msg = ChannelMsg::decode(&plaintext)?;
        dispatch(&inner, &open_tx, msg).await?;
    }
}

async fn dispatch(
    inner: &MuxInner,
    open_tx: &mpsc::Sender<InboundOpen>,
    msg: ChannelMsg,
) -> Result<(), MuxError> {
    match msg {
        ChannelMsg::Open {
            sender_id,
            channel_type,
            params,
        } => {
            let (reply_tx, reply_rx) =
                oneshot::channel::<Result<ChannelHandle, OpenFailure>>();
            // Push to the application's accept queue. The
            // application handles replies via accept_inbound /
            // reject_inbound, so the reply channel here is
            // unused; it's a placeholder for future ergonomics.
            drop(reply_rx);
            open_tx
                .send(InboundOpen {
                    channel_type,
                    params,
                    reply: reply_tx,
                    peer_id: sender_id,
                })
                .await
                .map_err(|_| MuxError::WriterDead)?;
        }
        ChannelMsg::OpenOk {
            sender_id,
            recipient_id,
            params: _,
        } => {
            let mut st = inner.state.lock().await;
            if let Some(entry) = st.channels.get_mut(&sender_id) {
                entry.remote_id = Some(recipient_id);
                if let Some(w) = entry.open_waiter.take() {
                    let _ = w.send(Ok(recipient_id));
                }
            }
        }
        ChannelMsg::OpenFail {
            sender_id,
            reason_code,
            reason,
        } => {
            let mut st = inner.state.lock().await;
            if let Some(entry) = st.channels.get_mut(&sender_id) {
                if let Some(w) = entry.open_waiter.take() {
                    let _ = w.send(Err(OpenFailure {
                        reason_code,
                        reason,
                    }));
                }
            }
        }
        ChannelMsg::Data { recipient_id, data } => {
            // Clone the sender under the lock, then release it before
            // awaiting: an mpsc send can block on a backpressured
            // channel, and holding `state` across that await would
            // stall every other mux state op (opens, remote-id
            // lookups, closes) on every channel behind one slow
            // consumer. reader_loop still awaits dispatch fully, so
            // per-channel ordering is unchanged.
            let tx = {
                let st = inner.state.lock().await;
                st.channels.get(&recipient_id).map(|e| e.data_tx.clone())
            };
            if let Some(tx) = tx {
                let _ = tx.send(data).await;
            }
        }
        ChannelMsg::Eof { recipient_id } => {
            // Signal EOF by dropping the inbound data sender.
            // We can't outright remove `data_tx` from the entry
            // (it's not Option<>) without restructuring; instead
            // we replace it with a sender whose receiver was
            // immediately dropped, which causes any *future*
            // sends to fail. The original sender drops here,
            // which closes the receiver held by the application
            // (data_rx.recv() returns None).
            let mut st = inner.state.lock().await;
            if let Some(entry) = st.channels.get_mut(&recipient_id) {
                let (sealed_tx, sealed_rx) = mpsc::channel::<Vec<u8>>(1);
                drop(sealed_rx); // explicit: receiver gone, channel closed
                entry.data_tx = sealed_tx; // old data_tx drops -> EOF
            }
        }
        ChannelMsg::Close { recipient_id } => {
            let mut st = inner.state.lock().await;
            if let Some(mut entry) = st.channels.remove(&recipient_id) {
                if let Some(t) = entry.closed_tx.take() {
                    let _ = t.send(());
                }
            }
        }
        ChannelMsg::Request {
            recipient_id,
            request_type,
            want_reply,
            params,
        } => {
            // Same lock-discipline as the Data arm: clone the sender
            // out, release `state`, then await the (possibly
            // backpressured) send.
            let tx = {
                let st = inner.state.lock().await;
                st.channels.get(&recipient_id).map(|e| e.request_tx.clone())
            };
            if let Some(tx) = tx {
                let _ = tx
                    .send(InboundRequest {
                        request_type,
                        want_reply,
                        params,
                    })
                    .await;
            }
        }
        ChannelMsg::Success { recipient_id } => {
            let tx = {
                let st = inner.state.lock().await;
                st.channels
                    .get(&recipient_id)
                    .and_then(|e| e.reply_tx.clone())
            };
            if let Some(tx) = tx {
                let _ = tx.send(true).await;
            }
        }
        ChannelMsg::Failure { recipient_id } => {
            let tx = {
                let st = inner.state.lock().await;
                st.channels
                    .get(&recipient_id)
                    .and_then(|e| e.reply_tx.clone())
            };
            if let Some(tx) = tx {
                let _ = tx.send(false).await;
            }
        }
    }
    Ok(())
}
