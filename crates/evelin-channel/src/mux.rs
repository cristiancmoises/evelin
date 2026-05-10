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

use crate::wire::{ChannelMsg, MAX_DATA_LEN};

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

        let inner = Arc::new(MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: 1,
                channels: HashMap::new(),
            }),
            out_tx,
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

    /// Send raw data on a channel. Splits into MAX_DATA_LEN
    /// chunks if needed.
    pub async fn send_data(&self, local_id: u32, data: &[u8]) -> Result<(), MuxError> {
        let remote_id = self.lookup_remote_id(local_id).await?;
        for chunk in data.chunks(MAX_DATA_LEN) {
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
    pub async fn send_request(
        &self,
        local_id: u32,
        request_type: &str,
        want_reply: bool,
        params: Vec<u8>,
    ) -> Result<(), MuxError> {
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
    while let Some(msg) = out_rx.recv().await {
        let body = msg.encode()?;
        sender.send(&body).await?;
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
            let st = inner.state.lock().await;
            if let Some(entry) = st.channels.get(&recipient_id) {
                let _ = entry.data_tx.send(data).await;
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
            let st = inner.state.lock().await;
            if let Some(entry) = st.channels.get(&recipient_id) {
                let _ = entry
                    .request_tx
                    .send(InboundRequest {
                        request_type,
                        want_reply,
                        params,
                    })
                    .await;
            }
        }
        ChannelMsg::Success { recipient_id } => {
            let st = inner.state.lock().await;
            if let Some(entry) = st.channels.get(&recipient_id) {
                if let Some(rt) = entry.reply_tx.as_ref() {
                    let _ = rt.send(true).await;
                }
            }
        }
        ChannelMsg::Failure { recipient_id } => {
            let st = inner.state.lock().await;
            if let Some(entry) = st.channels.get(&recipient_id) {
                if let Some(rt) = entry.reply_tx.as_ref() {
                    let _ = rt.send(false).await;
                }
            }
        }
    }
    Ok(())
}
