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

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use evelin_core::Error as EveError;
use evelin_record::{RecordReceiver, RecordSender};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::wire::{ChannelMsg, DATA_OVERHEAD, MAX_DATA_LEN, request_encoded_len};

// The application-facing data queue already holds at most 32
// records. Keep an additional byte-bounded ingress queue so the one
// transport reader never awaits a slow channel while also avoiding an
// unbounded per-channel allocation surface.
const INBOUND_DATA_INGRESS_BYTES: usize = 8 * 1024 * 1024;
const INBOUND_DATA_INGRESS_RECORDS: usize = 1024;
const OUTBOUND_NORMAL_RECORDS: usize = 64;
const OUTBOUND_CONTROL_RECORDS: usize = 64;
const MAX_CANCELED_OPENS: usize = 1024;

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
    /// (Close received) or torn down locally. On an orderly peer
    /// Close, already-decoded data may still remain in `data_rx`;
    /// drain it to `None` when complete delivery is required.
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
    data_tx: InboundDataSender,
    data_forwarder: Option<JoinHandle<()>>,
    request_tx: mpsc::Sender<InboundRequest>,
    reply_tx: Option<mpsc::Sender<bool>>,
    closed_tx: Option<oneshot::Sender<()>>,
    /// Pending Open: returns the assigned remote_id (or rejection).
    open_waiter: Option<oneshot::Sender<Result<u32, OpenFailure>>>,
}

impl Drop for ChannelEntry {
    fn drop(&mut self) {
        if let Some(forwarder) = self.data_forwarder.take() {
            forwarder.abort();
        }
    }
}

impl ChannelEntry {
    fn close_data_ingress(&mut self) {
        // Replacing the last ingress sender lets the worker deliver
        // every Data record decoded before EOF/Close and then close
        // data_rx in wire order.
        let (sealed_tx, sealed_rx) = mpsc::channel::<Vec<u8>>(1);
        drop(sealed_rx);
        self.data_tx = InboundDataSender {
            tx: sealed_tx,
            queued_bytes: Arc::new(AtomicUsize::new(0)),
        };
    }
}

#[derive(Clone)]
struct InboundDataSender {
    tx: mpsc::Sender<Vec<u8>>,
    queued_bytes: Arc<AtomicUsize>,
}

impl InboundDataSender {
    fn try_send(&self, data: Vec<u8>) -> Result<(), ()> {
        let len = data.len();
        self.queued_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(len)
                    .filter(|next| *next <= INBOUND_DATA_INGRESS_BYTES)
            })
            .map_err(|_| ())?;
        if self.tx.try_send(data).is_err() {
            self.queued_bytes.fetch_sub(len, Ordering::AcqRel);
            return Err(());
        }
        Ok(())
    }
}

fn inbound_data_queue() -> (InboundDataSender, mpsc::Receiver<Vec<u8>>, JoinHandle<()>) {
    let (ingress_tx, mut ingress_rx) = mpsc::channel::<Vec<u8>>(INBOUND_DATA_INGRESS_RECORDS);
    let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(32);
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let queued_bytes_for_worker = queued_bytes.clone();
    let worker = tokio::spawn(async move {
        while let Some(data) = ingress_rx.recv().await {
            queued_bytes_for_worker.fetch_sub(data.len(), Ordering::AcqRel);
            if data_tx.send(data).await.is_err() {
                break;
            }
        }
    });
    (
        InboundDataSender {
            tx: ingress_tx,
            queued_bytes,
        },
        data_rx,
        worker,
    )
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
    out_tx: mpsc::Sender<OutboundMessage>,
    /// Normal messages must hold one of these permits while queued.
    /// The physical output queue has additional capacity reserved for
    /// Close/OpenFail frames, but remains a single FIFO so control
    /// cleanup cannot overtake a preceding Open/OpenOk.
    normal_slots: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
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

struct OutboundMessage {
    message: ChannelMsg,
    _normal_slot: Option<OwnedSemaphorePermit>,
}

struct MuxState {
    next_local_id: u32,
    channels: HashMap<u32, ChannelEntry>,
    /// Outbound opens canceled after their Open frame was committed.
    /// A late OpenOk is answered with Close and then removed.
    canceled_opens: HashSet<u32>,
    closed: bool,
}

fn lock_state(inner: &MuxInner) -> MutexGuard<'_, MuxState> {
    inner
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone, Copy)]
enum PendingChannelKind {
    OutboundOpen { sent: bool },
    InboundAccept,
}

struct PendingChannelGuard {
    inner: Arc<MuxInner>,
    local_id: u32,
    kind: PendingChannelKind,
    armed: bool,
}

impl PendingChannelGuard {
    fn outbound(inner: Arc<MuxInner>, local_id: u32) -> Self {
        Self {
            inner,
            local_id,
            kind: PendingChannelKind::OutboundOpen { sent: false },
            armed: true,
        }
    }

    fn inbound(inner: Arc<MuxInner>, local_id: u32) -> Self {
        Self {
            inner,
            local_id,
            kind: PendingChannelKind::InboundAccept,
            armed: true,
        }
    }

    fn mark_open_sent(&mut self) {
        self.kind = PendingChannelKind::OutboundOpen { sent: true };
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingChannelGuard {
    fn drop(&mut self) {
        if self.armed {
            cancel_pending_channel(&self.inner, self.local_id, self.kind);
        }
    }
}

struct CloseMuxOnPumpDrop {
    inner: std::sync::Weak<MuxInner>,
    shutdown: watch::Sender<bool>,
}

impl Drop for CloseMuxOnPumpDrop {
    fn drop(&mut self) {
        // JoinHandle::abort drops the pump future without running any
        // code after its current await. Close channel state directly
        // from the guard so even simultaneous reader+writer aborts wake
        // every waiter and make future mux operations terminal.
        if let Some(inner) = self.inner.upgrade() {
            close_all_channels(&inner);
        }
        let _ = self.shutdown.send(true);
    }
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
        let (out_tx, out_rx) =
            mpsc::channel::<OutboundMessage>(OUTBOUND_NORMAL_RECORDS + OUTBOUND_CONTROL_RECORDS);
        let normal_slots = Arc::new(Semaphore::new(OUTBOUND_NORMAL_RECORDS));
        let (open_tx, open_rx) = mpsc::channel::<InboundOpen>(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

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
                canceled_opens: HashSet::new(),
                closed: false,
            }),
            out_tx,
            normal_slots,
            shutdown_tx: shutdown_tx.clone(),
            max_record_plaintext,
            max_data_chunk,
        });

        // A write-side transport failure is just as terminal as a
        // read-side EOF. Use a Weak reference so the writer task can
        // wake all live channel handles on error without keeping the
        // mux (and its own outbound sender) alive forever.
        let reader_shutdown_rx = shutdown_tx.subscribe();
        let writer_inner = Arc::downgrade(&inner);
        let writer_shutdown = shutdown_tx.clone();
        let writer_task = tokio::spawn(async move {
            let _shutdown_guard = CloseMuxOnPumpDrop {
                inner: writer_inner.clone(),
                shutdown: writer_shutdown,
            };
            let result = writer_loop(sender, out_rx, shutdown_rx.clone()).await;
            if let Some(inner) = writer_inner.upgrade() {
                close_all_channels(&inner);
            }
            result
        });
        let reader_shutdown = shutdown_tx.clone();
        let reader_inner = Arc::downgrade(&inner);
        let reader_task = tokio::spawn(async move {
            let _shutdown_guard = CloseMuxOnPumpDrop {
                inner: reader_inner.clone(),
                shutdown: reader_shutdown,
            };
            reader_loop(receiver, reader_inner, open_tx, reader_shutdown_rx).await
        });

        (
            Mux { inner },
            open_rx,
            MuxTasks {
                reader: reader_task,
                writer: writer_task,
            },
        )
    }

    /// Open a channel of the given type with the given params.
    /// Awaits the peer's OpenOk/OpenFail. Returns a handle.
    pub async fn open(
        &self,
        channel_type: &str,
        params: Vec<u8>,
    ) -> Result<ChannelHandle, MuxError> {
        let (open_done_tx, open_done_rx) = oneshot::channel::<Result<u32, OpenFailure>>();
        let (data_tx, data_rx, data_forwarder) = inbound_data_queue();
        let (request_tx, request_rx) = mpsc::channel::<InboundRequest>(8);
        let (reply_tx, reply_rx) = mpsc::channel::<bool>(8);
        let (closed_tx, closed_rx) = oneshot::channel::<()>();

        let local_id = {
            let mut st = lock_state(&self.inner);
            if st.closed {
                return Err(MuxError::WriterDead);
            }
            let id = st.next_local_id;
            st.next_local_id = st
                .next_local_id
                .checked_add(1)
                .ok_or(MuxError::IdSpaceExhausted)?;
            st.channels.insert(
                id,
                ChannelEntry {
                    remote_id: None,
                    data_tx,
                    data_forwarder: Some(data_forwarder),
                    request_tx,
                    reply_tx: Some(reply_tx),
                    closed_tx: Some(closed_tx),
                    open_waiter: Some(open_done_tx),
                },
            );
            id
        };
        let mut pending = PendingChannelGuard::outbound(self.inner.clone(), local_id);

        if queue_normal(
            &self.inner,
            ChannelMsg::Open {
                sender_id: local_id,
                channel_type: channel_type.to_string(),
                params,
            },
        )
        .await
        .is_err()
        {
            close_all_channels(&self.inner);
            return Err(MuxError::WriterDead);
        }
        pending.mark_open_sent();

        match open_done_rx.await.map_err(|_| MuxError::WriterDead)? {
            Ok(remote_id) => {
                pending.disarm();
                Ok(ChannelHandle {
                    local_id,
                    remote_id: Some(remote_id),
                    data_rx,
                    request_rx,
                    reply_rx,
                    closed_rx,
                })
            }
            Err(of) => {
                lock_state(&self.inner).channels.remove(&local_id);
                pending.disarm();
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
            queue_normal(
                &self.inner,
                ChannelMsg::Data {
                    recipient_id: remote_id,
                    data: chunk.to_vec(),
                },
            )
            .await?;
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
        queue_normal(
            &self.inner,
            ChannelMsg::Request {
                recipient_id: remote_id,
                request_type: request_type.to_string(),
                want_reply,
                params,
            },
        )
        .await?;
        Ok(())
    }

    /// Reply success to a peer's Request.
    pub async fn reply_success(&self, peer_id: u32) -> Result<(), MuxError> {
        self.ensure_open().await?;
        queue_normal(
            &self.inner,
            ChannelMsg::Success {
                recipient_id: peer_id,
            },
        )
        .await
    }

    /// Reply failure to a peer's Request.
    pub async fn reply_failure(&self, peer_id: u32) -> Result<(), MuxError> {
        self.ensure_open().await?;
        queue_normal(
            &self.inner,
            ChannelMsg::Failure {
                recipient_id: peer_id,
            },
        )
        .await
    }

    /// Send EOF (no more data).
    pub async fn send_eof(&self, local_id: u32) -> Result<(), MuxError> {
        let remote_id = self.lookup_remote_id(local_id).await?;
        queue_normal(
            &self.inner,
            ChannelMsg::Eof {
                recipient_id: remote_id,
            },
        )
        .await
    }

    /// Send Close.
    pub async fn send_close(&self, local_id: u32) -> Result<(), MuxError> {
        let entry = lock_state(&self.inner).channels.remove(&local_id);
        if let Some(entry) = entry {
            finish_abrupt_local_channel_close(&self.inner, entry);
        }
        Ok(())
    }

    /// Abort one local channel without awaiting output capacity.
    ///
    /// This is intended for cancellation guards that run from `Drop`.
    /// The peer receives an ordered Close through reserved queue capacity;
    /// if that bounded reserve is exhausted, the complete transport is
    /// shut down so peer channel state cannot be stranded.
    pub fn abort_channel(&self, local_id: u32) {
        close_one_channel(&self.inner, local_id);
    }

    /// Accept an inbound channel open request. Returns a
    /// ChannelHandle for the new channel. peer_id is the
    /// sender_id field from the peer's Open message.
    pub async fn accept_inbound(
        &self,
        peer_id: u32,
        params: Vec<u8>,
    ) -> Result<ChannelHandle, MuxError> {
        let (data_tx, data_rx, data_forwarder) = inbound_data_queue();
        let (request_tx, request_rx) = mpsc::channel::<InboundRequest>(8);
        let (reply_tx, reply_rx) = mpsc::channel::<bool>(8);
        let (closed_tx, closed_rx) = oneshot::channel::<()>();

        let local_id = {
            let mut st = lock_state(&self.inner);
            if st.closed {
                return Err(MuxError::WriterDead);
            }
            let id = st.next_local_id;
            st.next_local_id = st
                .next_local_id
                .checked_add(1)
                .ok_or(MuxError::IdSpaceExhausted)?;
            st.channels.insert(
                id,
                ChannelEntry {
                    remote_id: Some(peer_id),
                    data_tx,
                    data_forwarder: Some(data_forwarder),
                    request_tx,
                    reply_tx: Some(reply_tx),
                    closed_tx: Some(closed_tx),
                    open_waiter: None,
                },
            );
            id
        };
        let mut pending = PendingChannelGuard::inbound(self.inner.clone(), local_id);

        if queue_normal(
            &self.inner,
            ChannelMsg::OpenOk {
                sender_id: peer_id,
                recipient_id: local_id,
                params,
            },
        )
        .await
        .is_err()
        {
            close_all_channels(&self.inner);
            return Err(MuxError::WriterDead);
        }

        // `reader_loop` can observe transport death after the entry
        // is inserted but before OpenOk is queued. Do not return a
        // freshly constructed handle if close_all_channels already
        // drained that entry during the await above.
        {
            let state = lock_state(&self.inner);
            if state.closed || !state.channels.contains_key(&local_id) {
                return Err(MuxError::WriterDead);
            }
        }

        pending.disarm();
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
        self.ensure_open().await?;
        queue_control_or_shutdown(
            &self.inner,
            ChannelMsg::OpenFail {
                sender_id: peer_id,
                reason_code,
                reason: reason.to_string(),
            },
        );
        Ok(())
    }

    async fn lookup_remote_id(&self, local_id: u32) -> Result<u32, MuxError> {
        let st = lock_state(&self.inner);
        if st.closed {
            return Err(MuxError::WriterDead);
        }
        let entry = st
            .channels
            .get(&local_id)
            .ok_or(MuxError::UnknownChannel(local_id))?;
        entry.remote_id.ok_or(MuxError::ChannelNotOpen(local_id))
    }

    async fn ensure_open(&self) -> Result<(), MuxError> {
        if lock_state(&self.inner).closed {
            Err(MuxError::WriterDead)
        } else {
            Ok(())
        }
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
    mut out_rx: mpsc::Receiver<OutboundMessage>,
    mut shutdown: watch::Receiver<bool>,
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
    loop {
        let first = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                let _ = changed;
                return Ok(());
            }
            message = out_rx.recv() => {
                match message {
                    Some(message) => message,
                    None => return Ok(()),
                }
            }
        };
        // v3.2: hand the owned encode() buffer to the record layer,
        // which seals it in place — no fresh full-frame ciphertext
        // allocation/copy per record.
        let body = first.message.encode()?;
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                let _ = changed;
                return Ok(());
            }
            result = sender.send_owned_no_flush(body) => result?,
        }

        // Drain any messages already queued without blocking, so a
        // burst becomes one flush instead of N.
        while let Ok(next) = out_rx.try_recv() {
            let body = next.message.encode()?;
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    let _ = changed;
                    return Ok(());
                }
                result = sender.send_owned_no_flush(body) => result?,
            }
        }

        // Queue momentarily empty → put the burst on the wire.
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                let _ = changed;
                return Ok(());
            }
            result = sender.flush() => result?,
        }
    }
}

async fn reader_loop<R>(
    mut receiver: RecordReceiver<R>,
    inner: std::sync::Weak<MuxInner>,
    open_tx: mpsc::Sender<InboundOpen>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), MuxError>
where
    R: AsyncRead + Unpin,
{
    let result = loop {
        let received = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                let _ = changed;
                break Ok(());
            }
            received = receiver.recv() => received,
        };
        let plaintext = match received {
            Ok(p) => p,
            Err(EveError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                break Ok(());
            }
            Err(e) => break Err(MuxError::Evelin(e)),
        };
        let msg = match ChannelMsg::decode(&plaintext) {
            Ok(msg) => msg,
            Err(error) => break Err(MuxError::Evelin(error)),
        };
        let Some(inner) = inner.upgrade() else {
            break Ok(());
        };
        if let Err(error) = dispatch(&inner, &open_tx, msg).await {
            break Err(error);
        }
    };

    // Transport EOF/error is terminal for every logical channel.
    // Remove entries so data/request/reply senders close, and signal
    // closed_rx explicitly. Without this, session handlers can wait
    // forever after a peer process or network transport disappears
    // without sending ChannelMsg::Eof/Close.
    if let Some(inner) = inner.upgrade() {
        close_all_channels(&inner);
    }
    result
}

fn close_all_channels(inner: &MuxInner) {
    let channels = {
        let mut state = lock_state(inner);
        state.closed = true;
        state.canceled_opens.clear();
        std::mem::take(&mut state.channels)
    };
    for (_, mut entry) in channels {
        // This is abrupt transport loss, not an orderly channel
        // Close. Abort any blocked forwarder so a full application
        // queue cannot hide disconnect and strand a PTY/process. The
        // normal Close arm uses finish_orderly_channel_close and
        // preserves every Data record already decoded in wire order.
        if let Some(closed) = entry.closed_tx.take() {
            let _ = closed.send(());
        }
        // The remaining senders and any open waiter drop here,
        // waking their receivers with a terminal disconnect.
    }
}

fn finish_orderly_channel_close(mut entry: ChannelEntry) {
    entry.close_data_ingress();
    let worker = entry.data_forwarder.take();
    let closed = entry.closed_tx.take();
    drop(entry);
    // `closed_rx` has always represented receipt of Close, not
    // completion of data draining. Signal it immediately so callers
    // that wait only for closure cannot hang behind an unread data_rx.
    // Already-decoded Data remains available until data_rx reaches None.
    if let Some(closed) = closed {
        let _ = closed.send(());
    }
    tokio::spawn(async move {
        if let Some(worker) = worker {
            // An orderly Close never discards Data already decoded in
            // wire order. The entry is no longer reachable from the mux
            // table and both queues are bounded, so waiting here cannot
            // block the transport reader or grow memory without bound.
            // Dropping data_rx makes the worker exit immediately.
            let _ = worker.await;
        }
    });
}

fn close_one_channel(inner: &MuxInner, local_id: u32) {
    let entry = lock_state(inner).channels.remove(&local_id);
    if let Some(entry) = entry {
        finish_abrupt_local_channel_close(inner, entry);
    }
}

fn cancel_pending_channel(inner: &MuxInner, local_id: u32, kind: PendingChannelKind) {
    let (entry, tombstone_overflow) = {
        let mut state = lock_state(inner);
        if state.closed {
            return;
        }
        let entry = state.channels.remove(&local_id);
        let needs_tombstone = matches!(kind, PendingChannelKind::OutboundOpen { sent: true })
            && entry
                .as_ref()
                .is_some_and(|entry| entry.remote_id.is_none());
        let overflow = if needs_tombstone {
            if state.canceled_opens.len() >= MAX_CANCELED_OPENS {
                true
            } else {
                state.canceled_opens.insert(local_id);
                false
            }
        } else {
            false
        };
        (entry, overflow)
    };
    if let Some(entry) = entry {
        finish_abrupt_local_channel_close(inner, entry);
    }
    if tombstone_overflow {
        let _ = inner.shutdown_tx.send(true);
    }
}

fn finish_abrupt_local_channel_close(inner: &MuxInner, mut entry: ChannelEntry) {
    if let Some(closed) = entry.closed_tx.take() {
        let _ = closed.send(());
    }
    if let Some(remote_id) = entry.remote_id {
        queue_control_or_shutdown(
            inner,
            ChannelMsg::Close {
                recipient_id: remote_id,
            },
        );
    }
}

fn queue_control_or_shutdown(inner: &MuxInner, message: ChannelMsg) {
    if inner
        .out_tx
        .try_send(OutboundMessage {
            message,
            _normal_slot: None,
        })
        .is_err()
    {
        // A healthy peer must never retain a channel merely because
        // the normal writer is saturated. Closing the transport is the
        // bounded fail-safe: both peers then tear down every channel.
        let _ = inner.shutdown_tx.send(true);
    }
}

async fn queue_normal(inner: &MuxInner, message: ChannelMsg) -> Result<(), MuxError> {
    let slot = inner
        .normal_slots
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| MuxError::WriterDead)?;
    inner
        .out_tx
        .send(OutboundMessage {
            message,
            _normal_slot: Some(slot),
        })
        .await
        .map_err(|_| MuxError::WriterDead)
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
            let (reply_tx, reply_rx) = oneshot::channel::<Result<ChannelHandle, OpenFailure>>();
            // Push to the application's accept queue. The
            // application handles replies via accept_inbound /
            // reject_inbound, so the reply channel here is
            // unused; it's a placeholder for future ergonomics.
            drop(reply_rx);
            if open_tx
                .try_send(InboundOpen {
                    channel_type,
                    params,
                    reply: reply_tx,
                    peer_id: sender_id,
                })
                .is_err()
            {
                queue_control_or_shutdown(
                    inner,
                    ChannelMsg::OpenFail {
                        sender_id,
                        reason_code: 4,
                        reason: "inbound channel-open queue unavailable".into(),
                    },
                );
            }
        }
        ChannelMsg::OpenOk {
            sender_id,
            recipient_id,
            params: _,
        } => {
            let canceled = {
                let mut st = lock_state(inner);
                if let Some(entry) = st
                    .channels
                    .get_mut(&sender_id)
                    .filter(|entry| entry.remote_id.is_none() && entry.open_waiter.is_some())
                {
                    entry.remote_id = Some(recipient_id);
                    if let Some(w) = entry.open_waiter.take() {
                        let _ = w.send(Ok(recipient_id));
                    }
                    false
                } else {
                    st.canceled_opens.remove(&sender_id)
                }
            };
            if canceled {
                queue_control_or_shutdown(inner, ChannelMsg::Close { recipient_id });
            }
        }
        ChannelMsg::OpenFail {
            sender_id,
            reason_code,
            reason,
        } => {
            let waiter = {
                let mut st = lock_state(inner);
                let pending = st
                    .channels
                    .get(&sender_id)
                    .is_some_and(|entry| entry.remote_id.is_none() && entry.open_waiter.is_some());
                if pending {
                    st.channels
                        .remove(&sender_id)
                        .and_then(|mut entry| entry.open_waiter.take())
                } else if st.channels.contains_key(&sender_id) {
                    // Ignore an invalid duplicate/late transition for
                    // a channel that is already established. It must
                    // never destroy or rebind live channel state.
                    None
                } else {
                    st.canceled_opens.remove(&sender_id);
                    None
                }
            };
            if let Some(waiter) = waiter {
                let _ = waiter.send(Err(OpenFailure {
                    reason_code,
                    reason,
                }));
            }
        }
        ChannelMsg::Data { recipient_id, data } => {
            // Never await a per-channel queue from the sole transport
            // reader. A live receiver that stops draining must not
            // prevent later Close/EOF or transport death from being
            // observed. Saturation is therefore terminal for this channel
            // instead of becoming an unbounded head-of-line stall.
            let tx = {
                let st = lock_state(inner);
                st.channels.get(&recipient_id).map(|e| e.data_tx.clone())
            };
            if let Some(tx) = tx {
                if tx.try_send(data).is_err() {
                    close_one_channel(inner, recipient_id);
                }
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
            let mut st = lock_state(inner);
            if let Some(entry) = st.channels.get_mut(&recipient_id) {
                entry.close_data_ingress();
            }
        }
        ChannelMsg::Close { recipient_id } => {
            let mut st = lock_state(inner);
            if let Some(entry) = st.channels.remove(&recipient_id) {
                finish_orderly_channel_close(entry);
            } else {
                // A peer may cancel its inbound accept before OpenOk
                // is committed. Its Close is then the terminal answer
                // to our already-canceled outbound Open.
                st.canceled_opens.remove(&recipient_id);
            }
        }
        ChannelMsg::Request {
            recipient_id,
            request_type,
            want_reply,
            params,
        } => {
            let tx = {
                let st = lock_state(inner);
                st.channels.get(&recipient_id).map(|e| e.request_tx.clone())
            };
            if let Some(tx) = tx {
                if tx
                    .try_send(InboundRequest {
                        request_type,
                        want_reply,
                        params,
                    })
                    .is_err()
                {
                    close_one_channel(inner, recipient_id);
                }
            }
        }
        ChannelMsg::Success { recipient_id } => {
            let tx = {
                let st = lock_state(inner);
                st.channels
                    .get(&recipient_id)
                    .and_then(|e| e.reply_tx.clone())
            };
            if let Some(tx) = tx {
                if tx.try_send(true).is_err() {
                    close_one_channel(inner, recipient_id);
                }
            }
        }
        ChannelMsg::Failure { recipient_id } => {
            let tx = {
                let st = lock_state(inner);
                st.channels
                    .get(&recipient_id)
                    .and_then(|e| e.reply_tx.clone())
            };
            if let Some(tx) = tx {
                if tx.try_send(false).is_err() {
                    close_one_channel(inner, recipient_id);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reserved_control_capacity_preserves_fifo_protocol_order() {
        let (out_tx, mut out_rx) = mpsc::channel(2);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let inner = MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: 1,
                channels: HashMap::new(),
                canceled_opens: HashSet::new(),
                closed: false,
            }),
            out_tx,
            normal_slots: Arc::new(Semaphore::new(1)),
            shutdown_tx,
            max_record_plaintext: 1024,
            max_data_chunk: 512,
        };

        queue_normal(
            &inner,
            ChannelMsg::OpenOk {
                sender_id: 7,
                recipient_id: 11,
                params: vec![],
            },
        )
        .await
        .expect("queue OpenOk");
        queue_control_or_shutdown(&inner, ChannelMsg::Close { recipient_id: 11 });

        assert!(matches!(
            out_rx.recv().await.expect("OpenOk envelope").message,
            ChannelMsg::OpenOk { .. }
        ));
        assert!(matches!(
            out_rx.recv().await.expect("Close envelope").message,
            ChannelMsg::Close { .. }
        ));
    }

    #[tokio::test]
    async fn exhausted_control_reserve_forces_transport_shutdown() {
        let (out_tx, _out_rx) = mpsc::channel(1);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let inner = MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: 1,
                channels: HashMap::new(),
                canceled_opens: HashSet::new(),
                closed: false,
            }),
            out_tx,
            normal_slots: Arc::new(Semaphore::new(0)),
            shutdown_tx,
            max_record_plaintext: 1024,
            max_data_chunk: 512,
        };

        queue_control_or_shutdown(&inner, ChannelMsg::Close { recipient_id: 1 });
        assert!(!*shutdown_rx.borrow());

        queue_control_or_shutdown(
            &inner,
            ChannelMsg::OpenFail {
                sender_id: 2,
                reason_code: 4,
                reason: "bounded fail-safe".into(),
            },
        );
        shutdown_rx
            .changed()
            .await
            .expect("shutdown sender disappeared");
        assert!(*shutdown_rx.borrow());
    }

    #[tokio::test]
    async fn terminal_open_fail_cannot_create_a_canceled_open_tombstone() {
        let (out_tx, _out_rx) = mpsc::channel(2);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (data_tx, _data_rx, data_forwarder) = inbound_data_queue();
        let (request_tx, _request_rx) = mpsc::channel(1);
        let (reply_tx, _reply_rx) = mpsc::channel(1);
        let (closed_tx, _closed_rx) = oneshot::channel();
        let (open_waiter, open_result) = oneshot::channel();
        let inner = Arc::new(MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: 8,
                channels: HashMap::from([(
                    7,
                    ChannelEntry {
                        remote_id: None,
                        data_tx,
                        data_forwarder: Some(data_forwarder),
                        request_tx,
                        reply_tx: Some(reply_tx),
                        closed_tx: Some(closed_tx),
                        open_waiter: Some(open_waiter),
                    },
                )]),
                canceled_opens: HashSet::new(),
                closed: false,
            }),
            out_tx,
            normal_slots: Arc::new(Semaphore::new(1)),
            shutdown_tx,
            max_record_plaintext: 1024,
            max_data_chunk: 512,
        });
        let mut pending = PendingChannelGuard::outbound(inner.clone(), 7);
        pending.mark_open_sent();
        let (open_tx, _open_rx) = mpsc::channel(1);

        dispatch(
            &inner,
            &open_tx,
            ChannelMsg::OpenFail {
                sender_id: 7,
                reason_code: 4,
                reason: "rejected".into(),
            },
        )
        .await
        .expect("dispatch OpenFail");
        assert!(open_result.await.expect("open result").is_err());
        drop(pending);

        let state = lock_state(&inner);
        assert!(state.channels.is_empty());
        assert!(state.canceled_opens.is_empty());
    }

    #[tokio::test]
    async fn close_is_terminal_for_a_canceled_open_without_open_ok() {
        let (out_tx, _out_rx) = mpsc::channel(1);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let inner = MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: 8,
                channels: HashMap::new(),
                canceled_opens: HashSet::from([7]),
                closed: false,
            }),
            out_tx,
            normal_slots: Arc::new(Semaphore::new(1)),
            shutdown_tx,
            max_record_plaintext: 1024,
            max_data_chunk: 512,
        };
        let (open_tx, _open_rx) = mpsc::channel(1);

        dispatch(&inner, &open_tx, ChannelMsg::Close { recipient_id: 7 })
            .await
            .expect("dispatch terminal Close");

        assert!(lock_state(&inner).canceled_opens.is_empty());
    }

    #[tokio::test]
    async fn ordinary_terminal_operations_use_reserved_capacity() {
        let (out_tx, mut out_rx) = mpsc::channel(2);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (data_tx, _data_rx, data_forwarder) = inbound_data_queue();
        let (request_tx, _request_rx) = mpsc::channel(1);
        let (reply_tx, _reply_rx) = mpsc::channel(1);
        let (closed_tx, _closed_rx) = oneshot::channel();
        let mux = Mux {
            inner: Arc::new(MuxInner {
                state: Mutex::new(MuxState {
                    next_local_id: 8,
                    channels: HashMap::from([(
                        7,
                        ChannelEntry {
                            remote_id: Some(11),
                            data_tx,
                            data_forwarder: Some(data_forwarder),
                            request_tx,
                            reply_tx: Some(reply_tx),
                            closed_tx: Some(closed_tx),
                            open_waiter: None,
                        },
                    )]),
                    canceled_opens: HashSet::new(),
                    closed: false,
                }),
                out_tx,
                // No normal capacity is available. Both operations
                // below must still complete through the reserve.
                normal_slots: Arc::new(Semaphore::new(0)),
                shutdown_tx,
                max_record_plaintext: 1024,
                max_data_chunk: 512,
            }),
        };

        mux.send_close(7).await.expect("queue ordinary Close");
        mux.reject_inbound(13, 4, "rejected")
            .await
            .expect("queue ordinary OpenFail");

        assert!(matches!(
            out_rx.recv().await.expect("Close envelope").message,
            ChannelMsg::Close { recipient_id: 11 }
        ));
        assert!(matches!(
            out_rx.recv().await.expect("OpenFail envelope").message,
            ChannelMsg::OpenFail { sender_id: 13, .. }
        ));
        assert!(lock_state(&mux.inner).channels.is_empty());
    }

    #[tokio::test]
    async fn duplicate_open_transitions_cannot_rebind_or_destroy_live_channel() {
        let (out_tx, _out_rx) = mpsc::channel(1);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (data_tx, _data_rx, data_forwarder) = inbound_data_queue();
        let (request_tx, _request_rx) = mpsc::channel(1);
        let (reply_tx, _reply_rx) = mpsc::channel(1);
        let (closed_tx, _closed_rx) = oneshot::channel();
        let inner = MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: 8,
                channels: HashMap::from([(
                    7,
                    ChannelEntry {
                        remote_id: Some(11),
                        data_tx,
                        data_forwarder: Some(data_forwarder),
                        request_tx,
                        reply_tx: Some(reply_tx),
                        closed_tx: Some(closed_tx),
                        open_waiter: None,
                    },
                )]),
                canceled_opens: HashSet::new(),
                closed: false,
            }),
            out_tx,
            normal_slots: Arc::new(Semaphore::new(1)),
            shutdown_tx,
            max_record_plaintext: 1024,
            max_data_chunk: 512,
        };
        let (open_tx, _open_rx) = mpsc::channel(1);

        dispatch(
            &inner,
            &open_tx,
            ChannelMsg::OpenFail {
                sender_id: 7,
                reason_code: 4,
                reason: "late duplicate".into(),
            },
        )
        .await
        .expect("dispatch duplicate OpenFail");
        dispatch(
            &inner,
            &open_tx,
            ChannelMsg::OpenOk {
                sender_id: 7,
                recipient_id: 99,
                params: vec![],
            },
        )
        .await
        .expect("dispatch duplicate OpenOk");

        let state = lock_state(&inner);
        let entry = state.channels.get(&7).expect("live channel removed");
        assert_eq!(entry.remote_id, Some(11));
        assert!(entry.open_waiter.is_none());
    }

    #[tokio::test]
    async fn canceled_accept_before_open_ok_commit_closes_peer_and_removes_entry() {
        let (out_tx, mut out_rx) = mpsc::channel(2);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let inner = Arc::new(MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: 1,
                channels: HashMap::new(),
                canceled_opens: HashSet::new(),
                closed: false,
            }),
            out_tx,
            // Keep OpenOk waiting before it can enter the FIFO.
            normal_slots: Arc::new(Semaphore::new(0)),
            shutdown_tx,
            max_record_plaintext: 1024,
            max_data_chunk: 512,
        });
        let mux = Mux {
            inner: inner.clone(),
        };
        let accept_mux = mux.clone();
        let accept = tokio::spawn(async move { accept_mux.accept_inbound(17, vec![]).await });

        for _ in 0..100 {
            if !lock_state(&inner).channels.is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(lock_state(&inner).channels.len(), 1);
        accept.abort();
        assert!(
            accept
                .await
                .expect_err("accept task was not canceled")
                .is_cancelled()
        );

        assert!(lock_state(&inner).channels.is_empty());
        assert!(matches!(
            out_rx.recv().await.expect("terminal Close").message,
            ChannelMsg::Close { recipient_id: 17 }
        ));
    }

    #[tokio::test]
    async fn canceled_normal_enqueue_restores_its_reserved_permit() {
        let (out_tx, mut out_rx) = mpsc::channel(1);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let normal_slots = Arc::new(Semaphore::new(1));
        let inner = Arc::new(MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: 1,
                channels: HashMap::new(),
                canceled_opens: HashSet::new(),
                closed: false,
            }),
            out_tx,
            normal_slots: normal_slots.clone(),
            shutdown_tx,
            max_record_plaintext: 1024,
            max_data_chunk: 512,
        });
        queue_control_or_shutdown(&inner, ChannelMsg::Close { recipient_id: 1 });

        let blocked_inner = inner.clone();
        let blocked = tokio::spawn(async move {
            queue_normal(&blocked_inner, ChannelMsg::Eof { recipient_id: 2 }).await
        });
        for _ in 0..100 {
            if normal_slots.available_permits() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(normal_slots.available_permits(), 0);
        blocked.abort();
        assert!(
            blocked
                .await
                .expect_err("enqueue task was not canceled")
                .is_cancelled()
        );
        assert_eq!(normal_slots.available_permits(), 1);

        let _ = out_rx.recv().await.expect("prefilled control envelope");
        queue_normal(&inner, ChannelMsg::Eof { recipient_id: 3 })
            .await
            .expect("recovered normal permit");
        assert!(matches!(
            out_rx.recv().await.expect("normal envelope").message,
            ChannelMsg::Eof { recipient_id: 3 }
        ));
    }

    #[tokio::test]
    async fn canceled_open_tombstone_cap_forces_bounded_shutdown() {
        let (out_tx, _out_rx) = mpsc::channel(1);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (data_tx, _data_rx, data_forwarder) = inbound_data_queue();
        let (request_tx, _request_rx) = mpsc::channel(1);
        let (reply_tx, _reply_rx) = mpsc::channel(1);
        let (closed_tx, _closed_rx) = oneshot::channel();
        let pending_id = u32::try_from(MAX_CANCELED_OPENS + 1).expect("test id");
        let inner = MuxInner {
            state: Mutex::new(MuxState {
                next_local_id: pending_id + 1,
                channels: HashMap::from([(
                    pending_id,
                    ChannelEntry {
                        remote_id: None,
                        data_tx,
                        data_forwarder: Some(data_forwarder),
                        request_tx,
                        reply_tx: Some(reply_tx),
                        closed_tx: Some(closed_tx),
                        open_waiter: None,
                    },
                )]),
                canceled_opens: (1..=MAX_CANCELED_OPENS)
                    .map(|id| u32::try_from(id).expect("test tombstone id"))
                    .collect(),
                closed: false,
            }),
            out_tx,
            normal_slots: Arc::new(Semaphore::new(1)),
            shutdown_tx,
            max_record_plaintext: 1024,
            max_data_chunk: 512,
        };

        cancel_pending_channel(
            &inner,
            pending_id,
            PendingChannelKind::OutboundOpen { sent: true },
        );
        shutdown_rx
            .changed()
            .await
            .expect("shutdown sender disappeared");
        assert!(*shutdown_rx.borrow());
        let state = lock_state(&inner);
        assert_eq!(state.canceled_opens.len(), MAX_CANCELED_OPENS);
        assert!(!state.channels.contains_key(&pending_id));
    }
}
