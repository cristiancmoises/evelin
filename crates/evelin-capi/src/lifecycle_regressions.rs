// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Engineering regressions only: not formal security validation.
//! A dummy post-handshake mux pair exercises the ordinary exported C API.

use super::*;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::task::AbortHandle;

const OBSERVE: Duration = Duration::from_millis(500);
const CLEANUP: Duration = Duration::from_secs(2);
const UNCHANGED: usize = 91;

#[test]
fn watch_precedence_io_error_after_cancel_in_same_poll() {
    assert_eq!(evln_init(), EVLN_OK);
    let (sender, receiver) = watch::channel(false);
    let result = rt_handle()
        .unwrap()
        .block_on(cancellable(receiver, async move {
            sender.send_replace(true);
            Err::<(), i32>(EVLN_E_IO)
        }));
    assert_eq!(result, Err(EVLN_E_CANCELLED));
}

#[test]
fn watch_precedence_success_after_cancel_in_same_poll() {
    struct DropSignal(mpsc::Sender<()>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    assert_eq!(evln_init(), EVLN_OK);
    let (sender, receiver) = watch::channel(false);
    let (drop_tx, drop_rx) = mpsc::channel();
    let result = rt_handle()
        .unwrap()
        .block_on(cancellable(receiver, async move {
            sender.send_replace(true);
            Ok::<_, i32>(DropSignal(drop_tx))
        }));
    assert!(matches!(result, Err(EVLN_E_CANCELLED)));
    assert_eq!(drop_rx.try_recv(), Ok(()));
}

#[test]
fn watch_precedence_uncancelled_operation_keeps_io_error() {
    assert_eq!(evln_init(), EVLN_OK);
    let (_sender, receiver) = watch::channel(false);
    let result = rt_handle()
        .unwrap()
        .block_on(cancellable(receiver, async { Err::<(), i32>(EVLN_E_IO) }));
    assert_eq!(result, Err(EVLN_E_IO));
}

#[derive(Default)]
struct ReadGateState {
    paused: bool,
    waker: Option<Waker>,
    observed: Option<mpsc::Sender<()>>,
}

#[derive(Clone, Default)]
struct ReadGate(Arc<Mutex<ReadGateState>>);

impl ReadGate {
    fn pause(&self) -> mpsc::Receiver<()> {
        let (tx, rx) = mpsc::channel();
        let mut state = self.0.lock().unwrap();
        state.paused = true;
        state.observed = Some(tx);
        rx
    }

    fn resume(&self) {
        let waker = {
            let mut state = self.0.lock().unwrap();
            state.paused = false;
            state.observed = None;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct GatedRead<R> {
    reader: R,
    gate: ReadGate,
}

impl<R: AsyncRead + Unpin> AsyncRead for GatedRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        {
            let mut state = self.gate.0.lock().unwrap();
            if state.paused {
                state.waker = Some(cx.waker().clone());
                if let Some(observed) = state.observed.take() {
                    let _ = observed.send(());
                }
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

struct NativeCall<T> {
    started: mpsc::Receiver<()>,
    done: mpsc::Receiver<T>,
}

impl<T> NativeCall<T> {
    fn started(&self) {
        self.started
            .recv_timeout(CLEANUP)
            .expect("native caller did not start");
    }
}

struct Fixture {
    session: usize,
    channels: Vec<usize>,
    workers: Vec<thread::JoinHandle<()>>,
    peer: Mux,
    inbound: tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
    gate: ReadGate,
    session_aborts: Vec<AbortHandle>,
    peer_aborts: Vec<AbortHandle>,
}

fn bounded<F: Future>(future: F) -> F::Output {
    rt_handle().unwrap().block_on(async {
        tokio::time::timeout(CLEANUP, future)
            .await
            .expect("dummy peer exceeded its fixture deadline")
    })
}

impl Fixture {
    fn new() -> Self {
        assert_eq!(evln_init(), EVLN_OK);
        rt_handle().unwrap().block_on(async {
            let (local_socket, peer_socket) = tokio::io::duplex(1024);
            let (local_read, local_write) = tokio::io::split(local_socket);
            let (peer_read, peer_write) = tokio::io::split(peer_socket);
            let gate = ReadGate::default();
            let c2s = AeadKey::from_bytes([61; 32]);
            let s2c = AeadKey::from_bytes([62; 32]);
            let mut local_sender =
                RecordSender::new(local_write, Aead::new(&c2s, Direction::ClientToServer));
            let mut local_receiver =
                RecordReceiver::new(local_read, Aead::new(&s2c, Direction::ServerToClient));
            let mut peer_sender =
                RecordSender::new(peer_write, Aead::new(&s2c, Direction::ServerToClient));
            let mut peer_receiver = RecordReceiver::new(
                GatedRead {
                    reader: peer_read,
                    gate: gate.clone(),
                },
                Aead::new(&c2s, Direction::ClientToServer),
            );
            // Both dummy sides agree on the smallest supported record frame.
            let frame = evelin_core::protocol::MAX_FRAME_LEN;
            local_sender.set_max_frame_len(frame);
            local_receiver.set_max_frame_len(frame);
            peer_sender.set_max_frame_len(frame);
            peer_receiver.set_max_frame_len(frame);
            let (mux, mut reverse, tasks) = Mux::spawn(local_sender, local_receiver);
            let (peer, inbound, peer_tasks) = Mux::spawn(peer_sender, peer_receiver);
            let reject_mux = mux.clone();
            let rejector = tokio::spawn(async move {
                while let Some(open) = reverse.recv().await {
                    let _ = reject_mux
                        .reject_inbound(open.peer_id, 3, "dummy v1 rejector")
                        .await;
                }
            });
            let session_aborts = vec![
                tasks.reader.abort_handle(),
                tasks.writer.abort_handle(),
                rejector.abort_handle(),
            ];
            let peer_aborts = vec![
                peer_tasks.reader.abort_handle(),
                peer_tasks.writer.abort_handle(),
            ];
            // This initializer matches the current RED source. Only this setup
            // initializer may need a mechanical shared-signal update in GREEN.
            let session = Box::new(EvlnSession {
                mux,
                peer_fp: [63; 32],
                cancelled: watch::channel(false).0,
                _tasks: tasks,
                _inbound_rejector: rejector,
            });
            Self {
                session: Box::into_raw(session) as usize,
                channels: vec![],
                workers: vec![],
                peer,
                inbound,
                gate,
                session_aborts,
                peer_aborts,
            }
        })
    }

    fn spawn<T: Send + 'static>(
        &mut self,
        operation: impl FnOnce(usize) -> T + Send + 'static,
    ) -> NativeCall<T> {
        let session = self.session;
        let (started_tx, started) = mpsc::channel();
        let (done_tx, done) = mpsc::channel();
        self.workers.push(thread::spawn(move || {
            let _ = started_tx.send(());
            let result = operation(session);
            let _ = done_tx.send(result);
        }));
        NativeCall { started, done }
    }

    fn stop_transport(&self) {
        self.gate.resume();
        for task in self.session_aborts.iter().chain(&self.peer_aborts) {
            task.abort();
        }
    }

    fn join_workers(&mut self) {
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }

    fn finish<T>(&mut self, call: NativeCall<T>) -> (T, bool) {
        let (result, returned_before_cleanup) = match call.done.recv_timeout(OBSERVE) {
            Ok(result) => (result, true),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Current RED code can ignore cancellation. Force both dummy
                // transports down before joining or releasing any native memory.
                self.stop_transport();
                (
                    call.done
                        .recv_timeout(CLEANUP)
                        .expect("caller did not stop after transport abort"),
                    false,
                )
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.stop_transport();
                self.join_workers();
                panic!("native caller failed before reporting its result");
            }
        };
        self.join_workers();
        (result, returned_before_cleanup)
    }

    fn cancel(&self) {
        // SAFETY: this is the only concurrent native call; the session remains
        // allocated until every caller joins. No &mut EvlnSession is created.
        unsafe { evln_cancel(self.session as *mut EvlnSession) };
    }

    fn accept_exec(&mut self) -> ChannelHandle {
        let peer = self.peer.clone();
        let inbound = &mut self.inbound;
        bounded(async {
            let open = inbound.recv().await.expect("native Open was not sent");
            let mut handle = peer.accept_inbound(open.peer_id, vec![]).await.unwrap();
            let request = handle
                .request_rx
                .recv()
                .await
                .expect("native exec request was not sent");
            assert_eq!(request.request_type, "exec");
            handle
        })
    }

    fn open_exec(&mut self) -> (usize, ChannelHandle) {
        let call = self.spawn(|session| {
            let command = std::ffi::CString::new("dummy").unwrap();
            let mut out = std::ptr::null_mut();
            // SAFETY: this caller owns the operation, and all inputs stay valid.
            let status = unsafe {
                evln_session_open_exec(session as *mut EvlnSession, command.as_ptr(), &mut out)
            };
            (status, out as usize)
        });
        let peer_handle = self.accept_exec();
        bounded(self.peer.reply_success(peer_handle.local_id)).unwrap();
        let ((status, channel), completed) = self.finish(call);
        if channel != 0 {
            self.channels.push(channel);
        }
        assert!(completed, "successful exec needed forced fixture teardown");
        assert_eq!(status, EVLN_OK);
        assert_ne!(channel, 0);
        (channel, peer_handle)
    }

    fn peer_closed(&self, handle: &mut ChannelHandle) -> bool {
        rt_handle().unwrap().block_on(async {
            matches!(
                tokio::time::timeout(OBSERVE, &mut handle.closed_rx).await,
                Ok(Ok(()))
            )
        })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Assert failures cannot release a session or channel while a worker
        // is still inside the C ABI. Pump abort closes/wakes every dummy queue.
        self.stop_transport();
        self.join_workers();
        for channel in self.channels.drain(..) {
            // SAFETY: the unique caller has joined before this matching free.
            unsafe { evln_channel_free(channel as *mut EvlnChannel) };
        }
        if self.session != 0 {
            // SAFETY: no ordinary operation or cancellation caller remains.
            unsafe { evln_session_free(self.session as *mut EvlnSession) };
        }
    }
}

fn exec_call(fixture: &mut Fixture, run: bool) -> NativeCall<(i32, usize, i32)> {
    fixture.spawn(move |session| {
        let command = std::ffi::CString::new("dummy").unwrap();
        if run {
            let mut bytes = [0u8; 32];
            let mut written = UNCHANGED;
            let mut exit = 97;
            let status = unsafe {
                evln_session_run(
                    session as *mut EvlnSession,
                    command.as_ptr(),
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    &mut written,
                    &mut exit,
                )
            };
            (status, written, exit)
        } else {
            let mut out = std::ptr::null_mut();
            let status = unsafe {
                evln_session_open_exec(session as *mut EvlnSession, command.as_ptr(), &mut out)
            };
            (status, out as usize, 97)
        }
    })
}

#[test]
fn lifecycle_cancel_interrupts_pending_channel_open() {
    let mut fixture = Fixture::new();
    let call = exec_call(&mut fixture, false);
    // Receiving the peer Open proves native entry happened; withhold OpenOk.
    bounded(fixture.inbound.recv()).expect("pending native Open");
    fixture.cancel();
    let ((status, out, _), completed) = fixture.finish(call);
    fixture.stop_transport();
    assert!(completed, "cancelled Open required peer teardown to return");
    assert_eq!((status, out), (EVLN_E_CANCELLED, 0));
}

fn cancel_pending_exec_reply(run: bool) {
    let mut fixture = Fixture::new();
    let call = exec_call(&mut fixture, run);
    let mut peer_handle = fixture.accept_exec();
    // The peer observed exec but withholds Success/Failure.
    fixture.cancel();
    let ((status, output, exit), completed) = fixture.finish(call);
    let peer_closed = fixture.peer_closed(&mut peer_handle);
    fixture.stop_transport();
    assert!(
        completed,
        "cancelled exec reply wait required forced peer teardown"
    );
    assert_eq!(status, EVLN_E_CANCELLED);
    assert_eq!(output, if run { UNCHANGED } else { 0 });
    assert_eq!(exit, 97);
    assert!(
        peer_closed,
        "cancelled established exec did not release peer channel state"
    );
}

#[test]
fn lifecycle_cancel_interrupts_pending_exec_reply_for_open_exec() {
    cancel_pending_exec_reply(false);
}

#[test]
fn lifecycle_cancel_interrupts_pending_exec_reply_for_run() {
    cancel_pending_exec_reply(true);
}

#[test]
fn lifecycle_cancel_interrupts_derived_channel_read() {
    let mut fixture = Fixture::new();
    let (channel, _peer_handle) = fixture.open_exec();
    let call = fixture.spawn(move |_| {
        let mut buffer = [0u8; 8];
        let mut written = UNCHANGED;
        let status = unsafe {
            evln_channel_read(
                channel as *mut EvlnChannel,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut written,
            )
        };
        (status, written)
    });
    call.started();
    // Cancellation before the poll or during the empty receive must both work.
    fixture.cancel();
    let (output, completed) = fixture.finish(call);
    fixture.stop_transport();
    assert!(completed, "cancelled read required peer teardown");
    assert_eq!(output, (EVLN_E_CANCELLED, UNCHANGED));
}

#[test]
fn lifecycle_cancel_interrupts_derived_channel_close() {
    let mut fixture = Fixture::new();
    let (channel, _peer_handle) = fixture.open_exec();
    let call = fixture.spawn(move |_| {
        let mut exit = 97;
        let status = unsafe { evln_channel_close(channel as *mut EvlnChannel, &mut exit) };
        (status, exit)
    });
    call.started();
    fixture.cancel();
    let (output, completed) = fixture.finish(call);
    fixture.stop_transport();
    assert!(completed, "cancelled close required peer teardown");
    assert_eq!(output, (EVLN_E_CANCELLED, 97));
}

#[test]
fn lifecycle_cancel_interrupts_backpressured_derived_channel_write() {
    let mut fixture = Fixture::new();
    let (channel, _peer_handle) = fixture.open_exec();
    let gate_observed = fixture.gate.pause();
    let call = fixture.spawn(move |_| {
        // ~2 MiB at the current 16 KiB minimum frame, enough to exceed the
        // bounded 64-record writer queue while one dummy pipe cannot drain.
        let bytes = vec![7u8; 128 * evelin_core::protocol::MAX_FRAME_LEN];
        let mut written = UNCHANGED;
        let status = unsafe {
            evln_channel_write(
                channel as *mut EvlnChannel,
                bytes.as_ptr(),
                bytes.len(),
                &mut written,
            )
        };
        (status, written)
    });
    gate_observed
        .recv_timeout(CLEANUP)
        .expect("peer reader never reached its pause gate");
    assert!(
        matches!(call.done.try_recv(), Err(mpsc::TryRecvError::Empty)),
        "fixture did not establish bounded write backpressure"
    );
    fixture.cancel();
    let (output, completed) = fixture.finish(call);
    fixture.stop_transport();
    assert!(completed, "cancelled write required peer teardown");
    assert_eq!(output, (EVLN_E_CANCELLED, UNCHANGED));
}

#[test]
fn lifecycle_cancel_is_sticky_for_an_already_derived_channel() {
    let mut fixture = Fixture::new();
    let (channel, _peer_handle) = fixture.open_exec();
    fixture.cancel();
    let call = fixture.spawn(move |_| {
        let mut written = UNCHANGED;
        let status = unsafe {
            evln_channel_write(
                channel as *mut EvlnChannel,
                std::ptr::null(),
                0,
                &mut written,
            )
        };
        (status, written)
    });
    let (output, completed) = fixture.finish(call);
    fixture.stop_transport();
    assert!(completed);
    assert_eq!(output, (EVLN_E_CANCELLED, UNCHANGED));
}

#[test]
fn lifecycle_session_free_aborts_pumps_and_rejector_inside_runtime() {
    let mut fixture = Fixture::new();
    let (_channel, mut peer_handle) = fixture.open_exec();
    let session = std::mem::replace(&mut fixture.session, 0);
    // No worker is active. A surviving channel is independently allocated and
    // must stay safely freeable, while freeing its session disconnects transport.
    bounded(async {
        unsafe { evln_session_free(session as *mut EvlnSession) };
    });
    let peer_closed = fixture.peer_closed(&mut peer_handle);
    let all_session_tasks_ended = rt_handle().unwrap().block_on(async {
        tokio::time::timeout(OBSERVE, async {
            while fixture
                .session_aborts
                .iter()
                .any(|task| !task.is_finished())
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    });
    fixture.stop_transport();
    assert!(peer_closed, "session_free left the dummy peer connected");
    assert!(
        all_session_tasks_ended,
        "session_free left a pump or rejector detached"
    );
}

fn rejected_exec_releases_peer_channel(run: bool) {
    let mut fixture = Fixture::new();
    let call = exec_call(&mut fixture, run);
    let mut peer_handle = fixture.accept_exec();
    bounded(fixture.peer.reply_failure(peer_handle.local_id)).unwrap();
    let ((status, output, exit), completed) = fixture.finish(call);
    let peer_closed = fixture.peer_closed(&mut peer_handle);
    fixture.stop_transport();
    assert!(completed);
    assert_eq!(status, EVLN_E_AUTH);
    assert_eq!(output, if run { UNCHANGED } else { 0 });
    assert_eq!(exit, 97);
    assert!(
        peer_closed,
        "failed exec returned no public handle but retained the peer channel"
    );
}

#[test]
fn lifecycle_open_exec_rejection_releases_established_channel() {
    rejected_exec_releases_peer_channel(false);
}

#[test]
fn lifecycle_run_rejection_releases_established_channel() {
    rejected_exec_releases_peer_channel(true);
}

#[test]
fn lifecycle_read_to_eof_before_close_preserves_all_stdout() {
    let mut fixture = Fixture::new();
    let (channel, peer_handle) = fixture.open_exec();
    bounded(async {
        fixture
            .peer
            .send_data(peer_handle.local_id, b"first")
            .await
            .unwrap();
        fixture
            .peer
            .send_data(peer_handle.local_id, b"second")
            .await
            .unwrap();
        fixture
            .peer
            .send_request(
                peer_handle.local_id,
                "exit-status",
                false,
                ExitStatus { code: 37 }.encode(),
            )
            .await
            .unwrap();
        fixture.peer.send_eof(peer_handle.local_id).await.unwrap();
        fixture.peer.send_close(peer_handle.local_id).await.unwrap();
    });
    let call = fixture.spawn(move |_| {
        let mut stdout = Vec::new();
        let mut read_status = EVLN_OK;
        let mut eof = false;
        // Tiny reads exercise the partial-read buffer. Limit iterations so a
        // bad implementation cannot create an unbounded fixture allocation.
        for _ in 0..16 {
            let mut buffer = [0u8; 3];
            let mut written = UNCHANGED;
            read_status = unsafe {
                evln_channel_read(
                    channel as *mut EvlnChannel,
                    buffer.as_mut_ptr(),
                    buffer.len(),
                    &mut written,
                )
            };
            if read_status != EVLN_OK {
                break;
            }
            if written == 0 {
                eof = true;
                break;
            }
            stdout.extend_from_slice(&buffer[..written]);
        }
        let mut exit = 97;
        let close_status = unsafe { evln_channel_close(channel as *mut EvlnChannel, &mut exit) };
        (read_status, stdout, eof, close_status, exit)
    });
    let (output, completed) = fixture.finish(call);
    fixture.stop_transport();
    assert!(completed);
    assert_eq!(
        output,
        (EVLN_OK, b"firstsecond".to_vec(), true, EVLN_OK, 37)
    );
}

#[test]
fn lifecycle_close_discards_unread_stdout_and_keeps_exit_status() {
    let mut fixture = Fixture::new();
    let (channel, peer_handle) = fixture.open_exec();
    bounded(async {
        fixture
            .peer
            .send_data(peer_handle.local_id, b"first")
            .await
            .unwrap();
        fixture
            .peer
            .send_data(peer_handle.local_id, b"second")
            .await
            .unwrap();
        fixture
            .peer
            .send_request(
                peer_handle.local_id,
                "exit-status",
                false,
                ExitStatus { code: 37 }.encode(),
            )
            .await
            .unwrap();
        fixture.peer.send_eof(peer_handle.local_id).await.unwrap();
        fixture.peer.send_close(peer_handle.local_id).await.unwrap();
    });
    let call = fixture.spawn(move |_| {
        let mut exit = 97;
        let close_status = unsafe { evln_channel_close(channel as *mut EvlnChannel, &mut exit) };
        let mut buffer = [0u8; 16];
        let mut written = UNCHANGED;
        let read_status = unsafe {
            evln_channel_read(
                channel as *mut EvlnChannel,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut written,
            )
        };
        let mut repeated_exit = 98;
        let repeated_status =
            unsafe { evln_channel_close(channel as *mut EvlnChannel, &mut repeated_exit) };
        (
            close_status,
            exit,
            read_status,
            written,
            repeated_status,
            repeated_exit,
        )
    });
    let (output, completed) = fixture.finish(call);
    fixture.stop_transport();
    assert!(completed);
    // This is the proposed documented terminal-close behavior. Current RED
    // returns retained stdout after close; it is not a shared-outage assertion.
    assert_eq!(output, (EVLN_OK, 37, EVLN_OK, 0, EVLN_OK, 37));
}

#[test]
fn lifecycle_cancel_is_sticky_before_a_new_open() {
    let mut fixture = Fixture::new();
    fixture.cancel();
    let call = exec_call(&mut fixture, false);
    let ((status, out, _), completed) = fixture.finish(call);
    if out != 0 {
        fixture.channels.push(out);
    }
    fixture.stop_transport();
    assert!(
        completed,
        "pre-cancelled open still contacted/waited for its dummy peer"
    );
    assert_eq!((status, out), (EVLN_E_CANCELLED, 0));
}

#[test]
fn lifecycle_cancel_precedes_a_buffered_read() {
    let mut fixture = Fixture::new();
    let (channel, peer_handle) = fixture.open_exec();
    bounded(fixture.peer.send_data(peer_handle.local_id, b"buffered")).unwrap();
    let first = fixture.spawn(move |_| {
        let mut byte = [0u8; 1];
        let mut written = UNCHANGED;
        let status = unsafe {
            evln_channel_read(
                channel as *mut EvlnChannel,
                byte.as_mut_ptr(),
                1,
                &mut written,
            )
        };
        (status, written, byte[0])
    });
    let (first, completed) = fixture.finish(first);
    assert!(completed);
    assert_eq!(first, (EVLN_OK, 1, b'b'));
    fixture.cancel();
    let next = fixture.spawn(move |_| {
        let mut buffer = [0u8; 8];
        let mut written = UNCHANGED;
        let status = unsafe {
            evln_channel_read(
                channel as *mut EvlnChannel,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut written,
            )
        };
        (status, written)
    });
    let (output, completed) = fixture.finish(next);
    fixture.stop_transport();
    assert!(completed);
    assert_eq!(output, (EVLN_E_CANCELLED, UNCHANGED));
}

#[test]
fn lifecycle_post_open_request_size_error_releases_established_channel() {
    let mut fixture = Fixture::new();
    let call = fixture.spawn(|session| {
        let command =
            std::ffi::CString::new("x".repeat(2 * evelin_core::protocol::MAX_FRAME_LEN)).unwrap();
        let mut out = std::ptr::null_mut();
        let status = unsafe {
            evln_session_open_exec(session as *mut EvlnSession, command.as_ptr(), &mut out)
        };
        (status, out as usize)
    });
    let mut peer_handle = bounded(async {
        let open = fixture.inbound.recv().await.expect("native Open");
        fixture
            .peer
            .accept_inbound(open.peer_id, vec![])
            .await
            .unwrap()
    });
    // The Open fits, then the command exceeds this connection's 16 KiB frame.
    let ((status, out), completed) = fixture.finish(call);
    if out != 0 {
        fixture.channels.push(out);
    }
    let peer_closed = fixture.peer_closed(&mut peer_handle);
    fixture.stop_transport();
    assert!(completed);
    assert_eq!((status, out), (EVLN_E_PROTO, 0));
    assert!(
        peer_closed,
        "post-OpenOk send_request error retained the established channel"
    );
}

#[test]
fn lifecycle_cached_exit_status_does_not_skip_close_teardown() {
    let mut fixture = Fixture::new();
    let (channel, peer_handle) = fixture.open_exec();
    // Arrange the valid cached-status state separately from transport closure.
    // No worker is active, and no reference to this channel survives this write.
    unsafe { (*((channel) as *mut EvlnChannel)).exit_code = Some(37) };
    let call = fixture.spawn(move |_| {
        let mut exit = 97;
        let status = unsafe { evln_channel_close(channel as *mut EvlnChannel, &mut exit) };
        (status, exit)
    });
    call.started();
    let (returned_early, output) = match call.done.recv_timeout(OBSERVE) {
        Ok(output) => {
            fixture.join_workers();
            (true, output)
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            bounded(async {
                fixture.peer.send_eof(peer_handle.local_id).await.unwrap();
                fixture.peer.send_close(peer_handle.local_id).await.unwrap();
            });
            let (output, completed) = fixture.finish(call);
            assert!(
                completed,
                "close did not finish after bounded peer EOF/Close"
            );
            (false, output)
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("native close caller failed"),
    };
    fixture.stop_transport();
    assert!(
        !returned_early,
        "cached ExitStatus bypassed still-live channel teardown"
    );
    assert_eq!(output, (EVLN_OK, 37));
}
