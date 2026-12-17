// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use evelin_channel::{ChannelHandle, Mux, MuxTasks};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::fixed_export::backend::{
    FixedExportBackendFormat, FixedExportBackendHeader, FixedExportBackendStatus,
    FixedExportBackendTerminal, encode_fixed_export_backend_header,
    encode_fixed_export_backend_terminal,
};
use evelin_session::fixed_export::client::{
    FixedExportClientError, FixedExportClientSpec, receive_fixed_export,
};
use evelin_session::fixed_export::server::{
    FixedExportBackendIdentity, FixedExportServerError, FixedExportServerSpec, serve_fixed_export,
};
use evelin_session::fixed_export::{
    FIXED_EXPORT_CHANNEL_TYPE, FIXED_EXPORT_COMMIT_REQUEST_TYPE, FIXED_EXPORT_RESULT_REQUEST_TYPE,
    FixedExportFormat, FixedExportOpen, FixedExportResult, FixedExportStatus,
    decode_fixed_export_open, encode_fixed_export_open, encode_fixed_export_result,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt, duplex};
use tokio::net::UnixListener;
use tokio::sync::{Notify, mpsc, oneshot};

const DEFINITION: [u8; 32] = [0xb7; 32];
const TEST_BOUND: Duration = Duration::from_secs(3);

#[derive(Default)]
struct WriteGateState {
    blocked: AtomicBool,
    observed: AtomicBool,
    waker: Mutex<Option<Waker>>,
    observed_notify: Notify,
}

#[derive(Clone, Default)]
struct WriteGate {
    state: Arc<WriteGateState>,
}

impl WriteGate {
    fn block(&self) {
        self.state.observed.store(false, Ordering::Release);
        self.state.blocked.store(true, Ordering::Release);
    }

    async fn wait_until_blocked(&self) {
        loop {
            let notified = self.state.observed_notify.notified();
            if self.state.observed.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    fn unblock(&self) {
        self.state.blocked.store(false, Ordering::Release);
        if let Some(waker) = self
            .state
            .waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            waker.wake();
        }
    }
}

struct GatedWriter<W> {
    inner: W,
    gate: WriteGate,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for GatedWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        if self.gate.state.blocked.load(Ordering::Acquire) {
            *self
                .gate
                .state
                .waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
            if !self.gate.state.observed.swap(true, Ordering::AcqRel) {
                self.gate.state.observed_notify.notify_waiters();
            }
            if self.gate.state.blocked.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        if self.gate.state.blocked.load(Ordering::Acquire) {
            *self
                .gate
                .state
                .waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
            if !self.gate.state.observed.swap(true, Ordering::AcqRel) {
                self.gate.state.observed_notify.notify_waiters();
            }
            if self.gate.state.blocked.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.inner).poll_write_vectored(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

struct WiredMuxes {
    client: Mux,
    client_inbound: mpsc::Receiver<evelin_channel::InboundOpen>,
    client_tasks: MuxTasks,
    client_gate: WriteGate,
    server: Mux,
    server_inbound: mpsc::Receiver<evelin_channel::InboundOpen>,
    server_tasks: MuxTasks,
    server_gate: WriteGate,
}

fn wire_muxes() -> WiredMuxes {
    let (client_write, server_read) = duplex(256 * 1024);
    let (server_write, client_read) = duplex(256 * 1024);
    let client_gate = WriteGate::default();
    let server_gate = WriteGate::default();
    let client_to_server = AeadKey([0xd3; 32]);
    let server_to_client = AeadKey([0x3d; 32]);
    let (client, client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(
            GatedWriter {
                inner: client_write,
                gate: client_gate.clone(),
            },
            Aead::new(&client_to_server, Direction::ClientToServer),
        ),
        RecordReceiver::new(
            client_read,
            Aead::new(&server_to_client, Direction::ServerToClient),
        ),
    );
    let (server, server_inbound, server_tasks) = Mux::spawn(
        RecordSender::new(
            GatedWriter {
                inner: server_write,
                gate: server_gate.clone(),
            },
            Aead::new(&server_to_client, Direction::ServerToClient),
        ),
        RecordReceiver::new(
            server_read,
            Aead::new(&client_to_server, Direction::ClientToServer),
        ),
    );
    WiredMuxes {
        client,
        client_inbound,
        client_tasks,
        client_gate,
        server,
        server_inbound,
        server_tasks,
        server_gate,
    }
}

fn stop_tasks(client: MuxTasks, server: MuxTasks) {
    client.reader.abort();
    client.writer.abort();
    server.reader.abort();
    server.writer.abort();
}

async fn open_channel(
    opener: &Mux,
    acceptor: &Mux,
    inbound: &mut mpsc::Receiver<evelin_channel::InboundOpen>,
    channel_type: &'static str,
    params: Vec<u8>,
) -> (ChannelHandle, ChannelHandle) {
    let opener = opener.clone();
    let open_task = tokio::spawn(async move { opener.open(channel_type, params).await });
    let open = tokio::time::timeout(TEST_BOUND, inbound.recv())
        .await
        .expect("channel Open was not delivered")
        .expect("channel Open receiver closed");
    let accepted = acceptor
        .accept_inbound(open.peer_id, vec![])
        .await
        .expect("accept channel");
    drop(open.reply);
    let opened = open_task
        .await
        .expect("open task panicked")
        .expect("open channel");
    (opened, accepted)
}

fn drain_requests(mut handle: ChannelHandle) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { while handle.request_rx.recv().await.is_some() {} })
}

/// Fill the mux's bounded normal-message permits while its writer is pinned in
/// one `poll_write`. The final timed enqueue is canceled, so it cannot consume
/// a permit needed by the fixed-export operation under test.
async fn saturate_normal_queue(mux: &Mux, local_id: u32, gate: &WriteGate) -> usize {
    gate.block();
    mux.send_request(local_id, "pressure", false, vec![])
        .await
        .expect("queue first pressure request");
    tokio::time::timeout(TEST_BOUND, gate.wait_until_blocked())
        .await
        .expect("writer never reached the closed test gate");

    let mut queued = 1usize;
    loop {
        match tokio::time::timeout(
            Duration::from_millis(100),
            mux.send_request(local_id, "pressure", false, vec![]),
        )
        .await
        {
            Ok(Ok(())) => {
                queued += 1;
                assert!(queued <= 1024, "normal queue did not remain bounded");
            }
            Ok(Err(error)) => panic!("pressure channel failed before saturation: {error}"),
            Err(_) => break,
        }
    }
    assert!(queued > 1, "test did not exercise queued backpressure");
    queued
}

fn fixed_open(max_bytes: u64) -> FixedExportOpen {
    FixedExportOpen {
        producer_id: "forgejo-postgresql-v1".into(),
        expected_format: FixedExportFormat::PostgreSqlCustom,
        client_max_bytes: max_bytes,
        expected_definition_sha256: DEFINITION,
    }
}

fn server_spec(socket_path: PathBuf, idle_timeout: Duration) -> FixedExportServerSpec {
    let metadata = std::fs::symlink_metadata(&socket_path).expect("backend metadata");
    let parent_metadata = std::fs::symlink_metadata(socket_path.parent().expect("backend parent"))
        .expect("backend parent metadata");
    FixedExportServerSpec {
        socket_path,
        backend_identity: FixedExportBackendIdentity {
            socket_device: metadata.dev(),
            socket_inode: metadata.ino(),
            socket_owner_uid: metadata.uid(),
            socket_owner_gid: metadata.gid(),
            socket_mode: metadata.permissions().mode() & 0o7777,
            socket_links: metadata.nlink(),
            socket_ctime: metadata.ctime(),
            socket_ctime_nsec: metadata.ctime_nsec(),
            parent_device: parent_metadata.dev(),
            parent_inode: parent_metadata.ino(),
            parent_owner_uid: parent_metadata.uid(),
            parent_owner_gid: parent_metadata.gid(),
            parent_mode: parent_metadata.permissions().mode() & 0o7777,
            expected_peer_uid: metadata.uid(),
            expected_peer_gid: metadata.gid(),
        },
        format: FixedExportFormat::PostgreSqlCustom,
        definition_sha256: DEFINITION,
        max_bytes: 1_000_000,
        ready_timeout: Duration::from_secs(2),
        idle_timeout,
        max_runtime: Duration::from_secs(10),
        commit_timeout: Duration::from_secs(2),
    }
}

fn spawn_terminal_backend(listener: UnixListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept backend");
        stream
            .write_all(&encode_fixed_export_backend_header(
                &FixedExportBackendHeader {
                    format: FixedExportBackendFormat::PostgreSqlCustom,
                    definition_sha256: DEFINITION,
                },
            ))
            .await
            .expect("write backend header");
        stream
            .write_all(&encode_fixed_export_backend_terminal(
                &FixedExportBackendTerminal {
                    status: FixedExportBackendStatus::ProducerFailed,
                    total_bytes: 0,
                    stdout_sha256: Sha256::digest([]).into(),
                },
            ))
            .await
            .expect("write backend terminal");
        stream.shutdown().await.expect("shutdown backend");
    })
}

async fn open_fixed_server(
    client: &Mux,
    server: &Mux,
    server_inbound: &mut mpsc::Receiver<evelin_channel::InboundOpen>,
    spec: FixedExportServerSpec,
) -> (
    ChannelHandle,
    tokio::task::JoinHandle<Result<(), FixedExportServerError>>,
) {
    let client_mux = client.clone();
    let open_task = tokio::spawn(async move {
        client_mux
            .open(
                FIXED_EXPORT_CHANNEL_TYPE,
                encode_fixed_export_open(&fixed_open(1_000_000)).expect("encode fixed Open"),
            )
            .await
    });
    let open = tokio::time::timeout(TEST_BOUND, server_inbound.recv())
        .await
        .expect("fixed Open was not delivered")
        .expect("fixed Open receiver closed");
    let request = decode_fixed_export_open(&open.params).expect("decode fixed Open");
    let server_mux = server.clone();
    let server_task =
        tokio::spawn(async move { serve_fixed_export(server_mux, open, request, spec).await });
    let client_handle = open_task
        .await
        .expect("fixed open task panicked")
        .expect("open fixed channel");
    (client_handle, server_task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_accept_deadline_releases_export_permit_under_output_backpressure() {
    let temp = tempfile::tempdir().expect("tempdir");
    let socket_path = temp.path().join("backend.sock");
    let _listener = UnixListener::bind(&socket_path).expect("bind backend");
    let WiredMuxes {
        client,
        mut client_inbound,
        client_tasks,
        server,
        mut server_inbound,
        server_tasks,
        server_gate,
        ..
    } = wire_muxes();
    let (server_pressure, client_pressure) =
        open_channel(&server, &client, &mut client_inbound, "pressure", vec![]).await;
    let pressure_drain = drain_requests(client_pressure);
    let client_mux = client.clone();
    let open_task = tokio::spawn(async move {
        client_mux
            .open(
                FIXED_EXPORT_CHANNEL_TYPE,
                encode_fixed_export_open(&fixed_open(1_000_000)).expect("encode fixed Open"),
            )
            .await
    });
    let open = tokio::time::timeout(TEST_BOUND, server_inbound.recv())
        .await
        .expect("fixed Open was not delivered")
        .expect("fixed Open receiver closed");
    let request = decode_fixed_export_open(&open.params).expect("decode fixed Open");
    saturate_normal_queue(&server, server_pressure.local_id, &server_gate).await;

    let permits = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = permits.clone().try_acquire_owned().expect("export permit");
    let mut spec = server_spec(socket_path, Duration::from_secs(2));
    spec.ready_timeout = Duration::from_millis(100);
    let server_mux = server.clone();
    let mut server_task = tokio::spawn(async move {
        let _permit = permit;
        serve_fixed_export(server_mux, open, request, spec).await
    });
    let outcome = tokio::time::timeout(TEST_BOUND, &mut server_task).await;
    let completed_before_cleanup = outcome.is_ok();
    let permit_released_before_cleanup = permits.available_permits() == 1;
    if !completed_before_cleanup {
        server_task.abort();
        let _ = server_task.await;
    }
    server_gate.unblock();
    let open_outcome = tokio::time::timeout(TEST_BOUND, open_task).await;
    // Keep both original mux owners alive and exercise a new channel after
    // cancellation; releasing the permit must not require killing the session.
    let (probe_client, probe_server) = tokio::time::timeout(
        TEST_BOUND,
        open_channel(&client, &server, &mut server_inbound, "probe", vec![]),
    )
    .await
    .expect("transport did not accept a sibling channel after cancellation");
    client.abort_channel(probe_client.local_id);
    server.abort_channel(probe_server.local_id);
    pressure_drain.abort();
    for task in [
        &client_tasks.reader,
        &client_tasks.writer,
        &server_tasks.reader,
        &server_tasks.writer,
    ] {
        task.abort();
    }
    for task in [
        client_tasks.reader,
        client_tasks.writer,
        server_tasks.reader,
        server_tasks.writer,
    ] {
        let result = tokio::time::timeout(TEST_BOUND, task)
            .await
            .expect("fixture record task did not stop");
        if let Err(error) = result {
            assert!(
                error.is_cancelled(),
                "fixture record task panicked: {error}"
            );
        }
    }

    assert!(
        completed_before_cleanup,
        "channel acceptance ignored ready_timeout"
    );
    assert!(
        permit_released_before_cleanup,
        "accept timeout retained export permit"
    );
    assert!(matches!(
        outcome,
        Ok(Ok(Err(FixedExportServerError::ClientGone)))
    ));
    assert!(matches!(open_outcome, Ok(Ok(Err(_)))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_terminal_emission_is_bounded_by_deadline_when_normal_queue_is_full() {
    let temp = tempfile::tempdir().expect("tempdir");
    let socket_path = temp.path().join("backend.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind backend");
    let backend = spawn_terminal_backend(listener);
    let WiredMuxes {
        client,
        mut client_inbound,
        client_tasks,
        server,
        mut server_inbound,
        server_tasks,
        server_gate,
        ..
    } = wire_muxes();

    let (server_pressure, client_pressure) =
        open_channel(&server, &client, &mut client_inbound, "pressure", vec![]).await;
    let pressure_drain = drain_requests(client_pressure);
    let (mut fixed_client, mut server_task) = open_fixed_server(
        &client,
        &server,
        &mut server_inbound,
        server_spec(socket_path, Duration::from_millis(100)),
    )
    .await;

    let queued = saturate_normal_queue(&server, server_pressure.local_id, &server_gate).await;
    client
        .send_eof(fixed_client.local_id)
        .await
        .expect("send fixed client EOF");
    backend.await.expect("backend task");

    let result = tokio::time::timeout(TEST_BOUND, &mut server_task)
        .await
        .expect("terminal emission ignored its deadline")
        .expect("fixed server task panicked");
    assert!(matches!(result, Err(FixedExportServerError::ClientGone)));
    assert!(fixed_client.request_rx.try_recv().is_err());
    assert!(queued < 1024);

    server_gate.unblock();
    tokio::time::timeout(TEST_BOUND, &mut fixed_client.closed_rx)
        .await
        .expect("timed-out terminal channel was not closed")
        .expect("fixed close sender disappeared");
    pressure_drain.abort();
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_cancellation_interrupts_backpressured_server_terminal_emission() {
    let temp = tempfile::tempdir().expect("tempdir");
    let socket_path = temp.path().join("backend.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind backend");
    let backend = spawn_terminal_backend(listener);
    let WiredMuxes {
        client,
        mut client_inbound,
        client_tasks,
        server,
        mut server_inbound,
        server_tasks,
        server_gate,
        ..
    } = wire_muxes();

    let (server_pressure, client_pressure) =
        open_channel(&server, &client, &mut client_inbound, "pressure", vec![]).await;
    let pressure_drain = drain_requests(client_pressure);
    let (fixed_client, mut server_task) = open_fixed_server(
        &client,
        &server,
        &mut server_inbound,
        server_spec(socket_path, Duration::from_secs(5)),
    )
    .await;

    saturate_normal_queue(&server, server_pressure.local_id, &server_gate).await;
    client
        .send_eof(fixed_client.local_id)
        .await
        .expect("send fixed client EOF");
    backend.await.expect("backend task");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut server_task)
            .await
            .is_err(),
        "server was not held at the backpressured terminal path"
    );

    client.abort_channel(fixed_client.local_id);
    let result = tokio::time::timeout(TEST_BOUND, &mut server_task)
        .await
        .expect("peer cancellation remained hidden by terminal backpressure")
        .expect("fixed server task panicked");
    assert!(matches!(result, Err(FixedExportServerError::ClientGone)));

    server_gate.unblock();
    pressure_drain.abort();
    stop_tasks(client_tasks, server_tasks);
}

fn trusted_program(name: &str) -> PathBuf {
    let search_path = std::env::var_os("PATH").expect("PATH");
    std::env::split_paths(&search_path)
        .map(|directory| directory.join(name))
        .find_map(|candidate| {
            let canonical = std::fs::canonicalize(candidate).ok()?;
            let metadata = std::fs::symlink_metadata(&canonical).ok()?;
            (metadata.is_file() && metadata.uid() == 0).then_some(canonical)
        })
        .unwrap_or_else(|| panic!("root-owned test program {name:?} not found"))
}

fn successful_validator() -> PathBuf {
    let program = trusted_program("true");
    if matches!(
        program.file_name().and_then(|name| name.to_str()),
        Some("coreutils" | "busybox")
    ) {
        // The production validator uses fd execution with --list, which cannot
        // select a multicall true applet. These hosts require root-owned native
        // Cargo on PATH (not a rustup shim); cargo --list succeeds with no env.
        trusted_program("cargo")
    } else {
        program
    }
}

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
        .expect("set private test directory mode");
    directory
}

fn client_spec(destination: PathBuf, commit_timeout: Duration) -> FixedExportClientSpec {
    FixedExportClientSpec {
        request: fixed_open(1_000_000),
        destination_path: destination,
        validator_program: Some(successful_validator()),
        open_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(2),
        max_runtime: Duration::from_secs(10),
        validator_timeout: Duration::from_secs(2),
        commit_timeout,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixedPeerOutcome {
    ClosedWithoutCommit,
    CommitObserved,
}

struct FixedPeerScript {
    ready: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
    terminal_sent: oneshot::Receiver<()>,
    task: tokio::task::JoinHandle<FixedPeerOutcome>,
}

fn spawn_fixed_peer(
    server: Mux,
    mut inbound: mpsc::Receiver<evelin_channel::InboundOpen>,
) -> FixedPeerScript {
    let (ready_tx, ready) = oneshot::channel();
    let (release, release_rx) = oneshot::channel();
    let (terminal_tx, terminal_sent) = oneshot::channel();
    let task = tokio::spawn(async move {
        let open = inbound.recv().await.expect("fixed client Open");
        assert_eq!(open.channel_type, FIXED_EXPORT_CHANNEL_TYPE);
        assert!(decode_fixed_export_open(&open.params).is_ok());
        let mut handle = server
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept fixed client");
        drop(open.reply);
        assert!(handle.data_rx.recv().await.is_none());
        let _ = ready_tx.send(());
        release_rx.await.expect("release fixed peer");

        let payload = b"PGDMP-backpressure";
        server
            .send_data(handle.local_id, payload)
            .await
            .expect("send fixed payload");
        let result = FixedExportResult {
            status: FixedExportStatus::Success,
            format: FixedExportFormat::PostgreSqlCustom,
            total_bytes: payload.len() as u64,
            stdout_sha256: Sha256::digest(payload).into(),
            definition_sha256: DEFINITION,
        };
        server
            .send_request(
                handle.local_id,
                FIXED_EXPORT_RESULT_REQUEST_TYPE,
                false,
                encode_fixed_export_result(&result),
            )
            .await
            .expect("send fixed result");
        server
            .send_eof(handle.local_id)
            .await
            .expect("send fixed EOF");
        let _ = terminal_tx.send(());

        tokio::select! {
            request = handle.request_rx.recv() => match request {
                Some(request) if request.request_type == FIXED_EXPORT_COMMIT_REQUEST_TYPE => {
                    FixedPeerOutcome::CommitObserved
                }
                Some(_) => FixedPeerOutcome::CommitObserved,
                None => FixedPeerOutcome::ClosedWithoutCommit,
            },
            _ = &mut handle.closed_rx => FixedPeerOutcome::ClosedWithoutCommit,
        }
    });
    FixedPeerScript {
        ready,
        release,
        terminal_sent,
        task,
    }
}

fn assert_no_staged_output(directory: &std::path::Path, destination: &std::path::Path) {
    assert!(!destination.exists());
    assert!(
        std::fs::read_dir(directory)
            .expect("read staging directory")
            .all(|entry| {
                !entry
                    .expect("staging entry")
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".partial")
            })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_commit_enqueue_is_bounded_and_never_promotes_under_backpressure() {
    let directory = private_tempdir();
    let destination = directory.path().join("forgejo.dump");
    let mut client_spec = client_spec(destination.clone(), Duration::from_millis(100));
    let WiredMuxes {
        client,
        client_tasks,
        client_gate,
        server,
        mut server_inbound,
        server_tasks,
        ..
    } = wire_muxes();

    let (client_pressure, server_pressure) =
        open_channel(&client, &server, &mut server_inbound, "pressure", vec![]).await;
    let pressure_drain = drain_requests(server_pressure);
    let peer = spawn_fixed_peer(server, server_inbound);
    let receive_mux = client.clone();
    let destination_for_task = destination.clone();
    client_spec.destination_path = destination_for_task;
    let mut receive_task =
        tokio::spawn(async move { receive_fixed_export(&receive_mux, &client_spec).await });

    tokio::time::timeout(TEST_BOUND, peer.ready)
        .await
        .expect("fixed peer never observed the initial EOF")
        .expect("fixed peer readiness sender disappeared");
    saturate_normal_queue(&client, client_pressure.local_id, &client_gate).await;
    peer.release.send(()).expect("release fixed peer");
    tokio::time::timeout(TEST_BOUND, peer.terminal_sent)
        .await
        .expect("fixed peer did not send terminal metadata")
        .expect("fixed terminal sender disappeared");

    let result = tokio::time::timeout(TEST_BOUND, &mut receive_task)
        .await
        .expect("client commit enqueue ignored its deadline")
        .expect("fixed client task panicked");
    assert!(matches!(result, Err(FixedExportClientError::CommitTimeout)));
    assert_no_staged_output(directory.path(), &destination);

    client_gate.unblock();
    assert_eq!(
        tokio::time::timeout(TEST_BOUND, peer.task)
            .await
            .expect("fixed peer did not observe client cleanup")
            .expect("fixed peer task panicked"),
        FixedPeerOutcome::ClosedWithoutCommit
    );
    pressure_drain.abort();
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canceling_client_during_commit_backpressure_removes_partial_and_closes_channel() {
    let directory = private_tempdir();
    let destination = directory.path().join("forgejo.dump");
    let client_spec = client_spec(destination.clone(), Duration::from_secs(5));
    let WiredMuxes {
        client,
        client_tasks,
        client_gate,
        server,
        mut server_inbound,
        server_tasks,
        ..
    } = wire_muxes();

    let (client_pressure, server_pressure) =
        open_channel(&client, &server, &mut server_inbound, "pressure", vec![]).await;
    let pressure_drain = drain_requests(server_pressure);
    let peer = spawn_fixed_peer(server, server_inbound);
    let receive_mux = client.clone();
    let mut receive_task =
        tokio::spawn(async move { receive_fixed_export(&receive_mux, &client_spec).await });

    tokio::time::timeout(TEST_BOUND, peer.ready)
        .await
        .expect("fixed peer never observed the initial EOF")
        .expect("fixed peer readiness sender disappeared");
    saturate_normal_queue(&client, client_pressure.local_id, &client_gate).await;
    peer.release.send(()).expect("release fixed peer");
    tokio::time::timeout(TEST_BOUND, peer.terminal_sent)
        .await
        .expect("fixed peer did not send terminal metadata")
        .expect("fixed terminal sender disappeared");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut receive_task)
            .await
            .is_err(),
        "client did not remain bounded at the saturated commit enqueue"
    );

    receive_task.abort();
    assert!(
        receive_task
            .await
            .expect_err("fixed client task was not canceled")
            .is_cancelled()
    );
    assert_no_staged_output(directory.path(), &destination);

    client_gate.unblock();
    assert_eq!(
        tokio::time::timeout(TEST_BOUND, peer.task)
            .await
            .expect("fixed peer did not observe canceled client cleanup")
            .expect("fixed peer task panicked"),
        FixedPeerOutcome::ClosedWithoutCommit
    );
    pressure_drain.abort();
    stop_tasks(client_tasks, server_tasks);
}
