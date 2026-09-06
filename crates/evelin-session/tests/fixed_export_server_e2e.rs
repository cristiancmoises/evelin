// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::Duration;

use evelin_channel::{ChannelHandle, Mux, MuxTasks};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::fixed_export::backend::{
    FixedExportBackendFormat, FixedExportBackendHeader, FixedExportBackendStatus,
    FixedExportBackendTerminal, encode_fixed_export_backend_data_frame,
    encode_fixed_export_backend_header, encode_fixed_export_backend_terminal,
};
use evelin_session::fixed_export::server::{
    FixedExportBackendIdentity, FixedExportServerError, FixedExportServerSpec, serve_fixed_export,
};
use evelin_session::fixed_export::{
    FIXED_EXPORT_CHANNEL_TYPE, FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
    FIXED_EXPORT_COMMIT_REQUEST_TYPE, FIXED_EXPORT_RESULT_REQUEST_TYPE, FixedExportCommit,
    FixedExportFormat, FixedExportOpen, FixedExportResult, FixedExportStatus,
    decode_fixed_export_commit_ack, decode_fixed_export_open, decode_fixed_export_result,
    encode_fixed_export_commit, encode_fixed_export_open,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWriteExt, duplex};
use tokio::net::UnixListener;

const DEFINITION: [u8; 32] = [0x61; 32];

fn wire_muxes() -> (
    Mux,
    tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
    MuxTasks,
    Mux,
    tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
    MuxTasks,
) {
    let (client_write, server_read) = duplex(256 * 1024);
    let (server_write, client_read) = duplex(256 * 1024);
    let client_to_server = AeadKey([0x81; 32]);
    let server_to_client = AeadKey([0x18; 32]);
    let (client, client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(
            client_write,
            Aead::new(&client_to_server, Direction::ClientToServer),
        ),
        RecordReceiver::new(
            client_read,
            Aead::new(&server_to_client, Direction::ServerToClient),
        ),
    );
    let (server, server_inbound, server_tasks) = Mux::spawn(
        RecordSender::new(
            server_write,
            Aead::new(&server_to_client, Direction::ServerToClient),
        ),
        RecordReceiver::new(
            server_read,
            Aead::new(&client_to_server, Direction::ClientToServer),
        ),
    );
    (
        client,
        client_inbound,
        client_tasks,
        server,
        server_inbound,
        server_tasks,
    )
}

fn request(max_bytes: u64) -> FixedExportOpen {
    FixedExportOpen {
        producer_id: "forgejo-postgresql-v1".into(),
        expected_format: FixedExportFormat::PostgreSqlCustom,
        client_max_bytes: max_bytes,
        expected_definition_sha256: DEFINITION,
    }
}

fn spec(socket_path: std::path::PathBuf, max_bytes: u64) -> FixedExportServerSpec {
    let metadata = std::fs::symlink_metadata(&socket_path).unwrap();
    let parent_metadata = std::fs::symlink_metadata(socket_path.parent().unwrap()).unwrap();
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
        max_bytes,
        ready_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(2),
        max_runtime: Duration::from_secs(5),
        commit_timeout: Duration::from_secs(2),
    }
}

fn spawn_backend(
    listener: UnixListener,
    payloads: Vec<Vec<u8>>,
    terminal_status: FixedExportBackendStatus,
    terminal_total_delta: i64,
    corrupt_hash: bool,
    extra_after_terminal: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let header = encode_fixed_export_backend_header(&FixedExportBackendHeader {
            format: FixedExportBackendFormat::PostgreSqlCustom,
            definition_sha256: DEFINITION,
        });
        for byte in header {
            socket.write_all(&[byte]).await.unwrap();
        }

        let mut hasher = Sha256::new();
        let mut total = 0u64;
        for payload in payloads {
            hasher.update(&payload);
            total += payload.len() as u64;
            let frame = encode_fixed_export_backend_data_frame(&payload).unwrap();
            socket.write_all(&frame).await.unwrap();
        }
        let mut digest: [u8; 32] = hasher.finalize().into();
        if corrupt_hash {
            digest[0] ^= 1;
        }
        let reported_total = if terminal_total_delta >= 0 {
            total + terminal_total_delta as u64
        } else {
            total - terminal_total_delta.unsigned_abs()
        };
        let terminal = encode_fixed_export_backend_terminal(&FixedExportBackendTerminal {
            status: terminal_status,
            total_bytes: reported_total,
            stdout_sha256: digest,
        });
        socket.write_all(&terminal).await.unwrap();
        if extra_after_terminal {
            socket.write_all(b"x").await.unwrap();
        }
        socket.shutdown().await.unwrap();
    })
}

async fn start_server(
    server: Mux,
    mut inbound: tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
    spec: FixedExportServerSpec,
) -> tokio::task::JoinHandle<Result<(), FixedExportServerError>> {
    tokio::spawn(async move {
        let open = inbound.recv().await.unwrap();
        assert_eq!(open.channel_type, FIXED_EXPORT_CHANNEL_TYPE);
        let request = decode_fixed_export_open(&open.params).unwrap();
        serve_fixed_export(server, open, request, spec).await
    })
}

async fn collect_result(handle: &mut ChannelHandle) -> (Vec<u8>, FixedExportResult) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut data = Vec::new();
        let mut data_closed = false;
        let mut result = None;
        while !data_closed || result.is_none() {
            tokio::select! {
                chunk = handle.data_rx.recv(), if !data_closed => match chunk {
                    Some(chunk) => data.extend_from_slice(&chunk),
                    None => data_closed = true,
                },
                request = handle.request_rx.recv(), if result.is_none() => {
                    let request = request.expect("result request queue closed");
                    assert_eq!(request.request_type, FIXED_EXPORT_RESULT_REQUEST_TYPE);
                    assert!(!request.want_reply);
                    result = Some(decode_fixed_export_result(&request.params).unwrap());
                }
            }
        }
        (data, result.unwrap())
    })
    .await
    .expect("fixed export result timed out")
}

fn stop_tasks(client: MuxTasks, server: MuxTasks) {
    client.reader.abort();
    client.writer.abort();
    server.reader.abort();
    server.writer.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn successful_stream_requires_matching_commit() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("backend.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let payloads = vec![b"PGDMP-first".to_vec(), vec![0, 1, 2, 0xff]];
    let expected = payloads.concat();
    let backend = spawn_backend(
        listener,
        payloads,
        FixedExportBackendStatus::Success,
        0,
        false,
        false,
    );
    let (client, _ci, client_tasks, server, si, server_tasks) = wire_muxes();
    let server_task = start_server(server, si, spec(socket_path, 1_000_000)).await;

    let mut handle = client
        .open(
            FIXED_EXPORT_CHANNEL_TYPE,
            encode_fixed_export_open(&request(1_000_000)).unwrap(),
        )
        .await
        .unwrap();
    client.send_eof(handle.local_id).await.unwrap();
    let (received, result) = collect_result(&mut handle).await;
    assert_eq!(received, expected);
    assert_eq!(result.status, FixedExportStatus::Success);
    assert_eq!(result.total_bytes, received.len() as u64);
    let digest: [u8; 32] = Sha256::digest(&received).into();
    assert_eq!(result.stdout_sha256, digest);
    let challenge = [0x91; 32];

    client
        .send_request(
            handle.local_id,
            FIXED_EXPORT_COMMIT_REQUEST_TYPE,
            false,
            encode_fixed_export_commit(&FixedExportCommit {
                total_bytes: result.total_bytes,
                stdout_sha256: result.stdout_sha256,
                challenge,
            }),
        )
        .await
        .unwrap();
    let ack_request = handle.request_rx.recv().await.unwrap();
    assert_eq!(
        ack_request.request_type,
        FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE
    );
    assert!(!ack_request.want_reply);
    let ack = decode_fixed_export_commit_ack(&ack_request.params).unwrap();
    assert_eq!(ack.total_bytes, result.total_bytes);
    assert_eq!(ack.stdout_sha256, result.stdout_sha256);
    assert_eq!(ack.definition_sha256, DEFINITION);
    assert_eq!(ack.challenge, challenge);
    assert!(handle.reply_rx.try_recv().is_err());
    tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(server_task.await.unwrap().is_ok());
    backend.await.unwrap();
    stop_tasks(client_tasks, server_tasks);
}

async fn run_failure_case(
    payloads: Vec<Vec<u8>>,
    backend_status: FixedExportBackendStatus,
    total_delta: i64,
    corrupt_hash: bool,
    extra: bool,
    client_limit: u64,
    expected_status: FixedExportStatus,
) {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("backend.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let backend = spawn_backend(
        listener,
        payloads,
        backend_status,
        total_delta,
        corrupt_hash,
        extra,
    );
    let (client, _ci, client_tasks, server, si, server_tasks) = wire_muxes();
    let server_task = start_server(server, si, spec(socket_path, 1_000_000)).await;
    let mut handle = client
        .open(
            FIXED_EXPORT_CHANNEL_TYPE,
            encode_fixed_export_open(&request(client_limit)).unwrap(),
        )
        .await
        .unwrap();
    client.send_eof(handle.local_id).await.unwrap();
    let (_received, result) = collect_result(&mut handle).await;
    assert_eq!(result.status, expected_status);
    tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(server_task.await.unwrap().is_ok());
    let _ = backend.await;
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_failure_and_metadata_mismatch_fail_closed() {
    run_failure_case(
        vec![b"PGDMP-partial".to_vec()],
        FixedExportBackendStatus::ProducerFailed,
        0,
        false,
        false,
        1_000_000,
        FixedExportStatus::ProducerFailed,
    )
    .await;
    run_failure_case(
        vec![b"PGDMP-corrupt".to_vec()],
        FixedExportBackendStatus::Success,
        1,
        false,
        false,
        1_000_000,
        FixedExportStatus::ServerIoFailure,
    )
    .await;
    run_failure_case(
        vec![b"PGDMP-corrupt".to_vec()],
        FixedExportBackendStatus::Success,
        0,
        true,
        false,
        1_000_000,
        FixedExportStatus::ServerIoFailure,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn output_limit_and_bytes_after_terminal_fail_closed() {
    run_failure_case(
        vec![b"PGDMP-over-limit".to_vec()],
        FixedExportBackendStatus::Success,
        0,
        false,
        false,
        5,
        FixedExportStatus::OutputLimitExceeded,
    )
    .await;
    run_failure_case(
        vec![b"PGDMP-valid".to_vec()],
        FixedExportBackendStatus::Success,
        0,
        false,
        true,
        1_000_000,
        FixedExportStatus::ServerIoFailure,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_data_before_initial_eof_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("backend.sock");
    let _listener = UnixListener::bind(&socket_path).unwrap();
    let (client, _ci, client_tasks, server, si, server_tasks) = wire_muxes();
    let server_task = start_server(server, si, spec(socket_path, 1_000_000)).await;
    let mut handle = client
        .open(
            FIXED_EXPORT_CHANNEL_TYPE,
            encode_fixed_export_open(&request(1_000_000)).unwrap(),
        )
        .await
        .unwrap();
    client
        .send_data(handle.local_id, b"forbidden")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        server_task.await.unwrap(),
        Err(FixedExportServerError::ProtocolViolation)
    ));
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mismatched_commit_closes_without_any_ack() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("backend.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let backend = spawn_backend(
        listener,
        vec![b"PGDMP-valid".to_vec()],
        FixedExportBackendStatus::Success,
        0,
        false,
        false,
    );
    let (client, _ci, client_tasks, server, si, server_tasks) = wire_muxes();
    let server_task = start_server(server, si, spec(socket_path, 1_000_000)).await;
    let mut handle = client
        .open(
            FIXED_EXPORT_CHANNEL_TYPE,
            encode_fixed_export_open(&request(1_000_000)).unwrap(),
        )
        .await
        .unwrap();
    client.send_eof(handle.local_id).await.unwrap();
    let (_data, result) = collect_result(&mut handle).await;
    let mut wrong = result.stdout_sha256;
    wrong[0] ^= 1;
    client
        .send_request(
            handle.local_id,
            FIXED_EXPORT_COMMIT_REQUEST_TYPE,
            false,
            encode_fixed_export_commit(&FixedExportCommit {
                total_bytes: result.total_bytes,
                stdout_sha256: wrong,
                challenge: [0x92; 32],
            }),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(handle.request_rx.try_recv().is_err());
    assert!(handle.reply_rx.try_recv().is_err());
    assert!(matches!(
        server_task.await.unwrap(),
        Err(FixedExportServerError::ProtocolViolation)
    ));
    backend.await.unwrap();
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_socket_or_wrong_peer_credentials_fail_before_streaming() {
    for replace_socket in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let socket_path = temp.path().join("backend.sock");
        let original = UnixListener::bind(&socket_path).unwrap();
        let mut server_spec = spec(socket_path.clone(), 1_000_000);
        let replacement = if replace_socket {
            drop(original);
            std::fs::remove_file(&socket_path).unwrap();
            Some(UnixListener::bind(&socket_path).unwrap())
        } else {
            server_spec.backend_identity.expected_peer_uid = server_spec
                .backend_identity
                .expected_peer_uid
                .wrapping_add(1);
            None
        };

        let (client, _ci, client_tasks, server, si, server_tasks) = wire_muxes();
        let server_task = start_server(server, si, server_spec).await;
        let mut handle = client
            .open(
                FIXED_EXPORT_CHANNEL_TYPE,
                encode_fixed_export_open(&request(1_000_000)).unwrap(),
            )
            .await
            .unwrap();
        client.send_eof(handle.local_id).await.unwrap();
        let (received, result) = collect_result(&mut handle).await;
        assert!(received.is_empty());
        assert_eq!(result.status, FixedExportStatus::ServerIoFailure);
        tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(server_task.await.unwrap().is_ok());
        drop(replacement);
        stop_tasks(client_tasks, server_tasks);
    }
}
