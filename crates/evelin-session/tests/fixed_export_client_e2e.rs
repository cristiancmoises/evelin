// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use evelin_channel::{Mux, MuxTasks};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::fixed_export::client::{
    FixedExportClientError, FixedExportClientSpec, receive_fixed_export,
};
use evelin_session::fixed_export::{
    FIXED_EXPORT_CHANNEL_TYPE, FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
    FIXED_EXPORT_COMMIT_REQUEST_TYPE, FIXED_EXPORT_RESULT_REQUEST_TYPE, FixedExportCommitAck,
    FixedExportFormat, FixedExportOpen, FixedExportResult, FixedExportStatus,
    decode_fixed_export_commit, decode_fixed_export_open, encode_fixed_export_commit_ack,
    encode_fixed_export_result,
};
use sha2::{Digest, Sha256};
use tokio::io::duplex;

const DEFINITION: [u8; 32] = [0x73; 32];

fn wire_muxes() -> (
    Mux,
    MuxTasks,
    Mux,
    tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
    MuxTasks,
) {
    let (client_write, server_read) = duplex(256 * 1024);
    let (server_write, client_read) = duplex(256 * 1024);
    let client_to_server = AeadKey([0xa6; 32]);
    let server_to_client = AeadKey([0x6a; 32]);
    let (client, _client_inbound, client_tasks) = Mux::spawn(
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
    (client, client_tasks, server, server_inbound, server_tasks)
}

fn stop_tasks(client: MuxTasks, server: MuxTasks) {
    client.reader.abort();
    client.writer.abort();
    server.reader.abort();
    server.writer.abort();
}

fn trusted_program(name: &str) -> PathBuf {
    let search_path = std::env::var_os("PATH").unwrap();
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
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

fn spec(destination: PathBuf, validator: PathBuf, max_bytes: u64) -> FixedExportClientSpec {
    FixedExportClientSpec {
        request: FixedExportOpen {
            producer_id: "forgejo-postgresql-v1".into(),
            expected_format: FixedExportFormat::PostgreSqlCustom,
            client_max_bytes: max_bytes,
            expected_definition_sha256: DEFINITION,
        },
        destination_path: destination,
        validator_program: Some(validator),
        open_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(2),
        max_runtime: Duration::from_secs(10),
        validator_timeout: Duration::from_secs(2),
        commit_timeout: Duration::from_secs(2),
    }
}

fn append_tar_member(archive: &mut Vec<u8>, name: &[u8], kind: u8, payload: &[u8]) {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name);
    for (range, value) in [
        (100..108, 0o750u64),
        (108..116, 1000),
        (116..124, 1000),
        (124..136, payload.len() as u64),
        (136..148, 1_700_000_000),
    ] {
        let width = range.end - range.start;
        let encoded = format!("{:0width$o}\0", value, width = width - 1);
        header[range].copy_from_slice(encoded.as_bytes());
    }
    header[148..156].fill(b' ');
    header[156] = kind;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    let checksum = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum.as_bytes());
    archive.extend_from_slice(&header);
    archive.extend_from_slice(payload);
    let padding = (512 - payload.len() % 512) % 512;
    archive.resize(archive.len() + padding, 0);
}

fn minimal_forgejo_tar(path: &[u8]) -> Vec<u8> {
    let mut archive = Vec::new();
    append_tar_member(&mut archive, b"data", b'5', b"");
    append_tar_member(&mut archive, b"data/attachments", b'5', b"");
    append_tar_member(&mut archive, b"forgejo-repositories", b'5', b"");
    append_tar_member(&mut archive, path, b'0', b"payload");
    archive.resize(archive.len() + 1024, 0);
    archive
}

#[derive(Clone, Copy)]
enum CommitReply {
    BoundAck,
    BoundAckAfterUnexpectedRequest,
    WrongChallenge,
    WrongTotal,
    WrongHash,
    WrongDefinition,
    AckWantReply,
    GenericSuccess,
    PreplayedGenericThenBoundAck,
    PreplayedWrongAckThenBoundAck,
    CloseWithoutReply,
}

struct PeerScript {
    payloads: Vec<Vec<u8>>,
    status: FixedExportStatus,
    format: FixedExportFormat,
    result_hash: Option<[u8; 32]>,
    result_total: Option<u64>,
    definition: [u8; 32],
    duplicate_result: bool,
    create_destination_before_ack: Option<PathBuf>,
    commit_reply: CommitReply,
}

impl PeerScript {
    fn success(payloads: Vec<Vec<u8>>) -> Self {
        Self {
            payloads,
            status: FixedExportStatus::Success,
            format: FixedExportFormat::PostgreSqlCustom,
            result_hash: None,
            result_total: None,
            definition: DEFINITION,
            duplicate_result: false,
            create_destination_before_ack: None,
            commit_reply: CommitReply::BoundAck,
        }
    }
}

fn spawn_scripted_peer(
    server: Mux,
    mut inbound: tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
    script: PeerScript,
) -> tokio::task::JoinHandle<bool> {
    tokio::spawn(async move {
        let Some(open) = inbound.recv().await else {
            return false;
        };
        if open.channel_type != FIXED_EXPORT_CHANNEL_TYPE
            || decode_fixed_export_open(&open.params).is_err()
        {
            return false;
        }
        let mut handle = match server.accept_inbound(open.peer_id, vec![]).await {
            Ok(handle) => handle,
            Err(_) => return false,
        };
        drop(open.reply);

        // Fixed-export clients must send no input and immediately EOF.
        match tokio::time::timeout(Duration::from_secs(2), handle.data_rx.recv()).await {
            Ok(None) => {}
            _ => return false,
        }

        let mut hasher = Sha256::new();
        let mut total = 0u64;
        for payload in script.payloads {
            hasher.update(&payload);
            total += payload.len() as u64;
            if server.send_data(handle.local_id, &payload).await.is_err() {
                return false;
            }
        }
        let digest: [u8; 32] = hasher.finalize().into();
        let result = FixedExportResult {
            status: script.status,
            format: script.format,
            total_bytes: script.result_total.unwrap_or(total),
            stdout_sha256: script.result_hash.unwrap_or(digest),
            definition_sha256: script.definition,
        };
        let encoded_result = encode_fixed_export_result(&result);
        if server
            .send_request(
                handle.local_id,
                FIXED_EXPORT_RESULT_REQUEST_TYPE,
                false,
                encoded_result.clone(),
            )
            .await
            .is_err()
        {
            return false;
        }
        if script.duplicate_result
            && server
                .send_request(
                    handle.local_id,
                    FIXED_EXPORT_RESULT_REQUEST_TYPE,
                    false,
                    encoded_result,
                )
                .await
                .is_err()
        {
            return false;
        }
        if server.send_eof(handle.local_id).await.is_err() {
            return false;
        }

        let Some(remote_id) = handle.remote_id else {
            return false;
        };
        match script.commit_reply {
            CommitReply::PreplayedGenericThenBoundAck => {
                if server.reply_success(remote_id).await.is_err() {
                    return false;
                }
            }
            CommitReply::PreplayedWrongAckThenBoundAck => {
                let preplayed = FixedExportCommitAck {
                    total_bytes: result.total_bytes,
                    stdout_sha256: result.stdout_sha256,
                    definition_sha256: script.definition,
                    challenge: [0x55; 32],
                };
                if server
                    .send_request(
                        handle.local_id,
                        FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
                        false,
                        encode_fixed_export_commit_ack(&preplayed),
                    )
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            _ => {}
        }

        let commit =
            match tokio::time::timeout(Duration::from_secs(3), handle.request_rx.recv()).await {
                Ok(Some(commit)) => commit,
                _ => return false,
            };
        if commit.request_type != FIXED_EXPORT_COMMIT_REQUEST_TYPE || commit.want_reply {
            return false;
        }
        let Ok(commit) = decode_fixed_export_commit(&commit.params) else {
            return false;
        };

        let bound_ack = |challenge| FixedExportCommitAck {
            total_bytes: commit.total_bytes,
            stdout_sha256: commit.stdout_sha256,
            definition_sha256: script.definition,
            challenge,
        };
        if let Some(destination) = &script.create_destination_before_ack {
            if std::fs::write(destination, b"racing destination").is_err() {
                return false;
            }
        }
        match script.commit_reply {
            CommitReply::BoundAck
            | CommitReply::PreplayedGenericThenBoundAck
            | CommitReply::PreplayedWrongAckThenBoundAck => {
                if server
                    .send_request(
                        handle.local_id,
                        FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
                        false,
                        encode_fixed_export_commit_ack(&bound_ack(commit.challenge)),
                    )
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            CommitReply::BoundAckAfterUnexpectedRequest => {
                if server
                    .send_request(handle.local_id, "unexpected", false, vec![])
                    .await
                    .is_err()
                    || server
                        .send_request(
                            handle.local_id,
                            FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
                            false,
                            encode_fixed_export_commit_ack(&bound_ack(commit.challenge)),
                        )
                        .await
                        .is_err()
                {
                    return false;
                }
            }
            CommitReply::WrongChallenge => {
                let mut wrong = commit.challenge;
                wrong[0] ^= 1;
                if server
                    .send_request(
                        handle.local_id,
                        FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
                        false,
                        encode_fixed_export_commit_ack(&bound_ack(wrong)),
                    )
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            CommitReply::WrongTotal => {
                let mut ack = bound_ack(commit.challenge);
                ack.total_bytes = ack.total_bytes.saturating_add(1);
                if server
                    .send_request(
                        handle.local_id,
                        FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
                        false,
                        encode_fixed_export_commit_ack(&ack),
                    )
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            CommitReply::WrongHash => {
                let mut ack = bound_ack(commit.challenge);
                ack.stdout_sha256[0] ^= 1;
                if server
                    .send_request(
                        handle.local_id,
                        FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
                        false,
                        encode_fixed_export_commit_ack(&ack),
                    )
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            CommitReply::WrongDefinition => {
                let mut ack = bound_ack(commit.challenge);
                ack.definition_sha256[0] ^= 1;
                if server
                    .send_request(
                        handle.local_id,
                        FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
                        false,
                        encode_fixed_export_commit_ack(&ack),
                    )
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            CommitReply::AckWantReply => {
                if server
                    .send_request(
                        handle.local_id,
                        FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
                        true,
                        encode_fixed_export_commit_ack(&bound_ack(commit.challenge)),
                    )
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            CommitReply::GenericSuccess => {
                if server.reply_success(remote_id).await.is_err() {
                    return false;
                }
            }
            CommitReply::CloseWithoutReply => {}
        }
        let _ = server.send_close(handle.local_id).await;
        true
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn success_drains_fragmented_stream_validates_commits_then_promotes() {
    let directory = private_tempdir();
    let destination = directory.path().join("forgejo.dump");
    let validator = successful_validator();
    let mut payloads = vec![b"P".to_vec(), b"GD".to_vec(), b"MP".to_vec()];
    // Enough separately queued data to exercise independent data/request
    // draining when the terminal request reaches its own queue first.
    payloads.extend((0..48).map(|value| vec![value; 4096]));
    let expected = payloads.concat();

    let (client, client_tasks, server, inbound, server_tasks) = wire_muxes();
    let peer = spawn_scripted_peer(server, inbound, PeerScript::success(payloads));
    let receipt = receive_fixed_export(&client, &spec(destination.clone(), validator, 1_000_000))
        .await
        .unwrap();

    assert!(peer.await.unwrap());
    assert_eq!(receipt.final_path, destination);
    assert_eq!(receipt.total_bytes, expected.len() as u64);
    let expected_digest: [u8; 32] = Sha256::digest(&expected).into();
    assert_eq!(receipt.stdout_sha256, expected_digest);
    assert_eq!(std::fs::read(&destination).unwrap(), expected);
    assert_eq!(
        std::fs::metadata(&destination)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forgejo_tar_success_commits_and_promotes_after_format_validation() {
    let directory = private_tempdir();
    let destination = directory.path().join("forgejo.tar");
    let archive = minimal_forgejo_tar(b"data/attachments/item");
    let mut script = PeerScript::success(vec![archive[..101].to_vec(), archive[101..].to_vec()]);
    script.format = FixedExportFormat::ForgejoTarPax;

    let mut client_spec = spec(destination.clone(), successful_validator(), 1_000_000);
    client_spec.request.producer_id = "forgejo-files-v1".into();
    client_spec.request.expected_format = FixedExportFormat::ForgejoTarPax;
    client_spec.validator_program = None;
    let (client, client_tasks, server, inbound, server_tasks) = wire_muxes();
    let peer = spawn_scripted_peer(server, inbound, script);
    let receipt = receive_fixed_export(&client, &client_spec).await.unwrap();

    assert!(peer.await.unwrap());
    assert_eq!(receipt.final_path, destination);
    assert_eq!(std::fs::read(&destination).unwrap(), archive);
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forgejo_tar_rejects_excluded_member_without_committing() {
    let directory = private_tempdir();
    let destination = directory.path().join("forgejo.tar");
    let mut archive = minimal_forgejo_tar(b"data/attachments/item");
    archive.truncate(archive.len() - 1024);
    append_tar_member(
        &mut archive,
        b"forgejo-repositories/alice/example.git/config",
        b'0',
        b"credential-bearing config must not pass",
    );
    archive.resize(archive.len() + 1024, 0);
    let mut script = PeerScript::success(vec![archive]);
    script.format = FixedExportFormat::ForgejoTarPax;

    let mut client_spec = spec(destination.clone(), successful_validator(), 1_000_000);
    client_spec.request.producer_id = "forgejo-files-v1".into();
    client_spec.request.expected_format = FixedExportFormat::ForgejoTarPax;
    client_spec.validator_program = None;
    let (client, client_tasks, server, inbound, server_tasks) = wire_muxes();
    let peer = spawn_scripted_peer(server, inbound, script);
    let error = receive_fixed_export(&client, &client_spec)
        .await
        .unwrap_err();

    assert!(matches!(error, FixedExportClientError::ValidatorRejected));
    assert!(!peer.await.unwrap());
    assert!(!destination.exists());
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_digest_definition_or_duplicate_result_never_promotes() {
    for case in 0..3 {
        let directory = private_tempdir();
        let destination = directory.path().join("forgejo.dump");
        let validator = successful_validator();
        let mut script = PeerScript::success(vec![b"PGDMPpayload".to_vec()]);
        match case {
            0 => script.result_hash = Some([0x44; 32]),
            1 => script.definition = [0x45; 32],
            _ => script.duplicate_result = true,
        }

        let (client, client_tasks, server, inbound, server_tasks) = wire_muxes();
        let peer = spawn_scripted_peer(server, inbound, script);
        let result =
            receive_fixed_export(&client, &spec(destination.clone(), validator, 1_000_000)).await;
        assert!(matches!(
            result,
            Err(FixedExportClientError::MetadataMismatch)
                | Err(FixedExportClientError::ProtocolViolation)
        ));
        assert!(!destination.exists());
        let _ = peer.await;
        stop_tasks(client_tasks, server_tasks);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validator_failure_or_timeout_sends_no_commit_and_leaves_no_output() {
    for program in ["false", "yes"] {
        let directory = private_tempdir();
        let destination = directory.path().join("forgejo.dump");
        let validator = trusted_program(program);
        let mut client_spec = spec(destination.clone(), validator, 1_000_000);
        client_spec.validator_timeout = Duration::from_millis(100);

        let (client, client_tasks, server, inbound, server_tasks) = wire_muxes();
        let peer = spawn_scripted_peer(
            server,
            inbound,
            PeerScript::success(vec![b"PGDMPpayload".to_vec()]),
        );
        let result = receive_fixed_export(&client, &client_spec).await;
        assert!(matches!(
            result,
            Err(FixedExportClientError::ValidatorRejected)
                | Err(FixedExportClientError::ValidatorTimeout)
        ));
        assert!(!destination.exists());
        assert!(!peer.await.unwrap_or(false));
        stop_tasks(client_tasks, server_tasks);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn negative_missing_or_protocol_dirty_commit_ack_never_promotes() {
    for reply in [
        CommitReply::GenericSuccess,
        CommitReply::WrongChallenge,
        CommitReply::WrongTotal,
        CommitReply::WrongHash,
        CommitReply::WrongDefinition,
        CommitReply::AckWantReply,
        CommitReply::PreplayedGenericThenBoundAck,
        CommitReply::PreplayedWrongAckThenBoundAck,
        CommitReply::CloseWithoutReply,
        CommitReply::BoundAckAfterUnexpectedRequest,
    ] {
        let directory = private_tempdir();
        let destination = directory.path().join("forgejo.dump");
        let validator = successful_validator();
        let mut script = PeerScript::success(vec![b"PGDMPpayload".to_vec()]);
        script.commit_reply = reply;

        let (client, client_tasks, server, inbound, server_tasks) = wire_muxes();
        let peer = spawn_scripted_peer(server, inbound, script);
        let result =
            receive_fixed_export(&client, &spec(destination.clone(), validator, 1_000_000)).await;
        assert!(matches!(
            result,
            Err(FixedExportClientError::ProtocolViolation)
                | Err(FixedExportClientError::PeerClosed)
        ));
        assert!(!destination.exists());
        let _ = peer.await;
        stop_tasks(client_tasks, server_tasks);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn output_limit_invalid_magic_and_peer_failure_never_commit() {
    for case in 0..3 {
        let directory = private_tempdir();
        let destination = directory.path().join("forgejo.dump");
        let validator = successful_validator();
        let mut script = PeerScript::success(vec![b"PGDMPpayload".to_vec()]);
        let max_bytes = match case {
            0 => 5,
            1 => {
                script.payloads = vec![b"WRONGpayload".to_vec()];
                1_000_000
            }
            _ => {
                script.status = FixedExportStatus::ProducerFailed;
                1_000_000
            }
        };

        let (client, client_tasks, server, inbound, server_tasks) = wire_muxes();
        let peer = spawn_scripted_peer(server, inbound, script);
        let result =
            receive_fixed_export(&client, &spec(destination.clone(), validator, max_bytes)).await;
        assert!(matches!(
            result,
            Err(FixedExportClientError::OutputLimitExceeded)
                | Err(FixedExportClientError::Staging(_))
                | Err(FixedExportClientError::PeerFailure(
                    FixedExportStatus::ProducerFailed
                ))
        ));
        assert!(!destination.exists());
        assert!(!peer.await.unwrap_or(false));
        stop_tasks(client_tasks, server_tasks);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_timeout_cleans_the_precreated_partial() {
    let directory = private_tempdir();
    let destination = directory.path().join("forgejo.dump");
    let validator = successful_validator();
    let mut client_spec = spec(destination.clone(), validator, 1_000_000);
    client_spec.open_timeout = Duration::from_millis(50);
    let (client, client_tasks, _server, _inbound, server_tasks) = wire_muxes();

    let result = receive_fixed_export(&client, &client_spec).await;
    assert!(matches!(result, Err(FixedExportClientError::OpenTimeout)));
    assert!(!destination.exists());
    assert!(std::fs::read_dir(directory.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")
    }));
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn existing_destination_fails_before_any_channel_open() {
    let directory = private_tempdir();
    let destination = directory.path().join("forgejo.dump");
    std::fs::write(&destination, b"existing").unwrap();
    let validator = successful_validator();
    let (client, client_tasks, _server, mut inbound, server_tasks) = wire_muxes();

    let result =
        receive_fixed_export(&client, &spec(destination.clone(), validator, 1_000_000)).await;
    assert!(matches!(result, Err(FixedExportClientError::Staging(_))));
    assert_eq!(std::fs::read(destination).unwrap(), b"existing");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), inbound.recv())
            .await
            .is_err()
    );
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test]
async fn same_uid_validator_is_rejected_before_staging_or_network_activity() {
    let directory = private_tempdir();
    let destination = directory.path().join("forgejo.dump");
    let validator = directory.path().join("untrusted-validator");
    std::fs::write(&validator, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&validator, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (client, client_tasks, _server, mut inbound, server_tasks) = wire_muxes();

    let result =
        receive_fixed_export(&client, &spec(destination.clone(), validator, 1_000_000)).await;
    assert!(matches!(result, Err(FixedExportClientError::InvalidPolicy)));
    assert!(!destination.exists());
    assert!(std::fs::read_dir(directory.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")
    }));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), inbound.recv())
            .await
            .is_err()
    );
    stop_tasks(client_tasks, server_tasks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_ack_promotion_failure_retains_the_durable_partial_for_recovery() {
    let directory = private_tempdir();
    let destination = directory.path().join("forgejo.dump");
    let mut script = PeerScript::success(vec![b"PGDMPpayload".to_vec()]);
    script.create_destination_before_ack = Some(destination.clone());
    let (client, client_tasks, server, inbound, server_tasks) = wire_muxes();
    let peer = spawn_scripted_peer(server, inbound, script);

    let result = receive_fixed_export(
        &client,
        &spec(destination.clone(), successful_validator(), 1_000_000),
    )
    .await;
    let recovery_path = match result {
        Err(FixedExportClientError::PostCommitRecoveryRequired { partial_path, .. }) => {
            partial_path
        }
        other => panic!("unexpected post-commit result: {other:?}"),
    };
    assert_eq!(std::fs::read(&destination).unwrap(), b"racing destination");
    assert_eq!(std::fs::read(&recovery_path).unwrap(), b"PGDMPpayload");
    assert_eq!(
        std::fs::metadata(&recovery_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(peer.await.unwrap());
    stop_tasks(client_tasks, server_tasks);
}
