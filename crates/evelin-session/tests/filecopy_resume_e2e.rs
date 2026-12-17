// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Resume e2e test for filecopy uploads.
//
// We can't easily kill an in-process upload mid-stream and
// resume it in the same test (channel state would be torn
// down). Instead we simulate the *result* of an interrupted
// upload: we manually create a `.evelin.partial` file with the
// first N bytes of a 1 MiB source, then run
// `client_upload_resume` and assert:
//
//   1. The transfer completes.
//   2. The final file is byte-identical to the original.
//   3. The .partial file is gone (renamed atomically).
//   4. A bad prefix-SHA on the client side is detected and
//      rejected by the server with ChecksumMismatch.
//
// This is functionally equivalent to a real interruption +
// resume, since the server's resume handler only sees the
// .partial file's bytes — it doesn't care how they got there.

#![forbid(unsafe_code)]

use std::sync::Arc;

use evelin_channel::Mux;
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::filecopy::{
    FILECOPY_CHANNEL_TYPE, FileCopyError, FileCopyOp, FileCopyPolicy, FileCopyRequest,
    client_upload, client_upload_resume, dispatch_filecopy, encode_request,
};
use sha2::{Digest, Sha256};
use tokio::io::duplex;

async fn paired_muxes() -> (
    Mux,
    Mux,
    tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
) {
    let (a, b) = duplex(1024 * 1024);
    let key_c2s = AeadKey::from_bytes([0x42u8; 32]);
    let key_s2c = AeadKey::from_bytes([0x77u8; 32]);
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);
    let cs = RecordSender::new(a_write, Aead::new(&key_c2s, Direction::ClientToServer));
    let cr = RecordReceiver::new(a_read, Aead::new(&key_s2c, Direction::ServerToClient));
    let ss = RecordSender::new(b_write, Aead::new(&key_s2c, Direction::ServerToClient));
    let sr = RecordReceiver::new(b_read, Aead::new(&key_c2s, Direction::ClientToServer));
    let (cm, _ci, _ct) = Mux::spawn(cs, cr);
    let (sm, si, _st) = Mux::spawn(ss, sr);
    (cm, sm, si)
}

fn pseudo_payload(seed: u8, len: usize) -> Vec<u8> {
    // Deterministic but non-trivial: x_i = (seed + i) * 37 ^ (i >> 3).
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let v = (seed as usize + i).wrapping_mul(37) ^ (i >> 3);
        out.push((v & 0xff) as u8);
    }
    out
}

#[tokio::test]
async fn resume_upload_completes_correctly() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let src_path = root.join("source.bin");
    let dst_path = root.join("destination.bin");
    let partial_path = root.join(".destination.bin.evelin.partial");

    // 256 KiB source — small enough to be fast, large enough
    // that resume offset != 0 is meaningful.
    let total_size: usize = 256 * 1024;
    let resume_offset: usize = 100 * 1024;
    let payload = pseudo_payload(0x42, total_size);
    std::fs::write(&src_path, &payload).unwrap();

    // A previous attempt left extra bytes beyond the agreed offset.
    // Truncation must also remove bytes beyond the new final length.
    let mut partial = payload[..resume_offset].to_vec();
    partial.resize(total_size + 127, 0xcc);
    std::fs::write(&partial_path, partial).unwrap();

    // ---- spawn server with allow_upload + this root ----
    let policy = Arc::new(FileCopyPolicy {
        allow_roots: vec![root.clone()],
        allow_download: true,
        allow_upload: true,
        max_file_size: 0,
    });
    let (client_mux, server_mux, mut server_inbound) = paired_muxes().await;

    let server_task = tokio::spawn(async move {
        let p = Arc::clone(&policy);
        if let Some(open) = server_inbound.recv().await {
            let mux2 = server_mux.clone();
            tokio::spawn(async move {
                if open.channel_type == FILECOPY_CHANNEL_TYPE {
                    let _ = dispatch_filecopy(&mux2, open, &p).await;
                } else {
                    let _ = mux2.reject_inbound(open.peer_id, 3, "unknown").await;
                    drop(open.reply);
                }
            });
        }
    });

    // ---- run the resume.
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        client_upload_resume(
            &client_mux,
            &src_path,
            dst_path.to_str().unwrap(),
            0o644,
            resume_offset as u64,
        ),
    )
    .await
    .expect("resume timed out");
    res.expect("resume failed");

    // Verify the destination matches the original.
    let got = std::fs::read(&dst_path).unwrap();
    assert_eq!(got.len(), total_size);
    assert_eq!(
        &got[..],
        &payload[..],
        "resumed upload must be byte-identical"
    );

    // The .partial must be gone.
    assert!(
        !partial_path.exists(),
        ".partial must be renamed away after successful commit"
    );

    server_task.abort();
}

#[tokio::test]
async fn resume_upload_rejects_wrong_prefix_sha() {
    // Same setup as above, but the .partial file is corrupted,
    // so the server's prefix SHA won't match what the client
    // sends.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let src_path = root.join("source.bin");
    let dst_path = root.join("destination.bin");
    let partial_path = root.join(".destination.bin.evelin.partial");

    let total_size: usize = 64 * 1024;
    let resume_offset: usize = 16 * 1024;
    let payload = pseudo_payload(0x9a, total_size);
    std::fs::write(&src_path, &payload).unwrap();

    // Tampered .partial: same length but different bytes — the
    // SHA check must catch this.
    let mut tampered = payload[..resume_offset].to_vec();
    tampered[0] ^= 0x01;
    std::fs::write(&partial_path, &tampered).unwrap();

    let policy = Arc::new(FileCopyPolicy {
        allow_roots: vec![root.clone()],
        allow_download: true,
        allow_upload: true,
        max_file_size: 0,
    });
    let (client_mux, server_mux, mut server_inbound) = paired_muxes().await;
    let server_task = tokio::spawn(async move {
        let p = Arc::clone(&policy);
        if let Some(open) = server_inbound.recv().await {
            let mux2 = server_mux.clone();
            tokio::spawn(async move {
                if open.channel_type == FILECOPY_CHANNEL_TYPE {
                    let _ = dispatch_filecopy(&mux2, open, &p).await;
                } else {
                    let _ = mux2.reject_inbound(open.peer_id, 3, "unknown").await;
                    drop(open.reply);
                }
            });
        }
    });

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        client_upload_resume(
            &client_mux,
            &src_path,
            dst_path.to_str().unwrap(),
            0o644,
            resume_offset as u64,
        ),
    )
    .await
    .expect("resume call timed out");
    assert!(
        res.is_err(),
        "resume with tampered .partial must fail (prefix-SHA mismatch)"
    );
    // Destination must NOT be created.
    assert!(!dst_path.exists());
    server_task.abort();
}

fn resume_params(destination: &std::path::Path, prefix: &[u8], size: u64) -> Vec<u8> {
    encode_request(&FileCopyRequest {
        op: FileCopyOp::UploadResume,
        path: destination.to_str().unwrap().to_owned(),
        size,
        mode: 0o600,
        resume_offset: prefix.len() as u64,
        resume_prefix_sha: Sha256::digest(prefix).into(),
    })
    .unwrap()
}

#[tokio::test]
async fn resume_short_partial_reports_failure_and_preserves_files() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    let destination = tmp.path().join("destination");
    let partial = tmp.path().join(".destination.evelin.partial");
    std::fs::write(&source, b"abcdef").unwrap();
    std::fs::write(&destination, b"previous copy").unwrap();
    std::fs::write(&partial, b"ab").unwrap();
    let policy = FileCopyPolicy {
        allow_roots: vec![tmp.path().to_owned()],
        allow_upload: true,
        ..FileCopyPolicy::default()
    };
    let (client, server, mut opens) = paired_muxes().await;
    let serve = async {
        let open = opens.recv().await.unwrap();
        dispatch_filecopy(&server, open, &policy).await
    };
    let params = resume_params(&destination, b"abc", 6);
    let (server_result, channel) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(serve, client.open(FILECOPY_CHANNEL_TYPE, params))
    })
    .await
    .expect("the server must inspect the interrupted upload");
    assert!(matches!(server_result, Err(FileCopyError::PolicyDenied(_))));
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        channel.unwrap().closed_rx,
    )
    .await
    .expect("the server must close the failed transfer on the open connection")
    .expect("the client must receive Close");
    assert_eq!(std::fs::read(&partial).unwrap(), b"ab");
    assert_eq!(std::fs::read(&destination).unwrap(), b"previous copy");

    let retry = client_upload_resume(&client, &source, destination.to_str().unwrap(), 0o600, 2);
    let serve = async { dispatch_filecopy(&server, opens.recv().await.unwrap(), &policy).await };
    let (sent, received) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(retry, serve)
    })
    .await
    .expect("retry on the same connection must finish");
    sent.unwrap();
    received.unwrap();
    assert_eq!(std::fs::read(&destination).unwrap(), b"abcdef");
    assert!(!partial.exists());
}

#[tokio::test]
async fn canceled_resume_handler_closes_the_accepted_channel() {
    let tmp = tempfile::tempdir().unwrap();
    let destination = tmp.path().join("destination");
    let partial = tmp.path().join(".destination.evelin.partial");
    std::fs::write(&partial, b"abc").unwrap();
    let policy = FileCopyPolicy {
        allow_roots: vec![tmp.path().to_owned()],
        allow_upload: true,
        ..FileCopyPolicy::default()
    };
    let (client, server, mut opens) = paired_muxes().await;
    let server_task = tokio::spawn({
        let server = server.clone();
        async move { dispatch_filecopy(&server, opens.recv().await.unwrap(), &policy).await }
    });
    let params = resume_params(&destination, b"abc", 6);
    let channel = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.open(FILECOPY_CHANNEL_TYPE, params),
    )
    .await
    .unwrap()
    .unwrap();
    server_task.abort();
    assert!(server_task.await.unwrap_err().is_cancelled());
    tokio::time::timeout(std::time::Duration::from_secs(5), channel.closed_rx)
        .await
        .expect("handler cancellation must notify the peer")
        .unwrap();
    assert_eq!(std::fs::read(partial).unwrap(), b"abc");
    assert!(!destination.exists());
    drop(server);
}

#[tokio::test]
async fn fresh_upload_then_resume_workflow_completes() {
    // Drive the full canonical flow: client_upload completes
    // a small file end-to-end, then we artificially recreate
    // a .partial and resume — proves the deterministic
    // .partial path layout is consistent.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let src1 = root.join("a.bin");
    let dst1 = root.join("a-dst.bin");
    std::fs::write(&src1, b"small file").unwrap();

    let policy = Arc::new(FileCopyPolicy {
        allow_roots: vec![root.clone()],
        allow_download: true,
        allow_upload: true,
        max_file_size: 0,
    });
    let (client_mux, server_mux, mut server_inbound) = paired_muxes().await;
    let server_task = tokio::spawn(async move {
        let p = Arc::clone(&policy);
        // Serve up to 2 sequential opens.
        for _ in 0..2 {
            if let Some(open) = server_inbound.recv().await {
                let mux2 = server_mux.clone();
                let pp = Arc::clone(&p);
                tokio::spawn(async move {
                    if open.channel_type == FILECOPY_CHANNEL_TYPE {
                        let _ = dispatch_filecopy(&mux2, open, &pp).await;
                    } else {
                        let _ = mux2.reject_inbound(open.peer_id, 3, "unknown").await;
                        drop(open.reply);
                    }
                });
            }
        }
    });

    // Plain upload first.
    client_upload(&client_mux, &src1, dst1.to_str().unwrap(), 0o644)
        .await
        .expect("plain upload");
    assert_eq!(std::fs::read(&dst1).unwrap(), b"small file");

    // Now resume scenario for a separate destination.
    let src2 = root.join("b.bin");
    let dst2 = root.join("b-dst.bin");
    let partial2 = root.join(".b-dst.bin.evelin.partial");
    let payload = pseudo_payload(0x55, 8 * 1024);
    let resume_off = 3 * 1024;
    std::fs::write(&src2, &payload).unwrap();
    std::fs::write(&partial2, &payload[..resume_off]).unwrap();

    client_upload_resume(
        &client_mux,
        &src2,
        dst2.to_str().unwrap(),
        0o644,
        resume_off as u64,
    )
    .await
    .expect("resume upload");
    assert_eq!(std::fs::read(&dst2).unwrap(), payload);

    server_task.abort();
}

async fn upload_during_source_change(
    offset: Option<u64>,
    change: impl FnOnce(&std::path::Path),
) -> (
    Result<(), FileCopyError>,
    Result<(), FileCopyError>,
    Vec<u8>,
) {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("current.log");
    let destination = tmp.path().join("archive");
    std::fs::write(&source, b"abcdef").unwrap();
    std::fs::write(&destination, b"previous copy").unwrap();
    if let Some(offset) = offset {
        std::fs::write(
            tmp.path().join(".archive.evelin.partial"),
            &b"abcdef"[..offset as usize],
        )
        .unwrap();
    }
    let policy = FileCopyPolicy {
        allow_roots: vec![tmp.path().to_owned()],
        allow_upload: true,
        ..FileCopyPolicy::default()
    };
    let (client, server, mut opens) = paired_muxes().await;
    let upload = async {
        let dest = destination.to_str().unwrap();
        match offset {
            Some(n) => client_upload_resume(&client, &source, dest, 0o600, n).await,
            None => client_upload(&client, &source, dest, 0o600).await,
        }
    };
    let serve = async {
        let open = opens.recv().await.unwrap();
        // The sender has announced its length and is waiting for acceptance.
        change(&source);
        dispatch_filecopy(&server, open, &policy).await
    };
    let (sent, received) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(upload, serve)
    })
    .await
    .expect("both sides must finish after an upload source changes");
    (sent, received, std::fs::read(destination).unwrap())
}

#[tokio::test]
async fn upload_of_growing_log_ends_at_announced_size() {
    use std::io::Write;

    for offset in [None, Some(2), Some(6)] {
        let (sent, received, saved) = upload_during_source_change(offset, |source| {
            std::fs::OpenOptions::new()
                .append(true)
                .open(source)
                .unwrap()
                .write_all(b"new log entry")
                .unwrap();
        })
        .await;
        sent.unwrap();
        received.unwrap();
        assert_eq!(saved, b"abcdef");
    }
}

#[tokio::test]
async fn upload_of_rotated_log_finishes_on_original_file() {
    for offset in [None, Some(2)] {
        let (sent, received, saved) = upload_during_source_change(offset, |source| {
            std::fs::rename(source, source.with_extension("old")).unwrap();
            std::fs::write(source, b"UVWXYZ").unwrap();
        })
        .await;
        sent.unwrap();
        received.unwrap();
        assert_eq!(saved, b"abcdef");
    }
}

#[tokio::test]
async fn shortened_upload_reports_eof_and_preserves_destination() {
    for offset in [None, Some(2)] {
        let (sent, received, saved) = upload_during_source_change(offset, |source| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(source)
                .unwrap()
                .set_len(3)
                .unwrap();
        })
        .await;
        assert!(matches!(
            sent,
            Err(FileCopyError::Truncated {
                got: 3,
                expected: 6
            })
        ));
        assert!(received.is_err());
        assert_eq!(saved, b"previous copy");
    }
}
