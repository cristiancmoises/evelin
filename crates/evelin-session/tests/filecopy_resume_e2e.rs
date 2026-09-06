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
    FILECOPY_CHANNEL_TYPE, FileCopyPolicy, client_upload, client_upload_resume, dispatch_filecopy,
};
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

    // Pre-create the .partial as the first `resume_offset` bytes
    // of the source — simulates a previously-interrupted upload.
    std::fs::write(&partial_path, &payload[..resume_offset]).unwrap();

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
