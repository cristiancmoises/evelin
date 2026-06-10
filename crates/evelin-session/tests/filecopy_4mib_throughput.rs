// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// v2.5 regression test:
// CVE-internal — "filecopy throughput regression at multi-MiB payloads"
//
// History:
//   - v2.3 raised MAX_DATA_LEN to 1020 KiB on the assumption that
//     BIG_FRAME extension auto-raised the record cap. It didn't.
//     Result: every send of a chunk > 16,368 bytes returned
//     FrameTooLarge, killing the mux writer task. Production
//     filecopy of any file > ~14 KiB failed at byte 0.
//   - v2.4.2 reverted MAX_DATA_LEN to 14 KiB to restore correctness
//     at the cost of throughput.
//   - v2.5 raises BOTH the record-layer default (RecordSender +
//     RecordReceiver default to MAX_FRAME_LEN_BIG = 1 MiB) AND
//     MAX_DATA_LEN (back to 1020 KiB). Now both layers consistently
//     allow 1 MiB frames without requiring extension negotiation.
//
// This test:
// 1. Spins up a real loopback handshake + mux pair.
// 2. Drives a 4 MiB filecopy upload AND download.
// 3. Asserts both complete in < 5 seconds (would not be the case
//    if every byte traveled in 14 KiB sub-frames).
// 4. Asserts byte-for-byte fidelity.
//
// Why 4 MiB:
//   - Forces ~4 multi-MiB-frame transfers (exercises new path).
//   - Catches both the v2.3-style "writer task dies" regression
//     AND any future regression that re-shrinks MAX_DATA_LEN.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use evelin_channel::Mux;
use evelin_core::Result as CoreResult;
use evelin_crypto::{sig, SigSecretKey};
use evelin_handshake::{
    ClientHandshake, ServerHandshake, FINISH_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_LEN,
};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::filecopy::{
    client_download, client_upload, dispatch_filecopy, FileCopyPolicy, FILECOPY_CHANNEL_TYPE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[tokio::test]
async fn filecopy_4mib_round_trip_completes_under_5s() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let server_root = tmp.path().join("server-root");
    let client_dir = tmp.path().join("client");
    std::fs::create_dir_all(&server_root).unwrap();
    std::fs::create_dir_all(&client_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();

    let mut rng = evelin_crypto::os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);

    let server_pk_fp = server_id.public_key().fingerprint();
    let client_pk_fp = client_id.public_key().fingerprint();
    let server_seed = server_id.to_seed();
    drop(server_id);

    let server_root_clone = server_root.clone();
    let (server_ready_tx, server_ready_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server_ready_tx.send(());
        let (mut sock, _peer) = listener.accept().await.expect("accept");
        sock.set_nodelay(true).unwrap();

        let mut hc = vec![0u8; HELLO_CLIENT_LEN];
        sock.read_exact(&mut hc).await.unwrap();

        let identity = SigSecretKey::from_seed(&server_seed);
        let allow_client = move |fp: &[u8; 32]| -> CoreResult<()> {
            if fp == &client_pk_fp {
                Ok(())
            } else {
                Err(evelin_core::Error::Unauthorized)
            }
        };
        let (server_st, hs_bytes) =
            ServerHandshake::respond(identity, &hc, &allow_client, None).unwrap();
        sock.write_all(&hs_bytes).await.unwrap();
        sock.flush().await.unwrap();

        let mut fin = vec![0u8; FINISH_LEN];
        sock.read_exact(&mut fin).await.unwrap();
        let out = server_st.finalize(&fin).unwrap();

        let (read_half, write_half) = sock.into_split();
        let sender = RecordSender::new(write_half, out.outbound);
        let receiver = RecordReceiver::new(read_half, out.inbound);
        let (mux, mut inbound, _tasks) = Mux::spawn(sender, receiver);

        let policy = Arc::new(FileCopyPolicy {
            allow_roots: vec![server_root_clone.clone()],
            allow_download: true,
            allow_upload: true,
        max_file_size: 0,
        });

        while let Some(open) = inbound.recv().await {
            let mux2 = mux.clone();
            let p = Arc::clone(&policy);
            tokio::spawn(async move {
                if open.channel_type == FILECOPY_CHANNEL_TYPE {
                    let _ = dispatch_filecopy(&mux2, open, &p).await;
                } else {
                    let _ = mux2
                        .reject_inbound(open.peer_id, 3, "unknown channel type")
                        .await;
                    drop(open.reply);
                }
            });
        }
    });

    server_ready_rx.await.unwrap();

    let mut sock = TcpStream::connect(bound).await.unwrap();
    sock.set_nodelay(true).unwrap();

    let allow_server = move |fp: &[u8; 32]| -> CoreResult<()> {
        if fp == &server_pk_fp {
            Ok(())
        } else {
            Err(evelin_core::Error::Unauthorized)
        }
    };

    let (client_st, hc_bytes) = ClientHandshake::start(client_id, &allow_server, None).unwrap();
    sock.write_all(&hc_bytes).await.unwrap();
    sock.flush().await.unwrap();

    let mut hs_buf = vec![0u8; HELLO_SERVER_LEN];
    sock.read_exact(&mut hs_buf).await.unwrap();
    let (out, fin_bytes) = client_st.finish(&hs_buf).unwrap();
    sock.write_all(&fin_bytes).await.unwrap();
    sock.flush().await.unwrap();

    let (read_half, write_half) = sock.into_split();
    let sender = RecordSender::new(write_half, out.outbound);
    let receiver = RecordReceiver::new(read_half, out.inbound);
    let (mux, _inbound, _tasks) = Mux::spawn(sender, receiver);

    // 4 MiB deterministic payload.
    const PAYLOAD_SIZE: usize = 4 * 1024 * 1024;
    let payload: Vec<u8> = (0..PAYLOAD_SIZE).map(|i| (i & 0xff) as u8).collect();
    let local_src = client_dir.join("big.bin");
    let local_dst = client_dir.join("big-roundtrip.bin");
    std::fs::write(&local_src, &payload).unwrap();
    let server_path: PathBuf = server_root.join("big.bin");
    let server_path_str = server_path.to_string_lossy().to_string();

    // Upload — must complete in < 5 seconds and produce
    // byte-identical output.
    let upload_started = Instant::now();
    let upload_res = tokio::time::timeout(
        Duration::from_secs(5),
        client_upload(&mux, &local_src, &server_path_str, 0o600),
    )
    .await;
    let upload_elapsed = upload_started.elapsed();
    assert!(
        upload_res.is_ok(),
        "4 MiB upload timed out (>5s on loopback) — \
         throughput regression suspected. elapsed={:?}",
        upload_elapsed
    );
    upload_res.unwrap().expect("upload returned error");
    let on_disk = std::fs::read(&server_path).unwrap();
    assert_eq!(
        on_disk.len(),
        payload.len(),
        "uploaded byte count mismatch"
    );
    assert_eq!(on_disk, payload, "uploaded bytes don't match");

    // Download — must complete in < 5 seconds.
    let dl_started = Instant::now();
    let n = tokio::time::timeout(
        Duration::from_secs(5),
        client_download(&mux, &server_path_str, &local_dst),
    )
    .await
    .expect("4 MiB download timed out (>5s on loopback)")
    .expect("download returned error");
    let dl_elapsed = dl_started.elapsed();
    assert_eq!(n as usize, payload.len(), "downloaded byte count");
    let downloaded = std::fs::read(&local_dst).unwrap();
    assert_eq!(downloaded, payload, "downloaded bytes don't match");

    eprintln!(
        "v2.5 regression test: 4 MiB upload={:?}, download={:?}",
        upload_elapsed, dl_elapsed
    );

    drop(mux);
    server_task.abort();
}
