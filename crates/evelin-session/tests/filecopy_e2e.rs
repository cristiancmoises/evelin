// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// End-to-end test of the v0.2-track session features over a
// real TCP loopback connection plus the full Evelin handshake:
//
//   - generate fresh ML-DSA-87 identities for client + server
//   - bind a TCP listener, spawn the server
//   - connect client, run the 3-message Evelin handshake
//   - boot Mux on each side (real ChaCha20-Poly1305 records)
//   - server: dispatch inbound channels (filecopy) under policy
//   - client: filecopy upload, then download, asserting that:
//       * the file on disk matches the bytes uploaded
//       * the downloaded copy matches the original byte-for-byte
//       * the SHA-256 cross-check on both ends agrees
//   - clean shutdown
//
// This is the strongest single test in the workspace: it walks
// the whole stack from socket bytes to a verified file on disk,
// using only public APIs. A break anywhere in the protocol
// composition fails this test.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use evelin_channel::Mux;
use evelin_core::Result as CoreResult;
use evelin_crypto::{SigSecretKey, sig};
use evelin_handshake::{
    ClientHandshake, FINISH_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_LEN, ServerHandshake,
};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::filecopy::{
    FILECOPY_CHANNEL_TYPE, FileCopyPolicy, client_download, client_upload, dispatch_filecopy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[tokio::test]
async fn filecopy_upload_then_download_roundtrip_over_real_tcp() {
    // -- temp dirs
    let tmp = tempfile::tempdir().expect("tempdir");
    let server_root = tmp.path().join("server-root");
    let client_dir = tmp.path().join("client");
    std::fs::create_dir_all(&server_root).unwrap();
    std::fs::create_dir_all(&client_dir).unwrap();

    // -- random TCP port
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();

    // -- identities
    let mut rng = evelin_crypto::os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);

    let server_pk_fp = server_id.public_key().fingerprint();
    let client_pk_fp = client_id.public_key().fingerprint();
    let server_seed = server_id.to_seed();
    drop(server_id);

    // -- accept-and-serve task
    let server_root_clone = server_root.clone();
    let (server_ready_tx, server_ready_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server_ready_tx.send(());
        let (mut sock, _peer) = listener.accept().await.expect("accept");
        sock.set_nodelay(true).unwrap();

        // Handshake: read HelloClient, respond, read Finish.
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

        // Spawn mux + dispatch filecopy under policy.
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

    // -- ensure listener is bound before client connects
    server_ready_rx.await.unwrap();

    // -- client side: connect, handshake, mux, upload+download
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

    // -- prepare a "random" payload (deterministic for repro)
    //
    // v2.4.2: payload bumped from 7 KiB + 17 to 256 KiB. The
    // smaller payload fit in a single 14 KiB ChannelMsg::Data
    // and never exercised the multi-chunk fragmentation path
    // inside `mux.send_data`, which is where the v2.3 → v2.4.1
    // regression hid (writer task died sending a 1 MiB chunk
    // through a record layer with 16 KiB max plaintext). 256 KiB
    // forces ~19 chunks at MAX_DATA_LEN=14 KiB and would
    // immediately fail any future MAX_DATA_LEN raise that isn't
    // accompanied by `RecordSender::set_max_frame_len()`.
    let payload: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let local_src = client_dir.join("payload.bin");
    let local_dst = client_dir.join("payload-roundtrip.bin");
    std::fs::write(&local_src, &payload).unwrap();
    let server_path: PathBuf = server_root.join("payload.bin");
    let server_path_str = server_path.to_string_lossy().to_string();

    // -- upload
    let upload_res = tokio::time::timeout(
        Duration::from_secs(10),
        client_upload(&mux, &local_src, &server_path_str, 0o600),
    )
    .await
    .expect("upload timed out");
    upload_res.expect("upload failed");
    let on_disk = std::fs::read(&server_path).unwrap();
    assert_eq!(on_disk, payload, "uploaded bytes don't match");

    // -- download (back to a different local path)
    let n = tokio::time::timeout(
        Duration::from_secs(10),
        client_download(&mux, &server_path_str, &local_dst),
    )
    .await
    .expect("download timed out")
    .expect("download failed");
    assert_eq!(n as usize, payload.len(), "downloaded byte count");

    let downloaded = std::fs::read(&local_dst).unwrap();
    assert_eq!(downloaded, payload, "downloaded bytes don't match");

    // Trigger graceful shutdown by dropping the mux.
    drop(mux);
    server_task.abort();
}
