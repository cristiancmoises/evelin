// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// End-to-end test of `-R` reverse forward over a full Evelin
// stack:
//   - real ML-KEM-1024 + ML-DSA-87 handshake over TCP
//   - real ChaCha20-Poly1305 record layer
//   - real Mux on both sides
//   - server: dispatch reverse-forward, bind a real listener
//   - client: dispatch inbound forwarded-tcpip, bridge to a
//     local TCP echo server
//   - drive a real TCP client into the server-side bound port,
//     receive the bytes echoed back through the tunnel from
//     the client-side echo server
//
// This validates: the channel type, encode/decode of bind
// params, the policy gate, the listener accept loop, the
// `forwarded-tcpip` open from server back to client, and the
// client's inbound dispatcher.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use evelin_channel::params::ForwardedTcpip;
use evelin_channel::Mux;
use evelin_core::Result as CoreResult;
use evelin_crypto::{sig, SigSecretKey};
use evelin_handshake::{
    ClientHandshake, ServerHandshake, FINISH_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_LEN,
};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::reverse_forward::{
    encode_bind, handle_inbound_forwarded_tcpip_client, run_reverse_forward_server,
    ReverseForwardPolicy, REVERSE_FORWARD_CHANNEL_TYPE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[tokio::test]
async fn reverse_forward_round_trip_over_real_tcp() {
    // ---- 1. local TCP echo server (the client-side destination)
    let local_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_echo_addr = local_echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        loop {
            let (mut sock, _) = match local_echo.accept().await {
                Ok(t) => t,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    // ---- 2. Evelin server listener (random port)
    let evelin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evelin_addr = evelin_listener.local_addr().unwrap();

    // ---- 3. identities
    let mut rng = evelin_crypto::os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);
    let server_pk_fp = server_id.public_key().fingerprint();
    let client_pk_fp = client_id.public_key().fingerprint();
    let server_seed = server_id.to_seed();
    drop(server_id);

    // The bound port the client will request the server to
    // listen on. Use 0 by binding manually first to find a
    // free one, then close — racy but fine for a test.
    let bind_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind_port = bind_probe.local_addr().unwrap().port();
    drop(bind_probe);

    // ---- 4. Spawn server side
    let (server_ready_tx, server_ready_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server_ready_tx.send(());
        let (mut sock, _peer) = evelin_listener.accept().await.unwrap();
        sock.set_nodelay(true).ok();

        // Handshake
        let mut hc = vec![0u8; HELLO_CLIENT_LEN];
        sock.read_exact(&mut hc).await.unwrap();

        let identity = SigSecretKey::from_seed(&server_seed);
        let allow = move |fp: &[u8; 32]| -> CoreResult<()> {
            if fp == &client_pk_fp {
                Ok(())
            } else {
                Err(evelin_core::Error::Unauthorized)
            }
        };
        let (server_st, hs_bytes) = ServerHandshake::respond(identity, &hc, &allow, None).unwrap();
        sock.write_all(&hs_bytes).await.unwrap();
        sock.flush().await.unwrap();
        let mut fin = vec![0u8; FINISH_LEN];
        sock.read_exact(&mut fin).await.unwrap();
        let out = server_st.finalize(&fin).unwrap();

        let (read_half, write_half) = sock.into_split();
        let sender = RecordSender::new(write_half, out.outbound);
        let receiver = RecordReceiver::new(read_half, out.inbound);
        let (mux, mut inbound, _tasks) = Mux::spawn(sender, receiver);

        // Policy: allow exactly the chosen bind_port on 127.0.0.1
        let policy = Arc::new(ReverseForwardPolicy {
            allow: vec![("127.0.0.1".into(), bind_port)],
        });

        while let Some(open) = inbound.recv().await {
            if open.channel_type == REVERSE_FORWARD_CHANNEL_TYPE {
                let mux2 = mux.clone();
                let p = Arc::clone(&policy);
                tokio::spawn(async move {
                    let (h, port) =
                        evelin_session::reverse_forward::decode_bind(&open.params).unwrap();
                    let handle = mux2.accept_inbound(open.peer_id, vec![]).await.unwrap();
                    drop(open.reply);
                    let _ = run_reverse_forward_server(mux2, handle, h, port, &p).await;
                });
            } else {
                let _ = mux
                    .reject_inbound(open.peer_id, 3, "not expected")
                    .await;
                drop(open.reply);
            }
        }
    });

    server_ready_rx.await.unwrap();

    // ---- 5. client side
    let mut sock = TcpStream::connect(evelin_addr).await.unwrap();
    sock.set_nodelay(true).ok();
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
    let (mux, mut inbound, _tasks) = Mux::spawn(sender, receiver);

    // Client inbound dispatcher: when forwarded-tcpip arrives,
    // bridge it to the local echo server's port.
    let mux_for_inbound = mux.clone();
    let echo_port = local_echo_addr.port();
    let inbound_task = tokio::spawn(async move {
        while let Some(open) = inbound.recv().await {
            if open.channel_type == "forwarded-tcpip" {
                let mux2 = mux_for_inbound.clone();
                let _target = ForwardedTcpip::decode(&open.params).unwrap();
                let handle = mux2.accept_inbound(open.peer_id, vec![]).await.unwrap();
                drop(open.reply);
                tokio::spawn(async move {
                    let _ = handle_inbound_forwarded_tcpip_client(
                        mux2,
                        handle,
                        "127.0.0.1".to_string(),
                        echo_port,
                    )
                    .await;
                });
            } else {
                let _ = mux_for_inbound
                    .reject_inbound(open.peer_id, 3, "unknown")
                    .await;
                drop(open.reply);
            }
        }
    });

    // ---- 6. Open the reverse-forward control channel
    let _ctrl = mux
        .open(REVERSE_FORWARD_CHANNEL_TYPE, encode_bind("127.0.0.1", bind_port))
        .await
        .expect("open control channel");

    // Give the server a moment to actually bind the listener.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // ---- 7. As a third party, connect TO the server's bound
    //         port and exchange data. Bytes should round-trip
    //         through the tunnel to the client's local echo
    //         server and back.
    let mut probe = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", bind_port)),
    )
    .await
    .expect("connect timeout to bound port")
    .expect("connect to bound port");

    let payload = b"hello-reverse-forward-12345";
    probe.write_all(payload).await.unwrap();
    probe.flush().await.unwrap();

    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), probe.read_exact(&mut got))
        .await
        .expect("read echo timeout")
        .expect("read echo failed");
    assert_eq!(got, payload, "echoed bytes don't match");

    // Cleanup
    drop(probe);
    drop(mux);
    inbound_task.abort();
    server_task.abort();
    echo_task.abort();
}
