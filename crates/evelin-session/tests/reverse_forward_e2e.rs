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

use evelin_channel::Mux;
use evelin_channel::params::ForwardedTcpip;
use evelin_core::{Direction, Result as CoreResult};
use evelin_crypto::{Aead, AeadKey, SigSecretKey, sig};
use evelin_handshake::{
    ClientHandshake, FINISH_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_LEN, ServerHandshake,
};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::reverse_forward::{
    REVERSE_FORWARD_CHANNEL_TYPE, ReverseForwardError, ReverseForwardPolicy, encode_bind,
    handle_inbound_forwarded_tcpip_client, run_reverse_forward_server,
    run_reverse_forward_server_with_budget,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};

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
    let bridge_budget = Arc::new(Semaphore::new(1));
    let server_bridge_budget = bridge_budget.clone();
    let (server_ready_tx, server_ready_rx) = oneshot::channel::<()>();
    let (listener_stopped_tx, listener_stopped_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let mut listener_stopped_tx = Some(listener_stopped_tx);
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
                let budget = server_bridge_budget.clone();
                let stopped = listener_stopped_tx
                    .take()
                    .expect("only one reverse-forward control is expected");
                tokio::spawn(async move {
                    let (h, port) =
                        evelin_session::reverse_forward::decode_bind(&open.params).unwrap();
                    let handle = mux2.accept_inbound(open.peer_id, vec![]).await.unwrap();
                    drop(open.reply);
                    let _ =
                        run_reverse_forward_server_with_budget(mux2, handle, h, port, &p, budget)
                            .await;
                    let _ = stopped.send(());
                });
            } else {
                let _ = mux.reject_inbound(open.peer_id, 3, "not expected").await;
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
    let ctrl = mux
        .open(
            REVERSE_FORWARD_CHANNEL_TYPE,
            encode_bind("127.0.0.1", bind_port),
        )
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
    assert_eq!(bridge_budget.available_permits(), 0);

    // EOF on the control channel is the documented listener-lifetime
    // boundary. Wait for the handler to return, then prove the address is
    // available again before tearing down the transport.
    mux.send_eof(ctrl.local_id).await.expect("send control EOF");
    tokio::time::timeout(Duration::from_secs(2), listener_stopped_rx)
        .await
        .expect("reverse listener remained active after control EOF")
        .expect("reverse-listener completion signal dropped");
    let rebound = TcpListener::bind(("127.0.0.1", bind_port))
        .await
        .expect("reverse listener must release its address after control EOF");
    drop(rebound);

    // The already established bridge has its own lifetime after control EOF.
    let after_eof = b"established-bridge-after-control-eof";
    let mut echoed_after_eof = vec![0u8; after_eof.len()];
    tokio::time::timeout(Duration::from_secs(3), async {
        probe.write_all(after_eof).await?;
        probe.read_exact(&mut echoed_after_eof).await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect("established bridge stopped after control EOF")
    .expect("post-control-EOF echo failed");
    assert_eq!(echoed_after_eof, after_eof);
    assert_eq!(bridge_budget.available_permits(), 0);

    // Cleanup
    drop(probe);
    tokio::time::timeout(Duration::from_secs(2), async {
        while bridge_budget.available_permits() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("established bridge retained its permit after socket EOF");
    drop(mux);
    inbound_task.abort();
    server_task.abort();
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_connect_failure_closes_only_its_channel_on_live_transport() {
    let (client_write, server_read) = duplex(256 * 1024);
    let (server_write, client_read) = duplex(256 * 1024);
    let client_to_server = AeadKey([0xAA; 32]);
    let server_to_client = AeadKey([0xBB; 32]);
    let (client, mut client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(
            client_write,
            Aead::new(&client_to_server, Direction::ClientToServer),
        ),
        RecordReceiver::new(
            client_read,
            Aead::new(&server_to_client, Direction::ServerToClient),
        ),
    );
    let (server, _server_inbound, server_tasks) = Mux::spawn(
        RecordSender::new(
            server_write,
            Aead::new(&server_to_client, Direction::ServerToClient),
        ),
        RecordReceiver::new(
            server_read,
            Aead::new(&client_to_server, Direction::ClientToServer),
        ),
    );

    // Keep an independently usable channel and both Mux owners alive.
    // Transport teardown must not satisfy the failed channel's Close check.
    let (server_control, client_control) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(server.open("session", Vec::new()), async {
            let open = client_inbound.recv().await.expect("control open missing");
            assert_eq!(open.channel_type, "session");
            client.accept_inbound(open.peer_id, Vec::new()).await
        })
    })
    .await
    .expect("control channel open timed out");
    let server_control = server_control.expect("control channel open failed");
    let mut client_control = client_control.expect("control channel accept failed");

    let (server_forward, client_forward) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(server.open("forwarded-tcpip", Vec::new()), async {
            let open = client_inbound.recv().await.expect("forwarded open missing");
            assert_eq!(open.channel_type, "forwarded-tcpip");
            client.accept_inbound(open.peer_id, Vec::new()).await
        })
    })
    .await
    .expect("forwarded channel open timed out");
    let mut server_forward = server_forward.expect("forwarded channel open failed");
    let client_forward = client_forward.expect("forwarded channel accept failed");

    // TCP destination port zero has no listener: binding with port zero
    // allocates a nonzero port. This avoids a free-port reuse race.
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        handle_inbound_forwarded_tcpip_client(
            client.clone(),
            client_forward,
            "127.0.0.1".to_string(),
            0,
        ),
    )
    .await
    .expect("refused local connection did not return");
    assert!(matches!(result, Err(ReverseForwardError::Io(_))));
    let closed = tokio::time::timeout(Duration::from_secs(2), &mut server_forward.closed_rx).await;

    server
        .send_data(server_control.local_id, b"transport remains usable")
        .await
        .expect("failed channel tore down the record transport");
    let surviving_data =
        tokio::time::timeout(Duration::from_secs(2), client_control.data_rx.recv())
            .await
            .expect("surviving channel stopped receiving")
            .expect("surviving channel closed with the failed channel");
    assert_eq!(surviving_data, b"transport remains usable");

    server
        .send_close(server_forward.local_id)
        .await
        .expect("failed-channel fixture cleanup failed");
    server
        .send_close(server_control.local_id)
        .await
        .expect("control-channel fixture cleanup failed");
    client_tasks.reader.abort();
    client_tasks.writer.abort();
    server_tasks.reader.abort();
    server_tasks.writer.abort();
    for task in [
        client_tasks.reader,
        client_tasks.writer,
        server_tasks.reader,
        server_tasks.writer,
    ] {
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("fixture mux task did not stop");
        if let Err(error) = result {
            assert!(error.is_cancelled(), "fixture mux task panicked: {error}");
        }
    }

    // Assert only after proving the sibling channel survived and cleaning up.
    assert!(
        matches!(closed, Ok(Ok(()))),
        "accepted reverse channel remained open after local connect failure"
    );
}

struct AbortPendingSocketFixture(Vec<tokio::task::AbortHandle>);

impl Drop for AbortPendingSocketFixture {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

async fn fixture_socket_reached_eof(socket: &mut TcpStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), socket.read(&mut byte)).await,
        Ok(Ok(0))
    )
}

async fn fixture_pending_sockets_reached_eof(sockets: &mut [TcpStream]) -> Vec<bool> {
    match sockets {
        [socket0, socket1] => {
            let (eof0, eof1) = tokio::join!(
                fixture_socket_reached_eof(socket0),
                fixture_socket_reached_eof(socket1),
            );
            vec![eof0, eof1]
        }
        [socket0, socket1, socket2, socket3] => {
            let (eof0, eof1, eof2, eof3) = tokio::join!(
                fixture_socket_reached_eof(socket0),
                fixture_socket_reached_eof(socket1),
                fixture_socket_reached_eof(socket2),
                fixture_socket_reached_eof(socket3),
            );
            vec![eof0, eof1, eof2, eof3]
        }
        _ => panic!("exactly two or four owned sockets expected"),
    }
}

#[derive(Clone, Copy)]
enum ReverseControlEnd {
    Eof,
    Close,
    Cancel,
}

async fn pending_reverse_sockets_close_with_control(
    end: ReverseControlEnd,
    job_limit: Option<usize>,
) {
    let (client_write, server_read) = duplex(256 * 1024);
    let (server_write, client_read) = duplex(256 * 1024);
    let client_to_server = AeadKey(sig::generate_keypair_os().to_seed());
    let server_to_client = AeadKey(sig::generate_keypair_os().to_seed());
    let (client, mut client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(
            client_write,
            Aead::new(&client_to_server, Direction::ClientToServer),
        ),
        RecordReceiver::new(
            client_read,
            Aead::new(&server_to_client, Direction::ServerToClient),
        ),
    );
    let (server, mut server_inbound, server_tasks) = Mux::spawn(
        RecordSender::new(
            server_write,
            Aead::new(&server_to_client, Direction::ServerToClient),
        ),
        RecordReceiver::new(
            server_read,
            Aead::new(&client_to_server, Direction::ClientToServer),
        ),
    );
    let mut cleanup = AbortPendingSocketFixture(vec![
        client_tasks.reader.abort_handle(),
        client_tasks.writer.abort_handle(),
        server_tasks.reader.abort_handle(),
        server_tasks.writer.abort_handle(),
    ]);

    // Retain both Mux owners and a separate bidirectional channel throughout
    // the socket observations. Runtime/transport teardown cannot satisfy EOF.
    let (client_sibling, server_sibling) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(client.open("session", Vec::new()), async {
            let open = server_inbound.recv().await.expect("sibling open missing");
            assert_eq!(open.channel_type, "session");
            let result = server.accept_inbound(open.peer_id, Vec::new()).await;
            drop(open.reply);
            result
        })
    })
    .await
    .expect("bounded sibling channel setup");
    let mut client_sibling = client_sibling.expect("open sibling channel");
    let mut server_sibling = server_sibling.expect("accept sibling channel");

    let reservation = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve owned reverse listener address");
    let bind_port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let (client_control, server_control) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            client.open(
                REVERSE_FORWARD_CHANNEL_TYPE,
                encode_bind("127.0.0.1", bind_port),
            ),
            async {
                let open = server_inbound
                    .recv()
                    .await
                    .expect("reverse control missing");
                assert_eq!(open.channel_type, REVERSE_FORWARD_CHANNEL_TYPE);
                let result = server.accept_inbound(open.peer_id, Vec::new()).await;
                drop(open.reply);
                result
            }
        )
    })
    .await
    .expect("bounded reverse control setup");
    let mut client_control = client_control.expect("open reverse control");
    let server_control = server_control.expect("accept reverse control");
    let policy = ReverseForwardPolicy {
        allow: vec![("127.0.0.1".into(), bind_port)],
    };
    let (stopped_tx, stopped_rx) = oneshot::channel();
    let reverse_mux = server.clone();
    let budget = job_limit.map(|limit| Arc::new(Semaphore::new(limit)));
    let reverse_budget = budget.clone();
    let reverse_task = tokio::spawn(async move {
        let result = match reverse_budget {
            Some(budget) => {
                run_reverse_forward_server_with_budget(
                    reverse_mux,
                    server_control,
                    "127.0.0.1".into(),
                    bind_port,
                    &policy,
                    budget,
                )
                .await
            }
            None => {
                run_reverse_forward_server(
                    reverse_mux,
                    server_control,
                    "127.0.0.1".into(),
                    bind_port,
                    &policy,
                )
                .await
            }
        };
        let _ = stopped_tx.send(());
        result
    });
    cleanup.0.push(reverse_task.abort_handle());

    let socket_count = job_limit.unwrap_or(4);
    assert!(socket_count == 2 || socket_count == 4);
    let mut sockets = Vec::with_capacity(socket_count);
    let mut unanswered_opens = Vec::with_capacity(socket_count);
    let mut growth_points = Vec::with_capacity(2);
    let mut sockets_were_live = true;
    for count in 1..=socket_count {
        // The first successful connection is an intended probe, not a separate
        // readiness socket. Retry only refused connections while bind starts.
        let socket = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(("127.0.0.1", bind_port)).await {
                    Ok(socket) => return Ok(socket),
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        })
        .await
        .expect("bounded owned reverse-listener connect")
        .expect("connect owned reverse-listener socket");
        let socket_origin = socket.local_addr().expect("owned socket origin");
        sockets.push(socket);
        let open = tokio::time::timeout(Duration::from_secs(2), client_inbound.recv())
            .await
            .expect("bounded forwarded open observation")
            .expect("forwarded open absent");
        assert_eq!(open.channel_type, "forwarded-tcpip");
        let parameters = ForwardedTcpip::decode(&open.params).expect("actual forwarded parameters");
        assert_eq!(parameters.bound_host, "127.0.0.1");
        assert_eq!(parameters.bound_port, bind_port);
        assert_eq!(parameters.orig_host, socket_origin.ip().to_string());
        assert_eq!(parameters.orig_port, socket_origin.port());
        // Neither accept_inbound nor reject_inbound is called: the server's
        // committed Open remains genuinely unanswered on a live AEAD stream.
        unanswered_opens.push(open);
        if count == 2 || count == 4 {
            growth_points.push(unanswered_opens.len());
            for socket in &mut sockets {
                let mut byte = [0u8; 1];
                sockets_were_live &=
                    tokio::time::timeout(Duration::from_millis(25), socket.read(&mut byte))
                        .await
                        .is_err();
            }
        }
    }
    let distinct_pending_ids = unanswered_opens
        .iter()
        .map(|open| open.peer_id)
        .collect::<std::collections::HashSet<_>>()
        .len();

    let mut third_socket = None;
    let mut rejected_socket_eof = None;
    let mut extra_forwarded_open = None;
    let pending_permits = budget.as_ref().map(|budget| budget.available_permits());
    if job_limit.is_some() {
        let mut socket = tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(("127.0.0.1", bind_port)),
        )
        .await
        .expect("bounded third socket connection")
        .expect("connect third owned socket");
        rejected_socket_eof = Some(fixture_socket_reached_eof(&mut socket).await);
        extra_forwarded_open =
            Some(tokio::time::timeout(Duration::from_millis(50), client_inbound.recv()).await);
        third_socket = Some(socket);
    }

    let control_end = match end {
        ReverseControlEnd::Eof => client.send_eof(client_control.local_id).await,
        ReverseControlEnd::Close => client.send_close(client_control.local_id).await,
        ReverseControlEnd::Cancel => {
            reverse_task.abort();
            Ok(())
        }
    };
    let listener_stopped = tokio::time::timeout(Duration::from_secs(2), stopped_rx).await;
    let observed_eofs = fixture_pending_sockets_reached_eof(&mut sockets).await;
    let control_closed_after_cancel = if matches!(end, ReverseControlEnd::Cancel) {
        Some(tokio::time::timeout(Duration::from_secs(2), &mut client_control.closed_rx).await)
    } else {
        None
    };
    let released_permits = match budget.as_ref() {
        Some(budget) => Some(
            tokio::time::timeout(Duration::from_secs(2), async {
                while budget.available_permits() != socket_count {
                    tokio::task::yield_now().await;
                }
            })
            .await,
        ),
        None => None,
    };

    let sibling_survived = tokio::time::timeout(Duration::from_secs(2), async {
        client
            .send_data(client_sibling.local_id, b"client sibling remains live")
            .await
            .map_err(|error| error.to_string())?;
        let received = server_sibling
            .data_rx
            .recv()
            .await
            .ok_or_else(|| "server sibling closed".to_string())?;
        if received != b"client sibling remains live" {
            return Err("client sibling payload changed".to_string());
        }
        server
            .send_data(server_sibling.local_id, b"server sibling remains live")
            .await
            .map_err(|error| error.to_string())?;
        let received = client_sibling
            .data_rx
            .recv()
            .await
            .ok_or_else(|| "client sibling closed".to_string())?;
        if received != b"server sibling remains live" {
            return Err("server sibling payload changed".to_string());
        }
        Ok::<(), String>(())
    })
    .await;

    // Perform explicit cleanup and prove pending socket holders disappear even
    // on the expected RED path before asserting the lifecycle regression.
    let close_cleanup = tokio::join!(
        client.send_close(client_sibling.local_id),
        server.send_close(server_sibling.local_id),
    );
    for task in &cleanup.0 {
        task.abort();
    }
    let mut pump_cleanup = Vec::new();
    for task in [
        client_tasks.reader,
        client_tasks.writer,
        server_tasks.reader,
        server_tasks.writer,
    ] {
        pump_cleanup.push(tokio::time::timeout(Duration::from_secs(2), task).await);
    }
    let reverse_cleanup = tokio::time::timeout(Duration::from_secs(2), reverse_task).await;
    let cleanup_eofs = fixture_pending_sockets_reached_eof(&mut sockets).await;
    drop(unanswered_opens);
    drop(client_control);
    drop(client_sibling);
    drop(server_sibling);
    drop(client);
    drop(server);
    drop(third_socket);

    assert!(
        control_end.is_ok(),
        "control terminal message failed: {control_end:?}"
    );
    match end {
        ReverseControlEnd::Cancel => {
            assert!(
                matches!(listener_stopped, Ok(Err(_))),
                "aborted listener retained its completion sender: {listener_stopped:?}"
            );
            assert!(
                matches!(control_closed_after_cancel, Some(Ok(Ok(())))),
                "aborted handler did not close its control channel: {control_closed_after_cancel:?}"
            );
        }
        _ => assert!(
            matches!(listener_stopped, Ok(Ok(()))),
            "reverse listener did not stop on control end: {listener_stopped:?}"
        ),
    }
    assert_eq!(
        growth_points,
        if socket_count == 4 {
            vec![2, 4]
        } else {
            vec![2]
        }
    );
    assert_eq!(
        distinct_pending_ids, socket_count,
        "forwarded opens did not have distinct IDs"
    );
    assert!(
        sockets_were_live,
        "owned pending sockets ended before control shutdown"
    );
    assert!(
        matches!(sibling_survived, Ok(Ok(()))),
        "pending socket observation tore down the live sibling: {sibling_survived:?}"
    );
    assert!(
        close_cleanup.0.is_ok() && close_cleanup.1.is_ok(),
        "sibling cleanup failed"
    );
    for outcome in pump_cleanup {
        match outcome {
            Ok(Ok(_)) => {}
            Ok(Err(error)) if error.is_cancelled() => {}
            other => panic!("mux fixture cleanup failed: {other:?}"),
        }
    }
    match reverse_cleanup {
        Ok(Ok(_)) => {}
        Ok(Err(error)) if error.is_cancelled() => {}
        other => panic!("reverse fixture cleanup failed: {other:?}"),
    }
    assert_eq!(
        cleanup_eofs,
        vec![true; socket_count],
        "transport cleanup retained socket holders"
    );
    assert_eq!(
        observed_eofs,
        vec![true; socket_count],
        "pending reverse sockets remained open after control end on a live transport"
    );
    if job_limit.is_some() {
        assert_eq!(
            pending_permits,
            Some(0),
            "pending jobs released permits early"
        );
        assert_eq!(
            rejected_socket_eof,
            Some(true),
            "third socket retained without a job permit"
        );
        assert!(
            matches!(extra_forwarded_open, Some(Err(_))),
            "third socket created another pending channel"
        );
        assert!(
            matches!(released_permits, Some(Ok(()))),
            "pending jobs retained permits after control end: {released_permits:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_eof_releases_pending_reverse_sockets_on_a_live_transport() {
    tokio::time::timeout(
        Duration::from_secs(30),
        pending_reverse_sockets_close_with_control(ReverseControlEnd::Eof, None),
    )
    .await
    .expect("bounded pending reverse-socket EOF regression");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_close_releases_pending_reverse_sockets_on_a_live_transport() {
    tokio::time::timeout(
        Duration::from_secs(30),
        pending_reverse_sockets_close_with_control(ReverseControlEnd::Close, None),
    )
    .await
    .expect("bounded pending reverse-socket Close regression");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_job_budget_rejects_third_socket_and_releases_permits_on_control_eof() {
    tokio::time::timeout(
        Duration::from_secs(30),
        pending_reverse_sockets_close_with_control(ReverseControlEnd::Eof, Some(2)),
    )
    .await
    .expect("bounded low-cap reverse-job EOF regression");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_job_budget_rejects_third_socket_and_releases_permits_on_control_close() {
    tokio::time::timeout(
        Duration::from_secs(30),
        pending_reverse_sockets_close_with_control(ReverseControlEnd::Close, Some(2)),
    )
    .await
    .expect("bounded low-cap reverse-job Close regression");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_job_budget_rejects_third_socket_and_releases_permits_on_handler_cancel() {
    tokio::time::timeout(
        Duration::from_secs(30),
        pending_reverse_sockets_close_with_control(ReverseControlEnd::Cancel, Some(2)),
    )
    .await
    .expect("bounded low-cap reverse-job cancellation regression");
}
