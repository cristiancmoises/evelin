// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// End-to-end test of agent forwarding (`-A`) over a real
// Evelin handshake + mux + Unix-socket agent.
//
// Topology:
//
//   ┌─────────────────┐      ┌────────────────────┐     ┌──────────────┐
//   │ in-process      │      │ in-process          │     │ in-process    │
//   │ "agent" task    │◀─────│ "client" task       │◀────│ "server" task │
//   │ (Unix socket)   │      │ (handshake + mux)   │     │ (mux)         │
//   └─────────────────┘      └────────────────────┘     └──────┬───────┘
//                                    ▲                          │
//                                    │                          │
//                                    │   forwarded auth-agent   │
//                                    └──────────────────────────┘
//                                           channel
//
// We:
//   1. spin up a minimal "agent" Unix socket that responds to
//      a single LIST request with one fingerprint.
//   2. start the Evelin server in a task.
//   3. open an Evelin client to it that runs the inbound
//      dispatcher and calls `set_agent_sock` with the test
//      socket path.
//   4. open a session, send `forward-agent`, expect Success.
//   5. server-side: accept the forward-agent request and
//      open an `auth-agent@…` channel back to the client.
//   6. client-side dispatcher routes that channel to the test
//      agent socket.
//   7. as the "spawned process", we connect to the per-session
//      socket on the server side and send a LIST request, then
//      assert we get the agent's reply back.
//
// What this proves: the full forward-agent code path works
// end-to-end through the encrypted Evelin tunnel. This is the
// strongest agent-forwarding test in the workspace.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use evelin_agent::proto::{decode_reply, encode_list_reply, encode_list_request, Reply};
use evelin_channel::Mux;
use evelin_core::Result as CoreResult;
use evelin_crypto::{sig, SigSecretKey};
use evelin_handshake::{
    ClientHandshake, ServerHandshake, FINISH_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_LEN,
};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::agent::{
    handle_inbound_agent_channel_client, run_agent_listener, AGENT_CHANNEL_TYPE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

#[tokio::test]
async fn agent_forwarding_round_trip_over_real_tunnel() {
    let tmp = tempfile::tempdir().unwrap();

    // ---- 1. Stand up a fake agent on a Unix socket. It only
    //         answers LIST with one fingerprint.
    let agent_path = tmp.path().join("evelin-agent.sock");
    let agent_listener = UnixListener::bind(&agent_path).unwrap();
    let agent_fp = [0xa1u8; 32];
    let _agent_task = tokio::spawn(async move {
        loop {
            let (mut sock, _) = match agent_listener.accept().await {
                Ok(t) => t,
                Err(_) => break,
            };
            tokio::spawn(async move {
                // Read a single frame: u32 len BE | u8 op | …
                let mut hdr = [0u8; 5];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let len = u32::from_be_bytes(hdr[..4].try_into().unwrap()) as usize;
                let op = hdr[4];
                let body_len = len.saturating_sub(1);
                let mut body = vec![0u8; body_len];
                if body_len > 0 {
                    let _ = sock.read_exact(&mut body).await;
                }
                if op == 0x01 {
                    let reply = encode_list_reply(&[agent_fp]);
                    let _ = sock.write_all(&reply).await;
                    let _ = sock.flush().await;
                }
            });
        }
    });

    // ---- 2. Bring up Evelin server on a random TCP port.
    let evelin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evelin_addr = evelin_listener.local_addr().unwrap();

    let mut rng = evelin_crypto::os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);
    let server_pk_fp = server_id.public_key().fingerprint();
    let client_pk_fp = client_id.public_key().fingerprint();
    let server_seed = server_id.to_seed();
    drop(server_id);

    // The per-session socket path the server will create when
    // it accepts the forward-agent request.
    let session_sock_path = tmp.path().join("session-agent.sock");
    let session_sock_path_for_server = session_sock_path.clone();

    let server_task = tokio::spawn(async move {
        let (mut sock, _peer) = evelin_listener.accept().await.unwrap();
        sock.set_nodelay(true).ok();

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
        let (server_st, hs_bytes) =
            ServerHandshake::respond(identity, &hc, &allow, None).unwrap();
        sock.write_all(&hs_bytes).await.unwrap();
        sock.flush().await.unwrap();
        let mut fin = vec![0u8; FINISH_LEN];
        sock.read_exact(&mut fin).await.unwrap();
        let out = server_st.finalize(&fin).unwrap();

        let (read_half, write_half) = sock.into_split();
        let sender = RecordSender::new(write_half, out.outbound);
        let receiver = RecordReceiver::new(read_half, out.inbound);
        let (mux, mut inbound, _tasks) = Mux::spawn(sender, receiver);

        // Wait for the session channel.
        let open = inbound.recv().await.unwrap();
        assert_eq!(open.channel_type, "session");
        let mut handle = mux.accept_inbound(open.peer_id, vec![]).await.unwrap();
        drop(open.reply);

        // First request from client must be `forward-agent@…`.
        let req = handle.request_rx.recv().await.unwrap();
        assert_eq!(req.request_type, "forward-agent@evelin.securityops.co");
        // Spawn the per-session listener BEFORE replying, so a
        // race-free probe (we connect immediately after we see
        // Success) works.
        let mux_for_listener = mux.clone();
        let p = session_sock_path_for_server.clone();
        let listener_task = tokio::spawn(async move {
            let _ = run_agent_listener(mux_for_listener, p).await;
        });
        // Brief sleep for socket to be ready, then reply.
        tokio::time::sleep(Duration::from_millis(50)).await;
        if req.want_reply {
            let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
        }

        // Keep the session alive for the test's probing.
        tokio::time::sleep(Duration::from_secs(2)).await;
        listener_task.abort();
    });

    // ---- 3. Client side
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

    // Client inbound dispatcher: routes auth-agent channels to
    // the test agent socket.
    let agent_path_for_inbound = agent_path.clone();
    let mux_for_inbound = mux.clone();
    let inbound_task = tokio::spawn(async move {
        while let Some(open) = inbound.recv().await {
            if open.channel_type == AGENT_CHANNEL_TYPE {
                let mux2 = mux_for_inbound.clone();
                let path = agent_path_for_inbound.clone();
                let handle = mux2.accept_inbound(open.peer_id, vec![]).await.unwrap();
                drop(open.reply);
                tokio::spawn(async move {
                    let _ =
                        handle_inbound_agent_channel_client(mux2, handle, path).await;
                });
            } else {
                let _ = mux_for_inbound
                    .reject_inbound(open.peer_id, 3, "unknown")
                    .await;
                drop(open.reply);
            }
        }
    });

    // Open the session, request forward-agent, wait Success.
    let mut handle = mux.open("session", vec![]).await.unwrap();
    mux.send_request(
        handle.local_id,
        "forward-agent@evelin.securityops.co",
        true,
        vec![],
    )
    .await
    .unwrap();
    let reply = tokio::time::timeout(
        Duration::from_secs(5),
        handle.reply_rx.recv(),
    )
    .await
    .expect("reply timeout");
    assert_eq!(reply, Some(true), "server should accept forward-agent");

    // ---- 4. Pretend we are the spawned child: connect to the
    //         per-session socket on the server side and ask
    //         the agent for its key list.
    let mut probe = tokio::time::timeout(
        Duration::from_secs(3),
        UnixStream::connect(&session_sock_path),
    )
    .await
    .expect("connect timeout to forwarded socket")
    .expect("connect to forwarded socket");

    let req = encode_list_request();
    probe.write_all(&req).await.unwrap();
    probe.flush().await.unwrap();

    // Read frame: u32 len BE | u8 op | body
    let mut hdr = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(3), probe.read_exact(&mut hdr))
        .await
        .expect("read agent reply hdr timeout")
        .unwrap();
    let len = u32::from_be_bytes(hdr[..4].try_into().unwrap()) as usize;
    let body_len = len.saturating_sub(1);
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        probe.read_exact(&mut body).await.unwrap();
    }

    // Reconstruct the reply payload (skip outer length prefix).
    let mut payload = vec![hdr[4]];
    payload.extend_from_slice(&body);

    let parsed = decode_reply(&payload).unwrap();
    match parsed {
        Reply::List(fps) => {
            assert_eq!(fps, vec![agent_fp], "agent fingerprint mismatch");
        }
        _ => panic!("expected List reply, got {parsed:?}"),
    }

    // Cleanup
    drop(probe);
    drop(mux);
    inbound_task.abort();
    server_task.abort();
    let _ = Arc::clone(&Arc::new(())); // silence unused warn
}
