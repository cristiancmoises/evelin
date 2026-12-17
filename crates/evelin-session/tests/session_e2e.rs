// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// End-to-end tests for evelin-session.
//
// These tests wire two `Mux` instances over an in-memory
// duplex pair using real ChaCha20-Poly1305 records, then drive
// real OS-level operations over them:
//
//   - exec: client opens a session, requests /bin/echo, asserts
//     the bytes come back and exit-status=0 arrives.
//   - forward (-L): server permits "127.0.0.1:PORT", client
//     opens direct-tcpip, server connects to a TCP echo server
//     started in-process, byte stream round-trips.
//   - agent: server-side opens an auth-agent channel, the
//     "client" side connects to a Unix socket whose other end
//     echoes bytes; round-trip verifies forwarding.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use evelin_channel::Mux;
use evelin_channel::params::{DirectTcpip, ExecRequest, ExitStatus};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::agent::{AGENT_CHANNEL_TYPE, handle_inbound_agent_channel_client};
use evelin_session::exec::{AllowList, SessionConfig, handle_session_server};
use evelin_session::forward::{ForwardPolicy, handle_direct_tcpip_server};
use evelin_session::reverse_forward::handle_inbound_forwarded_tcpip_client;
use tokio::io::{AsyncReadExt, duplex};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::oneshot;

fn make_aead_pair() -> (Aead, Aead, Aead, Aead) {
    let k_c2s = AeadKey([0xAA; 32]);
    let k_s2c = AeadKey([0xBB; 32]);
    (
        Aead::new(&k_c2s, Direction::ClientToServer),
        Aead::new(&k_c2s, Direction::ClientToServer),
        Aead::new(&k_s2c, Direction::ServerToClient),
        Aead::new(&k_s2c, Direction::ServerToClient),
    )
}

fn wire_muxes() -> (
    Mux,
    tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
    Mux,
    tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
) {
    let (a, b) = duplex(256 * 1024);
    let (c, d) = duplex(256 * 1024);
    let (cs, sr, ss, cr) = make_aead_pair();
    let (cmux, c_in, _ct) = Mux::spawn(RecordSender::new(a, cs), RecordReceiver::new(d, cr));
    let (smux, s_in, _st) = Mux::spawn(RecordSender::new(c, ss), RecordReceiver::new(b, sr));
    (cmux, c_in, smux, s_in)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exec_real_echo_command() {
    let (client, _client_inbound, server, mut server_inbound) = wire_muxes();

    // Server task: accept session, run with allow-list permitting `echo`.
    // We use a bare `echo` (resolved via PATH by std::process::Command)
    // rather than a hardcoded `/bin/echo`: the latter does not exist on
    // hosts that do not populate /bin (e.g. Guix/NixOS), which would make
    // this test spawn nothing and time out. PATH resolution runs on the
    // CI runner and those hosts alike.
    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let inbound = server_inbound.recv().await.unwrap();
        assert_eq!(inbound.channel_type, "session");
        let handle = server_clone
            .accept_inbound(inbound.peer_id, vec![])
            .await
            .unwrap();
        let allow = AllowList {
            commands: vec!["echo".into()],
        };
        let _ = handle_session_server(server_clone, handle, allow, SessionConfig::default()).await;
    });

    // Client: open session, request exec.
    let mut handle = client.open("session", vec![]).await.unwrap();
    let exec = ExecRequest {
        command: "echo hello-from-evelin".into(),
    };
    client
        .send_request(handle.local_id, "exec", true, exec.encode())
        .await
        .unwrap();
    assert!(handle.reply_rx.recv().await.unwrap());

    // Close reports protocol closure immediately. Continue until
    // both data and request queues are fully drained; queued output
    // and exit-status may still arrive after closed_rx becomes ready.
    let mut got = Vec::new();
    let mut exit_code: Option<i32> = None;
    let mut data_closed = false;
    let mut requests_closed = false;
    let mut close_seen = false;
    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);

    while !data_closed || !requests_closed {
        tokio::select! {
            _ = &mut deadline => panic!("test timed out, got={:?} exit={:?}", got, exit_code),
            chunk = handle.data_rx.recv(), if !data_closed => {
                match chunk {
                    Some(c) => got.extend_from_slice(&c),
                    None => { data_closed = true; }
                }
            }
            req = handle.request_rx.recv(), if !requests_closed => {
                match req {
                    Some(r) if r.request_type == "exit-status" => {
                        exit_code = Some(ExitStatus::decode(&r.params).unwrap().code);
                    }
                    Some(_) => {}
                    None => { requests_closed = true; }
                }
            }
            _ = &mut handle.closed_rx, if !close_seen => {
                close_seen = true;
            }
        }
    }

    assert_eq!(got, b"hello-from-evelin\n");
    assert_eq!(exit_code, Some(0));
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exec_denied_by_allow_list() {
    let (client, _ci, server, mut si) = wire_muxes();

    let s = server.clone();
    let server_task = tokio::spawn(async move {
        let inbound = si.recv().await.unwrap();
        let handle = s.accept_inbound(inbound.peer_id, vec![]).await.unwrap();
        let _ = handle_session_server(
            s,
            handle,
            AllowList::strict_default(),
            SessionConfig::default(),
        )
        .await;
    });

    let mut handle = client.open("session", vec![]).await.unwrap();
    let exec = ExecRequest {
        command: "/bin/cat /etc/passwd".into(),
    };
    client
        .send_request(handle.local_id, "exec", true, exec.encode())
        .await
        .unwrap();
    let reply = handle.reply_rx.recv().await.unwrap();
    assert!(!reply, "exec should have been denied");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_forward_against_tcp_echo_server() {
    // Start a TCP echo server bound to ephemeral port.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    let (client, _ci, server, mut si) = wire_muxes();

    let s = server.clone();
    let policy = ForwardPolicy {
        allow: vec![("127.0.0.1".into(), echo_port)],
        allow_wildcards: false,
    };
    let server_task = tokio::spawn(async move {
        let inbound = si.recv().await.unwrap();
        assert_eq!(inbound.channel_type, "direct-tcpip");
        let target = DirectTcpip::decode(&inbound.params).unwrap();
        let handle = s.accept_inbound(inbound.peer_id, vec![]).await.unwrap();
        let _ = handle_direct_tcpip_server(s, handle, target, &policy).await;
    });

    // Client opens direct-tcpip channel pointing at the echo server.
    let target = DirectTcpip {
        dst_host: "127.0.0.1".into(),
        dst_port: echo_port,
        orig_host: "127.0.0.1".into(),
        orig_port: 49000,
    };
    let mut handle = client.open("direct-tcpip", target.encode()).await.unwrap();

    // Send some bytes over the channel; expect them echoed back.
    let payload: Vec<u8> = (0u8..200).cycle().take(7000).collect();
    client.send_data(handle.local_id, &payload).await.unwrap();

    // Read echo response from the channel data_rx.
    let mut got = Vec::new();
    let deadline = tokio::time::sleep(Duration::from_secs(5));
    tokio::pin!(deadline);
    while got.len() < payload.len() {
        tokio::select! {
            _ = &mut deadline => panic!("forward echo timed out, got {}/{}", got.len(), payload.len()),
            chunk = handle.data_rx.recv() => {
                match chunk {
                    Some(c) => got.extend_from_slice(&c),
                    None => break,
                }
            }
        }
    }
    assert_eq!(got, payload);

    // Cleanup.
    let _ = client.send_close(handle.local_id).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_forward_close_cancels_idle_upstream_reader() {
    let idle_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idle_port = idle_listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let (write_eof_tx, write_eof_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let idle_task = tokio::spawn(async move {
        let (mut socket, _) = idle_listener.accept().await.unwrap();
        let _ = accepted_tx.send(());
        let mut byte = [0u8; 1];
        assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
        let _ = write_eof_tx.send(());
        let _ = release_rx.await;
    });

    let (client, _client_inbound, server, mut server_inbound) = wire_muxes();
    let policy = ForwardPolicy {
        allow: vec![("127.0.0.1".into(), idle_port)],
        allow_wildcards: false,
    };
    let server_mux = server.clone();
    let mut server_task = tokio::spawn(async move {
        let inbound = server_inbound.recv().await.unwrap();
        let target = DirectTcpip::decode(&inbound.params).unwrap();
        let handle = server_mux
            .accept_inbound(inbound.peer_id, vec![])
            .await
            .unwrap();
        handle_direct_tcpip_server(server_mux, handle, target, &policy)
            .await
            .unwrap();
    });

    let target = DirectTcpip {
        dst_host: "127.0.0.1".into(),
        dst_port: idle_port,
        orig_host: "127.0.0.1".into(),
        orig_port: 49001,
    };
    let handle = client.open("direct-tcpip", target.encode()).await.unwrap();
    accepted_rx.await.unwrap();
    client.send_close(handle.local_id).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), write_eof_rx)
        .await
        .expect("forwarder did not shut down the upstream write half")
        .unwrap();

    let completion = tokio::time::timeout(Duration::from_secs(2), &mut server_task).await;
    let _ = release_tx.send(());
    idle_task.await.unwrap();
    if completion.is_err() {
        server_task.abort();
    }
    assert!(
        completion.is_ok(),
        "peer Close retained the idle upstream reader and forwarding handler"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_forward_connect_failure_closes_accepted_channel() {
    let port_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = port_probe.local_addr().unwrap().port();
    drop(port_probe);

    let (client, _client_inbound, server, mut server_inbound) = wire_muxes();
    let policy = ForwardPolicy {
        allow: vec![("127.0.0.1".into(), closed_port)],
        allow_wildcards: false,
    };
    let server_mux = server.clone();
    let server_task = tokio::spawn(async move {
        let inbound = server_inbound.recv().await.unwrap();
        let target = DirectTcpip::decode(&inbound.params).unwrap();
        let handle = server_mux
            .accept_inbound(inbound.peer_id, vec![])
            .await
            .unwrap();
        assert!(
            handle_direct_tcpip_server(server_mux, handle, target, &policy)
                .await
                .is_err()
        );
    });

    let target = DirectTcpip {
        dst_host: "127.0.0.1".into(),
        dst_port: closed_port,
        orig_host: "127.0.0.1".into(),
        orig_port: 49002,
    };
    let mut handle = client.open("direct-tcpip", target.encode()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
        .await
        .expect("connect failure left the accepted channel open")
        .expect("channel close signal dropped");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_forward_connect_failure_closes_accepted_channel() {
    let port_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = port_probe.local_addr().unwrap().port();
    drop(port_probe);

    let (server, _server_inbound, client, mut client_inbound) = wire_muxes();
    let server_mux = server.clone();
    let server_task = tokio::spawn(async move {
        let mut handle = server_mux
            .open("forwarded-tcpip", Vec::new())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
            .await
            .expect("local connect failure left the accepted channel open")
            .expect("channel close signal dropped");
    });

    let inbound = client_inbound.recv().await.unwrap();
    let handle = client
        .accept_inbound(inbound.peer_id, Vec::new())
        .await
        .unwrap();
    assert!(
        handle_inbound_forwarded_tcpip_client(
            client,
            handle,
            "127.0.0.1".to_string(),
            closed_port,
        )
        .await
        .is_err()
    );

    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_forward_close_cancels_idle_local_reader() {
    let idle_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idle_port = idle_listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let (write_eof_tx, write_eof_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let idle_task = tokio::spawn(async move {
        let (mut socket, _) = idle_listener.accept().await.unwrap();
        let _ = accepted_tx.send(());
        let mut byte = [0u8; 1];
        assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
        let _ = write_eof_tx.send(());
        let _ = release_rx.await;
    });

    let (server, _server_inbound, client, mut client_inbound) = wire_muxes();
    let server_mux = server.clone();
    let (close_tx, close_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let handle = server_mux
            .open("forwarded-tcpip", Vec::new())
            .await
            .unwrap();
        close_rx.await.unwrap();
        server_mux.send_close(handle.local_id).await.unwrap();
    });

    let inbound = client_inbound.recv().await.unwrap();
    let handle = client
        .accept_inbound(inbound.peer_id, Vec::new())
        .await
        .unwrap();
    let mut handler_task = tokio::spawn(handle_inbound_forwarded_tcpip_client(
        client,
        handle,
        "127.0.0.1".to_string(),
        idle_port,
    ));
    accepted_rx.await.unwrap();
    close_tx.send(()).unwrap();

    tokio::time::timeout(Duration::from_secs(2), write_eof_rx)
        .await
        .expect("reverse forwarder did not shut down the local write half")
        .unwrap();
    let completion = tokio::time::timeout(Duration::from_secs(2), &mut handler_task).await;
    let _ = release_tx.send(());
    idle_task.await.unwrap();
    server_task.await.unwrap();
    if completion.is_err() {
        handler_task.abort();
    }
    assert!(
        completion.is_ok(),
        "peer Close retained the idle reverse-forward local reader"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_forward_denied_by_policy() {
    let (client, _ci, server, mut si) = wire_muxes();

    let s = server.clone();
    let policy = ForwardPolicy {
        allow: vec![("allowed.example".into(), 443)],
        allow_wildcards: false,
    };
    let server_task = tokio::spawn(async move {
        let inbound = si.recv().await.unwrap();
        let target = DirectTcpip::decode(&inbound.params).unwrap();
        let handle = s.accept_inbound(inbound.peer_id, vec![]).await.unwrap();
        // handler calls send_close on denial.
        let _ = handle_direct_tcpip_server(s, handle, target, &policy).await;
    });

    let target = DirectTcpip {
        dst_host: "internal-secrets.example".into(),
        dst_port: 5432,
        orig_host: "127.0.0.1".into(),
        orig_port: 1234,
    };
    let mut handle = client.open("direct-tcpip", target.encode()).await.unwrap();
    // Channel should close without data.
    let closed = tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx).await;
    assert!(closed.is_ok(), "denied channel should close");
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_forward_unix_socket_round_trip() {
    // Set up a local Unix socket whose listener echoes bytes:
    // this simulates the "client side has an agent at this socket".
    let sock_dir = tempdir();
    let sock_path: PathBuf = sock_dir.join("agent.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let listener_path = sock_path.clone();
    let _agent_task = tokio::spawn(async move {
        let _ = listener_path; // keep dir alive
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    let (client, mut client_inbound, server, _si) = wire_muxes();

    // Client task: handle inbound auth-agent channels by
    // pumping to the local agent socket.
    let cmux = client.clone();
    let path_for_client = sock_path.clone();
    let client_task = tokio::spawn(async move {
        let inbound = client_inbound.recv().await.unwrap();
        assert_eq!(inbound.channel_type, AGENT_CHANNEL_TYPE);
        let handle = cmux.accept_inbound(inbound.peer_id, vec![]).await.unwrap();
        let _ = handle_inbound_agent_channel_client(cmux, handle, path_for_client).await;
    });

    // Server: open an agent-forwarding channel toward the client.
    let mut server_handle = server.open(AGENT_CHANNEL_TYPE, vec![]).await.unwrap();

    // Send "agent request" bytes; expect them echoed back.
    let payload = b"SSH2_AGENTC_REQUEST_IDENTITIES test payload".to_vec();
    server
        .send_data(server_handle.local_id, &payload)
        .await
        .unwrap();

    let mut got = Vec::new();
    let deadline = tokio::time::sleep(Duration::from_secs(5));
    tokio::pin!(deadline);
    while got.len() < payload.len() {
        tokio::select! {
            _ = &mut deadline => panic!("agent echo timed out: {}/{}", got.len(), payload.len()),
            chunk = server_handle.data_rx.recv() => {
                match chunk {
                    Some(c) => got.extend_from_slice(&c),
                    None => break,
                }
            }
        }
    }
    assert_eq!(got, payload);

    let _ = server.send_close(server_handle.local_id).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), client_task).await;
}

fn tempdir() -> PathBuf {
    let mut d = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    d.push(format!("evelin-test-{pid}-{nanos}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}
