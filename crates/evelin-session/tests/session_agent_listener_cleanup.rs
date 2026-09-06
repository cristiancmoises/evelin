// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use evelin_channel::params::ExecRequest;
use evelin_channel::{Mux, MuxTasks};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::exec::{AllowList, SessionConfig, handle_session_server};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

fn make_aead_pair() -> (Aead, Aead, Aead, Aead) {
    let client_to_server = AeadKey([0xA4; 32]);
    let server_to_client = AeadKey([0x4A; 32]);
    (
        Aead::new(&client_to_server, Direction::ClientToServer),
        Aead::new(&client_to_server, Direction::ClientToServer),
        Aead::new(&server_to_client, Direction::ServerToClient),
        Aead::new(&server_to_client, Direction::ServerToClient),
    )
}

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
    let (client_send, server_recv, server_send, client_recv) = make_aead_pair();
    let (client, client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(client_write, client_send),
        RecordReceiver::new(client_read, client_recv),
    );
    let (server, server_inbound, server_tasks) = Mux::spawn(
        RecordSender::new(server_write, server_send),
        RecordReceiver::new(server_read, server_recv),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_agent_request_reuses_socket_and_cancellation_removes_it() {
    let temp = tempfile::tempdir().unwrap();
    let helper = temp.path().join("report-agent-socket");
    std::fs::write(
        &helper,
        b"#!/bin/sh\nset -eu\nprintf '%s\\n' \"$EVELIN_AUTH_SOCK\"\ntest -S \"$EVELIN_AUTH_SOCK\"\nwhile :; do :; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();

    let (client, mut client_inbound, client_tasks, server, mut server_inbound, server_tasks) =
        wire_muxes();
    let server_mux = server.clone();
    let allowed_helper = helper.to_string_lossy().into_owned();
    let server_task = tokio::spawn(async move {
        let inbound = server_inbound.recv().await.unwrap();
        let handle = server_mux
            .accept_inbound(inbound.peer_id, vec![])
            .await
            .unwrap();
        handle_session_server(
            server_mux,
            handle,
            AllowList {
                commands: vec![allowed_helper],
            },
            SessionConfig {
                allow_agent_forward: true,
                ..SessionConfig::default()
            },
        )
        .await
    });

    let mut handle = client.open("session", vec![]).await.unwrap();
    for _ in 0..2 {
        client
            .send_request(
                handle.local_id,
                "forward-agent@evelin.securityops.co",
                true,
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(handle.reply_rx.recv().await, Some(true));
    }

    client
        .send_request(
            handle.local_id,
            "exec",
            true,
            ExecRequest {
                command: helper.to_string_lossy().into_owned(),
            }
            .encode(),
        )
        .await
        .unwrap();
    assert_eq!(handle.reply_rx.recv().await, Some(true));

    let socket_path = tokio::time::timeout(Duration::from_secs(3), async {
        let mut output = Vec::new();
        while !output.contains(&b'\n') {
            let chunk = handle.data_rx.recv().await.expect("helper output ended");
            output.extend_from_slice(&chunk);
        }
        let line_end = output.iter().position(|byte| *byte == b'\n').unwrap();
        PathBuf::from(std::str::from_utf8(&output[..line_end]).unwrap())
    })
    .await
    .expect("helper did not report its agent socket");

    let metadata = std::fs::metadata(&socket_path).expect("agent socket was unlinked");
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    // Establish a live forwarded connection before cancellation. Removing
    // only the listening pathname cannot revoke an already-connected socket.
    let mut agent_socket = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
    let inbound = tokio::time::timeout(Duration::from_secs(3), client_inbound.recv())
        .await
        .expect("forwarded agent channel was not opened")
        .expect("client inbound channel closed");
    assert_eq!(
        inbound.channel_type,
        evelin_session::agent::AGENT_CHANNEL_TYPE
    );
    let mut agent_channel = client
        .accept_inbound(inbound.peer_id, vec![])
        .await
        .unwrap();
    drop(inbound.reply);
    agent_socket.write_all(b"agent probe").await.unwrap();
    let forwarded = tokio::time::timeout(Duration::from_secs(3), agent_channel.data_rx.recv())
        .await
        .expect("agent connection did not forward data")
        .expect("agent connection closed prematurely");
    assert_eq!(forwarded, b"agent probe");

    server_task.abort();
    let _ = server_task.await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while socket_path.exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("agent socket survived session cancellation");
    tokio::time::timeout(Duration::from_secs(3), &mut handle.closed_rx)
        .await
        .expect("peer channel was not closed after cancellation")
        .expect("channel close sender vanished");
    tokio::time::timeout(Duration::from_secs(3), &mut agent_channel.closed_rx)
        .await
        .expect("established agent channel survived session cancellation")
        .expect("agent channel close sender vanished");
    let mut byte = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), agent_socket.read(&mut byte))
            .await
            .expect("established agent socket survived session cancellation")
            .expect("read agent socket after cancellation"),
        0,
    );

    client_tasks.reader.abort();
    client_tasks.writer.abort();
    server_tasks.reader.abort();
    server_tasks.writer.abort();
}
