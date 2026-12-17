// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// Peer Close must end an ordinary exec child even if it does not read stdin.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use evelin_channel::params::ExecRequest;
use evelin_channel::{Mux, MuxTasks};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::exec::{AllowList, SessionConfig, handle_session_server};

struct AbortTasks(MuxTasks);

impl Drop for AbortTasks {
    fn drop(&mut self) {
        self.0.reader.abort();
        self.0.writer.abort();
    }
}

struct AbortHandler(tokio::task::AbortHandle);

impl Drop for AbortHandler {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_close_terminates_one_stdin_independent_exec_child() {
    let directory = tempfile::tempdir().expect("unique dummy fixture");
    let helper = directory.path().join("bounded-child");
    let helper_path = helper.to_str().expect("UTF-8 fixture path");
    assert!(
        !helper_path.bytes().any(|b| b.is_ascii_whitespace()),
        "exec fixture requires a path without ASCII whitespace"
    );
    // exec preserves the printed shell PID and creates no descendant. Its
    // four-second lifetime remains bounded even if every assertion fails.
    std::fs::write(&helper, b"printf '%s\\n' \"$$\"\nexec sleep 4\n")
        .expect("write bounded dummy child");
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700))
        .expect("restrict dummy child");

    let (client_write, server_read) = tokio::io::duplex(64 * 1024);
    let (server_write, client_read) = tokio::io::duplex(64 * 1024);
    let client_key = AeadKey::from_bytes([0x42; 32]);
    let server_key = AeadKey::from_bytes([0x24; 32]);
    let (client, _client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(
            client_write,
            Aead::new(&client_key, Direction::ClientToServer),
        ),
        RecordReceiver::new(
            client_read,
            Aead::new(&server_key, Direction::ServerToClient),
        ),
    );
    let (server, mut inbound, server_tasks) = Mux::spawn(
        RecordSender::new(
            server_write,
            Aead::new(&server_key, Direction::ServerToClient),
        ),
        RecordReceiver::new(
            server_read,
            Aead::new(&client_key, Direction::ClientToServer),
        ),
    );
    let _client_tasks = AbortTasks(client_tasks);
    let _server_tasks = AbortTasks(server_tasks);
    let mut handler = tokio::spawn(async move {
        let open = inbound.recv().await.expect("dummy session open");
        let handle = server.accept_inbound(open.peer_id, vec![]).await.unwrap();
        drop(open.reply);
        handle_session_server(
            server,
            handle,
            AllowList {
                commands: vec!["sh".into()],
            },
            SessionConfig::default(),
        )
        .await
    });
    let _handler_guard = AbortHandler(handler.abort_handle());
    let mut channel = tokio::time::timeout(Duration::from_secs(2), client.open("session", vec![]))
        .await
        .expect("bounded session open")
        .expect("open dummy session");
    client
        .send_request(
            channel.local_id,
            "exec",
            true,
            ExecRequest {
                command: format!("sh {helper_path}"),
            }
            .encode(),
        )
        .await
        .expect("request dummy exec");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), channel.reply_rx.recv())
            .await
            .expect("bounded exec reply"),
        Some(true)
    );
    let process_id = tokio::time::timeout(Duration::from_secs(2), async {
        let mut output = Vec::new();
        while !output.contains(&b'\n') {
            output.extend(channel.data_rx.recv().await.expect("dummy PID output"));
            assert!(output.len() <= 32, "unexpected dummy output");
        }
        std::str::from_utf8(&output)
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap()
    })
    .await
    .expect("bounded dummy startup");
    client
        .send_close(channel.local_id)
        .await
        .expect("peer Close");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let child_alive = std::path::Path::new(&format!("/proc/{process_id}")).exists();
    let handler_finished = handler.is_finished();
    println!("exec Close fixture: child_alive={child_alive} handler_finished={handler_finished}");

    // Clean up before the intentional regression assertions, including on RED.
    handler.abort();
    let _ = tokio::time::timeout(Duration::from_secs(1), &mut handler).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while std::path::Path::new(&format!("/proc/{process_id}")).exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("dummy child cleanup after handler abort");
    assert!(!child_alive, "dummy child survived peer Close");
    assert!(handler_finished, "exec handler ignored peer Close");
}
