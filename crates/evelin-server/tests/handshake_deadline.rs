// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// The handshake deadline bounds authentication, not an authenticated session.
// Each test owns a disposable server, random identities, and a loopback endpoint.

#![forbid(unsafe_code)]

use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use evelin_channel::{ChannelMsg, Mux, MuxTasks};
use evelin_core::{Error, Result};
use evelin_crypto::SigSecretKey;
use evelin_handshake::ClientHandshake;
use evelin_record::{RecordReceiver, RecordSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

const IO_DEADLINE: Duration = Duration::from_secs(3);
const PAST_HANDSHAKE_DEADLINE: Duration = Duration::from_millis(1200);

struct ClientConnection {
    mux: Mux,
    tasks: MuxTasks,
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        self.tasks.reader.abort();
        self.tasks.writer.abort();
    }
}

struct ServerFixture {
    // kill_on_drop also cleans up on assertion failures or enclosing timeouts.
    child: Child,
    address: SocketAddr,
    server_fingerprint: [u8; 32],
    client_seed: [u8; 32],
    diagnostics_path: PathBuf,
    _directory: tempfile::TempDir,
}

impl ServerFixture {
    async fn boot(max_connections: usize, failure_limit: u32) -> Self {
        Self::boot_with_extra_config(max_connections, failure_limit, "").await
    }

    async fn boot_with_extra_config(
        max_connections: usize,
        failure_limit: u32,
        extra_config: &str,
    ) -> Self {
        let directory = tempfile::tempdir().expect("unique handshake fixture");
        let identity_path = directory.path().join("server.key");
        let server_key = evelin_keys::generate_identity_file(&identity_path)
            .expect("unique disposable server identity");
        let client_identity = evelin_crypto::sig::generate_keypair_os();
        let authorized_path = directory.path().join("authorized_keys");
        std::fs::write(
            &authorized_path,
            format!(
                "# evelin-authorized-keys v1\n{} deadline-test\n",
                hex::encode(client_identity.public_key().fingerprint())
            ),
        )
        .expect("write dummy authorization");

        let reservation =
            std::net::TcpListener::bind("127.0.0.1:0").expect("reserve disposable loopback port");
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        let config_path = directory.path().join("server.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"bind = "{address}"
identity_key = {identity_path:?}
authorized_keys = {authorized_path:?}
log_format = "text"
log_level = "info"
max_protocol_version = 1

[limits]
max_connections = {max_connections}

[identity_limits]
max_sessions_per_identity = 1

[ratelimit]
per_ip_connect_per_sec = 0
per_ip_handshake_failures_per_min = {failure_limit}
ban_duration_seconds = 30
handshake_timeout_seconds = 1

[runtime]
worker_threads = 2

{extra_config}
"#
            ),
        )
        .expect("write isolated server configuration");
        let diagnostics_path = directory.path().join("server.log");
        let diagnostics =
            std::fs::File::create(&diagnostics_path).expect("create bounded-fixture diagnostics");
        let child = Command::new(env!("CARGO_BIN_EXE_evelin-server"))
            .arg("--config")
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(diagnostics.try_clone().unwrap()))
            .stderr(Stdio::from(diagnostics))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn Cargo-built disposable server");
        let mut fixture = Self {
            child,
            address,
            server_fingerprint: server_key.fingerprint(),
            client_seed: client_identity.to_seed(),
            diagnostics_path,
            _directory: directory,
        };
        // Observe listener readiness without creating a probe connection that
        // would consume max_connections=1 until its own handshake deadline.
        fixture.wait_for_log("evelin server listening").await;
        fixture
    }

    fn diagnostics(&self) -> String {
        let mut text = String::new();
        std::fs::File::open(&self.diagnostics_path)
            .expect("open fixture diagnostics")
            .take(32 * 1024)
            .read_to_string(&mut text)
            .expect("read bounded fixture diagnostics");
        text
    }

    async fn wait_for_log(&mut self, expected: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                assert!(
                    self.child.try_wait().unwrap().is_none(),
                    "fixture server exited: {}",
                    self.diagnostics()
                );
                if self.diagnostics().contains(expected) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("missing {expected:?}: {}", self.diagnostics()));
    }

    async fn authenticate(&self) -> Result<ClientConnection> {
        let (sender, receiver) = self.authenticate_records().await?;
        let (mux, _inbound, tasks) = Mux::spawn(sender, receiver);
        Ok(ClientConnection { mux, tasks })
    }

    async fn authenticate_records(
        &self,
    ) -> Result<(
        RecordSender<tokio::net::tcp::OwnedWriteHalf>,
        RecordReceiver<tokio::net::tcp::OwnedReadHalf>,
    )> {
        tokio::time::timeout(IO_DEADLINE, async {
            let mut socket = TcpStream::connect(self.address).await?;
            let authorize_server = |fingerprint: &[u8; 32]| {
                if *fingerprint == self.server_fingerprint {
                    Ok(())
                } else {
                    Err(Error::Unauthorized)
                }
            };
            let (handshake, hello) = ClientHandshake::start(
                SigSecretKey::from_seed(&self.client_seed),
                &authorize_server,
                None,
            )?;
            socket.write_all(&hello).await?;
            let reply = evelin_handshake::framing::read_hello_server(&mut socket, false).await?;
            let (output, finish) = handshake.finish(&reply)?;
            socket.write_all(&finish).await?;
            socket.flush().await?;
            let (reader, writer) = socket.into_split();
            Ok((
                RecordSender::new(writer, output.outbound),
                RecordReceiver::new(reader, output.inbound),
            ))
        })
        .await
        .expect("bounded dummy client authentication")
    }

    async fn stop(&mut self) {
        self.child.start_kill().expect("stop owned server");
        tokio::time::timeout(IO_DEADLINE, self.child.wait())
            .await
            .expect("bounded server reap")
            .expect("reap owned server");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_idle_channels_reject_the_65th_open_without_losing_the_session() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut fixture = ServerFixture::boot_with_extra_config(
            1,
            0,
            "[session_rate]\nexec_per_sec = 0\nfilecopy_per_sec = 0\nforward_per_sec = 0\n",
        )
        .await;
        // A raw authenticated record peer avoids its own channel quota masking
        // the server's wire-level admission decision. No additional connection
        // or production identity is used.
        let (mut sender, mut receiver) = fixture
            .authenticate_records()
            .await
            .expect("authenticate bounded channel-quota peer");
        let mut accepted_ids = Vec::with_capacity(65);
        for peer_id in 1..=64 {
            let response = tokio::time::timeout(IO_DEADLINE, async {
                sender
                    .send(
                        &ChannelMsg::Open {
                            sender_id: peer_id,
                            channel_type: "session".into(),
                            params: vec![],
                        }
                        .encode()?,
                    )
                    .await?;
                ChannelMsg::decode(&receiver.recv().await?)
            })
            .await
            .expect("bounded initial channel open")
            .expect("initial channel record exchange");
            match response {
                ChannelMsg::OpenOk {
                    sender_id,
                    recipient_id,
                    ..
                } if sender_id == peer_id => accepted_ids.push(recipient_id),
                other => panic!("initial idle channel {peer_id} was not accepted: {other:?}"),
            }
        }
        let distinct_initial_ids = accepted_ids
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>()
            .len();

        let last_response = tokio::time::timeout(IO_DEADLINE, async {
            sender
                .send(
                    &ChannelMsg::Open {
                        sender_id: 65,
                        channel_type: "session".into(),
                        params: vec![],
                    }
                    .encode()?,
                )
                .await?;
            ChannelMsg::decode(&receiver.recv().await?)
        })
        .await;
        if let Ok(Ok(ChannelMsg::OpenOk { recipient_id, .. })) = &last_response {
            accepted_ids.push(*recipient_id);
        }

        // Disabled agent forwarding replies Failure without closing the
        // session. Repeating it proves the admitted sibling remains usable.
        let mut sibling_responses = Vec::with_capacity(2);
        for _ in 0..2 {
            let response = tokio::time::timeout(IO_DEADLINE, async {
                sender
                    .send(
                        &ChannelMsg::Request {
                            recipient_id: accepted_ids[0],
                            request_type: "forward-agent@evelin.securityops.co".into(),
                            want_reply: true,
                            params: vec![],
                        }
                        .encode()?,
                    )
                    .await?;
                ChannelMsg::decode(&receiver.recv().await?)
            })
            .await;
            sibling_responses.push(response);
        }

        let mut cleanup_failures = Vec::new();
        for recipient_id in accepted_ids {
            let result = tokio::time::timeout(IO_DEADLINE, async {
                sender
                    .send(&ChannelMsg::Close { recipient_id }.encode()?)
                    .await
            })
            .await;
            if !matches!(result, Ok(Ok(()))) {
                cleanup_failures.push((recipient_id, result));
            }
        }
        drop(sender);
        drop(receiver);
        fixture.stop().await;

        assert!(
            cleanup_failures.is_empty(),
            "channel fixture Close cleanup failed: {cleanup_failures:?}"
        );
        assert_eq!(
            distinct_initial_ids, 64,
            "initial opens did not allocate 64 distinct server channels"
        );
        for response in sibling_responses {
            assert!(
                matches!(response, Ok(Ok(ChannelMsg::Failure { recipient_id: 1 }))),
                "channel admission failure disrupted an existing authenticated channel: {response:?}"
            );
        }
        assert!(
            matches!(
                last_response,
                Ok(Ok(ChannelMsg::OpenFail {
                    sender_id: 65,
                    reason_code: 4,
                    ..
                }))
            ),
            "65th idle channel was not rejected with resource OpenFail4: {last_response:?}"
        );
    })
    .await
    .expect("bounded authenticated channel-quota regression");
}

async fn assert_idle_channel_usable(
    client: &ClientConnection,
    channel: &mut evelin_channel::ChannelHandle,
) {
    // This disabled feature returns Failure and leaves the session open. It
    // proves authenticated request/reply flow without spawning a real command.
    tokio::time::timeout(IO_DEADLINE, async {
        client
            .mux
            .send_request(
                channel.local_id,
                "forward-agent@evelin.securityops.co",
                true,
                vec![],
            )
            .await
            .expect("send benign request on retained channel");
        assert_eq!(channel.reply_rx.recv().await, Some(false));
    })
    .await
    .expect("existing authenticated channel remained usable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_idle_channel_keeps_global_connection_slot_after_handshake_deadline() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut fixture = ServerFixture::boot(1, 0).await;
        let first = fixture
            .authenticate()
            .await
            .expect("authenticate first peer");
        let mut idle_channel = tokio::time::timeout(IO_DEADLINE, first.mux.open("session", vec![]))
            .await
            .expect("bounded idle channel open")
            .expect("first session accepted");
        tokio::time::sleep(PAST_HANDSHAKE_DEADLINE).await;
        assert_idle_channel_usable(&first, &mut idle_channel).await;

        let second = fixture.authenticate().await;
        let admission_was_rejected = second.is_err();
        drop(second);
        if admission_was_rejected {
            fixture
                .wait_for_log("rejected: max_connections reached")
                .await;
        }
        fixture.stop().await;
        assert!(
            admission_was_rejected,
            "authenticated idle session lost its max_connections=1 slot"
        );
        assert!(
            !fixture
                .diagnostics()
                .contains("handshake did not complete in time"),
            "an authenticated session was incorrectly audited as a handshake timeout"
        );
    })
    .await
    .expect("bounded global-slot regression");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_idle_channel_keeps_identity_slot_after_handshake_deadline() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut fixture = ServerFixture::boot(2, 0).await;
        let first = fixture
            .authenticate()
            .await
            .expect("authenticate first peer");
        let mut idle_channel = tokio::time::timeout(IO_DEADLINE, first.mux.open("session", vec![]))
            .await
            .expect("bounded first channel open")
            .expect("first session accepted");
        tokio::time::sleep(PAST_HANDSHAKE_DEADLINE).await;
        assert_idle_channel_usable(&first, &mut idle_channel).await;

        let second = fixture
            .authenticate()
            .await
            .expect("complete second handshake");
        let second_open = tokio::time::timeout(IO_DEADLINE, second.mux.open("session", vec![]))
            .await
            .expect("bounded identity-cap rejection");
        let admission_was_rejected = second_open.is_err();
        fixture.stop().await;
        assert!(
            admission_was_rejected,
            "authenticated idle session lost its max_sessions_per_identity=1 slot"
        );
        assert!(fixture.diagnostics().contains("identity_cap_exceeded"));
    })
    .await
    .expect("bounded identity-slot regression");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_silent_handshake_times_out_and_counts_as_failure() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut fixture = ServerFixture::boot(1, 1).await;
        let mut silent = tokio::time::timeout(IO_DEADLINE, TcpStream::connect(fixture.address))
            .await
            .expect("bounded silent-peer connect")
            .expect("connect silent dummy peer");
        let start = Instant::now();
        let mut byte = [0u8; 1];
        let outcome = tokio::time::timeout(IO_DEADLINE, silent.read(&mut byte))
            .await
            .expect("silent handshake was not closed within its deadline");
        match outcome {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("unexpected silent-handshake response: {other:?}"),
        }
        assert!(start.elapsed() >= Duration::from_millis(800));
        fixture
            .wait_for_log("handshake did not complete in time")
            .await;
        fixture
            .wait_for_log("IP banned after repeated handshake timeouts")
            .await;
        fixture.stop().await;
    })
    .await
    .expect("bounded silent-handshake regression");
}
