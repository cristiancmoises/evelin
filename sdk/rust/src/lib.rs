// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! # evelin — idiomatic Rust SDK
//!
//! The native Rust SDK for the evelin post-quantum secure
//! communication protocol. Unlike the other 11 SDKs in the
//! matrix, this one does **not** go through the libevelin C
//! ABI — it consumes the underlying crates directly, giving
//! you pure-Rust async/await, zero-cost abstractions, and the
//! full type system.
//!
//! ## Quick start
//!
//! ```no_run
//! # async fn run() -> evelin::Result<()> {
//! let client = evelin::Client::builder()
//!     .identity_path("/home/me/.evelin/id")?
//!     .pin_fingerprint(&[0u8; 32])
//!     .build();
//! let session = client.connect("localhost", 22000).await?;
//! let out = session.run("echo Quantum-secured!").await?;
//! assert!(out.stdout.contains("Quantum-secured"));
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::Path;
use std::time::Duration;

use evelin_channel::params::{ExecRequest, ExitStatus};
use evelin_channel::{ChannelHandle, Mux, MuxTasks};
use evelin_crypto::SigSecretKey;
use evelin_handshake::{ClientHandshake, HELLO_SERVER_LEN};
use evelin_record::{RecordReceiver, RecordSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Idiomatic error type for the Rust SDK.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// I/O error from the underlying TCP transport.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Connect timed out.
    #[error("connect timed out after {timeout:?}")]
    Timeout {
        /// The configured timeout that elapsed.
        timeout: Duration,
    },
    /// Authentication or authorization failed (server rejected
    /// our identity, or the peer fingerprint did not match a
    /// pinned host).
    #[error("auth")]
    Auth,
    /// Underlying protocol error.
    #[error("protocol: {0}")]
    Protocol(String),
    /// Identity loading or parsing failed.
    #[error("identity: {0}")]
    Identity(String),
    /// Server explicitly refused a request (e.g. exec not on allow-list).
    #[error("server refused")]
    Refused,
    /// Session closed before completing the operation.
    #[error("session closed")]
    Closed,
}

/// Result alias for SDK operations.
pub type Result<T> = std::result::Result<T, Error>;

impl From<evelin_core::Error> for Error {
    fn from(e: evelin_core::Error) -> Self {
        match e {
            evelin_core::Error::Unauthorized => Error::Auth,
            evelin_core::Error::Config(s) => Error::Identity(s),
            evelin_core::Error::Io(e) => Error::Io(std::io::Error::other(e.to_string())),
            other => Error::Protocol(format!("{other:?}")),
        }
    }
}

/// Builder for [`Client`]. Construct via [`Client::builder`].
pub struct ClientBuilder {
    identity: Option<SigSecretKey>,
    pinned: Vec<[u8; 32]>,
    connect_timeout: Option<Duration>,
}

impl ClientBuilder {
    /// Load an identity from a file. Replaces any previously set identity.
    pub fn identity_path(mut self, path: impl AsRef<Path>) -> Result<Self> {
        let sk = evelin_keys::load_identity_file(path.as_ref())
            .map_err(|e| Error::Identity(format!("{e:?}")))?;
        self.identity = Some(sk);
        Ok(self)
    }

    /// Pin a peer fingerprint. Connection refuses any peer whose
    /// fingerprint is not in the pin set. With zero pins (the default),
    /// the connection refuses any peer (fail-closed).
    pub fn pin_fingerprint(mut self, fp: &[u8; 32]) -> Self {
        self.pinned.push(*fp);
        self
    }

    /// Pin many fingerprints from a known-hosts-style file (one
    /// hex-encoded 32-byte fingerprint per line).
    pub fn pin_from_known_hosts(mut self, path: impl AsRef<Path>) -> Result<Self> {
        let s = std::fs::read_to_string(path.as_ref())?;
        for line in s.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.len() == 64 {
                if let Ok(b) = hex::decode(line) {
                    if b.len() == 32 {
                        let mut fp = [0u8; 32];
                        fp.copy_from_slice(&b);
                        self.pinned.push(fp);
                    }
                }
            }
        }
        Ok(self)
    }

    /// Set the TCP connect timeout. None = no timeout.
    pub fn connect_timeout(mut self, t: Duration) -> Self {
        self.connect_timeout = Some(t);
        self
    }

    /// Finalize the builder.
    pub fn build(self) -> Client {
        Client {
            identity: self.identity,
            pinned: self.pinned,
            connect_timeout: self.connect_timeout.unwrap_or(Duration::from_secs(10)),
        }
    }
}

/// An evelin client. Cheap to construct, connections are explicit.
pub struct Client {
    identity: Option<SigSecretKey>,
    pinned: Vec<[u8; 32]>,
    connect_timeout: Duration,
}

impl Client {
    /// Construct a builder.
    pub fn builder() -> ClientBuilder {
        ClientBuilder {
            identity: None,
            pinned: Vec::new(),
            connect_timeout: None,
        }
    }

    /// Connect and complete a post-quantum handshake. Returns
    /// a live [`Session`].
    pub async fn connect(&self, host: &str, port: u16) -> Result<Session> {
        if self.pinned.is_empty() {
            return Err(Error::Auth);
        }
        let identity = match &self.identity {
            Some(i) => SigSecretKey::from_seed(&i.to_seed()),
            None => return Err(Error::Identity("no identity loaded".into())),
        };
        let pinned = self.pinned.clone();
        let addr = format!("{host}:{port}");
        let connect_fut = TcpStream::connect(&addr);
        let sock = tokio::time::timeout(self.connect_timeout, connect_fut)
            .await
            .map_err(|_| Error::Timeout {
                timeout: self.connect_timeout,
            })??;
        let _ = sock.set_nodelay(true);
        let (read_half, write_half) = sock.into_split();
        let mut read_half = read_half;
        let mut write_half = write_half;

        let allow = move |fp: &[u8; 32]| -> evelin_core::Result<()> {
            if pinned.contains(fp) {
                Ok(())
            } else {
                Err(evelin_core::Error::Unauthorized)
            }
        };
        let (client_st, hc_bytes) = ClientHandshake::start(identity, &allow, None)?;
        write_half.write_all(&hc_bytes).await?;
        write_half.flush().await?;

        let mut hs_buf = vec![0u8; HELLO_SERVER_LEN];
        read_half.read_exact(&mut hs_buf).await?;
        let (out, fin_bytes) = client_st.finish(&hs_buf)?;
        write_half.write_all(&fin_bytes).await?;
        write_half.flush().await?;

        let peer_fp = out.peer_identity.fingerprint();

        let sender = RecordSender::new(write_half, out.outbound);
        let receiver = RecordReceiver::new(read_half, out.inbound);
        let (mux, mut inbound, tasks) = Mux::spawn(sender, receiver);

        let mux_for_inbound = mux.clone();
        let _rejector = tokio::spawn(async move {
            while let Some(open) = inbound.recv().await {
                let _ = mux_for_inbound
                    .reject_inbound(open.peer_id, 3, "rust SDK: reverse channels not supported")
                    .await;
                drop(open.reply);
            }
        });

        Ok(Session {
            mux,
            peer_fp,
            _tasks: tasks,
            _rejector,
        })
    }
}

/// A live, authenticated session.
pub struct Session {
    mux: Mux,
    peer_fp: [u8; 32],
    _tasks: MuxTasks,
    _rejector: tokio::task::JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        // Release the rejector's Mux owner without aborting the pumps used
        // by independently owned streaming Channels.
        self._rejector.abort();
    }
}

/// The output of [`Session::run`].
#[derive(Debug, Clone)]
pub struct ExecOutput {
    /// Captured stdout as UTF-8 (lossy if the remote emitted non-UTF-8 bytes).
    pub stdout: String,
    /// Raw stdout bytes.
    pub stdout_bytes: Vec<u8>,
    /// Remote exit code.
    pub exit_code: i32,
}

impl Session {
    /// Returns the peer's identity fingerprint.
    pub fn peer_fingerprint(&self) -> [u8; 32] {
        self.peer_fp
    }

    /// Run a command on the remote, capture all stdout, return the
    /// exit code. Convenience method for short outputs; for streaming
    /// I/O use [`Session::open_exec`].
    pub async fn run(&self, cmd: &str) -> Result<ExecOutput> {
        let mut handle = self
            .mux
            .open("session", vec![])
            .await
            .map_err(|e| Error::Protocol(format!("{e:?}")))?;
        let req = ExecRequest {
            command: cmd.to_string(),
        };
        self.mux
            .send_request(handle.local_id, "exec", true, req.encode())
            .await
            .map_err(|e| Error::Protocol(format!("{e:?}")))?;
        match handle.reply_rx.recv().await {
            Some(true) => {}
            Some(false) => return Err(Error::Refused),
            None => return Err(Error::Closed),
        }

        let mut bytes = Vec::new();
        let mut exit_code: i32 = 0;
        loop {
            tokio::select! {
                data = handle.data_rx.recv() => {
                    match data {
                        Some(chunk) => bytes.extend_from_slice(&chunk),
                        None => break,
                    }
                }
                req = handle.request_rx.recv() => {
                    let Some(req) = req else { break };
                    if req.request_type == "exit-status" {
                        if let Ok(s) = ExitStatus::decode(&req.params) {
                            exit_code = s.code;
                        }
                    }
                }
            }
        }
        let stdout = String::from_utf8_lossy(&bytes).into_owned();
        Ok(ExecOutput {
            stdout,
            stdout_bytes: bytes,
            exit_code,
        })
    }

    /// Open an exec channel for streaming I/O.
    pub async fn open_exec(&self, cmd: &str) -> Result<Channel> {
        let mut handle = self
            .mux
            .open("session", vec![])
            .await
            .map_err(|e| Error::Protocol(format!("{e:?}")))?;
        let req = ExecRequest {
            command: cmd.to_string(),
        };
        self.mux
            .send_request(handle.local_id, "exec", true, req.encode())
            .await
            .map_err(|e| Error::Protocol(format!("{e:?}")))?;
        match handle.reply_rx.recv().await {
            Some(true) => Ok(Channel {
                mux: self.mux.clone(),
                handle,
                exit_code: None,
            }),
            Some(false) => Err(Error::Refused),
            None => Err(Error::Closed),
        }
    }
}

/// A streaming channel within a session.
pub struct Channel {
    mux: Mux,
    handle: ChannelHandle,
    exit_code: Option<i32>,
}

impl Channel {
    /// Read the next chunk of stdout. Returns `Ok(None)` when the
    /// channel is closed cleanly.
    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            tokio::select! {
                data = self.handle.data_rx.recv() => return Ok(data),
                req = self.handle.request_rx.recv() => {
                    let Some(req) = req else { return Ok(None) };
                    if req.request_type == "exit-status" {
                        if let Ok(s) = ExitStatus::decode(&req.params) {
                            self.exit_code = Some(s.code);
                        }
                    }
                }
            }
        }
    }

    /// Write to the channel's stdin.
    pub async fn write(&mut self, buf: &[u8]) -> Result<()> {
        self.mux
            .send_data(self.handle.local_id, buf)
            .await
            .map_err(|e| Error::Protocol(format!("{e:?}")))
    }

    /// Drain remaining stdout and return the cached exit code.
    pub async fn close(mut self) -> Result<i32> {
        if let Some(c) = self.exit_code {
            return Ok(c);
        }
        loop {
            tokio::select! {
                data = self.handle.data_rx.recv() => {
                    if data.is_none() { break; }
                }
                req = self.handle.request_rx.recv() => {
                    let Some(req) = req else { break };
                    if req.request_type == "exit-status" {
                        if let Ok(s) = ExitStatus::decode(&req.params) {
                            self.exit_code = Some(s.code);
                        }
                    }
                }
            }
        }
        Ok(self.exit_code.unwrap_or(0))
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;
    use evelin_handshake::{FINISH_LEN, HELLO_CLIENT_LEN, HandshakeOutput, ServerHandshake};
    use tokio::net::TcpListener;
    use tokio::task::AbortHandle;

    const OBSERVE: Duration = Duration::from_secs(1);

    async fn server_handshake(
        socket: &mut TcpStream,
        identity: SigSecretKey,
    ) -> Option<HandshakeOutput> {
        let mut hello = vec![0; HELLO_CLIENT_LEN];
        socket.read_exact(&mut hello).await.unwrap();
        let expected_client = SigSecretKey::from_seed(&[1; 32]).public_key().fingerprint();
        let authorize = |fingerprint: &[u8; 32]| {
            if fingerprint == &expected_client {
                Ok(())
            } else {
                Err(evelin_core::Error::Unauthorized)
            }
        };
        let (state, response) =
            ServerHandshake::respond(identity, &hello, &authorize, None).unwrap();
        socket.write_all(&response).await.unwrap();
        let mut finish = vec![0; FINISH_LEN];
        match socket.read_exact(&mut finish).await {
            Ok(_) => Some(state.finalize(&finish).unwrap()),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => None,
            Err(error) => panic!("reading client Finish: {error}"),
        }
    }

    async fn handshake_server() -> (u16, [u8; 32], tokio::task::JoinHandle<Option<[u8; 32]>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let identity = SigSecretKey::from_seed(&[2; 32]);
        let fingerprint = identity.public_key().fingerprint();
        let task = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(5), async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                server_handshake(&mut socket, identity)
                    .await
                    .map(|output| output.peer_identity.fingerprint())
            })
            .await
            .expect("handshake timed out")
        });
        (port, fingerprint, task)
    }

    fn test_client(fingerprint: [u8; 32]) -> Client {
        Client {
            identity: Some(SigSecretKey::from_seed(&[1; 32])),
            pinned: vec![fingerprint],
            connect_timeout: Duration::from_secs(5),
        }
    }

    async fn connected_session_and_peer() -> (Session, TcpStream, HandshakeOutput) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let identity = SigSecretKey::from_seed(&[2; 32]);
        let client = test_client(identity.public_key().fingerprint());
        let (session, (socket, output)) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client.connect("127.0.0.1", port), async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let output = server_handshake(&mut socket, identity).await.unwrap();
                (socket, output)
            })
        })
        .await
        .expect("fixture handshake timed out");
        (session.unwrap(), socket, output)
    }

    fn session_tasks(session: &Session) -> [AbortHandle; 3] {
        [
            session._tasks.reader.abort_handle(),
            session._tasks.writer.abort_handle(),
            session._rejector.abort_handle(),
        ]
    }

    async fn tasks_finished(tasks: &[AbortHandle]) -> bool {
        tokio::time::timeout(OBSERVE, async {
            while tasks.iter().any(|task| !task.is_finished()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn native_session_drop_releases_idle_authenticated_transport() {
        let (session, mut peer, _output) = connected_session_and_peer().await;
        // AbortHandles observe task lifetime without retaining an extra Mux owner.
        let tasks = session_tasks(&session);
        let mut byte = [0; 1];
        let connected_before_drop =
            tokio::time::timeout(Duration::from_millis(25), peer.read(&mut byte))
                .await
                .is_err();

        drop(session);
        let peer_eof = matches!(
            tokio::time::timeout(OBSERVE, peer.read(&mut byte)).await,
            Ok(Ok(0))
        );
        let ended_after_drop = tasks_finished(&tasks).await;

        // Complete explicit cleanup before asserting the normal-Drop result.
        for task in &tasks {
            task.abort();
        }
        let cleanup_eof = matches!(
            tokio::time::timeout(OBSERVE, peer.read(&mut byte)).await,
            Ok(Ok(0))
        );
        let cleaned_up = tasks_finished(&tasks).await;
        drop(peer);
        assert!(
            connected_before_drop,
            "fixture peer was already disconnected"
        );
        assert!(cleanup_eof, "explicit abort did not disconnect the fixture");
        assert!(cleaned_up, "fixture tasks survived explicit abort");
        assert!(
            peer_eof,
            "native Session Drop retained its idle peer transport"
        );
        assert!(
            ended_after_drop,
            "native Session Drop detached session tasks"
        );
    }

    #[tokio::test]
    async fn native_owned_channel_survives_session_drop() {
        let (session, socket, output) = connected_session_and_peer().await;
        let client_tasks = session_tasks(&session);
        let (read_half, write_half) = socket.into_split();
        let (peer_mux, mut inbound, peer_tasks) = Mux::spawn(
            RecordSender::new(write_half, output.outbound),
            RecordReceiver::new(read_half, output.inbound),
        );
        let (channel, handle) = tokio::time::timeout(OBSERVE, async {
            tokio::join!(session.open_exec("owned-channel-control"), async {
                let open = inbound.recv().await.unwrap();
                assert_eq!(open.channel_type, "session");
                let mut handle = peer_mux.accept_inbound(open.peer_id, vec![]).await.unwrap();
                let request = handle.request_rx.recv().await.unwrap();
                assert_eq!(request.request_type, "exec");
                assert_eq!(
                    ExecRequest::decode(&request.params).unwrap().command,
                    "owned-channel-control"
                );
                peer_mux.reply_success(open.peer_id).await.unwrap();
                handle
            })
        })
        .await
        .expect("fixture exec open timed out");
        let mut channel = channel.unwrap();
        let mut peer_handle = handle;
        drop(session);

        let traffic = tokio::time::timeout(OBSERVE, async {
            channel
                .write(b"stdin-after-session-drop")
                .await
                .map_err(|error| error.to_string())?;
            let stdin = peer_handle
                .data_rx
                .recv()
                .await
                .ok_or("peer channel disconnected")?;
            peer_mux
                .send_data(peer_handle.local_id, b"stdout-after-session-drop")
                .await
                .map_err(|error| error.to_string())?;
            let stdout = channel
                .read_chunk()
                .await
                .map_err(|error| error.to_string())?
                .ok_or("owned channel disconnected")?;
            Ok::<_, String>((stdin, stdout))
        })
        .await;

        // This control tests owned-channel traffic, not final-owner teardown.
        drop(channel);
        for task in &client_tasks {
            task.abort();
        }
        let cleaned_up = tasks_finished(&client_tasks).await;
        peer_tasks.reader.abort();
        peer_tasks.writer.abort();
        let peer_tasks_ended = tokio::time::timeout(OBSERVE, async {
            let _ = tokio::join!(peer_tasks.reader, peer_tasks.writer);
        })
        .await
        .is_ok();
        drop(peer_handle);
        drop(peer_mux);
        assert!(
            cleaned_up && peer_tasks_ended,
            "fixture task cleanup timed out"
        );
        let (stdin, stdout) = traffic
            .expect("owned channel traffic timed out")
            .expect("owned channel stopped after Session Drop");
        assert_eq!(stdin, b"stdin-after-session-drop");
        assert_eq!(stdout, b"stdout-after-session-drop");
    }

    #[tokio::test]
    async fn no_pins_refuses_connection_before_opening_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = test_client([0; 32]);
        client.pinned.clear();
        assert!(matches!(
            client.connect("127.0.0.1", port).await,
            Err(Error::Auth)
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(25), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn matching_pin_completes_current_handshake() {
        let (port, fingerprint, server) = handshake_server().await;
        let client = test_client(fingerprint);
        let session = client.connect("127.0.0.1", port).await.unwrap();
        assert_eq!(session.peer_fingerprint(), fingerprint);
        assert_eq!(
            server.await.unwrap(),
            Some(client.identity.as_ref().unwrap().public_key().fingerprint())
        );
        session._tasks.reader.abort();
        session._tasks.writer.abort();
        session._rejector.abort();
    }

    #[tokio::test]
    async fn mismatched_pin_returns_auth_and_sends_no_finish() {
        let (port, fingerprint, server) = handshake_server().await;
        let mut wrong = fingerprint;
        wrong[0] ^= 1;
        assert!(matches!(
            test_client(wrong).connect("127.0.0.1", port).await,
            Err(Error::Auth)
        ));
        assert_eq!(server.await.unwrap(), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_smoke() {
        let _c = Client::builder()
            .pin_fingerprint(&[0u8; 32])
            .connect_timeout(Duration::from_secs(5))
            .build();
    }

    #[test]
    fn error_display_is_useful() {
        let e = Error::Auth;
        assert_eq!(format!("{e}"), "auth");
        let e = Error::Protocol("test".into());
        assert!(format!("{e}").contains("protocol"));
    }
}
