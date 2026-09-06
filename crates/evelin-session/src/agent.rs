// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Agent forwarding.
//
// Wire-level: a special channel type
//   "auth-agent@evelin.securityops.co"
// is opened by the *server* (when something on the server-side
// wants to talk to the user's agent — typically, a child of an
// exec session). Each open of this channel type is one new
// connection to the agent.
//
// Server side:
//   The server listens on a per-session Unix socket. When a
//   process connects to that socket, the server opens an
//   `auth-agent@...` channel back to the client.
//
// Client side:
//   On accepting an `auth-agent@...` channel, the client
//   connects to the local agent socket (typically
//   $EVELIN_AGENT_SOCK) and pipes bytes both directions.
//
// This is the same shape as port-forwarding's reverse mode.

use std::io;
use std::path::PathBuf;

use evelin_channel::{ChannelHandle, Mux};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tracing::warn;

pub const AGENT_CHANNEL_TYPE: &str = "auth-agent@evelin.securityops.co";

struct AbortChannelOnDrop {
    mux: Mux,
    local_id: u32,
}

impl Drop for AbortChannelOnDrop {
    fn drop(&mut self) {
        self.mux.abort_channel(self.local_id);
    }
}

struct RemoveSocketPathOnDrop {
    path: PathBuf,
    armed: bool,
}

impl RemoveSocketPathOnDrop {
    fn new(path: &std::path::Path) -> Self {
        Self {
            path: path.to_path_buf(),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RemoveSocketPathOnDrop {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Client-side handler: an inbound `auth-agent@...` channel
/// arrived. Connect to the local agent socket and pipe bytes.
pub async fn handle_inbound_agent_channel_client(
    mux: Mux,
    handle: ChannelHandle,
    agent_sock: PathBuf,
) -> Result<(), AgentError> {
    let _channel_guard = AbortChannelOnDrop {
        mux: mux.clone(),
        local_id: handle.local_id,
    };
    let upstream = UnixStream::connect(&agent_sock).await?;
    pump_unix(mux, handle, upstream).await
}

async fn pump_unix(
    mux: Mux,
    handle: ChannelHandle,
    upstream: UnixStream,
) -> Result<(), AgentError> {
    let local_id = handle.local_id;
    let _channel_guard = AbortChannelOnDrop {
        mux: mux.clone(),
        local_id,
    };
    let (mut up_r, mut up_w) = upstream.into_split();
    let mut data_rx = handle.data_rx;
    let mut closed_rx = handle.closed_rx;

    let mux_up = mux.clone();
    let to_channel = async move {
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            let read = tokio::select! {
                biased;
                _ = &mut closed_rx => break,
                read = up_r.read(&mut buf) => read,
            };
            match read {
                Ok(0) => break,
                Ok(n) => {
                    if mux_up.send_data(local_id, &buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = mux_up.send_eof(local_id).await;
    };

    let to_upstream = async move {
        while let Some(chunk) = data_rx.recv().await {
            if up_w.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = up_w.shutdown().await;
    };

    // Keep both directions inside the owning connection future. Cancellation
    // then closes the Unix socket and mux channel instead of detaching pumps
    // that retain access to the forwarded agent after the session ends.
    // An orderly Close may arrive while decoded agent replies remain queued.
    // Stop reading the local peer, but finish writing those queued replies.
    tokio::join!(to_channel, to_upstream);
    let _ = mux.send_close(local_id).await;
    Ok(())
}

/// Server-side helper: listen on a per-session Unix socket. For
/// each accepted connection, open an agent channel to the
/// client and pipe bytes.
pub async fn run_agent_listener(mux: Mux, listen_path: PathBuf) -> Result<(), AgentError> {
    let listener = bind_agent_listener(&listen_path)?;
    let _cleanup = RemoveSocketPathOnDrop::new(&listen_path);
    run_bound_agent_listener(mux, listener).await
}

/// Bind and permission a per-session agent socket before the caller
/// reports success to the peer. Keeping this synchronous removes the
/// readiness sleep/race from the session request handler.
pub(crate) fn bind_agent_listener(
    listen_path: &std::path::Path,
) -> Result<UnixListener, AgentError> {
    let _ = std::fs::remove_file(listen_path);
    let listener = tokio::net::UnixListener::bind(listen_path)?;
    let mut cleanup = RemoveSocketPathOnDrop::new(listen_path);
    // Tighten perms to 0o600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(listen_path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(listen_path, perms)?;
    }
    cleanup.disarm();
    Ok(listener)
}

/// Serve an already-bound agent listener until cancellation or error.
pub(crate) async fn run_bound_agent_listener(
    mux: Mux,
    listener: UnixListener,
) -> Result<(), AgentError> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (sock, _) = accepted?;
                let mux = mux.clone();
                connections.spawn(async move {
                    let handle = match mux.open(AGENT_CHANNEL_TYPE, vec![]).await {
                        Ok(h) => h,
                        Err(e) => {
                            warn!(error = %e, "agent channel open failed");
                            return;
                        }
                    };
                    let _ = pump_unix(mux, handle, sock).await;
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("mux error: {0}")]
    Mux(#[from] evelin_channel::MuxError),
}
