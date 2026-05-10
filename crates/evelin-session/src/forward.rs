// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// TCP port forwarding (-L and -R style).
//
// Local forwarding (`-L localport:dst_host:dst_port`):
//   Client side accepts a TCP connection on `localport`. For
//   each accepted connection it opens a `direct-tcpip` channel
//   to the server with `dst_host:dst_port` in the params. The
//   server side connects out to `dst_host:dst_port` and pipes
//   bytes between the channel and the upstream socket.
//
// Remote forwarding (`-R remoteport:dst_host:dst_port`) is
// symmetric; that handler is in `mod remote_forward`.

use std::io;

use evelin_channel::params::DirectTcpip;
use evelin_channel::{ChannelHandle, Mux};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

/// Server-side handler: a `direct-tcpip` channel was opened.
/// Connect out to the requested host:port and pipe bytes both
/// directions until either end closes.
pub async fn handle_direct_tcpip_server(
    mux: Mux,
    handle: ChannelHandle,
    target: DirectTcpip,
    policy: &ForwardPolicy,
) -> Result<(), ForwardError> {
    if !policy.permits(&target.dst_host, target.dst_port) {
        debug!(host = %target.dst_host, port = target.dst_port, "forward denied");
        let _ = mux.send_close(handle.local_id).await;
        return Err(ForwardError::Denied(target.dst_host, target.dst_port));
    }

    let upstream =
        TcpStream::connect((target.dst_host.as_str(), target.dst_port)).await?;
    pump(mux, handle, upstream).await
}

/// Pump bytes between an opened channel and a TCP socket.
async fn pump(
    mux: Mux,
    handle: ChannelHandle,
    upstream: TcpStream,
) -> Result<(), ForwardError> {
    let local_id = handle.local_id;
    let (mut up_r, mut up_w) = upstream.into_split();
    let mut data_rx = handle.data_rx;

    // upstream -> channel
    let mux_up = mux.clone();
    let to_channel = tokio::spawn(async move {
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match up_r.read(&mut buf).await {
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
    });

    // channel -> upstream
    let to_upstream = tokio::spawn(async move {
        while let Some(chunk) = data_rx.recv().await {
            if up_w.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = up_w.shutdown().await;
    });

    let _ = to_channel.await;
    let _ = to_upstream.await;
    let _ = mux.send_close(local_id).await;
    Ok(())
}

/// Allow-list of `(host, port)` pairs the server will let
/// clients direct-tcpip to. v0.1 default is strict empty.
#[derive(Debug, Clone, Default)]
pub struct ForwardPolicy {
    pub allow: Vec<(String, u16)>,
    /// If true, the wildcard `("*", port)` lets clients reach
    /// `port` on any host. v0.1 supports this for the common
    /// case of "expose internal HTTPS to clients".
    pub allow_wildcards: bool,
}

impl ForwardPolicy {
    pub fn strict_default() -> Self {
        Self {
            allow: vec![],
            allow_wildcards: false,
        }
    }
    pub fn permits(&self, host: &str, port: u16) -> bool {
        self.allow.iter().any(|(h, p)| {
            *p == port && (h == host || (self.allow_wildcards && h == "*"))
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ForwardError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("mux error: {0}")]
    Mux(#[from] evelin_channel::MuxError),
    #[error("forward denied: {0}:{1}")]
    Denied(String, u16),
}

/// Client-side helper: bind a local TCP socket and open a
/// direct-tcpip channel for each accepted connection. Runs
/// until cancellation; designed to be spawned and dropped.
pub async fn run_local_forward(
    mux: Mux,
    listen_addr: std::net::SocketAddr,
    target: DirectTcpip,
) -> Result<(), ForwardError> {
    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    debug!(?listen_addr, ?target, "local forward listening");
    loop {
        let (sock, peer) = listener.accept().await?;
        let mux = mux.clone();
        let mut tgt = target.clone();
        tgt.orig_host = peer.ip().to_string();
        tgt.orig_port = peer.port();
        tokio::spawn(async move {
            let handle = match mux
                .open("direct-tcpip", tgt.encode())
                .await
            {
                Ok(h) => h,
                Err(e) => {
                    warn!(error = %e, "direct-tcpip open failed");
                    return;
                }
            };
            let _ = pump(mux, handle, sock).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_policy_denies_by_default() {
        let p = ForwardPolicy::strict_default();
        assert!(!p.permits("internal-db", 5432));
    }

    #[test]
    fn forward_policy_specific_host() {
        let p = ForwardPolicy {
            allow: vec![("internal-db".into(), 5432)],
            allow_wildcards: false,
        };
        assert!(p.permits("internal-db", 5432));
        assert!(!p.permits("internal-db", 5433));
        assert!(!p.permits("any-host", 5432));
    }

    #[test]
    fn forward_policy_wildcard_with_opt_in() {
        let p = ForwardPolicy {
            allow: vec![("*".into(), 443)],
            allow_wildcards: true,
        };
        assert!(p.permits("foo.example.com", 443));
        assert!(p.permits("bar.example.com", 443));
        assert!(!p.permits("foo.example.com", 80));

        let no_wild = ForwardPolicy {
            allow: vec![("*".into(), 443)],
            allow_wildcards: false,
        };
        assert!(!no_wild.permits("foo.example.com", 443));
    }
}
