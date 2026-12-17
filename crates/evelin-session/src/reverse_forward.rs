// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Reverse port forwarding (SSH `-R`).
//!
//! Wire model:
//!
//!   1. Client opens `reverse-forward@evelin.securityops.co`
//!      with `(bind_host, bind_port)` in the open params.
//!   2. Server checks its `ReverseForwardPolicy`. If it
//!      permits, the server binds a `TcpListener` on the
//!      requested address and accepts the channel.
//!   3. The channel stays open as a *control* channel for the
//!      lifetime of the listener. EOF/Close on this channel
//!      tears the listener down.
//!   4. For every TCP connection accepted on the bound port,
//!      the server opens a fresh `forwarded-tcpip` channel
//!      *toward the client*, carrying the original peer info.
//!      The client's inbound dispatcher is responsible for
//!      bridging the channel to a local TCP destination of
//!      its choice.
//!
//! Wire format of the open-params blob:
//!
//! ```text
//!     u32  bind_host_len  (BE)
//!     u8[] bind_host      (UTF-8)
//!     u16  bind_port      (BE)
//! ```

use std::sync::Arc;

use evelin_channel::params::ForwardedTcpip;
use evelin_channel::{ChannelHandle, Mux, MuxError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, TryAcquireError, watch};

/// Channel-type string. Keep stable.
pub const REVERSE_FORWARD_CHANNEL_TYPE: &str = "reverse-forward@evelin.securityops.co";

#[derive(Debug, thiserror::Error)]
pub enum ReverseForwardError {
    #[error("malformed reverse-forward params")]
    BadParams,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("mux: {0}")]
    Mux(#[from] MuxError),
    #[error("policy: {0}")]
    Policy(String),
}

struct CloseForwardChannelOnDrop {
    mux: Mux,
    local_id: u32,
}

impl Drop for CloseForwardChannelOnDrop {
    fn drop(&mut self) {
        // Explicit completion already removes the entry. On error or
        // cancellation, use reserved control capacity without awaiting.
        self.mux.abort_channel(self.local_id);
    }
}

struct CancelPendingOpensOnDrop {
    cancel: watch::Sender<bool>,
}

impl Drop for CancelPendingOpensOnDrop {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
    }
}

pub fn encode_bind(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + host.len() + 2);
    out.extend_from_slice(&(host.len() as u32).to_be_bytes());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

pub fn decode_bind(buf: &[u8]) -> Result<(String, u16), ReverseForwardError> {
    if buf.len() < 4 {
        return Err(ReverseForwardError::BadParams);
    }
    let n = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
    if n > 1024 {
        return Err(ReverseForwardError::BadParams);
    }
    // v3.9: n is capped at 1024 above, so 4 + n + 2 cannot overflow
    // in practice; use checked_add anyway so the bounds check is
    // overflow-safe by construction (matches the filecopy /
    // Parser::take hardening) and never panics in a debug build.
    let need = 4usize
        .checked_add(n)
        .and_then(|v| v.checked_add(2))
        .ok_or(ReverseForwardError::BadParams)?;
    if buf.len() < need {
        return Err(ReverseForwardError::BadParams);
    }
    let host = std::str::from_utf8(&buf[4..4 + n])
        .map_err(|_| ReverseForwardError::BadParams)?
        .to_string();
    let port = u16::from_be_bytes(buf[4 + n..4 + n + 2].try_into().unwrap());
    Ok((host, port))
}

/// Server-side policy for which bind addresses a client is
/// allowed to request a reverse-forward listener on. Empty
/// list means reverse forwards are denied.
#[derive(Debug, Clone, Default)]
pub struct ReverseForwardPolicy {
    /// `(bind_host, bind_port)` pairs. `bind_host = "*"` means
    /// the literal string `"0.0.0.0"` is acceptable; otherwise
    /// the bind host must match exactly.
    pub allow: Vec<(String, u16)>,
}

impl ReverseForwardPolicy {
    pub fn permits(&self, bind_host: &str, bind_port: u16) -> bool {
        self.allow.iter().any(|(h, p)| {
            *p == bind_port && (h == bind_host || (h == "*" && bind_host == "0.0.0.0"))
        })
    }
}

/// Drive a reverse-forward control with at most 64 accepted jobs.
///
/// Call `run_reverse_forward_server_with_budget` to share admission with
/// other listeners and handlers belonging to the same connection.
pub async fn run_reverse_forward_server(
    mux: Mux,
    handle: ChannelHandle,
    bind_host: String,
    bind_port: u16,
    policy: &ReverseForwardPolicy,
) -> Result<(), ReverseForwardError> {
    run_reverse_forward_server_with_budget(
        mux,
        handle,
        bind_host,
        bind_port,
        policy,
        Arc::new(Semaphore::new(64)),
    )
    .await
}

/// Drive a reverse-forward control using a shared accepted-job budget.
///
/// Each accepted socket holds one permit while its channel open is pending
/// and throughout its established bridge. Ending this control cancels only
/// pending opens; established bridges keep their existing half-close behavior.
pub async fn run_reverse_forward_server_with_budget(
    mux: Mux,
    mut handle: ChannelHandle,
    bind_host: String,
    bind_port: u16,
    policy: &ReverseForwardPolicy,
    budget: Arc<Semaphore>,
) -> Result<(), ReverseForwardError> {
    let _control_cleanup = CloseForwardChannelOnDrop {
        mux: mux.clone(),
        local_id: handle.local_id,
    };
    if !policy.permits(&bind_host, bind_port) {
        let _ = mux.send_close(handle.local_id).await;
        return Err(ReverseForwardError::Policy(format!(
            "bind {bind_host}:{bind_port} not on allow list"
        )));
    }
    let listener = match tokio::net::TcpListener::bind((bind_host.as_str(), bind_port)).await {
        Ok(l) => l,
        Err(e) => {
            let _ = mux.send_close(handle.local_id).await;
            return Err(ReverseForwardError::Io(e));
        }
    };
    if let Ok(b) = listener.local_addr() {
        tracing::info!(bind = %b, "reverse-forward listener bound");
    }

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let _cancel_pending = CancelPendingOpensOnDrop { cancel: cancel_tx };

    // Accept loop, bounded by the lifetime of the control
    // channel. EOF or Close on the control channel triggers
    // shutdown.
    loop {
        tokio::select! {
            biased;
            _ = &mut handle.closed_rx => {
                tracing::info!(
                    bind = %format!("{bind_host}:{bind_port}"),
                    "client closed reverse-forward control channel"
                );
                break;
            }
            control = handle.data_rx.recv() => {
                if control.is_none() {
                    tracing::info!(
                        bind = %format!("{bind_host}:{bind_port}"),
                        "client ended reverse-forward control channel"
                    );
                    break;
                }
            }
            accept = listener.accept() => {
                let (sock, peer) = match accept {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::warn!(error = %e, "reverse-forward accept failed");
                        break;
                    }
                };
                let permit = match budget.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(TryAcquireError::NoPermits) => {
                        drop(sock);
                        continue;
                    }
                    Err(TryAcquireError::Closed) => {
                        drop(sock);
                        break;
                    }
                };
                let mux2 = mux.clone();
                let bh = bind_host.clone();
                let mut cancelled = cancel_rx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if *cancelled.borrow() {
                        return;
                    }
                    let params = ForwardedTcpip {
                        bound_host: bh,
                        bound_port: bind_port,
                        orig_host: peer.ip().to_string(),
                        orig_port: peer.port(),
                    };
                    let opened = tokio::select! {
                        biased;
                        _ = cancelled.changed() => return,
                        opened = mux2.open("forwarded-tcpip", params.encode()) => opened,
                    };
                    let chan = match opened {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!(error = %e, "open forwarded-tcpip failed");
                            return;
                        }
                    };
                    // This read is the pending-to-established handoff. A
                    // terminal control observed here still cancels this open;
                    // after it, the bridge owns its lifetime independently.
                    if *cancelled.borrow() {
                        mux2.abort_channel(chan.local_id);
                        return;
                    }
                    if let Err(e) = pump_tcp_to_channel(mux2, sock, chan).await {
                        tracing::warn!(error = %e, "forwarded-tcpip bridge ended");
                    }
                });
            }
        }
    }
    let _ = mux.send_close(handle.local_id).await;
    Ok(())
}

/// Client-side: when a `forwarded-tcpip` channel arrives, this
/// helper connects to the local destination chosen by the
/// client and bridges bytes both ways.
pub async fn handle_inbound_forwarded_tcpip_client(
    mux: Mux,
    mut handle: ChannelHandle,
    local_dst_host: String,
    local_dst_port: u16,
) -> Result<(), ReverseForwardError> {
    let _channel_cleanup = CloseForwardChannelOnDrop {
        mux: mux.clone(),
        local_id: handle.local_id,
    };
    let mut sock = TcpStream::connect((local_dst_host.as_str(), local_dst_port)).await?;
    sock.set_nodelay(true).ok();

    let (mut sr, mut sw) = sock.split();
    let mut buf = vec![0u8; 8192];
    loop {
        tokio::select! {
            n = sr.read(&mut buf) => {
                let n = n?;
                if n == 0 {
                    let _ = mux.send_eof(handle.local_id).await;
                    break;
                }
                mux.send_data(handle.local_id, &buf[..n]).await?;
            }
            data = handle.data_rx.recv() => {
                match data {
                    Some(c) => { sw.write_all(&c).await?; sw.flush().await?; }
                    None => break,
                }
            }
        }
    }
    let _ = mux.send_close(handle.local_id).await;
    Ok(())
}

async fn pump_tcp_to_channel(
    mux: Mux,
    mut sock: TcpStream,
    mut chan: ChannelHandle,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _channel_cleanup = CloseForwardChannelOnDrop {
        mux: mux.clone(),
        local_id: chan.local_id,
    };
    let (mut sr, mut sw) = sock.split();
    let mut buf = vec![0u8; 8192];
    loop {
        tokio::select! {
            n = sr.read(&mut buf) => {
                let n = n?;
                if n == 0 {
                    let _ = mux.send_eof(chan.local_id).await;
                    break;
                }
                mux.send_data(chan.local_id, &buf[..n]).await?;
            }
            data = chan.data_rx.recv() => {
                match data {
                    Some(c) => { sw.write_all(&c).await?; sw.flush().await?; }
                    None => break,
                }
            }
        }
    }
    let _ = mux.send_close(chan.local_id).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // v3.9: a peer-supplied host length near u32::MAX must be rejected
    // (the n>1024 cap), never reach the overflow-prone length check.
    // Guards the same overflow class as the filecopy / Parser::take
    // fixes.
    #[test]
    fn decode_bind_huge_len_rejected_not_panic() {
        let mut bad = 0xFFFF_FFFFu32.to_be_bytes().to_vec();
        // no host/port bytes follow
        let r = decode_bind(&bad);
        assert!(matches!(r, Err(ReverseForwardError::BadParams)));
        // also a truncated-but-under-cap case
        bad = 16u32.to_be_bytes().to_vec(); // claims 16-byte host
        let r2 = decode_bind(&bad);
        assert!(matches!(r2, Err(ReverseForwardError::BadParams)));
    }

    #[test]
    fn bind_encode_decode_roundtrip() {
        let buf = encode_bind("127.0.0.1", 8080);
        let (h, p) = decode_bind(&buf).unwrap();
        assert_eq!(h, "127.0.0.1");
        assert_eq!(p, 8080);
    }

    #[test]
    fn policy_denies_by_default() {
        let p = ReverseForwardPolicy::default();
        assert!(!p.permits("127.0.0.1", 8080));
    }

    #[test]
    fn policy_permits_exact_pair() {
        let p = ReverseForwardPolicy {
            allow: vec![("127.0.0.1".into(), 8080)],
        };
        assert!(p.permits("127.0.0.1", 8080));
        assert!(!p.permits("127.0.0.1", 9090));
        assert!(!p.permits("0.0.0.0", 8080));
    }

    #[test]
    fn policy_wildcard_matches_any_iface() {
        let p = ReverseForwardPolicy {
            allow: vec![("*".into(), 8080)],
        };
        assert!(p.permits("0.0.0.0", 8080));
    }

    #[test]
    fn decode_rejects_oversize_host_len() {
        let mut buf = encode_bind("a", 1);
        // Tamper the length to claim 5000 bytes of host.
        buf[..4].copy_from_slice(&5000u32.to_be_bytes());
        assert!(matches!(
            decode_bind(&buf),
            Err(ReverseForwardError::BadParams)
        ));
    }
}
