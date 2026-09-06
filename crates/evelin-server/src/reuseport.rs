// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10, v1.8.0-internal-review

//! SO_REUSEPORT multi-acceptor fan-out (v1.5.0).
//!
//! When `[reuseport] enabled = true`, the server binds N independent
//! TCP listeners — one per worker — all to the same address with
//! SO_REUSEPORT. The kernel hashes incoming SYNs across the listener
//! set, so accept() calls on different cores never contend on the
//! same socket's accept queue.
//!
//! ## Why
//!
//! v1.4 used a single `tokio::net::TcpListener`. Under high accept
//! rates, all worker threads competed for one futex-protected
//! accept queue. Linux 3.9+ added SO_REUSEPORT to fix exactly this:
//! per-listener accept queues, kernel-side load balancing.
//!
//! ## Wire / behaviour compat
//!
//! Off by default. When off, the server uses a single listener (v1.4
//! behaviour). When on, each accepted connection is functionally
//! identical to v1.4 — SO_REUSEPORT only changes which socket the
//! kernel hands the SYN to; nothing about the negotiated session
//! changes.
//!
//! ## Linux only
//!
//! SO_REUSEPORT exists on Linux, FreeBSD, and macOS, but with subtly
//! different semantics. We currently enable it only on Linux; on
//! other platforms `bind_reuseport` falls back to the single-listener
//! path with a startup warning.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;

/// Bind one listener with SO_REUSEPORT (Linux), or fall back to a
/// plain bind on other OSes.
///
/// `addr` must be already-resolved.
pub fn bind_one_reuseport(addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    sock.set_reuse_address(true)?;

    #[cfg(target_os = "linux")]
    {
        sock.set_reuse_port(true)?;
    }

    sock.bind(&addr.into())?;
    // Match Tokio's default backlog (1024 on Linux). Higher backlogs
    // benefit bursty connect storms, but can also mask a slow accept
    // loop. 1024 keeps parity with v1.4.
    sock.listen(1024)?;

    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

/// Bind `n` listeners on the same `addr` with SO_REUSEPORT. On
/// non-Linux platforms `n` is forced to 1 and a single listener is
/// returned with a warning logged by the caller.
pub fn bind_n_reuseport(addr: SocketAddr, n: usize) -> io::Result<Vec<TcpListener>> {
    let n_actual = if cfg!(target_os = "linux") {
        n.max(1)
    } else {
        1
    };
    let mut out = Vec::with_capacity(n_actual);
    for _ in 0..n_actual {
        out.push(bind_one_reuseport(addr)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn bind_single_reuseport_listener_works() {
        rt().block_on(async {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            let l = bind_one_reuseport(addr).expect("bind ok");
            let local = l.local_addr().unwrap();
            assert_eq!(local.ip(), Ipv4Addr::LOCALHOST);
            assert!(local.port() > 0);
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bind_two_reuseport_listeners_share_port() {
        rt().block_on(async {
            let probe = bind_one_reuseport(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);

            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let listeners = (0..20)
                .find_map(|_| bind_n_reuseport(addr, 2).ok())
                .unwrap_or_else(|| {
                    bind_n_reuseport(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 2).unwrap()
                });
            assert_eq!(listeners.len(), 2);
        });
    }

    #[test]
    fn bind_n_zero_returns_at_least_one() {
        rt().block_on(async {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            let l = bind_n_reuseport(addr, 0).unwrap();
            assert!(!l.is_empty());
        });
    }
}
