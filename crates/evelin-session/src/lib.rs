// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Evelin session-layer features built on `evelin-channel`.
//!
//! - `exec` — run a single command on the server, stream
//!   stdout/stderr back, return exit-status.
//! - `forward` — TCP port forwarding (-L style; -R uses the
//!   same plumbing in reverse).
//! - `agent` — agent forwarding via Unix sockets.
//! - `pty` — protocol-complete pseudo-terminal channel with
//!   pluggable backend trait.
//! - `filecopy` — minimal SCP-style upload/download with
//!   SHA-256 end-to-end integrity check.
//! - `fixed_export` — fixed, server-defined binary export streams;
//!   no client-selected command, path, arguments, or environment.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

// Agent forwarding is built on per-session Unix sockets; the module
// (and the feature) exists only on unix targets.
#[cfg(unix)]
pub mod agent;
pub mod exec;
pub mod filecopy;
pub mod fixed_export;
pub mod forward;
pub mod pty;
pub mod reverse_forward;
pub mod safe_open;

#[cfg(feature = "pty-shell")]
pub mod pty_shell;
