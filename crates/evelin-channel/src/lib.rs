// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Evelin channel multiplexing layer.
//!
//! Sits on top of the secure record layer and carries:
//!   * `session` channels — for shell, exec, PTY
//!   * `direct-tcpip` channels — local port forwarding (-L)
//!   * `forwarded-tcpip` channels — remote port forwarding (-R)
//!   * `auth-agent@evelin.securityops.co` channels — agent forwarding

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod mux;
pub mod params;
pub mod stream;
pub mod wire;

pub use stream::ChannelStream;

pub use mux::{ChannelHandle, InboundOpen, InboundRequest, Mux, MuxError, MuxTasks, OpenFailure};
pub use wire::ChannelMsg;
