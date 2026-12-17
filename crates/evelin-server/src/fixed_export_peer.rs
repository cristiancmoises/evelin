// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Cooperative Linux fixed-export peer liveness check.
//!
//! A peer may close its write half while continuing to receive the export.
//! Observe full hangup or socket error without reading input, changing shared
//! descriptor flags, or waiting. Any polling error, including interruption,
//! fails closed; the caller retains its existing producer cleanup path.

use rustix::event::{PollFd, PollFlags, poll};
use std::io;
use std::os::unix::net::UnixStream;

pub(super) fn check_peer_connected(socket: &UnixStream) -> io::Result<()> {
    let mut fds = [PollFd::new(socket, PollFlags::empty())];
    poll(&mut fds, 0).map_err(io::Error::from)?;
    let events = fds[0].revents();
    if events.contains(PollFlags::NVAL) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fixed-export socket is invalid",
        ));
    }
    // HUP/ERR are reported even with no requested events. Do not request
    // RDHUP or interpret readable EOF as a full disconnect.
    if events.intersects(PollFlags::HUP | PollFlags::ERR) {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "fixed-export peer disconnected",
        ));
    }
    Ok(())
}
