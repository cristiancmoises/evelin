// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

//! `evelin-agent` exposes its on-wire protocol so a client
//! library (currently `evelin-client`'s agent integration) can
//! use the same encoders/decoders the daemon does.

pub mod proto;
