// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: HelloServer::decode must never panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use evelin_handshake::messages::HelloServer;

fuzz_target!(|data: &[u8]| {
    let _ = HelloServer::decode(data);
});
