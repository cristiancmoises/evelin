// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: HelloClient::decode must never panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use evelin_handshake::messages::HelloClient;

fuzz_target!(|data: &[u8]| {
    let _ = HelloClient::decode(data);
});
