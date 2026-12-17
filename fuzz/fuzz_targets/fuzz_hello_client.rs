// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: HelloClient::decode must never panic.
#![no_main]
use evelin_handshake::messages::HelloClient;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Exercise both the legacy-only and opt-in v2 decoder policies.
    let _ = HelloClient::decode(data, false);
    let _ = HelloClient::decode(data, true);
});
