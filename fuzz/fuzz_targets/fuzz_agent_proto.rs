// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: `evelin_agent::proto::decode_reply` and
//! `decode_sign_request` must never panic on arbitrary bytes.
//! The agent's wire format is exposed over a Unix socket; even
//! though that socket is mode 0600, a same-UID adversary could
//! send adversarial frames.

#![no_main]
use libfuzzer_sys::fuzz_target;
use evelin_agent::proto::{decode_reply, decode_sign_request};

fuzz_target!(|data: &[u8]| {
    let _ = decode_reply(data);
    let _ = decode_sign_request(data);
});
