// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: `evelin_channel::wire::ChannelMsg::decode` must
//! never panic. This sees every plaintext byte coming out of
//! the record layer, so robustness against an authenticated-but-
//! malicious peer is critical.

#![no_main]
use libfuzzer_sys::fuzz_target;
use evelin_channel::wire::ChannelMsg;

fuzz_target!(|data: &[u8]| {
    let _ = ChannelMsg::decode(data);
});
