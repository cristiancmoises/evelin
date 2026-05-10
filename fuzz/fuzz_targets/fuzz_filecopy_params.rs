// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: `evelin_session::filecopy::decode_request` must
//! never panic on arbitrary bytes. Exercises the v0.2 surface
//! including the new UploadResume op (`0x02`) that carries
//! `u64 resume_offset` + `[u8; 32] resume_prefix_sha`.

#![no_main]
use libfuzzer_sys::fuzz_target;
use evelin_session::filecopy::decode_request;

fuzz_target!(|data: &[u8]| {
    let _ = decode_request(data);
});
