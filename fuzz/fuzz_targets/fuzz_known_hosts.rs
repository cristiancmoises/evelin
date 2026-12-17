// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: `evelin_keys::KnownHosts::parse` must never
//! panic on arbitrary file contents. The parser sees operator-
//! supplied files in production, so robustness against junk is
//! a baseline requirement.

#![no_main]
use evelin_keys::KnownHosts;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = KnownHosts::parse(s);
    }
});
