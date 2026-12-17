// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: authorized-keys parser must never panic on
//! arbitrary file contents.
#![no_main]
use evelin_keys::AuthorizedKeys;
use libfuzzer_sys::fuzz_target;
use std::io::Write;

fuzz_target!(|data: &[u8]| {
    let mut tmp = std::env::temp_dir();
    tmp.push(format!("evelin-fuzz-{}", std::process::id()));
    if let Ok(mut f) = std::fs::File::create(&tmp) {
        let _ = f.write_all(data);
        drop(f);
        let _ = AuthorizedKeys::load(&tmp);
        let _ = std::fs::remove_file(&tmp);
    }
});
