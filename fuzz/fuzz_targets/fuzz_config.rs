// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: TOML config parser must never panic on
//! arbitrary input; it must return Err on malformed TOML.
#![no_main]
use libfuzzer_sys::fuzz_target;
use evelin_config::{ServerConfig, ClientConfig};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _: Result<ServerConfig, _> = toml::from_str(s);
        let _: Result<ClientConfig, _> = toml::from_str(s);
    }
});
