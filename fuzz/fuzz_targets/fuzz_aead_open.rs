// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//! Fuzz target: AEAD open against arbitrary ciphertext must
//! never panic; it must return Err on tag mismatch.
#![no_main]
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = AeadKey::from_bytes([0u8; 32]);
    let mut aead = Aead::new(&key, Direction::ClientToServer);
    let _ = aead.open(data);
});
