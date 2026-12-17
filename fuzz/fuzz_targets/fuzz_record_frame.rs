// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//!
//! Receive one arbitrary length-prefixed record under an ephemeral test key.
//! Exercise malformed lengths, truncation and authentication failures. A
//! successful authenticated result must fit the configured frame limit.
//! This does not measure allocation counts or exercise cancellation/concurrency.
//! Bound hangs, RSS and total runtime with the external libFuzzer options;
//! Cursor EOF is not an execution timeout.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::RecordReceiver;

fuzz_target!(|data: &[u8]| {
    // Synthetic key only. Random bytes ordinarily exercise rejection paths;
    // seeded authenticated records are needed to cover successful delivery.
    let key = AeadKey::from_bytes([0u8; 32]);
    let aead = Aead::new(&key, Direction::ClientToServer);
    let mut receiver = RecordReceiver::new(Cursor::new(data), aead);
    let limit = receiver.max_frame_len();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("create isolated fuzz runtime");
    if let Ok(plaintext) = rt.block_on(receiver.recv()) {
        assert!(plaintext.len() <= limit);
    }
});
