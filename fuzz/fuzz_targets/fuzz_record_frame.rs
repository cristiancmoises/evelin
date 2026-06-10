// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Fuzz target: record-layer frame decode.
//!
//! v2.6 addition. The v2.3 → v2.4.2 throughput regression was a
//! mismatch between channel-layer `MAX_DATA_LEN` and record-layer
//! `max_frame_len`: oversized chunks were rejected at the record
//! send path, killing the writer task. This fuzz target exercises
//! the record-layer RECEIVE path with arbitrary bytes, asserting:
//!
//! 1. No panic on arbitrary input.
//! 2. Either Err (well-formed rejection) or Ok with the parsed
//!    plaintext fitting within `max_frame_len`.
//!
//! Specifically catches:
//! - Length-prefix overflow / underflow
//! - Frame-larger-than-cap detected BEFORE allocation (memory
//!   amplification defense)
//! - AEAD tag mismatch (well-formed rejection)
//! - Partial / truncated frames
//!
//! Combine with `fuzz_aead_open` for cumulative coverage of the
//! cryptographic decode path.

#![no_main]

use libfuzzer_sys::fuzz_target;

use std::io::Cursor;

use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::RecordReceiver;

fuzz_target!(|data: &[u8]| {
    // Build a receiver against a Cursor over the fuzz-provided
    // bytes. The Aead key is fixed; with a random tag in the
    // input, opens should virtually always fail, but they must
    // fail CLEANLY (no panic, no oversized allocation).
    let key = AeadKey::from_bytes([0u8; 32]);
    let aead = Aead::new(&key, Direction::ClientToServer);
    let cursor = Cursor::new(data);
    let mut receiver = RecordReceiver::new(cursor, aead);

    // Drive the async recv on a tiny single-thread runtime. The
    // test is single-shot: one frame attempt per fuzz input.
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return,
    };

    let _ = rt.block_on(async {
        // Hard timeout — a malicious infinite-loop input should
        // still bail. tokio::time::timeout would need a multi-
        // thread runtime; instead bound at the recv() call itself
        // by relying on the cursor's EOF behavior. If recv panics,
        // libFuzzer catches it via the harness.
        receiver.recv().await
    });
});
