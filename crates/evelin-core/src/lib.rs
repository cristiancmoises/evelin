// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Evelin core: protocol constants, error types, transcript hashing.
//
// This crate is no_std-friendly except for `String` in error messages.
// It contains *no* cryptographic operations of its own — those live in
// `evelin-crypto` and `evelin-handshake`.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

//! Core types and constants for the Evelin protocol.

pub mod error;
pub mod protocol;
pub mod transcript;

pub use error::{Error, Result};
pub use protocol::{
    kdf_info, transcript_label, Direction, ProtocolVersion, EVELIN_MAGIC, NONCE_LEN, PROTOCOL_V1, PROTOCOL_V2,
    SESSION_KEY_LEN, TRANSCRIPT_HASH_LEN,
};
pub use transcript::Transcript;
