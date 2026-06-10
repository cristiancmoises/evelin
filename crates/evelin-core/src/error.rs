// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Crate-wide error type used by all evelin-* crates.
//!
//! The variants are deliberately coarse-grained. Cryptographic
//! variants do *not* leak which step failed (e.g. "decap failed"
//! vs "signature invalid") at the public-API boundary, to avoid
//! oracling. The `tracing` log at the call site carries the
//! detail for operators.

use core::fmt;

/// Crate result alias.
pub type Result<T> = core::result::Result<T, Error>;

/// All errors produced by the evelin-* crates.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Invalid wire encoding (length mismatch, bad magic, unknown
    /// version, etc.).
    #[error("wire encoding error: {0}")]
    Wire(&'static str),

    /// Cryptographic verification failed. Coarse-grained on
    /// purpose: callers never branch on which primitive failed.
    #[error("cryptographic verification failed")]
    CryptoVerify,

    /// Cryptographic operation failed at runtime (e.g., RNG
    /// failure, decapsulation rejected the ciphertext).
    #[error("cryptographic operation failed")]
    CryptoOp,

    /// Protocol state machine refused the input (wrong message
    /// at this stage, replay, or out-of-order).
    #[error("protocol state error: {0}")]
    State(&'static str),

    /// Configuration error (missing file, bad field).
    #[error("configuration error: {0}")]
    Config(String),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Authorization denied (peer presented a valid but
    /// unauthorized identity).
    #[error("authorization denied")]
    Unauthorized,

    /// Frame size out of bounds.
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),

    /// Sequence number would overflow. The connection must be
    /// torn down; rekeying is not implemented in v0.1.
    #[error("sequence counter exhausted")]
    SequenceExhausted,

    /// v2.8: defense-in-depth nonce-reuse detection. A `seal()`
    /// call attempted to use a counter value not greater than
    /// the highest previously used for this (key, direction)
    /// pair. The connection MUST be torn down; this indicates
    /// memory corruption or a serious logic bug. The error is
    /// intentionally unhelpful — callers should fail loudly and
    /// not retry.
    #[error("nonce reuse detected — connection compromised")]
    NonceReuseDetected,
}

/// Marker that a value cannot be Display'd — used to keep
/// internal cryptographic detail out of error chains.
#[derive(Debug)]
pub struct Opaque;

impl fmt::Display for Opaque {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}
