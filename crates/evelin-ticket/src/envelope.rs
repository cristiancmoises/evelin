// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10, v1.8.0-internal-review

//! Ticket envelope wire format (v1.6+).
//!
//! When a v1.6+ server has the `RESUME` extension agreed and
//! `[resume] enabled = true`, it issues a session-resumption
//! ticket on each successful session-open. The ticket is
//! piggy-backed in the `OpenOk` message's `params` field as a
//! self-describing envelope so that:
//!
//! - v1.5 and v1.4 clients see opaque bytes they ignore
//!   (matching the existing "params is opaque to the channel
//!   layer" contract — only the session app interprets it).
//! - v1.6+ clients parse the magic + version and persist the
//!   ticket for next-connect resumption.
//!
//! ## Wire format
//!
//! ```text
//!   magic     : 4 bytes  ASCII "EVTK" (Evelin Ticket)
//!   version   : 1 byte   currently 1
//!   length    : 2 bytes  big-endian length of the sealed blob
//!   sealed    : `length` bytes  evelin-ticket sealed blob
//! ```
//!
//! Total: 7 bytes envelope + sealed blob length. For the v1
//! sealed-blob format (137 bytes) the envelope is exactly 144
//! bytes.
//!
//! ## Forward-compat
//!
//! The version byte is the only forward-compat lever. v1.7+ may
//! introduce a v2 envelope; v1.6 clients ignore unknown versions
//! and fall through to the cold handshake.

use crate::SEALED_TICKET_LEN;

/// Magic prefix that identifies the envelope.
pub const ENVELOPE_MAGIC: [u8; 4] = *b"EVTK";

/// Current envelope version.
pub const ENVELOPE_VERSION: u8 = 1;

/// Length of the v1 envelope (magic + version + length prefix +
/// sealed blob). Always exactly 144 bytes for the v1 sealed format.
pub const ENVELOPE_V1_LEN: usize = 4 + 1 + 2 + SEALED_TICKET_LEN;

/// Errors that can occur during envelope parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Buffer is too short for even the header.
    TooShort,
    /// Magic prefix doesn't match — not an envelope.
    BadMagic,
    /// Version byte indicates a format we don't know.
    UnknownVersion(u8),
    /// Length field doesn't match buffer length.
    LengthMismatch,
}

impl core::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EnvelopeError::TooShort => f.write_str("envelope: too short"),
            EnvelopeError::BadMagic => f.write_str("envelope: bad magic"),
            EnvelopeError::UnknownVersion(v) => write!(f, "envelope: unknown version {v}"),
            EnvelopeError::LengthMismatch => f.write_str("envelope: length field mismatch"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// Encode a sealed ticket into the wire envelope.
pub fn encode(sealed: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + sealed.len());
    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.push(ENVELOPE_VERSION);
    let len = sealed.len() as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(sealed);
    out
}

/// Try to parse `bytes` as a ticket envelope. Returns `Some(sealed_blob)`
/// on success, `None` if the buffer doesn't start with our magic
/// (graceful no-op for v1.5 clients), or `Err` on a malformed envelope
/// that DID claim our magic.
pub fn try_parse(bytes: &[u8]) -> Result<Option<&[u8]>, EnvelopeError> {
    // No magic = not a ticket envelope; treat as "absent" not error.
    if bytes.len() < 4 || bytes[..4] != ENVELOPE_MAGIC {
        return Ok(None);
    }
    if bytes.len() < 7 {
        return Err(EnvelopeError::TooShort);
    }
    let version = bytes[4];
    if version != ENVELOPE_VERSION {
        return Err(EnvelopeError::UnknownVersion(version));
    }
    let len = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
    if bytes.len() < 7 + len {
        return Err(EnvelopeError::LengthMismatch);
    }
    Ok(Some(&bytes[7..7 + len]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_sealed() -> Vec<u8> {
        // SEALED_TICKET_LEN = 137. Use a deterministic fill.
        (0..SEALED_TICKET_LEN).map(|i| i as u8).collect()
    }

    #[test]
    fn encode_decode_roundtrip() {
        let sealed = fake_sealed();
        let env = encode(&sealed);
        assert_eq!(env.len(), ENVELOPE_V1_LEN);
        let parsed = try_parse(&env).unwrap().unwrap();
        assert_eq!(parsed, sealed.as_slice());
    }

    #[test]
    fn empty_input_treated_as_absent() {
        // Zero-length params means no ticket, not an error.
        assert!(try_parse(&[]).unwrap().is_none());
    }

    #[test]
    fn non_envelope_bytes_treated_as_absent() {
        // v1.5 server sends some other params bytes — we read
        // them as "no ticket here, move on". This is the wire-
        // compat property.
        assert!(try_parse(b"some-other-stuff").unwrap().is_none());
    }

    #[test]
    fn truncated_after_magic_is_error() {
        let mut env = encode(&fake_sealed());
        env.truncate(5); // magic + version, no length yet
        assert_eq!(try_parse(&env), Err(EnvelopeError::TooShort));
    }

    #[test]
    fn unknown_version_is_error() {
        let mut env = encode(&fake_sealed());
        env[4] = 99;
        assert_eq!(try_parse(&env), Err(EnvelopeError::UnknownVersion(99)));
    }

    #[test]
    fn length_mismatch_is_error() {
        let mut env = encode(&fake_sealed());
        env.truncate(env.len() - 5); // chop off some of the sealed blob
        assert_eq!(try_parse(&env), Err(EnvelopeError::LengthMismatch));
    }

    #[test]
    fn extra_trailing_bytes_ok() {
        // An envelope followed by trailing data parses successfully —
        // the parser returns just the sealed blob slice. Forward-
        // compat hatch for envelopes-followed-by-other-fields in
        // v1.7+.
        let sealed = fake_sealed();
        let mut env = encode(&sealed);
        env.extend_from_slice(b"future-fields-here");
        let parsed = try_parse(&env).unwrap().unwrap();
        assert_eq!(parsed, sealed.as_slice());
    }

    #[test]
    fn magic_prefix_is_evtk() {
        assert_eq!(&ENVELOPE_MAGIC, b"EVTK");
    }

    #[test]
    fn three_byte_input_no_magic_check() {
        // 3 bytes — too short to even contain the magic. Treated
        // as absent (no false-positive magic match).
        assert!(try_parse(b"EVT").unwrap().is_none());
    }
}
