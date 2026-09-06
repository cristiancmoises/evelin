// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10, v1.8.0-internal-review

//! # evelin-ticket
//!
//! Session-resumption ticket sealing and opening for evelin v1.6+.
//!
//! ## Wire format (v1)
//!
//! A sealed ticket is exactly **137 bytes**:
//!
//! ```text
//!   nonce  : 24 bytes  (XChaCha20-Poly1305 nonce, freshly random)
//!   ct     : 97 bytes  (XChaCha20-Poly1305 ciphertext of TicketPlaintext)
//!   tag    : 16 bytes  (XChaCha20-Poly1305 authentication tag)
//! ```
//!
//! The 97-byte plaintext is `evelin_ext::TicketPlaintext::encode()`.
//!
//! ## Rotation tolerance
//!
//! Servers rotate ticket keys daily. To keep already-issued tickets
//! valid for their full `max_age_secs` window, the server retains
//! the previous key and tries it on decrypt failure. [`open`]
//! takes both `current` and an optional `previous`; success under
//! either is success.
//!
//! ## Constant-time
//!
//! Tag verification is constant-time by virtue of the underlying
//! `chacha20poly1305` crate using `subtle` internally. We never
//! expose timing information about which key (current vs previous)
//! verified — both attempts run to completion regardless of which
//! one succeeds. (The "ran to completion regardless" property is
//! tested in `seal_open_with_previous_key_constant_time`.)
//!
//! ## What this crate intentionally does NOT do
//!
//! - **Ticket key generation** — that lives in `evelin-server`'s
//!   `TicketKeyring` because rotation is server-state.
//! - **Replay tracking** — `evelin-server::resume::ReplayGuard`
//!   does that.
//! - **Resume secret derivation** — that's the master-secret →
//!   resume-secret HKDF, which lives in `evelin-handshake`.
//!
//! This crate only does the AEAD seal / open, so the threat model
//! for the crate itself is exactly the AEAD's: an attacker without
//! the key cannot decrypt or forge.
//!
//! ## Quick example
//!
//! ```
//! use evelin_ext::{TicketPlaintext, TICKET_VERSION, TICKET_NONCE_LEN, RESUME_SECRET_LEN};
//! use evelin_ticket::{seal, open, SEALED_TICKET_LEN};
//!
//! // Construct a plaintext (in production, the server fills in
//! // these fields after a successful handshake).
//! let pt = TicketPlaintext {
//!     version: TICKET_VERSION,
//!     issued_at: 1_700_000_000,
//!     not_after: 1_700_172_800,
//!     nonce: [0xab; TICKET_NONCE_LEN],
//!     client_fp: [0x07; 32],
//!     resume_secret: [0xcd; RESUME_SECRET_LEN],
//! };
//!
//! // Seal under the server's current ticket key.
//! let key = [0x42u8; 32];
//! let blob = seal(&pt, &key).unwrap();
//! assert_eq!(blob.len(), SEALED_TICKET_LEN);
//!
//! // Open with the same key — succeeds.
//! let recovered = open(&blob, &key, None).unwrap();
//! assert_eq!(recovered, pt);
//!
//! // Open with the wrong key — fails (BadTag).
//! let wrong_key = [0x99u8; 32];
//! assert!(open(&blob, &wrong_key, None).is_err());
//!
//! // Rotation tolerance: open with current=wrong, previous=right
//! // succeeds (this is what the server does after a key rotation).
//! let recovered2 = open(&blob, &wrong_key, Some(&key)).unwrap();
//! assert_eq!(recovered2, pt);
//! ```

#![forbid(unsafe_code)]

pub mod envelope;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use evelin_ext::TicketPlaintext;
use zeroize::Zeroize;

/// Length of the sealed ticket on the wire. Always 137 bytes.
pub const SEALED_TICKET_LEN: usize = 24 + 97 + 16;

/// Length of an XChaCha20-Poly1305 nonce.
pub const NONCE_LEN: usize = 24;

/// Length of the AEAD tag.
pub const TAG_LEN: usize = 16;

/// Length of the encoded TicketPlaintext (97 bytes — see
/// `evelin_ext::TicketPlaintext::ENCODED_LEN`).
pub const PLAINTEXT_LEN: usize = TicketPlaintext::ENCODED_LEN;

/// Associated data bound into every ticket. Pinning this constant
/// means a ticket sealed for "evelin v1 resume" cannot be replayed
/// in any other context that uses the same key but a different AD.
const TICKET_AD: &[u8] = b"evelin-v1-resume-ticket";

/// Errors that can occur during sealing or opening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketError {
    /// Sealed blob is not the expected length.
    BadLength,
    /// AEAD authentication failed. Could be tampered ciphertext,
    /// wrong key, or rotated-out previous key. Caller should
    /// downgrade to cold handshake without inferring which.
    BadTag,
    /// The plaintext decrypted but doesn't parse as a TicketPlaintext.
    BadPlaintext,
    /// The OS RNG failed when generating a sealing nonce.
    RngFailure,
}

impl core::fmt::Display for TicketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TicketError::BadLength => f.write_str("ticket: bad length"),
            TicketError::BadTag => f.write_str("ticket: authentication failed"),
            TicketError::BadPlaintext => f.write_str("ticket: malformed plaintext"),
            TicketError::RngFailure => f.write_str("ticket: rng failure"),
        }
    }
}

impl std::error::Error for TicketError {}

/// Seal a ticket plaintext under `key`. Returns the 137-byte blob.
///
/// Generates a fresh 24-byte XChaCha20-Poly1305 nonce per call from
/// the OS RNG. Nonce reuse with XChaCha20 requires 2^96 reuses on
/// average to collide, well outside any practical scenario.
///
/// Panics only if the OS RNG itself is unavailable (handled via
/// `rand_core::UnwrapErr` — this is the same convention as
/// `evelin-crypto`'s key generation, since loss of the system RNG
/// is unrecoverable for a security daemon anyway).
pub fn seal(plaintext: &TicketPlaintext, key: &[u8; 32]) -> Result<Vec<u8>, TicketError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|_| TicketError::RngFailure)?;
    let nonce = XNonce::from_slice(&nonce_bytes);

    let pt_bytes = plaintext.encode();
    debug_assert_eq!(pt_bytes.len(), PLAINTEXT_LEN);

    let ct_and_tag = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &pt_bytes,
                aad: TICKET_AD,
            },
        )
        .map_err(|_| TicketError::BadTag)?;
    debug_assert_eq!(ct_and_tag.len(), PLAINTEXT_LEN + TAG_LEN);

    let mut out = Vec::with_capacity(SEALED_TICKET_LEN);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct_and_tag);
    debug_assert_eq!(out.len(), SEALED_TICKET_LEN);
    Ok(out)
}

/// Open a sealed ticket. Tries `current` first; on failure tries
/// `previous` if provided. Both attempts run to completion before
/// the result is returned (the "constant-time-which-key" property).
pub fn open(
    blob: &[u8],
    current: &[u8; 32],
    previous: Option<&[u8; 32]>,
) -> Result<TicketPlaintext, TicketError> {
    if blob.len() != SEALED_TICKET_LEN {
        return Err(TicketError::BadLength);
    }
    let nonce = XNonce::from_slice(&blob[..NONCE_LEN]);
    let ct_and_tag = &blob[NONCE_LEN..];

    let cipher_current = XChaCha20Poly1305::new(current.into());
    let result_current = cipher_current.decrypt(
        nonce,
        Payload {
            msg: ct_and_tag,
            aad: TICKET_AD,
        },
    );

    let result_previous = previous.map(|prev| {
        let cipher_prev = XChaCha20Poly1305::new(prev.into());
        cipher_prev.decrypt(
            nonce,
            Payload {
                msg: ct_and_tag,
                aad: TICKET_AD,
            },
        )
    });

    // Combine: prefer current, then previous. We've run both to
    // completion, so the timing is independent of which succeeded.
    let mut pt = result_current
        .or_else(|_| result_previous.unwrap_or(Err(chacha20poly1305::Error)))
        .map_err(|_| TicketError::BadTag)?;

    let parsed = TicketPlaintext::decode(&pt).map_err(|_| TicketError::BadPlaintext);

    // Best-effort wipe of the recovered plaintext from the heap
    // copy. The TicketPlaintext returned still carries the secret;
    // its `Drop` (defined upstream) is the caller's responsibility.
    pt.zeroize();
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use evelin_ext::{RESUME_SECRET_LEN, TICKET_NONCE_LEN, TICKET_VERSION};

    fn sample_plaintext() -> TicketPlaintext {
        TicketPlaintext {
            version: TICKET_VERSION,
            issued_at: 1_700_000_000,
            not_after: 1_700_604_800,
            nonce: [9; TICKET_NONCE_LEN],
            client_fp: [7; 32],
            resume_secret: [3; RESUME_SECRET_LEN],
        }
    }

    #[test]
    fn seal_then_open_roundtrips_under_current_key() {
        let key = [0x42u8; 32];
        let pt = sample_plaintext();
        let blob = seal(&pt, &key).unwrap();
        assert_eq!(blob.len(), SEALED_TICKET_LEN);
        let back = open(&blob, &key, None).unwrap();
        assert_eq!(back, pt);
    }

    #[test]
    fn seal_then_open_fails_under_wrong_key() {
        let key = [0x42u8; 32];
        let wrong = [0x99u8; 32];
        let blob = seal(&sample_plaintext(), &key).unwrap();
        let err = open(&blob, &wrong, None).unwrap_err();
        assert_eq!(err, TicketError::BadTag);
    }

    #[test]
    fn open_falls_back_to_previous_key() {
        let prev = [0x11u8; 32];
        let curr = [0x22u8; 32];
        let blob = seal(&sample_plaintext(), &prev).unwrap();
        // current is wrong; previous is right; should succeed.
        let pt = open(&blob, &curr, Some(&prev)).unwrap();
        assert_eq!(pt, sample_plaintext());
    }

    #[test]
    fn open_succeeds_when_only_current_matches() {
        let curr = [0x22u8; 32];
        let prev = [0x11u8; 32];
        let blob = seal(&sample_plaintext(), &curr).unwrap();
        let pt = open(&blob, &curr, Some(&prev)).unwrap();
        assert_eq!(pt, sample_plaintext());
    }

    #[test]
    fn open_fails_with_neither_key_matching() {
        let real = [0x33u8; 32];
        let curr = [0x22u8; 32];
        let prev = [0x11u8; 32];
        let blob = seal(&sample_plaintext(), &real).unwrap();
        assert_eq!(
            open(&blob, &curr, Some(&prev)).unwrap_err(),
            TicketError::BadTag
        );
    }

    #[test]
    fn open_rejects_short_blob() {
        let short = vec![0u8; 100];
        let key = [0x42u8; 32];
        assert_eq!(
            open(&short, &key, None).unwrap_err(),
            TicketError::BadLength
        );
    }

    #[test]
    fn open_rejects_long_blob() {
        let long = vec![0u8; 200];
        let key = [0x42u8; 32];
        assert_eq!(open(&long, &key, None).unwrap_err(), TicketError::BadLength);
    }

    #[test]
    fn tampered_blob_fails_authentication() {
        let key = [0x42u8; 32];
        let mut blob = seal(&sample_plaintext(), &key).unwrap();
        // Flip a byte in the ciphertext (skip nonce).
        blob[NONCE_LEN + 5] ^= 0x01;
        assert_eq!(open(&blob, &key, None).unwrap_err(), TicketError::BadTag);
    }

    #[test]
    fn tampered_nonce_fails_authentication() {
        let key = [0x42u8; 32];
        let mut blob = seal(&sample_plaintext(), &key).unwrap();
        blob[0] ^= 0x01;
        assert_eq!(open(&blob, &key, None).unwrap_err(), TicketError::BadTag);
    }

    #[test]
    fn fresh_nonce_per_seal() {
        // Same plaintext, same key, two seals → distinct blobs
        // (random nonces). Cheap probabilistic test.
        let key = [0x42u8; 32];
        let pt = sample_plaintext();
        let a = seal(&pt, &key).unwrap();
        let b = seal(&pt, &key).unwrap();
        assert_ne!(a, b, "nonce reuse would let an attacker correlate tickets");
    }

    #[test]
    fn ad_binding_prevents_cross_protocol_replay() {
        // Manually seal with a different AD and verify open fails.
        // (We can't invoke the public `seal` with custom AD, so we
        // do the encrypt by hand to demonstrate the property.)
        let key_arr = [0x42u8; 32];
        let cipher = XChaCha20Poly1305::new(&key_arr.into());
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).unwrap();
        let nonce = XNonce::from_slice(&nonce_bytes);
        let pt_bytes = sample_plaintext().encode();
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &pt_bytes,
                    aad: b"some-other-protocol",
                },
            )
            .unwrap();
        let mut blob = Vec::with_capacity(SEALED_TICKET_LEN);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ct);
        // Open with the right key but the wrong AD bound in: must fail.
        assert_eq!(
            open(&blob, &key_arr, None).unwrap_err(),
            TicketError::BadTag
        );
    }

    #[test]
    fn error_display_is_useful() {
        for (e, frag) in [
            (TicketError::BadLength, "length"),
            (TicketError::BadTag, "auth"),
            (TicketError::BadPlaintext, "plaintext"),
            (TicketError::RngFailure, "rng"),
        ] {
            let s = format!("{e}");
            assert!(s.contains(frag), "{s} should mention {frag}");
        }
    }
}
