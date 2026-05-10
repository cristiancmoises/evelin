// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Transcript accumulator for the handshake.
//!
//! The transcript is an append-only SHA-512 hash with explicit
//! domain-separation labels per message. Both sides MUST
//! produce identical transcripts; the server-side and
//! client-side handshake state machines verify this implicitly
//! by signing/verifying over the same hash.

use sha2::{Digest, Sha512};

use crate::protocol::TRANSCRIPT_HASH_LEN;

/// Streaming transcript hasher.
///
/// Each `extend` call appends a length-prefixed labelled
/// chunk. The length prefix is unambiguous across messages so
/// `hash || extra` cannot be misinterpreted as `hash_extra`.
#[derive(Clone)]
pub struct Transcript {
    inner: Sha512,
}

impl Transcript {
    /// New, empty transcript.
    pub fn new() -> Self {
        Self {
            inner: Sha512::new(),
        }
    }

    /// Append a labelled, length-prefixed message.
    ///
    /// The label is hashed first (with its length), then the
    /// payload (with its length). Implementations on both sides
    /// MUST use identical labels, see `protocol::transcript_label`.
    pub fn extend(&mut self, label: &[u8], payload: &[u8]) {
        let label_len = u32::try_from(label.len())
            .expect("transcript label length fits in u32");
        let payload_len = u32::try_from(payload.len())
            .expect("transcript payload length fits in u32");
        self.inner.update(label_len.to_be_bytes());
        self.inner.update(label);
        self.inner.update(payload_len.to_be_bytes());
        self.inner.update(payload);
    }

    /// Snapshot the current transcript hash without consuming
    /// the accumulator. Used when a peer signs the partial
    /// transcript before the final message is appended.
    pub fn snapshot(&self) -> [u8; TRANSCRIPT_HASH_LEN] {
        let mut out = [0u8; TRANSCRIPT_HASH_LEN];
        let h = self.inner.clone().finalize();
        out.copy_from_slice(&h);
        out
    }

    /// Consume the accumulator and return the final hash.
    pub fn finalize(self) -> [u8; TRANSCRIPT_HASH_LEN] {
        let mut out = [0u8; TRANSCRIPT_HASH_LEN];
        let h = self.inner.finalize();
        out.copy_from_slice(&h);
        out
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Transcript {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Transcript")
            .field("state", &"<sha-512 internal>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_transcript_is_sha512_of_empty_string() {
        let t = Transcript::new();
        let h = t.finalize();
        // SHA-512("") known constant.
        let expected = hex::decode(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        )
        .unwrap();
        assert_eq!(h.as_slice(), expected.as_slice());
    }

    #[test]
    fn snapshot_does_not_consume() {
        let mut t = Transcript::new();
        t.extend(b"label", b"payload");
        let s1 = t.snapshot();
        t.extend(b"label2", b"more");
        let s2 = t.snapshot();
        assert_ne!(s1, s2);
    }

    #[test]
    fn order_of_messages_matters() {
        let mut a = Transcript::new();
        a.extend(b"x", b"1");
        a.extend(b"y", b"2");

        let mut b = Transcript::new();
        b.extend(b"y", b"2");
        b.extend(b"x", b"1");

        assert_ne!(a.finalize(), b.finalize());
    }

    #[test]
    fn label_separates_payloads() {
        let mut a = Transcript::new();
        a.extend(b"label-A", b"data");

        let mut b = Transcript::new();
        b.extend(b"label-B", b"data");

        assert_ne!(a.finalize(), b.finalize());
    }
}
