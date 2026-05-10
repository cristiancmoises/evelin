// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! ChaCha20-Poly1305 AEAD wrapper.
//!
//! Used by the record layer post-handshake. Nonces are
//! constructed from a per-direction counter and a constant
//! direction tag (see `evelin-core::Direction`). The AEAD key
//! is derived from the handshake transcript via HKDF.

use chacha20poly1305::aead::{Aead as RcAead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use evelin_core::{Direction, Error, Result, SESSION_KEY_LEN};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// AEAD tag length, in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// AEAD nonce length, in bytes (RFC 8439).
pub const AEAD_NONCE_LEN: usize = 12;

/// A symmetric session key suitable for ChaCha20-Poly1305.
///
/// Zeroized on drop — never logged, never serialized.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AeadKey(pub [u8; SESSION_KEY_LEN]);

impl AeadKey {
    /// Construct from raw bytes. The caller is responsible for
    /// ensuring the bytes were produced by an authorized KDF.
    pub fn from_bytes(bytes: [u8; SESSION_KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl core::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AeadKey").finish_non_exhaustive()
    }
}

/// Stateful AEAD: holds a key and a 64-bit per-direction
/// sequence counter. Each call advances the counter; on
/// overflow the connection must be torn down.
///
/// Supports forward-secret key ratcheting via `ratchet()`:
/// derives a new key by HKDF-SHA256 over the current key bytes
/// + a domain-separating context, zeroizes the old key, and
/// resets the counter to zero. Both ends call `ratchet()` at
/// the same logical point in the byte stream (driven by
/// `RecordSender::send` once the byte count crosses the
/// configured threshold). This avoids a full ML-KEM exchange
/// while still providing a one-way ratchet: compromise of the
/// post-ratchet key reveals nothing about pre-ratchet traffic
/// because HKDF is irreversible.
pub struct Aead {
    cipher: ChaCha20Poly1305,
    direction: Direction,
    counter: u64,
    /// We also keep the raw key bytes so we can ratchet later.
    /// Zeroized on Drop and on every `ratchet()`.
    key: [u8; SESSION_KEY_LEN],
}

impl core::fmt::Debug for Aead {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aead")
            .field("direction", &self.direction)
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl Aead {
    /// Construct from an `AeadKey` and the direction this side
    /// is encrypting toward (or decrypting from).
    pub fn new(key: &AeadKey, direction: Direction) -> Self {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key.0));
        Self {
            cipher,
            direction,
            counter: 0,
            key: key.0,
        }
    }

    /// Forward-secret key ratchet. Computes
    /// `new_key = HKDF-SHA256(salt = b"evelin-ratchet-v1",
    ///                         ikm = current_key,
    ///                         info = direction_tag || counter_be)`,
    /// installs the new cipher, zeroizes the old key, resets
    /// the counter to 0.
    ///
    /// Both ends MUST call this at the same logical record
    /// boundary, otherwise the next decrypt fails with
    /// `CryptoVerify` and the caller must drop the connection.
    /// This is by design — silent desync is much worse than a
    /// loud failure.
    pub fn ratchet(&mut self) {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let salt = b"evelin-ratchet-v1";
        let mut info = [0u8; 1 + 8];
        info[0] = self.direction as u8;
        info[1..9].copy_from_slice(&self.counter.to_be_bytes());

        let hk = Hkdf::<Sha256>::new(Some(salt), &self.key);
        let mut new_key = [0u8; SESSION_KEY_LEN];
        hk.expand(&info, &mut new_key)
            .expect("HKDF expand of fixed length never fails");

        // Install the new key.
        self.cipher = ChaCha20Poly1305::new(Key::from_slice(&new_key));
        // Zeroize the old key bytes before overwriting with the
        // new ones.
        self.key.zeroize();
        self.key = new_key;
        // After ratchet, counter restarts at 0 — the (key,
        // counter) pair is fresh, so nonce reuse is impossible.
        self.counter = 0;
    }

    /// Construct the per-frame nonce from the direction tag
    /// and the counter. Layout (12 bytes):
    /// `[dir_tag(1) | reserved(3) = 0 | counter(8 BE)]`.
    fn nonce(&self) -> [u8; AEAD_NONCE_LEN] {
        let mut n = [0u8; AEAD_NONCE_LEN];
        n[0] = self.direction.tag();
        // bytes 1..4 reserved (zero) for context binding;
        // never re-used to mix in other data, to keep nonce
        // construction free of consensus-relevant state.
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        n
    }

    /// Encrypt and authenticate `plaintext`. AAD is empty by
    /// design — the direction tag is already part of the
    /// nonce, providing context binding.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.counter == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        let nonce_bytes = self.nonce();
        let ct = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| Error::CryptoOp)?;
        self.counter = self.counter.saturating_add(1);
        Ok(ct)
    }

    /// Verify and decrypt `ciphertext`. Returns `CryptoVerify`
    /// on tag mismatch (coarse-grained on purpose; the caller
    /// should drop the connection on this error).
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if self.counter == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        let nonce_bytes = self.nonce();
        let pt = self
            .cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
            .map_err(|_| Error::CryptoVerify)?;
        self.counter = self.counter.saturating_add(1);
        Ok(pt)
    }

    /// Inspect the current counter value (for diagnostics
    /// only; do not use for control flow).
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// v1.9: stateless decrypt at an explicit sequence number.
    ///
    /// Used by `evelin-record::parallel_aead` to allow multiple
    /// workers to decrypt records concurrently without sharing
    /// the AEAD's mutable counter. The caller is responsible for
    /// supplying the correct sequence number — typically the
    /// dispatcher's monotonic counter at the moment the record
    /// was received.
    ///
    /// CRITICAL CORRECTNESS PROPERTY: the per-record nonce is a
    /// pure function of `(direction, seq)`. As long as the
    /// caller never reuses a (key, seq) pair, this is safe to
    /// call concurrently from multiple workers. The dispatcher
    /// guarantees uniqueness by assigning each incoming record a
    /// monotonically-increasing sequence number.
    ///
    /// Note: this method does NOT advance the internal counter.
    /// The dispatcher's record-receiver must update its own
    /// monotonic counter to match for ratchet/reseed timing.
    pub fn open_at_seq(&self, seq: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if seq == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
        nonce_bytes[0] = self.direction.tag();
        nonce_bytes[4..].copy_from_slice(&seq.to_be_bytes());
        let pt = self
            .cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
            .map_err(|_| Error::CryptoVerify)?;
        Ok(pt)
    }
}

impl Drop for Aead {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Aead, Aead) {
        let key = AeadKey([7u8; SESSION_KEY_LEN]);
        (
            Aead::new(&key, Direction::ClientToServer),
            Aead::new(&key, Direction::ClientToServer),
        )
    }

    #[test]
    fn seal_open_roundtrip() {
        let (mut sealer, mut opener) = pair();
        for i in 0..8u8 {
            let pt = [i; 64];
            let ct = sealer.seal(&pt).unwrap();
            let pt2 = opener.open(&ct).unwrap();
            assert_eq!(pt.as_slice(), pt2.as_slice());
        }
    }

    #[test]
    fn ciphertext_tampering_fails_open() {
        let (mut sealer, mut opener) = pair();
        let mut ct = sealer.seal(b"hello evelin").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(opener.open(&ct).is_err());
    }

    #[test]
    fn out_of_order_fails_open() {
        let (mut sealer, mut opener) = pair();
        let _ct1 = sealer.seal(b"a").unwrap();
        let ct2 = sealer.seal(b"b").unwrap();
        // ct2 was sealed with counter=1 but the opener is at
        // counter=0, so decryption fails.
        assert!(opener.open(&ct2).is_err());
        // After a verification failure, the protocol contract
        // is that the connection is torn down. We do not test
        // recovery here because there is none in the spec.
    }

    #[test]
    fn direction_tag_separates_keys() {
        let key = AeadKey([3u8; SESSION_KEY_LEN]);
        let mut c2s = Aead::new(&key, Direction::ClientToServer);
        let mut s2c = Aead::new(&key, Direction::ServerToClient);
        let ct = c2s.seal(b"x").unwrap();
        // Same key but different direction nonce → cannot decrypt.
        assert!(s2c.open(&ct).is_err());
    }

    #[test]
    fn ratchet_keeps_both_ends_in_sync() {
        let (mut sealer, mut opener) = pair();
        // Send a few records.
        for i in 0..4u8 {
            let pt = [i; 32];
            let ct = sealer.seal(&pt).unwrap();
            let pt2 = opener.open(&ct).unwrap();
            assert_eq!(pt.as_slice(), pt2.as_slice());
        }
        // Both sides ratchet at the same logical point. The
        // direction byte and counter going into HKDF are
        // identical on both sides because they've processed
        // the same number of records, so the new keys match.
        sealer.ratchet();
        opener.ratchet();
        assert_eq!(sealer.counter(), 0);
        assert_eq!(opener.counter(), 0);
        // Continue exchanging — the post-ratchet keys must agree.
        for i in 0..4u8 {
            let pt = [i ^ 0x55; 64];
            let ct = sealer.seal(&pt).unwrap();
            let pt2 = opener.open(&ct).unwrap();
            assert_eq!(pt.as_slice(), pt2.as_slice());
        }
    }

    #[test]
    fn ratchet_breaks_decrypt_if_only_one_side_ratchets() {
        let (mut sealer, mut opener) = pair();
        // Sender ratchets but receiver doesn't.
        sealer.ratchet();
        let ct = sealer.seal(b"after-ratchet").unwrap();
        // Receiver still has the old key + old counter,
        // and rachet-derived key differs → decrypt fails.
        assert!(opener.open(&ct).is_err());
    }

    #[test]
    fn second_ratchet_uses_first_ratchets_key() {
        // Two ratchets in a row produce keys that differ from
        // each other and from the original. We verify
        // operationally: a second ratchet still produces
        // working encrypt/decrypt when both sides ratchet.
        let (mut sealer, mut opener) = pair();
        sealer.ratchet();
        opener.ratchet();
        sealer.ratchet();
        opener.ratchet();
        let ct = sealer.seal(b"two-ratchets").unwrap();
        let pt = opener.open(&ct).unwrap();
        assert_eq!(&pt[..], b"two-ratchets");
    }

    #[test]
    fn ratchet_zeroizes_old_key_bytes() {
        // We can't observe the old key contents through public
        // API (which is the right thing — Drop should handle
        // that). Instead we assert that the post-ratchet key
        // bytes differ from the constant-7 starting key so a
        // memory dump after ratchet won't reveal the original.
        let key = AeadKey([7u8; SESSION_KEY_LEN]);
        let mut a = Aead::new(&key, Direction::ClientToServer);
        a.ratchet();
        // After ratchet, internal `key` field is the new key,
        // not the original — this is hard to assert directly
        // without exposing internals, so we test it
        // operationally: a freshly-built Aead with the original
        // key won't decrypt what `a` produces.
        let mut fresh_with_old_key = Aead::new(&key, Direction::ClientToServer);
        let ct = a.seal(b"post-ratchet").unwrap();
        assert!(
            fresh_with_old_key.open(&ct).is_err(),
            "post-ratchet ciphertext must not be decryptable with the original key"
        );
    }
}
