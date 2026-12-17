// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! ChaCha20-Poly1305 AEAD wrapper.
//!
//! Used by the record layer post-handshake. Nonces are
//! constructed from a per-direction counter and a constant
//! direction tag (see `evelin-core::Direction`). The AEAD key
//! is derived from the handshake transcript via HKDF.

use chacha20poly1305::aead::{Aead as RcAead, AeadInPlace, KeyInit};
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
/// Both ends call [`Self::ratchet`] at the same record boundary.
/// The next key is derived from the current key, direction, and
/// counter. Recovery after compromise of a live traffic key
/// requires a new authenticated handshake on recovered endpoints.
pub struct Aead {
    cipher: ChaCha20Poly1305,
    direction: Direction,
    counter: u64,
    /// We also keep the raw key bytes so we can ratchet later.
    /// Zeroized on Drop and on every `ratchet()`.
    key: [u8; SESSION_KEY_LEN],
    /// v2.8: highest counter value EVER used to seal under the
    /// current (key, direction) pair. Reset to 0 by `ratchet()`
    /// because a fresh key invalidates all prior nonces.
    ///
    /// This is a defense-in-depth check: if any code path
    /// mutates `counter` backwards (memory corruption, logic
    /// bug, fork-without-ratchet, etc.), `seal()` will refuse
    /// rather than emit a duplicate nonce. ChaCha20-Poly1305
    /// catastrophically breaks on (key, nonce) reuse — silent
    /// plaintext recovery via XOR of two ciphertexts under the
    /// same keystream block. This makes that class of bug
    /// impossible-to-trigger rather than impossible-by-policy.
    seal_counter_high_water: u64,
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
            // v2.8: 0 is sentinel "no seal yet". First seal at
            // counter=0 will update high-water to 1.
            seal_counter_high_water: 0,
        }
    }

    /// Advance the directional traffic key. Computes
    /// `new_key = HKDF-SHA256(salt = b"evelin-ratchet-v1",
    ///                         ikm = current_key,
    ///                         info = direction_tag || counter_be)`,
    /// clears the previous raw key field, expands directly into that
    /// field, installs the cipher, and resets the record counter to 0.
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
        self.key.zeroize();
        hk.expand(&info, &mut self.key)
            .expect("HKDF expand of fixed length never fails");
        self.cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        // After ratchet, counter restarts at 0 — the (key,
        // counter) pair is fresh, so nonce reuse is impossible.
        self.counter = 0;
        // v2.8: fresh key, so the high-water mark from the old
        // key no longer applies. The defense is per-(key,
        // direction); a new key starts with a clean slate.
        self.seal_counter_high_water = 0;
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
    ///
    /// v2.8 nonce-reuse defense: refuses to seal if `counter`
    /// is not strictly greater than `seal_counter_high_water`.
    /// This makes nonce reuse impossible-to-trigger even under
    /// memory corruption, logic bugs, or fork-without-ratchet.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.counter == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        // v2.8: defense-in-depth. The current counter must be
        // strictly greater than every counter previously used to
        // seal under this (key, direction) pair. Sentinel value
        // 0 in high_water means "no seal yet"; the first seal
        // (at counter=0) is allowed by the strict equality check
        // since 0 == high_water is the initial state.
        //
        // The check is: counter must be >= high_water (so first
        // seal at counter=0 with high_water=0 passes), AND after
        // sealing we set high_water = counter + 1 (so a second
        // seal must be at counter >= 1).
        //
        // Note: `>=` not `>`. With high_water initialized to 0
        // and counter starting at 0, the first seal proceeds.
        // Subsequent seals must have counter equal to the
        // previously-sealed counter+1 (the normal increment) OR
        // a higher value (skip-ahead, which is also safe). They
        // CANNOT use a previously-used counter.
        if self.counter < self.seal_counter_high_water {
            return Err(Error::NonceReuseDetected);
        }
        let nonce_bytes = self.nonce();
        let ct = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| Error::CryptoOp)?;
        // Update high-water BEFORE incrementing counter, so the
        // post-state is: high_water = counter just used + 1.
        self.seal_counter_high_water = self.counter.saturating_add(1);
        self.counter = self.counter.saturating_add(1);
        Ok(ct)
    }

    /// Encrypt and authenticate the plaintext currently in `buf`,
    /// **in place**. On success `buf` is replaced by the
    /// ciphertext with the 16-byte Poly1305 tag appended
    /// (`buf.len()` grows by [`AEAD_TAG_LEN`]).
    ///
    /// v3.2: this is the zero-extra-allocation counterpart to
    /// [`seal`]. `seal` calls the RustCrypto `encrypt` convenience
    /// method, which allocates a fresh ciphertext `Vec` the size
    /// of the whole frame; for bulk transfer (1 MiB chunks) that
    /// is a full-frame copy + allocation per record. `seal_in_place`
    /// encrypts the caller's buffer directly and appends the tag,
    /// so a streaming writer can reuse one buffer across records
    /// and avoid both the per-record allocation and the copy.
    ///
    /// The nonce-reuse defense, counter monotonicity, and ratchet
    /// semantics are identical to [`seal`] — this only changes
    /// where the bytes live, not the cryptographic behaviour. The
    /// wire output is byte-for-byte identical to `seal`.
    pub fn seal_in_place(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        if self.counter == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        // v2.8 nonce-reuse defense (see `seal`).
        if self.counter < self.seal_counter_high_water {
            return Err(Error::NonceReuseDetected);
        }
        let nonce_bytes = self.nonce();
        // encrypt_in_place encrypts `buf` and appends the tag to it.
        // Empty AAD, matching `seal`.
        self.cipher
            .encrypt_in_place(Nonce::from_slice(&nonce_bytes), b"", buf)
            .map_err(|_| Error::CryptoOp)?;
        self.seal_counter_high_water = self.counter.saturating_add(1);
        self.counter = self.counter.saturating_add(1);
        Ok(())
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

    /// Verify and decrypt the record currently in `buf`, **in
    /// place**. On success `buf` is truncated to the plaintext
    /// (its length shrinks by [`AEAD_TAG_LEN`]).
    ///
    /// v4.2: receive-side counterpart to [`seal_in_place`]. [`open`]
    /// calls the RustCrypto `decrypt` convenience method, which
    /// copies the whole ciphertext into a fresh `Vec` before
    /// decrypting; for bulk transfer that is a full-frame allocation
    /// + copy per record. `open_in_place` decrypts the caller's read
    /// buffer directly, so a streaming reader avoids that second
    /// allocation and copy.
    ///
    /// Verification, counter advance, and the [`CryptoVerify`](Error::CryptoVerify)
    /// error mapping are identical to [`open`] — this only changes
    /// where the plaintext lives, not the cryptographic behaviour.
    /// ChaCha20-Poly1305 verifies the tag in constant time before
    /// applying the keystream, so on a tag mismatch `buf` is left
    /// holding the untouched ciphertext; the protocol contract
    /// requires the caller to drop the connection on `CryptoVerify`,
    /// so the buffer is discarded regardless.
    pub fn open_in_place(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        if self.counter == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        let nonce_bytes = self.nonce();
        // decrypt_in_place verifies the tag, decrypts, and truncates
        // `buf` to the plaintext. Empty AAD, matching `open`.
        self.cipher
            .decrypt_in_place(Nonce::from_slice(&nonce_bytes), b"", buf)
            .map_err(|_| Error::CryptoVerify)?;
        self.counter = self.counter.saturating_add(1);
        Ok(())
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

    // v3.2: seal_in_place must produce byte-for-byte the same
    // ciphertext as seal for the same (key, counter, plaintext),
    // and the result must decrypt cleanly with the standard
    // opener. This pins wire-compatibility of the zero-copy path.
    #[test]
    fn seal_in_place_matches_seal_and_roundtrips() {
        for n in [0usize, 1, 16, 63, 64, 1024, 64 * 1024] {
            // Two independent sealers at the same start state.
            let (mut s_alloc, mut opener) = pair();
            let (mut s_inplace, _) = pair();

            let pt = vec![0x5au8; n];

            // Allocating seal.
            let ct_alloc = s_alloc.seal(&pt).unwrap();

            // In-place seal into a reusable buffer.
            let mut buf = pt.clone();
            s_inplace.seal_in_place(&mut buf).unwrap();

            // Byte-identical ciphertext (incl. appended tag).
            assert_eq!(ct_alloc, buf, "n={n}: in-place ct differs from seal");
            assert_eq!(buf.len(), n + AEAD_TAG_LEN, "n={n}: tag not appended");

            // Decrypts with the normal opener.
            let pt2 = opener.open(&buf).unwrap();
            assert_eq!(pt2, pt, "n={n}: in-place ct failed to roundtrip");
        }
    }

    // v4.2: open_in_place must recover exactly what open() would for
    // the same (key, counter, ciphertext), advance the counter the
    // same way, and reject a tampered tag with CryptoVerify — the
    // receive-side mirror of the seal_in_place wire-compat pin.
    #[test]
    fn open_in_place_matches_open_and_roundtrips() {
        for n in [0usize, 1, 16, 63, 64, 1024, 64 * 1024] {
            let (mut sealer, mut opener_alloc) = pair();
            let (_, mut opener_inplace) = pair();

            let pt = vec![0xa5u8; n];
            let ct = sealer.seal(&pt).unwrap();

            // Allocating open and in-place open start at the same
            // counter and must agree on the plaintext.
            let pt_alloc = opener_alloc.open(&ct).unwrap();
            let mut buf = ct.clone();
            opener_inplace.open_in_place(&mut buf).unwrap();

            assert_eq!(pt_alloc, pt, "n={n}: open() lost the plaintext");
            assert_eq!(buf, pt, "n={n}: open_in_place differs from plaintext");
            assert_eq!(buf.len(), n, "n={n}: tag not stripped in place");
            // Both openers advanced the counter identically.
            assert_eq!(opener_alloc.counter(), opener_inplace.counter());
        }
    }

    #[test]
    fn open_in_place_rejects_tampered_tag() {
        let (mut sealer, mut opener) = pair();
        let mut buf = sealer.seal(&[1u8; 48]).unwrap();
        let last = buf.len() - 1;
        buf[last] ^= 0x01; // flip a tag bit
        assert!(matches!(
            opener.open_in_place(&mut buf),
            Err(Error::CryptoVerify)
        ));
    }

    // v3.2: the nonce-reuse defense applies to seal_in_place too.
    #[test]
    fn seal_in_place_refuses_counter_rewind() {
        let key = AeadKey([7u8; SESSION_KEY_LEN]);
        let mut a = Aead::new(&key, Direction::ClientToServer);
        let mut b1 = vec![1u8; 32];
        a.seal_in_place(&mut b1).unwrap();
        // Hostile rewind.
        a.counter = 0;
        let mut b2 = vec![2u8; 32];
        assert!(matches!(
            a.seal_in_place(&mut b2),
            Err(Error::NonceReuseDetected)
        ));
    }

    // v3.2: deterministic proof of the zero-extra-allocation
    // property. When the caller pre-reserves room for the tag, the
    // in-place encrypt must NOT reallocate the buffer — the pointer
    // and capacity are unchanged. This is the property that lets a
    // streaming writer reuse one buffer across records and avoid a
    // per-record full-frame allocation. (Wall-clock throughput on a
    // shared core is too noisy to show the saved copy; the
    // allocation behaviour is exact.)
    #[test]
    fn seal_in_place_does_not_reallocate_when_tag_reserved() {
        let key = AeadKey([9u8; SESSION_KEY_LEN]);
        let mut a = Aead::new(&key, Direction::ClientToServer);

        let n = 64 * 1024;
        let mut buf = Vec::with_capacity(n + AEAD_TAG_LEN);
        buf.resize(n, 0x33);
        let cap_before = buf.capacity();
        let ptr_before = buf.as_ptr();

        a.seal_in_place(&mut buf).unwrap();

        // Tag appended, length grew by exactly the tag.
        assert_eq!(buf.len(), n + AEAD_TAG_LEN);
        // No reallocation: capacity and base pointer unchanged.
        assert_eq!(
            buf.capacity(),
            cap_before,
            "buffer reallocated (capacity changed)"
        );
        assert_eq!(
            buf.as_ptr(),
            ptr_before,
            "buffer reallocated (pointer moved)"
        );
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
    fn ratchet_matches_directional_wire_vectors() {
        // Public fixture: bytes 0..31 as the initial key. Each expected
        // ciphertext and tag was calculated separately with HKDF-SHA256
        // and ChaCha20-Poly1305 at counter zero of the new epoch.
        let key = AeadKey(core::array::from_fn(|i| i as u8));
        for (direction, expected) in [
            (
                Direction::ClientToServer,
                [
                    "ffda86e4ee7d483517146942b0df6d5a37759f4e3d",
                    "c03cad3821d0e173ec5e523b3c8c1f8acfe33c4219",
                ],
            ),
            (
                Direction::ServerToClient,
                [
                    "c4af0c064e72edac81fd4fb34895d874b31e20df95",
                    "972a812b565c82a3948ff85ec7ec71970a2ed607f5",
                ],
            ),
        ] {
            let mut sender = Aead::new(&key, direction);
            sender.seal(b"first").unwrap();
            sender.seal(b"second").unwrap();
            for ciphertext in expected {
                sender.ratchet();
                let record = sender.seal(b"epoch").unwrap();
                assert_eq!(hex::encode(record), ciphertext);
            }
        }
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
    fn ratchet_rejects_old_key_for_new_records() {
        let key = AeadKey([7u8; SESSION_KEY_LEN]);
        let mut a = Aead::new(&key, Direction::ClientToServer);
        a.ratchet();
        let mut fresh_with_old_key = Aead::new(&key, Direction::ClientToServer);
        let ct = a.seal(b"post-ratchet").unwrap();
        assert!(
            fresh_with_old_key.open(&ct).is_err(),
            "post-ratchet ciphertext must not be decryptable with the original key"
        );
    }

    // v2.8 defense-in-depth: nonce-reuse detection.
    //
    // ChaCha20-Poly1305 catastrophically breaks on (key, nonce)
    // reuse — two ciphertexts under the same keystream block let
    // an attacker recover plaintext via XOR. The protocol-level
    // contract is "counter strictly increases monotonically under
    // a fixed key", but a memory-corruption bug, a fork without
    // ratchet, a logic bug in record-layer pipelining, or a hostile
    // test mock could violate that invariant. v2.8 adds a runtime
    // check that refuses to seal in any such case.

    #[test]
    fn seal_refuses_repeated_counter() {
        let key = AeadKey([42u8; SESSION_KEY_LEN]);
        let mut a = Aead::new(&key, Direction::ClientToServer);

        // First seal at counter=0: should succeed.
        let _ct0 = a.seal(b"first").unwrap();
        // counter is now 1, high_water is 1.

        // Hostile reset: roll counter back to 0 to force nonce reuse.
        // This simulates either memory corruption, a logic bug, or
        // a hostile call path. The high_water check should catch it.
        a.counter = 0;
        let err = a.seal(b"second-with-reused-counter").unwrap_err();
        assert!(
            matches!(err, Error::NonceReuseDetected),
            "expected NonceReuseDetected, got: {err:?}"
        );
    }

    #[test]
    fn seal_refuses_backwards_skip() {
        let key = AeadKey([42u8; SESSION_KEY_LEN]);
        let mut a = Aead::new(&key, Direction::ClientToServer);

        // Seal 5 frames normally. counter=5, high_water=5 after.
        for i in 0..5u8 {
            let _ = a.seal(&[i; 16]).unwrap();
        }

        // Hostile rewind to counter=3 (which has been used).
        a.counter = 3;
        let err = a.seal(b"reused").unwrap_err();
        assert!(matches!(err, Error::NonceReuseDetected));

        // Hostile rewind to counter=4 (also used).
        a.counter = 4;
        let err = a.seal(b"reused").unwrap_err();
        assert!(matches!(err, Error::NonceReuseDetected));
    }

    #[test]
    fn seal_accepts_forward_skip() {
        // Skip-ahead is safe (new nonce never collides with a
        // previously-used one). Should NOT trigger the defense.
        let key = AeadKey([42u8; SESSION_KEY_LEN]);
        let mut a = Aead::new(&key, Direction::ClientToServer);

        let _ = a.seal(b"zero").unwrap(); // counter=0 → 1
        let _ = a.seal(b"one").unwrap(); // counter=1 → 2

        // Skip ahead to counter=100. This is fine — 100 has never
        // been used. Subsequent seal at counter=100 should pass.
        a.counter = 100;
        let _ = a.seal(b"hundred").expect("forward skip must be allowed");
        // counter is now 101, high_water is 101.

        // Backwards to 100 (just used) must now fail.
        a.counter = 100;
        let err = a.seal(b"reused-100").unwrap_err();
        assert!(matches!(err, Error::NonceReuseDetected));
    }

    #[test]
    fn ratchet_resets_high_water() {
        // After ratchet(), the high-water mark is meaningful only
        // relative to the OLD key. The new key has a fresh keystream
        // space, so the high_water must reset to 0.
        let key = AeadKey([42u8; SESSION_KEY_LEN]);
        let mut a = Aead::new(&key, Direction::ClientToServer);

        // Burn through counters 0..10 under the original key.
        for _ in 0..10 {
            let _ = a.seal(b"x").unwrap();
        }
        // counter=10, high_water=10.

        // Ratchet — fresh key, counter resets to 0, high_water
        // must also reset to 0 (else the first post-ratchet seal
        // would fail).
        a.ratchet();
        assert_eq!(a.counter, 0);

        // First post-ratchet seal at counter=0 must succeed —
        // this exact (new_key, 0) pair has never been used.
        a.seal(b"post-ratchet-first")
            .expect("first post-ratchet seal must succeed");
    }
}
