// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Key derivation for the Evelin handshake.
//!
//! After the handshake completes, both sides hold:
//!   - the 32-byte ML-KEM shared secret;
//!   - the 64-byte transcript hash.
//!
//! From this they derive two AEAD keys (one per direction)
//! using HKDF-SHA-512 with the transcript as the salt and
//! distinct `info` strings per direction.

use evelin_core::{SESSION_KEY_LEN, kdf_info};
use hkdf::Hkdf;
use sha2::Sha512;

use crate::aead::AeadKey;
use crate::kem::KemSharedSecret;

/// Output of `derive_session_keys`: one AEAD key per direction.
#[derive(Debug)]
pub struct SessionKeys {
    /// Key used to encrypt client → server traffic.
    pub c2s: AeadKey,
    /// Key used to encrypt server → client traffic.
    pub s2c: AeadKey,
}

/// Derive the two directional AEAD keys.
///
/// Construction:
///   PRK    = HKDF-Extract(salt = transcript, ikm = shared_secret)
///   key_c2s = HKDF-Expand(PRK, info = "evelin v1 c2s key", L = 32)
///   key_s2c = HKDF-Expand(PRK, info = "evelin v1 s2c key", L = 32)
pub fn derive_session_keys(
    shared_secret: &KemSharedSecret,
    transcript: &[u8; 64],
) -> SessionKeys {
    let hk = Hkdf::<Sha512>::new(Some(transcript), &shared_secret.0);

    let mut c2s = [0u8; SESSION_KEY_LEN];
    hk.expand(kdf_info::C2S_KEY, &mut c2s)
        .expect("HKDF expand fixed-size output");

    let mut s2c = [0u8; SESSION_KEY_LEN];
    hk.expand(kdf_info::S2C_KEY, &mut s2c)
        .expect("HKDF expand fixed-size output");

    SessionKeys {
        c2s: AeadKey::from_bytes(c2s),
        s2c: AeadKey::from_bytes(s2c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_for_same_inputs() {
        let ss = KemSharedSecret([42u8; 32]);
        let tx = [9u8; 64];
        let k1 = derive_session_keys(&ss, &tx);
        let k2 = derive_session_keys(&ss, &tx);
        assert_eq!(k1.c2s.0, k2.c2s.0);
        assert_eq!(k1.s2c.0, k2.s2c.0);
    }

    #[test]
    fn different_directions_yield_different_keys() {
        let ss = KemSharedSecret([42u8; 32]);
        let tx = [9u8; 64];
        let k = derive_session_keys(&ss, &tx);
        assert_ne!(k.c2s.0, k.s2c.0);
    }

    #[test]
    fn different_transcripts_yield_different_keys() {
        let ss = KemSharedSecret([42u8; 32]);
        let k1 = derive_session_keys(&ss, &[1u8; 64]);
        let k2 = derive_session_keys(&ss, &[2u8; 64]);
        assert_ne!(k1.c2s.0, k2.c2s.0);
        assert_ne!(k1.s2c.0, k2.s2c.0);
    }

    #[test]
    fn different_secrets_yield_different_keys() {
        let tx = [9u8; 64];
        let k1 = derive_session_keys(&KemSharedSecret([1u8; 32]), &tx);
        let k2 = derive_session_keys(&KemSharedSecret([2u8; 32]), &tx);
        assert_ne!(k1.c2s.0, k2.c2s.0);
    }
}
