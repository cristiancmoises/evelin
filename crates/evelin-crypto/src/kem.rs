// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! ML-KEM-1024 (FIPS 203) wrapper.
//!
//! Wraps the `ml-kem` crate's `MlKem1024` parameter set in
//! types that hide upstream generics behind concrete byte-array
//! shapes the rest of the codebase can serialize and ship over
//! the wire.

use evelin_core::{Error, Result};
use ml_kem::{
    EncapsulationKey1024, MlKem1024,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of a serialized ML-KEM-1024 encapsulation key (1568 bytes).
pub const ML_KEM_1024_EK_LEN: usize = 1568;

/// Length of a serialized ML-KEM-1024 ciphertext (1568 bytes).
pub const ML_KEM_1024_CT_LEN: usize = 1568;

/// Length of the ML-KEM shared secret (32 bytes).
pub const ML_KEM_SS_LEN: usize = 32;

/// Concrete decapsulation key, the long-term private half.
pub struct KemDecapKey {
    inner: <MlKem1024 as Kem>::DecapsulationKey,
}

impl core::fmt::Debug for KemDecapKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemDecapKey").finish_non_exhaustive()
    }
}

/// Concrete encapsulation key, the public half.
#[derive(Clone)]
pub struct KemEncapKey {
    inner: EncapsulationKey1024,
}

impl core::fmt::Debug for KemEncapKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemEncapKey").finish_non_exhaustive()
    }
}

/// Wire-format ciphertext.
#[derive(Clone)]
pub struct KemCiphertext(pub [u8; ML_KEM_1024_CT_LEN]);

impl core::fmt::Debug for KemCiphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemCiphertext")
            .field("len", &ML_KEM_1024_CT_LEN)
            .finish()
    }
}

/// Shared secret produced by encapsulate / decapsulate.
///
/// Zeroized on drop — never stored beyond the handshake KDF.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KemSharedSecret(pub [u8; ML_KEM_SS_LEN]);

impl core::fmt::Debug for KemSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemSharedSecret").finish_non_exhaustive()
    }
}

/// Generate a fresh ML-KEM-1024 keypair using the provided
/// CSPRNG.
pub fn generate_keypair<R: CryptoRng>(rng: &mut R) -> (KemDecapKey, KemEncapKey) {
    let (dk, ek) = MlKem1024::generate_keypair_from_rng(rng);
    (KemDecapKey { inner: dk }, KemEncapKey { inner: ek })
}

/// Generate a keypair using the system RNG.
pub fn generate_keypair_os() -> (KemDecapKey, KemEncapKey) {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    generate_keypair(&mut rng)
}

impl KemEncapKey {
    /// Serialize the encapsulation key for transmission.
    pub fn to_bytes(&self) -> [u8; ML_KEM_1024_EK_LEN] {
        let bytes = self.inner.to_bytes();
        let mut out = [0u8; ML_KEM_1024_EK_LEN];
        out.copy_from_slice(bytes.as_slice());
        out
    }

    /// Deserialize an encapsulation key. Returns `Wire` on
    /// length mismatch or invalid encoding.
    pub fn from_bytes(bytes: &[u8; ML_KEM_1024_EK_LEN]) -> Result<Self> {
        let inner = EncapsulationKey1024::new_from_slice(bytes.as_slice())
            .map_err(|_| Error::Wire("kem encap key invalid"))?;
        Ok(Self { inner })
    }

    /// Encapsulate a fresh shared secret to this peer's public
    /// key. Returns the ciphertext to send and the shared
    /// secret to feed into the KDF.
    pub fn encapsulate<R: CryptoRng>(&self, rng: &mut R) -> (KemCiphertext, KemSharedSecret) {
        let (ct, ss) = self.inner.encapsulate_with_rng(rng);
        let mut ct_arr = [0u8; ML_KEM_1024_CT_LEN];
        ct_arr.copy_from_slice(ct.as_slice());
        let mut ss_arr = [0u8; ML_KEM_SS_LEN];
        ss_arr.copy_from_slice(ss.as_slice());
        // v3.0: `KemSharedSecret(ss_arr)` COPIES the 32 secret bytes
        // into the ZeroizeOnDrop wrapper; the local `ss_arr` still
        // holds a copy and must be wiped explicitly or the shared
        // secret lingers on the stack. (The ciphertext is public, so
        // ct_arr needs no wiping.)
        let out = (KemCiphertext(ct_arr), KemSharedSecret(ss_arr));
        ss_arr.zeroize();
        out
    }
}

impl KemDecapKey {
    /// Decapsulate a ciphertext to recover the shared secret.
    /// FIPS 203 specifies implicit rejection: this never
    /// returns an explicit error on a malformed ciphertext, it
    /// returns a pseudo-random secret instead. A peer who
    /// derives "the wrong" shared secret will fail to decrypt
    /// the next message rather than learn that decap rejected.
    pub fn decapsulate(&self, ct: &KemCiphertext) -> KemSharedSecret {
        use ml_kem::array::Array;
        let ct_arr: Array<u8, ml_kem::array::sizes::U1568> =
            Array::try_from(ct.0.as_slice()).expect("fixed-size CT");
        let ss = self.inner.decapsulate(&ct_arr);
        let mut ss_arr = [0u8; ML_KEM_SS_LEN];
        ss_arr.copy_from_slice(ss.as_slice());
        // v3.0: wipe the local copy after moving into the
        // ZeroizeOnDrop wrapper (see `encapsulate`).
        let out = KemSharedSecret(ss_arr);
        ss_arr.zeroize();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ok() {
        let (dk, ek) = generate_keypair_os();
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let (ct, ss_send) = ek.encapsulate(&mut rng);
        let ss_recv = dk.decapsulate(&ct);
        assert_eq!(ss_send.0, ss_recv.0);
    }

    #[test]
    fn pubkey_serialization_roundtrip() {
        let (_dk, ek) = generate_keypair_os();
        let bytes = ek.to_bytes();
        let ek2 = KemEncapKey::from_bytes(&bytes).unwrap();
        assert_eq!(ek.to_bytes(), ek2.to_bytes());
    }

    #[test]
    fn implicit_rejection_does_not_match_real() {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let (dk1, ek1) = generate_keypair(&mut rng);
        let (_dk2, ek2) = generate_keypair(&mut rng);

        let (ct1, ss1) = ek1.encapsulate(&mut rng);
        let (ct2, _ss2) = ek2.encapsulate(&mut rng);

        let ss_wrong = dk1.decapsulate(&ct2);
        let ss_right = dk1.decapsulate(&ct1);

        assert_eq!(ss_right.0, ss1.0);
        assert_ne!(ss_wrong.0, ss1.0);
    }
}
