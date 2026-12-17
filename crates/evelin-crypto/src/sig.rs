// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! ML-DSA-87 (FIPS 204) signature wrapper.
//!
//! The canonical storage form for an ML-DSA-87 secret key is
//! its 32-byte seed (FIPS 204 § 5.1). We never persist the
//! expanded form; reconstruction from the seed is fast and
//! gives a uniform on-disk representation.

use evelin_core::{Error, Result};
use ml_dsa::{
    KeyGen, MlDsa87, Signature as MlDsaSignature, SigningKey as MlDsaKp, VerifyingKey,
    signature::{Keypair, Signer, Verifier},
};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of an encoded ML-DSA-87 verifying (public) key.
pub const ML_DSA_87_PK_LEN: usize = 2592;

/// Length of an encoded ML-DSA-87 signature.
pub const ML_DSA_87_SIG_LEN: usize = 4627;

/// Length of the canonical signing-key seed.
pub const ML_DSA_87_SEED_LEN: usize = 32;

/// Length of a public-key fingerprint (SHA-256 of the encoded
/// verifying key).
pub const SIG_FINGERPRINT_LEN: usize = 32;

/// Long-term signing key.
///
/// Stores the canonical 32-byte seed alongside the expanded
/// keypair for fast signing. The seed is zeroized on drop.
pub struct SigSecretKey {
    seed: SeedBytes,
    kp: MlDsaKp<MlDsa87>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SeedBytes([u8; ML_DSA_87_SEED_LEN]);

impl core::fmt::Debug for SigSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigSecretKey").finish_non_exhaustive()
    }
}

/// Long-term verifying (public) key.
#[derive(Clone)]
pub struct SigPublicKey {
    inner: VerifyingKey<MlDsa87>,
}

impl core::fmt::Debug for SigPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigPublicKey")
            .field("fingerprint", &hex::encode(self.fingerprint()))
            .finish()
    }
}

/// A signature over a fixed 32- or 64-byte message (typically
/// the transcript hash).
#[derive(Clone)]
pub struct SigSignature(pub Box<[u8; ML_DSA_87_SIG_LEN]>);

impl core::fmt::Debug for SigSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigSignature")
            .field("len", &ML_DSA_87_SIG_LEN)
            .finish()
    }
}

/// Generate a fresh ML-DSA-87 keypair using the provided RNG.
pub fn generate_keypair<R: CryptoRng + ?Sized>(rng: &mut R) -> SigSecretKey {
    let kp = <MlDsa87 as KeyGen>::key_gen(rng);
    let seed = kp.to_seed();
    let mut seed_arr = [0u8; ML_DSA_87_SEED_LEN];
    seed_arr.copy_from_slice(seed.as_slice());
    // v3.0: `SeedBytes(seed_arr)` COPIES the 32 secret seed bytes
    // into the ZeroizeOnDrop wrapper; wipe the local copy so the
    // signing-key seed doesn't linger on the stack.
    let sk = SigSecretKey {
        seed: SeedBytes(seed_arr),
        kp,
    };
    seed_arr.zeroize();
    sk
}

/// Generate a keypair using the system RNG.
pub fn generate_keypair_os() -> SigSecretKey {
    let mut rng = crate::os_rng();
    generate_keypair(&mut rng)
}

impl SigSecretKey {
    /// Reconstruct from the canonical 32-byte seed.
    pub fn from_seed(seed: &[u8; ML_DSA_87_SEED_LEN]) -> Self {
        let seed_arr = ml_dsa::B32::try_from(seed.as_slice()).expect("fixed seed length");
        let kp = <MlDsa87 as KeyGen>::from_seed(&seed_arr);
        Self {
            seed: SeedBytes(*seed),
            kp,
        }
    }

    /// Return the canonical 32-byte seed. Treat as secret —
    /// it fully determines the signing key.
    pub fn to_seed(&self) -> [u8; ML_DSA_87_SEED_LEN] {
        self.seed.0
    }

    /// Return the corresponding verifying key.
    pub fn public_key(&self) -> SigPublicKey {
        SigPublicKey {
            inner: self.kp.verifying_key(),
        }
    }

    /// Sign a message (typically a transcript hash).
    pub fn sign(&self, msg: &[u8]) -> Result<SigSignature> {
        let sig: MlDsaSignature<MlDsa87> = self.kp.try_sign(msg).map_err(|_| Error::CryptoOp)?;
        let encoded = sig.encode();
        let mut out = Box::new([0u8; ML_DSA_87_SIG_LEN]);
        out.copy_from_slice(encoded.as_slice());
        Ok(SigSignature(out))
    }
}

impl SigPublicKey {
    /// Serialize for transmission or on-disk storage.
    pub fn to_bytes(&self) -> Box<[u8; ML_DSA_87_PK_LEN]> {
        let encoded = self.inner.encode();
        let mut out = Box::new([0u8; ML_DSA_87_PK_LEN]);
        out.copy_from_slice(encoded.as_slice());
        out
    }

    /// Deserialize from the wire / disk form. ML-DSA's
    /// `decode` is total — there is no validity check beyond
    /// length, which is enforced by the fixed-size input.
    pub fn from_bytes(bytes: &[u8; ML_DSA_87_PK_LEN]) -> Result<Self> {
        let arr = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(bytes.as_slice())
            .map_err(|_| Error::Wire("sig public key length"))?;
        let inner = VerifyingKey::<MlDsa87>::decode(&arr);
        Ok(Self { inner })
    }

    /// SHA-256 of the encoded verifying key. Stable across
    /// implementations; usable as an authorized-keys lookup
    /// index without requiring full-key comparison.
    pub fn fingerprint(&self) -> [u8; SIG_FINGERPRINT_LEN] {
        let bytes = self.to_bytes();
        let mut h = Sha256::new();
        h.update(bytes.as_ref());
        let out = h.finalize();
        let mut arr = [0u8; SIG_FINGERPRINT_LEN];
        arr.copy_from_slice(&out);
        arr
    }

    /// Verify a signature. Returns `CryptoVerify` on failure;
    /// callers MUST treat verification failure as a fatal
    /// authentication failure and tear down the connection.
    pub fn verify(&self, msg: &[u8], sig: &SigSignature) -> Result<()> {
        let encoded = ml_dsa::EncodedSignature::<MlDsa87>::try_from(sig.0.as_slice())
            .map_err(|_| Error::Wire("sig signature length"))?;
        let parsed = MlDsaSignature::<MlDsa87>::decode(&encoded).ok_or(Error::CryptoVerify)?;
        self.inner
            .verify(msg, &parsed)
            .map_err(|_| Error::CryptoVerify)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expanded_signing_key_has_its_zeroizing_drop_enabled() {
        fn requires_zeroizing_drop<T: ZeroizeOnDrop>() {}
        requires_zeroizing_drop::<ml_dsa::ExpandedSigningKey<MlDsa87>>();
    }

    #[test]
    fn sign_verify_roundtrip() {
        let sk = generate_keypair_os();
        let pk = sk.public_key();
        let msg = b"evelin handshake transcript";
        let sig = sk.sign(msg).unwrap();
        pk.verify(msg, &sig).unwrap();
    }

    #[test]
    fn wrong_message_fails_verify() {
        let sk = generate_keypair_os();
        let pk = sk.public_key();
        let sig = sk.sign(b"original").unwrap();
        assert!(pk.verify(b"tampered", &sig).is_err());
    }

    #[test]
    fn wrong_key_fails_verify() {
        let sk1 = generate_keypair_os();
        let sk2 = generate_keypair_os();
        let pk2 = sk2.public_key();
        let msg = b"intended for sk1";
        let sig = sk1.sign(msg).unwrap();
        assert!(pk2.verify(msg, &sig).is_err());
    }

    #[test]
    fn pk_serialization_roundtrip() {
        let sk = generate_keypair_os();
        let pk = sk.public_key();
        let bytes = pk.to_bytes();
        let pk2 = SigPublicKey::from_bytes(&bytes).unwrap();
        assert_eq!(pk.fingerprint(), pk2.fingerprint());
    }

    #[test]
    fn seed_roundtrip_preserves_signing_capability() {
        let sk = generate_keypair_os();
        let seed = sk.to_seed();
        let pk = sk.public_key();
        let msg = b"test";
        // Reconstructing from seed must give the same public key
        // and the same signing capability.
        let sk2 = SigSecretKey::from_seed(&seed);
        let pk2 = sk2.public_key();
        assert_eq!(pk.fingerprint(), pk2.fingerprint());
        let sig = sk2.sign(msg).unwrap();
        pk.verify(msg, &sig).unwrap();
    }

    #[test]
    fn fingerprint_is_stable() {
        let sk = generate_keypair_os();
        let pk = sk.public_key();
        let f1 = pk.fingerprint();
        let f2 = pk.fingerprint();
        assert_eq!(f1, f2);
    }

    #[test]
    fn tampered_signature_fails_verify() {
        let sk = generate_keypair_os();
        let pk = sk.public_key();
        let msg = b"test";
        let mut sig = sk.sign(msg).unwrap();
        sig.0[0] ^= 0x01;
        assert!(pk.verify(msg, &sig).is_err());
    }
}
