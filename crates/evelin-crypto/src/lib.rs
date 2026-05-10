// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Evelin cryptographic primitives.
//
// This crate is a thin, opinionated layer over RustCrypto:
//   - ML-KEM-1024  (FIPS 203)  — KEM
//   - ML-DSA-87    (FIPS 204)  — signatures
//   - ChaCha20-Poly1305 (RFC 8439) — AEAD
//   - HKDF-SHA-512 (RFC 5869)  — key derivation
//
// The wrappers exist to:
//   1. give the rest of the codebase a stable, narrow API
//      that doesn't change when an upstream crate revs;
//   2. enforce that nonces, key material, and signatures are
//      handled with `Zeroize` and constant-time comparison
//      where appropriate;
//   3. keep one place to audit when an upstream advisory
//      lands.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

//! Evelin cryptographic primitives.

pub mod aead;
pub mod kdf;
pub mod kem;
pub mod sig;

pub use aead::{Aead, AeadKey};
pub use kdf::derive_session_keys;
pub use kem::{
    KemCiphertext, KemDecapKey, KemEncapKey, KemSharedSecret, ML_KEM_1024_CT_LEN,
    ML_KEM_1024_EK_LEN,
};
pub use sig::{SigPublicKey, SigSecretKey, SigSignature, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN};

/// Construct a CSPRNG backed by the operating system's secure
/// entropy source. Treated as infallible (`UnwrapErr`) — a
/// failure of the system RNG aborts the process, which is the
/// right outcome for a security-critical context.
pub fn os_rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}
