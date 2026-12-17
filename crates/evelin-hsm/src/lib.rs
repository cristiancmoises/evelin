// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! PKCS#11 / HSM backend for release-signing keys.
//!
//! # Scope and honest disclosure
//!
//! Evelin's transport-layer signature algorithm is ML-DSA-87
//! (FIPS 204). As of v0.1, no commercial HSM exposes ML-DSA
//! signing through PKCS#11 — the FIPS 204 mechanism IDs are
//! still being standardized in PKCS#11 v3.2 and vendor support
//! is shipping during 2025-2026. **This crate therefore does
//! not currently sign Evelin transport handshakes from an
//! HSM.**
//!
//! What this crate *does* validate, end-to-end, against a real
//! PKCS#11 implementation (SoftHSM2):
//!
//!   - Loading a PKCS#11 module.
//!   - Opening a session against a token.
//!   - Logging in with a user PIN.
//!   - Generating a key pair on the token.
//!   - Signing arbitrary bytes with the HSM-resident key.
//!   - Verifying the signature with the public key.
//!   - Exporting the public key for distribution.
//!
//! The signed object is a *release manifest*, which is the
//! identical use case to the multisig release-signing flow
//! (`evelin-multisig-verify`). When PKCS#11 v3.2 ML-DSA
//! mechanisms become available, swapping the mechanism is a
//! one-line change in `sign()`.
//!
//! For v0.1, the HSM backend is wired for **Ed25519 release
//! manifest signing** — strictly weaker than ML-DSA-87 against
//! quantum adversaries, but matches what every PKCS#11
//! implementation supports today, and validates the entire
//! integration path.

// v3.0: this crate wraps cryptoki's *safe* PKCS#11 API and
// contains no `unsafe` of its own. Enforce that with the same
// lint the rest of the workspace uses, so the "zero unsafe code"
// promise is machine-checked here too (not just by convention).
#![forbid(unsafe_code)]

use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use std::path::Path;
use std::sync::Arc;
use tracing::debug;

fn ed25519_mech() -> Mechanism<'static> {
    Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Ed25519))
}

fn ed25519_key_templates(label: &str) -> (Vec<Attribute>, Vec<Attribute>) {
    // Curve OID for Ed25519: 1.3.101.112 -> DER:
    //   06 03 2B 65 70
    let ec_params = vec![0x06, 0x03, 0x2B, 0x65, 0x70];

    let public = vec![
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(KeyType::EC_EDWARDS),
        Attribute::EcParams(ec_params),
        Attribute::Token(true),
        Attribute::Verify(true),
        Attribute::Label(label.as_bytes().to_vec()),
    ];
    let private = vec![
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::KeyType(KeyType::EC_EDWARDS),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sign(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Label(label.as_bytes().to_vec()),
    ];
    (public, private)
}

#[derive(Debug, thiserror::Error)]
pub enum HsmError {
    #[error("PKCS#11 error: {0}")]
    Pkcs11(#[from] cryptoki::error::Error),
    #[error("token has no matching slot")]
    NoSlot,
    #[error("expected exactly one matching key, found {0}")]
    NotUnique(usize),
    #[error("unsupported algorithm: {0}")]
    Unsupported(&'static str),
    #[error("missing attribute {0:?}")]
    MissingAttribute(AttributeType),
}

/// One opened-and-logged-in PKCS#11 session.
pub struct HsmHandle {
    _ctx: Arc<Pkcs11>,
    session: Session,
}

impl std::fmt::Debug for HsmHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HsmHandle").finish_non_exhaustive()
    }
}

impl HsmHandle {
    /// Open a session on the first slot whose token matches
    /// the given label. Logs in as the regular user.
    pub fn open(
        module_path: impl AsRef<Path>,
        token_label: &str,
        user_pin: &str,
    ) -> Result<Self, HsmError> {
        let ctx = Pkcs11::new(module_path.as_ref())?;
        ctx.initialize(CInitializeArgs::OsThreads)?;
        let slot = find_slot_by_label(&ctx, token_label)?;
        let session = ctx.open_rw_session(slot)?;
        session.login(UserType::User, Some(&AuthPin::new(user_pin.into())))?;
        debug!(slot = ?slot, "HSM session opened");
        Ok(Self {
            _ctx: Arc::new(ctx),
            session,
        })
    }

    /// Generate an Ed25519 key pair on the token. Returns
    /// (public_key_bytes, public_handle, private_handle).
    pub fn generate_ed25519(
        &self,
        label: &str,
    ) -> Result<(Vec<u8>, ObjectHandle, ObjectHandle), HsmError> {
        let (pub_template, priv_template) = ed25519_key_templates(label);

        let (pubh, privh) = self.session.generate_key_pair(
            &Mechanism::EccEdwardsKeyPairGen,
            &pub_template,
            &priv_template,
        )?;

        // Read EC_POINT (public key bytes) back out.
        let attrs = self
            .session
            .get_attributes(pubh, &[AttributeType::EcPoint])?;
        let ec_point = attrs
            .into_iter()
            .find_map(|a| match a {
                Attribute::EcPoint(b) => Some(b),
                _ => None,
            })
            .ok_or(HsmError::MissingAttribute(AttributeType::EcPoint))?;

        // Strip DER OCTET STRING wrapping if present (04 LL ...).
        let pk_bytes = strip_der_octet_string(&ec_point);
        Ok((pk_bytes, pubh, privh))
    }

    /// Sign bytes with an Ed25519 HSM key.
    pub fn sign_ed25519(
        &self,
        priv_handle: ObjectHandle,
        message: &[u8],
    ) -> Result<Vec<u8>, HsmError> {
        let sig = self.session.sign(&ed25519_mech(), priv_handle, message)?;
        Ok(sig)
    }

    /// Verify an Ed25519 signature with the HSM-resident
    /// public key. (For verification we typically use the
    /// distributed public-key bytes, not the HSM, but exposing
    /// the HSM-side verify lets us prove key integrity.)
    pub fn verify_ed25519(
        &self,
        pub_handle: ObjectHandle,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), HsmError> {
        self.session
            .verify(&ed25519_mech(), pub_handle, message, signature)?;
        Ok(())
    }
}

fn find_slot_by_label(ctx: &Pkcs11, label: &str) -> Result<Slot, HsmError> {
    for slot in ctx.get_slots_with_token()? {
        let info = ctx.get_token_info(slot)?;
        if info.label().trim_end() == label {
            return Ok(slot);
        }
    }
    Err(HsmError::NoSlot)
}

fn strip_der_octet_string(input: &[u8]) -> Vec<u8> {
    // PKCS#11 returns CKA_EC_POINT for Ed25519 as a DER-encoded
    // OCTET STRING wrapping the raw 32-byte public key:
    //   04 20 <32 bytes>
    // Strip the wrapper if present.
    if input.len() >= 2 && input[0] == 0x04 {
        let len = input[1] as usize;
        if input.len() == 2 + len {
            return input[2..].to_vec();
        }
    }
    input.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_octet_string_works() {
        let raw: Vec<u8> = (0..32).collect();
        let mut wrapped = vec![0x04, 0x20];
        wrapped.extend_from_slice(&raw);
        assert_eq!(strip_der_octet_string(&wrapped), raw);
        // Already raw — pass-through.
        assert_eq!(strip_der_octet_string(&raw), raw);
    }

    #[test]
    fn private_key_template_requires_authenticated_access() {
        let (_, private) = ed25519_key_templates("release-signing");

        assert!(
            private.contains(&Attribute::Private(true)),
            "the template must set CKA_PRIVATE instead of relying on a token default"
        );
    }
}
