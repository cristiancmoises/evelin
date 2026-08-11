// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Explicit-root delegated ML-DSA identities for individual cells.

use evelin_crypto::{
    ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, SigPublicKey, SigSecretKey, SigSignature,
};
use subtle::ConstantTimeEq;

use crate::codec::{Reader, domain_hash, put_text, put_u16, put_u64};
use crate::context::{
    Backend, CELL_EXTENSION_VERSION, CellSessionContext, CellType, MAX_IDENTIFIER_LEN,
    put_capabilities, read_capabilities, require_identifier, require_nonzero,
    validate_capabilities,
};
use crate::{CellError, ManifestField, Result};

const DELEGATED_MAGIC: &[u8; 8] = b"EVCDIM01";
const DELEGATED_SIGNATURE_DOMAIN: &[u8] = b"evelin-cell/v1/delegated-identity-signature\0";
const ML_DSA_87_ALGORITHM: u16 = 1;

/// Maximum accepted encoded delegated-identity manifest size.
pub const DELEGATED_MANIFEST_MAX_LEN: usize = 16 * 1024;

/// Claims signed by a configured, explicit device trust root.
#[derive(Clone, Debug)]
pub struct DelegatedIdentityClaims {
    pub subject_identity: SigPublicKey,
    pub cell_id: String,
    pub cell_type: CellType,
    pub backend: Backend,
    pub policy_digest: [u8; 32],
    pub policy_generation: u64,
    pub template_digest: [u8; 32],
    pub template_generation: u64,
    pub permitted_capabilities: Vec<String>,
    pub issuance_generation: u64,
    pub not_before_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
    pub rollback_counter: u64,
    pub revocation_id: [u8; 32],
}

impl PartialEq for DelegatedIdentityClaims {
    fn eq(&self, other: &Self) -> bool {
        self.subject_identity.to_bytes().as_ref() == other.subject_identity.to_bytes().as_ref()
            && self.cell_id == other.cell_id
            && self.cell_type == other.cell_type
            && self.backend == other.backend
            && self.policy_digest == other.policy_digest
            && self.policy_generation == other.policy_generation
            && self.template_digest == other.template_digest
            && self.template_generation == other.template_generation
            && self.permitted_capabilities == other.permitted_capabilities
            && self.issuance_generation == other.issuance_generation
            && self.not_before_unix_seconds == other.not_before_unix_seconds
            && self.expires_at_unix_seconds == other.expires_at_unix_seconds
            && self.rollback_counter == other.rollback_counter
            && self.revocation_id == other.revocation_id
    }
}

impl Eq for DelegatedIdentityClaims {}

impl DelegatedIdentityClaims {
    /// Check canonicalization and bounded-lifetime structure before signing.
    pub fn validate(&self) -> Result<()> {
        require_identifier("cell ID", &self.cell_id, MAX_IDENTIFIER_LEN)?;
        require_nonzero("policy digest", &self.policy_digest)?;
        if self.policy_generation == 0 {
            return Err(CellError::ZeroGeneration("policy generation"));
        }
        require_nonzero("template digest", &self.template_digest)?;
        if self.template_generation == 0 {
            return Err(CellError::ZeroGeneration("template generation"));
        }
        validate_capabilities("delegated", &self.permitted_capabilities)?;
        if self.issuance_generation == 0 {
            return Err(CellError::ZeroGeneration("identity issuance generation"));
        }
        if self.not_before_unix_seconds >= self.expires_at_unix_seconds {
            return Err(CellError::InvalidValidityWindow);
        }
        require_nonzero("revocation ID", &self.revocation_id)?;
        Ok(())
    }
}

/// Verification policy supplied by trusted host state.
///
/// Time is passed explicitly so callers can fail closed when they do not have
/// a trustworthy clock. Revocation and minimum counters must come from trusted,
/// rollback-protected state rather than from the cell.
#[derive(Debug)]
pub struct DelegatedIdentityPolicy<'a> {
    pub trust_root: SigPublicKey,
    pub expected_subject: SigPublicKey,
    pub expected_context: &'a CellSessionContext,
    pub now_unix_seconds: u64,
    pub maximum_lifetime_seconds: u64,
    pub minimum_issuance_generation: u64,
    pub minimum_rollback_counter: u64,
    pub revoked_ids: &'a [[u8; 32]],
}

/// Canonical delegated identity and its ML-DSA-87 issuer signature.
#[derive(Clone)]
pub struct DelegatedIdentityManifest {
    version: u16,
    signature_algorithm: u16,
    issuer_identity: SigPublicKey,
    claims: DelegatedIdentityClaims,
    signature: SigSignature,
}

impl core::fmt::Debug for DelegatedIdentityManifest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DelegatedIdentityManifest")
            .field("version", &self.version)
            .field("issuer_identity", &self.issuer_identity)
            .field("claims", &self.claims)
            .finish_non_exhaustive()
    }
}

impl DelegatedIdentityManifest {
    /// Issue a delegated identity from an explicit ML-DSA trust root.
    pub fn issue(claims: DelegatedIdentityClaims, trust_root: &SigSecretKey) -> Result<Self> {
        claims.validate()?;
        let issuer_identity = trust_root.public_key();
        let unsigned = encode_unsigned(
            CELL_EXTENSION_VERSION,
            ML_DSA_87_ALGORITHM,
            &issuer_identity,
            &claims,
        )?;
        let message = domain_hash(DELEGATED_SIGNATURE_DOMAIN, &unsigned);
        let signature = trust_root
            .sign(&message)
            .map_err(|_| CellError::SigningFailed)?;
        Ok(Self {
            version: CELL_EXTENSION_VERSION,
            signature_algorithm: ML_DSA_87_ALGORITHM,
            issuer_identity,
            claims,
            signature,
        })
    }

    /// Verify signature, trust root, lifetime, revocation, counters, subject,
    /// policy/template identity, backend, and exact capability set.
    pub fn verify(&self, policy: &DelegatedIdentityPolicy<'_>) -> Result<()> {
        self.validate_structure()?;
        if !constant_time_equal(
            self.issuer_identity.to_bytes().as_ref(),
            policy.trust_root.to_bytes().as_ref(),
        ) {
            return Err(CellError::UntrustedIssuer);
        }
        let unsigned = encode_unsigned(
            self.version,
            self.signature_algorithm,
            &self.issuer_identity,
            &self.claims,
        )?;
        let message = domain_hash(DELEGATED_SIGNATURE_DOMAIN, &unsigned);
        self.issuer_identity
            .verify(&message, &self.signature)
            .map_err(|_| CellError::SignatureInvalid)?;

        if policy.now_unix_seconds < self.claims.not_before_unix_seconds {
            return Err(CellError::IdentityNotYetValid);
        }
        if policy.now_unix_seconds >= self.claims.expires_at_unix_seconds {
            return Err(CellError::IdentityExpired);
        }
        let lifetime = self
            .claims
            .expires_at_unix_seconds
            .checked_sub(self.claims.not_before_unix_seconds)
            .ok_or(CellError::InvalidValidityWindow)?;
        if lifetime > policy.maximum_lifetime_seconds {
            return Err(CellError::IdentityLifetimeExceeded);
        }
        if self.claims.issuance_generation < policy.minimum_issuance_generation {
            return Err(CellError::StaleIssuanceGeneration);
        }
        if self.claims.rollback_counter < policy.minimum_rollback_counter {
            return Err(CellError::StaleRollbackCounter);
        }
        if policy.revoked_ids.iter().any(|revoked| {
            constant_time_equal(revoked.as_slice(), self.claims.revocation_id.as_slice())
        }) {
            return Err(CellError::IdentityRevoked);
        }

        policy.expected_context.validate()?;
        exact_manifest_field(
            constant_time_equal(
                self.claims.subject_identity.to_bytes().as_ref(),
                policy.expected_subject.to_bytes().as_ref(),
            ),
            ManifestField::SubjectIdentity,
        )?;
        exact_manifest_field(
            self.claims.cell_id == policy.expected_context.cell_id,
            ManifestField::CellId,
        )?;
        exact_manifest_field(
            self.claims.cell_type == policy.expected_context.cell_type,
            ManifestField::CellType,
        )?;
        exact_manifest_field(
            self.claims.backend == policy.expected_context.backend,
            ManifestField::Backend,
        )?;
        exact_manifest_field(
            constant_time_equal(
                &self.claims.policy_digest,
                &policy.expected_context.policy_digest,
            ),
            ManifestField::PolicyDigest,
        )?;
        exact_manifest_field(
            self.claims.policy_generation == policy.expected_context.policy_generation,
            ManifestField::PolicyGeneration,
        )?;
        exact_manifest_field(
            constant_time_equal(
                &self.claims.template_digest,
                &policy.expected_context.template_digest,
            ),
            ManifestField::TemplateDigest,
        )?;
        exact_manifest_field(
            self.claims.template_generation == policy.expected_context.template_generation,
            ManifestField::TemplateGeneration,
        )?;
        exact_manifest_field(
            self.claims.permitted_capabilities == policy.expected_context.granted_capabilities,
            ManifestField::Capabilities,
        )?;
        exact_manifest_field(
            self.claims.rollback_counter == policy.expected_context.rollback_counter,
            ManifestField::RollbackCounter,
        )?;
        Ok(())
    }

    /// Encode the complete signed manifest canonically.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate_structure()?;
        let mut out = encode_unsigned(
            self.version,
            self.signature_algorithm,
            &self.issuer_identity,
            &self.claims,
        )?;
        out.extend_from_slice(self.signature.0.as_ref());
        if out.len() > DELEGATED_MANIFEST_MAX_LEN {
            return Err(CellError::FrameTooLarge {
                kind: "delegated identity",
                actual: out.len(),
                maximum: DELEGATED_MANIFEST_MAX_LEN,
            });
        }
        Ok(out)
    }

    /// Parse only the canonical, bounded manifest representation.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > DELEGATED_MANIFEST_MAX_LEN {
            return Err(CellError::FrameTooLarge {
                kind: "delegated identity",
                actual: bytes.len(),
                maximum: DELEGATED_MANIFEST_MAX_LEN,
            });
        }
        let mut reader = Reader::new("delegated identity", bytes);
        if reader.fixed::<8>()? != *DELEGATED_MAGIC {
            return Err(CellError::InvalidMagic("delegated identity"));
        }
        let version = reader.u16()?;
        if version != CELL_EXTENSION_VERSION {
            return Err(CellError::UnsupportedVersion {
                kind: "delegated identity",
                version,
            });
        }
        let signature_algorithm = reader.u16()?;
        if signature_algorithm != ML_DSA_87_ALGORITHM {
            return Err(CellError::UnsupportedSignatureAlgorithm(
                signature_algorithm,
            ));
        }
        let issuer_bytes = Box::new(reader.fixed::<ML_DSA_87_PK_LEN>()?);
        let subject_bytes = Box::new(reader.fixed::<ML_DSA_87_PK_LEN>()?);
        let issuer_identity =
            SigPublicKey::from_bytes(&issuer_bytes).map_err(|_| CellError::InvalidPublicKey)?;
        let subject_identity =
            SigPublicKey::from_bytes(&subject_bytes).map_err(|_| CellError::InvalidPublicKey)?;
        let claims = DelegatedIdentityClaims {
            subject_identity,
            cell_id: reader.text("cell ID", MAX_IDENTIFIER_LEN)?,
            cell_type: CellType::from_wire(reader.u8()?)?,
            backend: Backend::from_wire(reader.u8()?)?,
            policy_digest: reader.fixed()?,
            policy_generation: reader.u64()?,
            template_digest: reader.fixed()?,
            template_generation: reader.u64()?,
            permitted_capabilities: read_capabilities(&mut reader, "delegated")?,
            issuance_generation: reader.u64()?,
            not_before_unix_seconds: reader.u64()?,
            expires_at_unix_seconds: reader.u64()?,
            rollback_counter: reader.u64()?,
            revocation_id: reader.fixed()?,
        };
        let signature = SigSignature(Box::new(reader.fixed()?));
        reader.finish()?;
        let manifest = Self {
            version,
            signature_algorithm,
            issuer_identity,
            claims,
            signature,
        };
        manifest.validate_structure()?;
        if manifest.encode()?.as_slice() != bytes {
            return Err(CellError::NonCanonicalEncoding("delegated identity"));
        }
        Ok(manifest)
    }

    /// Signed claims carried by this manifest.
    pub fn claims(&self) -> &DelegatedIdentityClaims {
        &self.claims
    }

    /// Exact issuer public key carried by this manifest.
    pub fn issuer_identity(&self) -> &SigPublicKey {
        &self.issuer_identity
    }

    fn validate_structure(&self) -> Result<()> {
        if self.version != CELL_EXTENSION_VERSION {
            return Err(CellError::UnsupportedVersion {
                kind: "delegated identity",
                version: self.version,
            });
        }
        if self.signature_algorithm != ML_DSA_87_ALGORITHM {
            return Err(CellError::UnsupportedSignatureAlgorithm(
                self.signature_algorithm,
            ));
        }
        self.claims.validate()
    }
}

fn encode_unsigned(
    version: u16,
    signature_algorithm: u16,
    issuer_identity: &SigPublicKey,
    claims: &DelegatedIdentityClaims,
) -> Result<Vec<u8>> {
    claims.validate()?;
    let mut out = Vec::with_capacity(6 * 1024);
    out.extend_from_slice(DELEGATED_MAGIC);
    put_u16(&mut out, version);
    put_u16(&mut out, signature_algorithm);
    out.extend_from_slice(issuer_identity.to_bytes().as_ref());
    out.extend_from_slice(claims.subject_identity.to_bytes().as_ref());
    put_text(&mut out, &claims.cell_id);
    out.push(claims.cell_type as u8);
    out.push(claims.backend as u8);
    out.extend_from_slice(&claims.policy_digest);
    put_u64(&mut out, claims.policy_generation);
    out.extend_from_slice(&claims.template_digest);
    put_u64(&mut out, claims.template_generation);
    put_capabilities(&mut out, &claims.permitted_capabilities);
    put_u64(&mut out, claims.issuance_generation);
    put_u64(&mut out, claims.not_before_unix_seconds);
    put_u64(&mut out, claims.expires_at_unix_seconds);
    put_u64(&mut out, claims.rollback_counter);
    out.extend_from_slice(&claims.revocation_id);
    if out
        .len()
        .checked_add(ML_DSA_87_SIG_LEN)
        .is_none_or(|len| len > DELEGATED_MANIFEST_MAX_LEN)
    {
        return Err(CellError::FrameTooLarge {
            kind: "delegated identity",
            actual: out.len().saturating_add(ML_DSA_87_SIG_LEN),
            maximum: DELEGATED_MANIFEST_MAX_LEN,
        });
    }
    Ok(out)
}

fn exact_manifest_field(condition: bool, field: ManifestField) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(CellError::ManifestMismatch(field))
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}
