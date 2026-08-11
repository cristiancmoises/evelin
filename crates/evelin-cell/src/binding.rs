// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Mutual post-handshake signatures over an exact cell-session context.

use evelin_crypto::{
    ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, SigPublicKey, SigSecretKey, SigSignature,
};
use evelin_handshake::HandshakeOutput;
use subtle::ConstantTimeEq;

use crate::codec::{Reader, domain_hash, put_u16};
use crate::context::{CELL_EXTENSION_VERSION, CellSessionContext, ContextDigest};
use crate::{CellError, Result};

const BINDING_MAGIC: &[u8; 8] = b"EVCBND01";
const BINDING_SIGNATURE_DOMAIN: &[u8] = b"evelin-cell/v1/context-binding-signature\0";

/// Fixed canonical size of an encoded context-binding frame.
pub const BINDING_FRAME_LEN: usize =
    8 + 2 + 1 + 64 + 64 + ML_DSA_87_PK_LEN + ML_DSA_87_PK_LEN + ML_DSA_87_SIG_LEN;

/// Directional role, included in each signature to prevent reflection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BindingRole {
    Initiator = 1,
    Responder = 2,
}

impl BindingRole {
    fn from_wire(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Initiator),
            2 => Ok(Self::Responder),
            value => Err(CellError::InvalidEnum {
                field: "binding role",
                value,
            }),
        }
    }
}

/// A peer's ML-DSA signature over the handshake and canonical cell context.
///
/// The signer and recipient keys are embedded in full, not merely by
/// fingerprint. Verification additionally compares them with the exact keys
/// authenticated by the completed Evelin handshake.
#[derive(Clone)]
pub struct ContextBindingFrame {
    version: u16,
    role: BindingRole,
    context_digest: ContextDigest,
    transcript_hash: [u8; 64],
    signer_identity: Box<[u8; ML_DSA_87_PK_LEN]>,
    peer_identity: Box<[u8; ML_DSA_87_PK_LEN]>,
    signature: SigSignature,
}

impl core::fmt::Debug for ContextBindingFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ContextBindingFrame")
            .field("version", &self.version)
            .field("role", &self.role)
            .field("context_digest", &self.context_digest)
            .finish_non_exhaustive()
    }
}

impl ContextBindingFrame {
    /// Sign a post-handshake binding as the local authenticated identity.
    pub fn sign(
        role: BindingRole,
        context: &CellSessionContext,
        handshake: &HandshakeOutput,
        local_identity: &SigSecretKey,
    ) -> Result<Self> {
        let context_digest = context.digest()?;
        let signer_identity = local_identity.public_key().to_bytes();
        let peer_identity = handshake.peer_identity.to_bytes();
        let message = binding_signature_digest(
            CELL_EXTENSION_VERSION,
            role,
            context_digest,
            &handshake.transcript_hash,
            &signer_identity,
            &peer_identity,
        );
        let signature = local_identity
            .sign(&message)
            .map_err(|_| CellError::SigningFailed)?;
        Ok(Self {
            version: CELL_EXTENSION_VERSION,
            role,
            context_digest,
            transcript_hash: handshake.transcript_hash,
            signer_identity,
            peer_identity,
            signature,
        })
    }

    /// Verify a remote binding against local policy and the completed handshake.
    ///
    /// This authenticates context; it does not derive keys. Callers must tear
    /// down the cell session on every error.
    pub fn verify_remote(
        &self,
        expected_role: BindingRole,
        expected_context: &CellSessionContext,
        handshake: &HandshakeOutput,
        local_identity: &SigPublicKey,
    ) -> Result<()> {
        if self.version != CELL_EXTENSION_VERSION {
            return Err(CellError::UnsupportedVersion {
                kind: "context binding",
                version: self.version,
            });
        }
        if self.role != expected_role {
            return Err(CellError::RoleMismatch);
        }
        let expected_digest = expected_context.digest()?;
        if !constant_time_equal(self.context_digest.as_bytes(), expected_digest.as_bytes()) {
            return Err(CellError::ContextDigestMismatch);
        }
        if !constant_time_equal(&self.transcript_hash, &handshake.transcript_hash) {
            return Err(CellError::TranscriptMismatch);
        }
        let authenticated_peer = handshake.peer_identity.to_bytes();
        if !constant_time_equal(self.signer_identity.as_ref(), authenticated_peer.as_ref()) {
            return Err(CellError::SignerIdentityMismatch);
        }
        let exact_local_identity = local_identity.to_bytes();
        if !constant_time_equal(self.peer_identity.as_ref(), exact_local_identity.as_ref()) {
            return Err(CellError::PeerIdentityMismatch);
        }
        let signer = SigPublicKey::from_bytes(&self.signer_identity)
            .map_err(|_| CellError::InvalidPublicKey)?;
        let message = binding_signature_digest(
            self.version,
            self.role,
            self.context_digest,
            &self.transcript_hash,
            &self.signer_identity,
            &self.peer_identity,
        );
        signer
            .verify(&message, &self.signature)
            .map_err(|_| CellError::SignatureInvalid)
    }

    /// Canonical fixed-size representation suitable for an authenticated record.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BINDING_FRAME_LEN);
        out.extend_from_slice(BINDING_MAGIC);
        put_u16(&mut out, self.version);
        out.push(self.role as u8);
        out.extend_from_slice(self.context_digest.as_bytes());
        out.extend_from_slice(&self.transcript_hash);
        out.extend_from_slice(self.signer_identity.as_ref());
        out.extend_from_slice(self.peer_identity.as_ref());
        out.extend_from_slice(self.signature.0.as_ref());
        debug_assert_eq!(out.len(), BINDING_FRAME_LEN);
        out
    }

    /// Decode a canonical frame. Signature and session-policy checks are
    /// intentionally performed by [`Self::verify_remote`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > BINDING_FRAME_LEN {
            return Err(CellError::FrameTooLarge {
                kind: "context binding",
                actual: bytes.len(),
                maximum: BINDING_FRAME_LEN,
            });
        }
        if bytes.len() < BINDING_FRAME_LEN {
            return Err(CellError::UnexpectedEof("context binding"));
        }
        let mut reader = Reader::new("context binding", bytes);
        if reader.fixed::<8>()? != *BINDING_MAGIC {
            return Err(CellError::InvalidMagic("context binding"));
        }
        let version = reader.u16()?;
        if version != CELL_EXTENSION_VERSION {
            return Err(CellError::UnsupportedVersion {
                kind: "context binding",
                version,
            });
        }
        let frame = Self {
            version,
            role: BindingRole::from_wire(reader.u8()?)?,
            context_digest: ContextDigest::from_bytes(reader.fixed()?),
            transcript_hash: reader.fixed()?,
            signer_identity: Box::new(reader.fixed()?),
            peer_identity: Box::new(reader.fixed()?),
            signature: SigSignature(Box::new(reader.fixed()?)),
        };
        reader.finish()?;
        SigPublicKey::from_bytes(&frame.signer_identity)
            .map_err(|_| CellError::InvalidPublicKey)?;
        SigPublicKey::from_bytes(&frame.peer_identity).map_err(|_| CellError::InvalidPublicKey)?;
        if frame.encode().as_slice() != bytes {
            return Err(CellError::NonCanonicalEncoding("context binding"));
        }
        Ok(frame)
    }

    /// Role asserted by the signer.
    pub fn role(&self) -> BindingRole {
        self.role
    }

    /// Context digest asserted by the signer.
    pub fn context_digest(&self) -> ContextDigest {
        self.context_digest
    }
}

fn binding_signature_digest(
    version: u16,
    role: BindingRole,
    context_digest: ContextDigest,
    transcript_hash: &[u8; 64],
    signer_identity: &[u8; ML_DSA_87_PK_LEN],
    peer_identity: &[u8; ML_DSA_87_PK_LEN],
) -> [u8; 64] {
    let mut payload = Vec::with_capacity(2 + 1 + 64 + 64 + 2 * ML_DSA_87_PK_LEN);
    put_u16(&mut payload, version);
    payload.push(role as u8);
    payload.extend_from_slice(context_digest.as_bytes());
    payload.extend_from_slice(transcript_hash);
    payload.extend_from_slice(signer_identity);
    payload.extend_from_slice(peer_identity);
    domain_hash(BINDING_SIGNATURE_DOMAIN, &payload)
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}
