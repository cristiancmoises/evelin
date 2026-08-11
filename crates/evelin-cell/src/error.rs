// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Typed failures for cell context and identity validation.

/// Result type returned by this crate.
pub type Result<T> = core::result::Result<T, CellError>;

/// A field in a session context whose value did not exactly match policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ContextField {
    ExtensionVersion,
    EvelinProtocolVersion,
    DeviceId,
    CellId,
    InstanceId,
    CellType,
    Backend,
    PolicyDigest,
    PolicyGeneration,
    TemplateDigest,
    TemplateGeneration,
    SourceCell,
    DestinationService,
    RequestedCapabilities,
    GrantedCapabilities,
    Transport,
    BootNonce,
    RollbackCounter,
    ChannelPurpose,
}

/// A delegated-identity claim whose value did not exactly match policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ManifestField {
    SubjectIdentity,
    CellId,
    CellType,
    Backend,
    PolicyDigest,
    PolicyGeneration,
    TemplateDigest,
    TemplateGeneration,
    Capabilities,
    RollbackCounter,
}

/// All errors produced by the separately versioned cell extension.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum CellError {
    #[error("{kind} frame is too large: {actual} bytes (maximum {maximum})")]
    FrameTooLarge {
        kind: &'static str,
        actual: usize,
        maximum: usize,
    },

    #[error("truncated {0} frame")]
    UnexpectedEof(&'static str),

    #[error("trailing bytes in {0} frame")]
    TrailingData(&'static str),

    #[error("invalid {0} frame magic")]
    InvalidMagic(&'static str),

    #[error("unsupported {kind} version {version}")]
    UnsupportedVersion { kind: &'static str, version: u16 },

    #[error("invalid {field} enum value {value}")]
    InvalidEnum { field: &'static str, value: u8 },

    #[error("{field} is not a canonical bounded identifier")]
    InvalidIdentifier { field: &'static str },

    #[error("{field} contains too many capabilities: {actual} (maximum {maximum})")]
    TooManyCapabilities {
        field: &'static str,
        actual: usize,
        maximum: usize,
    },

    #[error("{0} capabilities are not strictly sorted and unique")]
    NonCanonicalCapabilities(&'static str),

    #[error("wildcard capabilities are forbidden")]
    WildcardCapability,

    #[error("a granted capability was not requested")]
    GrantedCapabilityNotRequested,

    #[error("{0} must not be all zeroes")]
    ZeroValue(&'static str),

    #[error("{0} must be nonzero")]
    ZeroGeneration(&'static str),

    #[error("session context differs in {0:?}")]
    ContextMismatch(ContextField),

    #[error("context-binding digest does not match local policy")]
    ContextDigestMismatch,

    #[error("context-binding role does not match the expected remote role")]
    RoleMismatch,

    #[error("context binding does not match the authenticated handshake transcript")]
    TranscriptMismatch,

    #[error("context-binding signer is not the authenticated handshake peer")]
    SignerIdentityMismatch,

    #[error("context-binding recipient is not the exact local handshake identity")]
    PeerIdentityMismatch,

    #[error("invalid ML-DSA public key")]
    InvalidPublicKey,

    #[error("unsupported delegated-identity signature algorithm {0}")]
    UnsupportedSignatureAlgorithm(u16),

    #[error("ML-DSA signing failed")]
    SigningFailed,

    #[error("ML-DSA signature verification failed")]
    SignatureInvalid,

    #[error("delegated identity was not issued by the configured trust root")]
    UntrustedIssuer,

    #[error("delegated identity is not valid yet")]
    IdentityNotYetValid,

    #[error("delegated identity has expired")]
    IdentityExpired,

    #[error("delegated identity validity interval is malformed")]
    InvalidValidityWindow,

    #[error("delegated identity lifetime exceeds policy")]
    IdentityLifetimeExceeded,

    #[error("delegated identity issuance generation is stale")]
    StaleIssuanceGeneration,

    #[error("delegated identity rollback counter is stale")]
    StaleRollbackCounter,

    #[error("delegated identity has been revoked")]
    IdentityRevoked,

    #[error("delegated identity differs in {0:?}")]
    ManifestMismatch(ManifestField),

    #[error("decoded {0} frame was not canonical")]
    NonCanonicalEncoding(&'static str),
}
