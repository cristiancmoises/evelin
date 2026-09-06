// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Pure wire codecs for the fixed-export v2 channel.
//!
//! The client selects only a server-defined producer identifier and pins the
//! expected output format and producer-definition digest. It cannot supply a
//! command, path, argument vector, environment, or credential through this
//! protocol.

use std::fmt;

pub mod backend;
#[cfg(target_os = "linux")]
pub mod client;
pub mod forgejo_policy;
#[cfg(target_os = "linux")]
pub mod forgejo_tar;
#[cfg(unix)]
pub mod server;
#[cfg(target_os = "linux")]
pub mod staging;

/// Wire-protocol channel-type string. Keep stable.
pub const FIXED_EXPORT_CHANNEL_TYPE: &str = "fixed-export-v2@evelin.securityops.co";
/// Terminal server-to-client result request type. Keep stable.
pub const FIXED_EXPORT_RESULT_REQUEST_TYPE: &str = "fixed-export-result@evelin.securityops.co";
/// Client-to-server durable-commit request type. Keep stable.
pub const FIXED_EXPORT_COMMIT_REQUEST_TYPE: &str = "fixed-export-commit@evelin.securityops.co";
/// Server-to-client acknowledgement bound to the unpredictable commit challenge.
pub const FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE: &str =
    "fixed-export-commit-ack@evelin.securityops.co";

/// Version implemented by these codecs.
pub const FIXED_EXPORT_VERSION: u16 = 2;
/// Fixed bytes in an open message, excluding its producer identifier.
pub const FIXED_EXPORT_OPEN_BASE_LEN: usize = 48;
/// Exact result-message length.
pub const FIXED_EXPORT_RESULT_LEN: usize = 80;
/// Exact commit-message length.
pub const FIXED_EXPORT_COMMIT_LEN: usize = 76;
/// Exact commit-acknowledgement length.
pub const FIXED_EXPORT_COMMIT_ACK_LEN: usize = 108;
/// Maximum encoded producer-identifier length.
pub const FIXED_EXPORT_MAX_PRODUCER_ID_LEN: usize = 64;

/// A server-defined fixed-export output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum FixedExportFormat {
    /// PostgreSQL custom-format logical dump (`pg_dump --format=custom`).
    PostgreSqlCustom = 1,
    /// Uncompressed POSIX pax archive of the fixed Forgejo data allow-list.
    ForgejoTarPax = 2,
}

impl FixedExportFormat {
    /// Return the stable wire registry value.
    pub const fn wire_value(self) -> u16 {
        self as u16
    }

    pub fn from_wire(value: u16) -> Result<Self, FixedExportCodecError> {
        match value {
            1 => Ok(Self::PostgreSqlCustom),
            2 => Ok(Self::ForgejoTarPax),
            _ => Err(FixedExportCodecError::UnsupportedFormat),
        }
    }
}

/// Terminal status sent by the fixed producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum FixedExportStatus {
    Success = 0,
    BackendUnavailable = 1,
    ProducerFailed = 2,
    OutputLimitExceeded = 3,
    IdleTimeout = 4,
    WallClockTimeout = 5,
    ServerIoFailure = 6,
    OperatorCancellation = 7,
}

impl FixedExportStatus {
    /// Return the stable wire registry value.
    pub const fn wire_value(self) -> u16 {
        self as u16
    }

    fn from_wire(value: u16) -> Result<Self, FixedExportCodecError> {
        match value {
            0 => Ok(Self::Success),
            1 => Ok(Self::BackendUnavailable),
            2 => Ok(Self::ProducerFailed),
            3 => Ok(Self::OutputLimitExceeded),
            4 => Ok(Self::IdleTimeout),
            5 => Ok(Self::WallClockTimeout),
            6 => Ok(Self::ServerIoFailure),
            7 => Ok(Self::OperatorCancellation),
            _ => Err(FixedExportCodecError::InvalidStatus),
        }
    }
}

/// Decoded fixed-export channel-open parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedExportOpen {
    /// Opaque identifier mapped to a fixed producer by server policy.
    pub producer_id: String,
    /// Format the client requires before accepting any output.
    pub expected_format: FixedExportFormat,
    /// Hard client-side upper bound; zero is never valid.
    pub client_max_bytes: u64,
    /// Digest of the exact server-side producer definition the client expects.
    pub expected_definition_sha256: [u8; 32],
}

/// Decoded terminal result parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedExportResult {
    pub status: FixedExportStatus,
    pub format: FixedExportFormat,
    pub total_bytes: u64,
    /// SHA-256 over only the bytes carried in Data messages.
    pub stdout_sha256: [u8; 32],
    /// Digest of the server-side fixed producer definition actually used.
    pub definition_sha256: [u8; 32],
}

/// Decoded durable-commit parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedExportCommit {
    pub total_bytes: u64,
    /// SHA-256 over only the bytes carried in Data messages.
    pub stdout_sha256: [u8; 32],
    /// Unpredictable per-export challenge generated only after local validation.
    pub challenge: [u8; 32],
}

/// Server acknowledgement cryptographically bound to one exact commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedExportCommitAck {
    pub total_bytes: u64,
    pub stdout_sha256: [u8; 32],
    pub definition_sha256: [u8; 32],
    pub challenge: [u8; 32],
}

/// Public codec failures. Variants deliberately carry no peer-controlled or
/// policy-sensitive values, so displaying an error cannot disclose them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedExportCodecError {
    Truncated,
    TrailingBytes,
    UnsupportedVersion,
    NonZeroFlags,
    InvalidProducerIdLength,
    InvalidProducerId,
    UnsupportedFormat,
    ZeroClientMaxBytes,
    InvalidStatus,
    NonZeroReserved,
}

impl fmt::Display for FixedExportCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated fixed-export parameters",
            Self::TrailingBytes => "trailing bytes in fixed-export parameters",
            Self::UnsupportedVersion => "unsupported fixed-export version",
            Self::NonZeroFlags => "unsupported fixed-export flags",
            Self::InvalidProducerIdLength => "invalid fixed-export producer identifier length",
            Self::InvalidProducerId => "invalid fixed-export producer identifier",
            Self::UnsupportedFormat => "unsupported fixed-export format",
            Self::ZeroClientMaxBytes => "fixed-export byte limit must be nonzero",
            Self::InvalidStatus => "invalid fixed-export result status",
            Self::NonZeroReserved => "nonzero fixed-export reserved field",
        })
    }
}

impl std::error::Error for FixedExportCodecError {}

/// Encode canonical fixed-export channel-open parameters.
pub fn encode_fixed_export_open(open: &FixedExportOpen) -> Result<Vec<u8>, FixedExportCodecError> {
    let producer_id = open.producer_id.as_bytes();
    validate_producer_id(producer_id)?;
    if open.client_max_bytes == 0 {
        return Err(FixedExportCodecError::ZeroClientMaxBytes);
    }

    let capacity = FIXED_EXPORT_OPEN_BASE_LEN
        .checked_add(producer_id.len())
        .ok_or(FixedExportCodecError::InvalidProducerIdLength)?;
    let mut encoded = Vec::with_capacity(capacity);
    encoded.extend_from_slice(&FIXED_EXPORT_VERSION.to_be_bytes());
    encoded.extend_from_slice(&0u16.to_be_bytes());
    encoded.extend_from_slice(&(producer_id.len() as u16).to_be_bytes());
    encoded.extend_from_slice(producer_id);
    encoded.extend_from_slice(&open.expected_format.wire_value().to_be_bytes());
    encoded.extend_from_slice(&open.client_max_bytes.to_be_bytes());
    encoded.extend_from_slice(&open.expected_definition_sha256);
    debug_assert_eq!(encoded.len(), capacity);
    Ok(encoded)
}

/// Decode and fully validate fixed-export channel-open parameters.
pub fn decode_fixed_export_open(encoded: &[u8]) -> Result<FixedExportOpen, FixedExportCodecError> {
    let mut decoder = Decoder::new(encoded);
    require_version(decoder.u16()?)?;
    if decoder.u16()? != 0 {
        return Err(FixedExportCodecError::NonZeroFlags);
    }

    let producer_id_len = usize::from(decoder.u16()?);
    if !(1..=FIXED_EXPORT_MAX_PRODUCER_ID_LEN).contains(&producer_id_len) {
        return Err(FixedExportCodecError::InvalidProducerIdLength);
    }
    let producer_id_bytes = decoder.take(producer_id_len)?;
    validate_producer_id(producer_id_bytes)?;
    let producer_id = String::from_utf8(producer_id_bytes.to_vec())
        .map_err(|_| FixedExportCodecError::InvalidProducerId)?;

    let expected_format = FixedExportFormat::from_wire(decoder.u16()?)?;
    let client_max_bytes = decoder.u64()?;
    if client_max_bytes == 0 {
        return Err(FixedExportCodecError::ZeroClientMaxBytes);
    }
    let expected_definition_sha256 = decoder.array_32()?;
    decoder.finish()?;

    Ok(FixedExportOpen {
        producer_id,
        expected_format,
        client_max_bytes,
        expected_definition_sha256,
    })
}

/// Encode canonical terminal result parameters.
pub fn encode_fixed_export_result(result: &FixedExportResult) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(FIXED_EXPORT_RESULT_LEN);
    encoded.extend_from_slice(&FIXED_EXPORT_VERSION.to_be_bytes());
    encoded.extend_from_slice(&result.status.wire_value().to_be_bytes());
    encoded.extend_from_slice(&result.format.wire_value().to_be_bytes());
    encoded.extend_from_slice(&0u16.to_be_bytes());
    encoded.extend_from_slice(&result.total_bytes.to_be_bytes());
    encoded.extend_from_slice(&result.stdout_sha256);
    encoded.extend_from_slice(&result.definition_sha256);
    debug_assert_eq!(encoded.len(), FIXED_EXPORT_RESULT_LEN);
    encoded
}

/// Decode and fully validate terminal result parameters.
pub fn decode_fixed_export_result(
    encoded: &[u8],
) -> Result<FixedExportResult, FixedExportCodecError> {
    let mut decoder = Decoder::new(encoded);
    require_version(decoder.u16()?)?;
    let status = FixedExportStatus::from_wire(decoder.u16()?)?;
    let format = FixedExportFormat::from_wire(decoder.u16()?)?;
    if decoder.u16()? != 0 {
        return Err(FixedExportCodecError::NonZeroReserved);
    }
    let total_bytes = decoder.u64()?;
    let stdout_sha256 = decoder.array_32()?;
    let definition_sha256 = decoder.array_32()?;
    decoder.finish()?;

    Ok(FixedExportResult {
        status,
        format,
        total_bytes,
        stdout_sha256,
        definition_sha256,
    })
}

/// Encode canonical durable-commit parameters.
pub fn encode_fixed_export_commit(commit: &FixedExportCommit) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(FIXED_EXPORT_COMMIT_LEN);
    encoded.extend_from_slice(&FIXED_EXPORT_VERSION.to_be_bytes());
    encoded.extend_from_slice(&0u16.to_be_bytes());
    encoded.extend_from_slice(&commit.total_bytes.to_be_bytes());
    encoded.extend_from_slice(&commit.stdout_sha256);
    encoded.extend_from_slice(&commit.challenge);
    debug_assert_eq!(encoded.len(), FIXED_EXPORT_COMMIT_LEN);
    encoded
}

/// Decode and fully validate durable-commit parameters.
pub fn decode_fixed_export_commit(
    encoded: &[u8],
) -> Result<FixedExportCommit, FixedExportCodecError> {
    let mut decoder = Decoder::new(encoded);
    require_version(decoder.u16()?)?;
    if decoder.u16()? != 0 {
        return Err(FixedExportCodecError::NonZeroReserved);
    }
    let total_bytes = decoder.u64()?;
    let stdout_sha256 = decoder.array_32()?;
    let challenge = decoder.array_32()?;
    decoder.finish()?;

    Ok(FixedExportCommit {
        total_bytes,
        stdout_sha256,
        challenge,
    })
}

/// Encode a canonical, challenge-bound durable-commit acknowledgement.
pub fn encode_fixed_export_commit_ack(ack: &FixedExportCommitAck) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(FIXED_EXPORT_COMMIT_ACK_LEN);
    encoded.extend_from_slice(&FIXED_EXPORT_VERSION.to_be_bytes());
    encoded.extend_from_slice(&0u16.to_be_bytes());
    encoded.extend_from_slice(&ack.total_bytes.to_be_bytes());
    encoded.extend_from_slice(&ack.stdout_sha256);
    encoded.extend_from_slice(&ack.definition_sha256);
    encoded.extend_from_slice(&ack.challenge);
    debug_assert_eq!(encoded.len(), FIXED_EXPORT_COMMIT_ACK_LEN);
    encoded
}

/// Decode and fully validate a durable-commit acknowledgement.
pub fn decode_fixed_export_commit_ack(
    encoded: &[u8],
) -> Result<FixedExportCommitAck, FixedExportCodecError> {
    let mut decoder = Decoder::new(encoded);
    require_version(decoder.u16()?)?;
    if decoder.u16()? != 0 {
        return Err(FixedExportCodecError::NonZeroReserved);
    }
    let total_bytes = decoder.u64()?;
    let stdout_sha256 = decoder.array_32()?;
    let definition_sha256 = decoder.array_32()?;
    let challenge = decoder.array_32()?;
    decoder.finish()?;

    Ok(FixedExportCommitAck {
        total_bytes,
        stdout_sha256,
        definition_sha256,
        challenge,
    })
}

fn require_version(version: u16) -> Result<(), FixedExportCodecError> {
    if version == FIXED_EXPORT_VERSION {
        Ok(())
    } else {
        Err(FixedExportCodecError::UnsupportedVersion)
    }
}

fn validate_producer_id(producer_id: &[u8]) -> Result<(), FixedExportCodecError> {
    if !(1..=FIXED_EXPORT_MAX_PRODUCER_ID_LEN).contains(&producer_id.len()) {
        return Err(FixedExportCodecError::InvalidProducerIdLength);
    }
    if !producer_id[0].is_ascii_lowercase() && !producer_id[0].is_ascii_digit() {
        return Err(FixedExportCodecError::InvalidProducerId);
    }
    if !producer_id[1..].iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    }) {
        return Err(FixedExportCodecError::InvalidProducerId);
    }
    Ok(())
}

struct Decoder<'a> {
    encoded: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    const fn new(encoded: &'a [u8]) -> Self {
        Self {
            encoded,
            position: 0,
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], FixedExportCodecError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(FixedExportCodecError::Truncated)?;
        let bytes = self
            .encoded
            .get(self.position..end)
            .ok_or(FixedExportCodecError::Truncated)?;
        self.position = end;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16, FixedExportCodecError> {
        let bytes: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| FixedExportCodecError::Truncated)?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, FixedExportCodecError> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| FixedExportCodecError::Truncated)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn array_32(&mut self) -> Result<[u8; 32], FixedExportCodecError> {
        self.take(32)?
            .try_into()
            .map_err(|_| FixedExportCodecError::Truncated)
    }

    fn finish(self) -> Result<(), FixedExportCodecError> {
        if self.position == self.encoded.len() {
            Ok(())
        } else {
            Err(FixedExportCodecError::TrailingBytes)
        }
    }
}
