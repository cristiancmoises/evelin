// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Pure codecs for the private fixed-export AF_UNIX backend protocol.
//!
//! This module defines only framing. It does not open sockets, spawn a
//! producer, access the filesystem, or interact with the public Evelin mux.

use std::fmt;

/// Exact header magic for PostgreSQL custom-format backends.
pub const FIXED_EXPORT_BACKEND_MAGIC: [u8; 8] = *b"EVFXPG01";
/// Exact header magic for Forgejo pax-tar backends.
pub const FIXED_EXPORT_BACKEND_FORGEJO_TAR_MAGIC: [u8; 8] = *b"EVFXFJ01";
/// Backend protocol version implemented by this codec.
pub const FIXED_EXPORT_BACKEND_VERSION: u16 = 1;
/// PostgreSQL custom-format registry value.
pub const FIXED_EXPORT_BACKEND_FORMAT_POSTGRESQL_CUSTOM: u16 = 1;
/// Forgejo pax-tar registry value.
pub const FIXED_EXPORT_BACKEND_FORMAT_FORGEJO_TAR_PAX: u16 = 2;
/// Exact encoded header length.
pub const FIXED_EXPORT_BACKEND_HEADER_LEN: usize = 44;
/// Length-prefix size shared by data and terminal frames.
pub const FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN: usize = 4;
/// Maximum payload carried by one backend data frame.
pub const FIXED_EXPORT_BACKEND_MAX_DATA_LEN: usize = 1_048_576;
/// Exact encoded terminal-frame length, including its zero length prefix.
pub const FIXED_EXPORT_BACKEND_TERMINAL_LEN: usize = 48;

/// Format carried by the private backend protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum FixedExportBackendFormat {
    PostgreSqlCustom = FIXED_EXPORT_BACKEND_FORMAT_POSTGRESQL_CUSTOM,
    ForgejoTarPax = FIXED_EXPORT_BACKEND_FORMAT_FORGEJO_TAR_PAX,
}

impl FixedExportBackendFormat {
    const fn wire_value(self) -> u16 {
        self as u16
    }

    fn magic(self) -> [u8; 8] {
        match self {
            Self::PostgreSqlCustom => FIXED_EXPORT_BACKEND_MAGIC,
            Self::ForgejoTarPax => FIXED_EXPORT_BACKEND_FORGEJO_TAR_MAGIC,
        }
    }

    fn from_wire(value: u16) -> Result<Self, FixedExportBackendCodecError> {
        match value {
            FIXED_EXPORT_BACKEND_FORMAT_POSTGRESQL_CUSTOM => Ok(Self::PostgreSqlCustom),
            FIXED_EXPORT_BACKEND_FORMAT_FORGEJO_TAR_PAX => Ok(Self::ForgejoTarPax),
            _ => Err(FixedExportBackendCodecError::UnsupportedFormat),
        }
    }
}

/// Canonical backend header. Magic and registry value must identify the same
/// format, preventing cross-format confusion before any data is forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedExportBackendHeader {
    pub format: FixedExportBackendFormat,
    pub definition_sha256: [u8; 32],
}

/// Terminal status produced by the local fixed-export helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum FixedExportBackendStatus {
    Success = 0,
    ProducerFailed = 1,
    HelperIoFailure = 2,
    Cancelled = 3,
}

impl FixedExportBackendStatus {
    /// Return the stable big-endian wire registry value.
    pub const fn wire_value(self) -> u16 {
        self as u16
    }

    fn from_wire(value: u16) -> Result<Self, FixedExportBackendCodecError> {
        match value {
            0 => Ok(Self::Success),
            1 => Ok(Self::ProducerFailed),
            2 => Ok(Self::HelperIoFailure),
            3 => Ok(Self::Cancelled),
            _ => Err(FixedExportBackendCodecError::InvalidStatus),
        }
    }
}

/// Canonical terminal metadata. The digest covers only data-frame payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedExportBackendTerminal {
    pub status: FixedExportBackendStatus,
    pub total_bytes: u64,
    pub stdout_sha256: [u8; 32],
}

/// A decoded complete backend frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedExportBackendFrame<'a> {
    Data(&'a [u8]),
    Terminal(FixedExportBackendTerminal),
}

/// Information obtained from the four-byte frame prefix.
///
/// An asynchronous reader can read exactly four bytes, decode this value,
/// then read either `len` data bytes or the remaining 44 terminal bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedExportBackendFramePrefix {
    Data { len: usize },
    Terminal,
}

/// Backend codec failures. Variants intentionally contain no peer-controlled
/// bytes or values, making Display and Debug safe for sanitized diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedExportBackendCodecError {
    Truncated,
    TrailingBytes,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedFormat,
    EmptyDataFrame,
    DataFrameTooLarge,
    InvalidStatus,
    NonZeroReserved,
}

impl fmt::Display for FixedExportBackendCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated fixed-export backend frame",
            Self::TrailingBytes => "trailing bytes in fixed-export backend frame",
            Self::InvalidMagic => "invalid fixed-export backend magic",
            Self::UnsupportedVersion => "unsupported fixed-export backend version",
            Self::UnsupportedFormat => "unsupported fixed-export backend format",
            Self::EmptyDataFrame => "empty fixed-export backend data frame",
            Self::DataFrameTooLarge => "oversized fixed-export backend data frame",
            Self::InvalidStatus => "invalid fixed-export backend status",
            Self::NonZeroReserved => "nonzero fixed-export backend reserved field",
        })
    }
}

impl std::error::Error for FixedExportBackendCodecError {}

/// Encode the exact 44-byte canonical backend header.
pub fn encode_fixed_export_backend_header(
    header: &FixedExportBackendHeader,
) -> [u8; FIXED_EXPORT_BACKEND_HEADER_LEN] {
    let mut encoded = [0u8; FIXED_EXPORT_BACKEND_HEADER_LEN];
    encoded[0..8].copy_from_slice(&header.format.magic());
    encoded[8..10].copy_from_slice(&FIXED_EXPORT_BACKEND_VERSION.to_be_bytes());
    encoded[10..12].copy_from_slice(&header.format.wire_value().to_be_bytes());
    encoded[12..44].copy_from_slice(&header.definition_sha256);
    encoded
}

/// Decode an exact canonical backend header.
pub fn decode_fixed_export_backend_header(
    encoded: &[u8],
) -> Result<FixedExportBackendHeader, FixedExportBackendCodecError> {
    require_exact_len(encoded, FIXED_EXPORT_BACKEND_HEADER_LEN)?;
    if decode_u16(encoded, 8)? != FIXED_EXPORT_BACKEND_VERSION {
        return Err(FixedExportBackendCodecError::UnsupportedVersion);
    }
    let format = FixedExportBackendFormat::from_wire(decode_u16(encoded, 10)?)?;
    if encoded.get(0..8) != Some(format.magic().as_slice()) {
        return Err(FixedExportBackendCodecError::InvalidMagic);
    }
    let definition_sha256 = decode_array_32(encoded, 12)?;
    Ok(FixedExportBackendHeader {
        format,
        definition_sha256,
    })
}

/// Decode the exact four-byte prefix needed by an incremental reader.
pub fn decode_fixed_export_backend_frame_prefix(
    encoded: &[u8],
) -> Result<FixedExportBackendFramePrefix, FixedExportBackendCodecError> {
    require_exact_len(encoded, FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN)?;
    let len = usize::try_from(decode_u32(encoded, 0)?)
        .map_err(|_| FixedExportBackendCodecError::DataFrameTooLarge)?;
    if len == 0 {
        return Ok(FixedExportBackendFramePrefix::Terminal);
    }
    if len > FIXED_EXPORT_BACKEND_MAX_DATA_LEN {
        return Err(FixedExportBackendCodecError::DataFrameTooLarge);
    }
    Ok(FixedExportBackendFramePrefix::Data { len })
}

/// Encode one nonempty data frame, including its four-byte length prefix.
pub fn encode_fixed_export_backend_data_frame(
    data: &[u8],
) -> Result<Vec<u8>, FixedExportBackendCodecError> {
    if data.is_empty() {
        return Err(FixedExportBackendCodecError::EmptyDataFrame);
    }
    if data.len() > FIXED_EXPORT_BACKEND_MAX_DATA_LEN {
        return Err(FixedExportBackendCodecError::DataFrameTooLarge);
    }
    let encoded_len = FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN
        .checked_add(data.len())
        .ok_or(FixedExportBackendCodecError::DataFrameTooLarge)?;
    let wire_len =
        u32::try_from(data.len()).map_err(|_| FixedExportBackendCodecError::DataFrameTooLarge)?;
    let mut encoded = Vec::with_capacity(encoded_len);
    encoded.extend_from_slice(&wire_len.to_be_bytes());
    encoded.extend_from_slice(data);
    Ok(encoded)
}

/// Encode the exact 48-byte canonical terminal frame.
pub fn encode_fixed_export_backend_terminal(
    terminal: &FixedExportBackendTerminal,
) -> [u8; FIXED_EXPORT_BACKEND_TERMINAL_LEN] {
    let mut encoded = [0u8; FIXED_EXPORT_BACKEND_TERMINAL_LEN];
    encoded[4..6].copy_from_slice(&terminal.status.wire_value().to_be_bytes());
    encoded[6..8].copy_from_slice(&0u16.to_be_bytes());
    encoded[8..16].copy_from_slice(&terminal.total_bytes.to_be_bytes());
    encoded[16..48].copy_from_slice(&terminal.stdout_sha256);
    encoded
}

/// Decode one complete data or terminal frame from an exact byte slice.
pub fn decode_fixed_export_backend_frame(
    encoded: &[u8],
) -> Result<FixedExportBackendFrame<'_>, FixedExportBackendCodecError> {
    if encoded.len() < FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN {
        return Err(FixedExportBackendCodecError::Truncated);
    }
    let prefix = decode_fixed_export_backend_frame_prefix(
        encoded
            .get(0..FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN)
            .ok_or(FixedExportBackendCodecError::Truncated)?,
    )?;
    match prefix {
        FixedExportBackendFramePrefix::Data { len } => {
            let expected = FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN
                .checked_add(len)
                .ok_or(FixedExportBackendCodecError::DataFrameTooLarge)?;
            require_exact_len(encoded, expected)?;
            let data = encoded
                .get(FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN..expected)
                .ok_or(FixedExportBackendCodecError::Truncated)?;
            Ok(FixedExportBackendFrame::Data(data))
        }
        FixedExportBackendFramePrefix::Terminal => {
            require_exact_len(encoded, FIXED_EXPORT_BACKEND_TERMINAL_LEN)?;
            let status = FixedExportBackendStatus::from_wire(decode_u16(encoded, 4)?)?;
            if decode_u16(encoded, 6)? != 0 {
                return Err(FixedExportBackendCodecError::NonZeroReserved);
            }
            let total_bytes = decode_u64(encoded, 8)?;
            let stdout_sha256 = decode_array_32(encoded, 16)?;
            Ok(FixedExportBackendFrame::Terminal(
                FixedExportBackendTerminal {
                    status,
                    total_bytes,
                    stdout_sha256,
                },
            ))
        }
    }
}

fn require_exact_len(encoded: &[u8], expected: usize) -> Result<(), FixedExportBackendCodecError> {
    if encoded.len() < expected {
        Err(FixedExportBackendCodecError::Truncated)
    } else if encoded.len() > expected {
        Err(FixedExportBackendCodecError::TrailingBytes)
    } else {
        Ok(())
    }
}

fn decode_u16(encoded: &[u8], offset: usize) -> Result<u16, FixedExportBackendCodecError> {
    let end = offset
        .checked_add(2)
        .ok_or(FixedExportBackendCodecError::Truncated)?;
    let bytes: [u8; 2] = encoded
        .get(offset..end)
        .ok_or(FixedExportBackendCodecError::Truncated)?
        .try_into()
        .map_err(|_| FixedExportBackendCodecError::Truncated)?;
    Ok(u16::from_be_bytes(bytes))
}

fn decode_u32(encoded: &[u8], offset: usize) -> Result<u32, FixedExportBackendCodecError> {
    let end = offset
        .checked_add(4)
        .ok_or(FixedExportBackendCodecError::Truncated)?;
    let bytes: [u8; 4] = encoded
        .get(offset..end)
        .ok_or(FixedExportBackendCodecError::Truncated)?
        .try_into()
        .map_err(|_| FixedExportBackendCodecError::Truncated)?;
    Ok(u32::from_be_bytes(bytes))
}

fn decode_u64(encoded: &[u8], offset: usize) -> Result<u64, FixedExportBackendCodecError> {
    let end = offset
        .checked_add(8)
        .ok_or(FixedExportBackendCodecError::Truncated)?;
    let bytes: [u8; 8] = encoded
        .get(offset..end)
        .ok_or(FixedExportBackendCodecError::Truncated)?
        .try_into()
        .map_err(|_| FixedExportBackendCodecError::Truncated)?;
    Ok(u64::from_be_bytes(bytes))
}

fn decode_array_32(
    encoded: &[u8],
    offset: usize,
) -> Result<[u8; 32], FixedExportBackendCodecError> {
    let end = offset
        .checked_add(32)
        .ok_or(FixedExportBackendCodecError::Truncated)?;
    encoded
        .get(offset..end)
        .ok_or(FixedExportBackendCodecError::Truncated)?
        .try_into()
        .map_err(|_| FixedExportBackendCodecError::Truncated)
}
