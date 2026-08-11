// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Canonical, bounded description of one authenticated cell session.

use crate::codec::{Reader, domain_hash, put_text, put_u16, put_u64};
use crate::{CellError, ContextField, Result};

const CONTEXT_MAGIC: &[u8; 8] = b"EVCCTX01";
const CONTEXT_DIGEST_DOMAIN: &[u8] = b"evelin-cell/v1/context-digest\0";
pub(crate) const MAX_IDENTIFIER_LEN: usize = 128;

/// Version of the extension encoding implemented by this crate.
///
/// This is independent of Evelin's protocol-v1/protocol-v2 wire version.
pub const CELL_EXTENSION_VERSION: u16 = 1;

/// Maximum accepted canonical context size.
pub const CELL_CONTEXT_MAX_LEN: usize = 8 * 1024;

/// Maximum number of requested or granted capabilities.
pub const MAX_CAPABILITIES: usize = 32;

/// Maximum length of one capability identifier.
pub const MAX_CAPABILITY_LEN: usize = 96;

/// SHA-512 digest of a domain-separated canonical session context.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ContextDigest([u8; 64]);

impl ContextDigest {
    /// Borrow the fixed-size digest bytes.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}

/// Evelin handshake wire version to which the post-handshake context refers.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u16)]
pub enum EvelinProtocolVersion {
    V1 = 1,
    V2 = 2,
}

impl EvelinProtocolVersion {
    fn from_wire(value: u16) -> Result<Self> {
        match value {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            version => Err(CellError::UnsupportedVersion {
                kind: "Evelin protocol",
                version,
            }),
        }
    }
}

/// Declared cell role. This is policy metadata, not an isolation boundary.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum CellType {
    App = 1,
    DisposableApp = 2,
    Development = 3,
    OperatorLab = 4,
    Vault = 5,
    Update = 6,
    Network = 7,
    Firewall = 8,
    Tor = 9,
    Vpn = 10,
    Usb = 11,
    Audit = 12,
    Quarantine = 13,
    Rescue = 14,
    UserDefined = 15,
}

impl CellType {
    pub(crate) fn from_wire(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::App),
            2 => Ok(Self::DisposableApp),
            3 => Ok(Self::Development),
            4 => Ok(Self::OperatorLab),
            5 => Ok(Self::Vault),
            6 => Ok(Self::Update),
            7 => Ok(Self::Network),
            8 => Ok(Self::Firewall),
            9 => Ok(Self::Tor),
            10 => Ok(Self::Vpn),
            11 => Ok(Self::Usb),
            12 => Ok(Self::Audit),
            13 => Ok(Self::Quarantine),
            14 => Ok(Self::Rescue),
            15 => Ok(Self::UserDefined),
            value => Err(CellError::InvalidEnum {
                field: "cell type",
                value,
            }),
        }
    }
}

/// Effective isolation backend. There is deliberately no `auto` value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Backend {
    Esquema = 1,
    Microvm = 2,
    DisposableEsquema = 3,
    DisposableMicrovm = 4,
}

impl Backend {
    pub(crate) fn from_wire(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Esquema),
            2 => Ok(Self::Microvm),
            3 => Ok(Self::DisposableEsquema),
            4 => Ok(Self::DisposableMicrovm),
            value => Err(CellError::InvalidEnum {
                field: "backend",
                value,
            }),
        }
    }
}

/// Authenticated byte-stream transport used by the cell session.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Transport {
    Unix = 1,
    Vsock = 2,
    VirtioSerial = 3,
    InheritedFd = 4,
    Tcp = 5,
}

impl Transport {
    fn from_wire(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Unix),
            2 => Ok(Self::Vsock),
            3 => Ok(Self::VirtioSerial),
            4 => Ok(Self::InheritedFd),
            5 => Ok(Self::Tcp),
            value => Err(CellError::InvalidEnum {
                field: "transport",
                value,
            }),
        }
    }
}

/// Security-sensitive facts on which both cell peers must exactly agree.
///
/// Identifiers and capabilities are bounded lower-case ASCII tokens. Capability
/// vectors must already be strictly sorted and duplicate-free; the decoder
/// rejects alternative representations rather than normalizing attacker input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CellSessionContext {
    pub extension_version: u16,
    pub evelin_protocol_version: EvelinProtocolVersion,
    pub device_id: [u8; 32],
    pub cell_id: String,
    pub instance_id: [u8; 32],
    pub cell_type: CellType,
    pub backend: Backend,
    pub policy_digest: [u8; 32],
    pub policy_generation: u64,
    pub template_digest: [u8; 32],
    pub template_generation: u64,
    pub source_cell: String,
    pub destination_service: String,
    pub requested_capabilities: Vec<String>,
    pub granted_capabilities: Vec<String>,
    pub transport: Transport,
    pub boot_nonce: [u8; 32],
    pub rollback_counter: u64,
    pub channel_purpose: String,
}

impl CellSessionContext {
    /// Validate all structural and mandatory invariants.
    pub fn validate(&self) -> Result<()> {
        if self.extension_version != CELL_EXTENSION_VERSION {
            return Err(CellError::UnsupportedVersion {
                kind: "cell context",
                version: self.extension_version,
            });
        }
        require_nonzero("device ID", &self.device_id)?;
        require_identifier("cell ID", &self.cell_id, MAX_IDENTIFIER_LEN)?;
        require_nonzero("instance ID", &self.instance_id)?;
        require_nonzero("policy digest", &self.policy_digest)?;
        if self.policy_generation == 0 {
            return Err(CellError::ZeroGeneration("policy generation"));
        }
        require_nonzero("template digest", &self.template_digest)?;
        if self.template_generation == 0 {
            return Err(CellError::ZeroGeneration("template generation"));
        }
        require_identifier("source cell", &self.source_cell, MAX_IDENTIFIER_LEN)?;
        require_identifier(
            "destination service",
            &self.destination_service,
            MAX_IDENTIFIER_LEN,
        )?;
        validate_capabilities("requested", &self.requested_capabilities)?;
        validate_capabilities("granted", &self.granted_capabilities)?;
        for capability in &self.granted_capabilities {
            if self
                .requested_capabilities
                .binary_search(capability)
                .is_err()
            {
                return Err(CellError::GrantedCapabilityNotRequested);
            }
        }
        require_nonzero("boot nonce", &self.boot_nonce)?;
        require_identifier("channel purpose", &self.channel_purpose, MAX_IDENTIFIER_LEN)?;
        Ok(())
    }

    /// Serialize the context using its only accepted canonical representation.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(CONTEXT_MAGIC);
        put_u16(&mut out, self.extension_version);
        put_u16(&mut out, self.evelin_protocol_version as u16);
        out.extend_from_slice(&self.device_id);
        put_text(&mut out, &self.cell_id);
        out.extend_from_slice(&self.instance_id);
        out.push(self.cell_type as u8);
        out.push(self.backend as u8);
        out.extend_from_slice(&self.policy_digest);
        put_u64(&mut out, self.policy_generation);
        out.extend_from_slice(&self.template_digest);
        put_u64(&mut out, self.template_generation);
        put_text(&mut out, &self.source_cell);
        put_text(&mut out, &self.destination_service);
        put_capabilities(&mut out, &self.requested_capabilities);
        put_capabilities(&mut out, &self.granted_capabilities);
        out.push(self.transport as u8);
        out.extend_from_slice(&self.boot_nonce);
        put_u64(&mut out, self.rollback_counter);
        put_text(&mut out, &self.channel_purpose);
        if out.len() > CELL_CONTEXT_MAX_LEN {
            return Err(CellError::FrameTooLarge {
                kind: "cell context",
                actual: out.len(),
                maximum: CELL_CONTEXT_MAX_LEN,
            });
        }
        Ok(out)
    }

    /// Parse only the canonical context encoding, rejecting unknown fields,
    /// unknown versions, noncanonical capability order, and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CELL_CONTEXT_MAX_LEN {
            return Err(CellError::FrameTooLarge {
                kind: "cell context",
                actual: bytes.len(),
                maximum: CELL_CONTEXT_MAX_LEN,
            });
        }
        let mut reader = Reader::new("cell context", bytes);
        if reader.fixed::<8>()? != *CONTEXT_MAGIC {
            return Err(CellError::InvalidMagic("cell context"));
        }
        let extension_version = reader.u16()?;
        if extension_version != CELL_EXTENSION_VERSION {
            return Err(CellError::UnsupportedVersion {
                kind: "cell context",
                version: extension_version,
            });
        }
        let context = Self {
            extension_version,
            evelin_protocol_version: EvelinProtocolVersion::from_wire(reader.u16()?)?,
            device_id: reader.fixed()?,
            cell_id: reader.text("cell ID", MAX_IDENTIFIER_LEN)?,
            instance_id: reader.fixed()?,
            cell_type: CellType::from_wire(reader.u8()?)?,
            backend: Backend::from_wire(reader.u8()?)?,
            policy_digest: reader.fixed()?,
            policy_generation: reader.u64()?,
            template_digest: reader.fixed()?,
            template_generation: reader.u64()?,
            source_cell: reader.text("source cell", MAX_IDENTIFIER_LEN)?,
            destination_service: reader.text("destination service", MAX_IDENTIFIER_LEN)?,
            requested_capabilities: read_capabilities(&mut reader, "requested")?,
            granted_capabilities: read_capabilities(&mut reader, "granted")?,
            transport: Transport::from_wire(reader.u8()?)?,
            boot_nonce: reader.fixed()?,
            rollback_counter: reader.u64()?,
            channel_purpose: reader.text("channel purpose", MAX_IDENTIFIER_LEN)?,
        };
        reader.finish()?;
        context.validate()?;
        if context.encode()?.as_slice() != bytes {
            return Err(CellError::NonCanonicalEncoding("cell context"));
        }
        Ok(context)
    }

    /// Compute the domain-separated digest signed by context-binding frames.
    pub fn digest(&self) -> Result<ContextDigest> {
        Ok(ContextDigest(domain_hash(
            CONTEXT_DIGEST_DOMAIN,
            &self.encode()?,
        )))
    }

    /// Require exact agreement on every security-sensitive field.
    pub fn ensure_exact_match(&self, expected: &Self) -> Result<()> {
        self.validate()?;
        expected.validate()?;
        macro_rules! exact {
            ($field:ident, $label:ident) => {
                if self.$field != expected.$field {
                    return Err(CellError::ContextMismatch(ContextField::$label));
                }
            };
        }
        exact!(extension_version, ExtensionVersion);
        exact!(evelin_protocol_version, EvelinProtocolVersion);
        exact!(device_id, DeviceId);
        exact!(cell_id, CellId);
        exact!(instance_id, InstanceId);
        exact!(cell_type, CellType);
        exact!(backend, Backend);
        exact!(policy_digest, PolicyDigest);
        exact!(policy_generation, PolicyGeneration);
        exact!(template_digest, TemplateDigest);
        exact!(template_generation, TemplateGeneration);
        exact!(source_cell, SourceCell);
        exact!(destination_service, DestinationService);
        exact!(requested_capabilities, RequestedCapabilities);
        exact!(granted_capabilities, GrantedCapabilities);
        exact!(transport, Transport);
        exact!(boot_nonce, BootNonce);
        exact!(rollback_counter, RollbackCounter);
        exact!(channel_purpose, ChannelPurpose);
        Ok(())
    }
}

pub(crate) fn require_nonzero<const N: usize>(field: &'static str, value: &[u8; N]) -> Result<()> {
    if value.iter().all(|byte| *byte == 0) {
        Err(CellError::ZeroValue(field))
    } else {
        Ok(())
    }
}

pub(crate) fn require_identifier(field: &'static str, value: &str, maximum: usize) -> Result<()> {
    let bytes = value.as_bytes();
    let valid_edge = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let valid_body = |byte: u8| {
        valid_edge(byte) || matches!(byte, b'-' | b'.' | b'_' | b'@' | b':' | b'/' | b'+')
    };
    if bytes.is_empty()
        || bytes.len() > maximum
        || !valid_edge(bytes[0])
        || !valid_edge(bytes[bytes.len() - 1])
        || !bytes.iter().copied().all(valid_body)
        || value.contains("..")
    {
        return Err(CellError::InvalidIdentifier { field });
    }
    Ok(())
}

pub(crate) fn validate_capabilities(field: &'static str, values: &[String]) -> Result<()> {
    if values.len() > MAX_CAPABILITIES {
        return Err(CellError::TooManyCapabilities {
            field,
            actual: values.len(),
            maximum: MAX_CAPABILITIES,
        });
    }
    for value in values {
        if value.contains('*') {
            return Err(CellError::WildcardCapability);
        }
        require_identifier("capability", value, MAX_CAPABILITY_LEN)?;
    }
    if values.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(CellError::NonCanonicalCapabilities(field));
    }
    Ok(())
}

pub(crate) fn put_capabilities(out: &mut Vec<u8>, values: &[String]) {
    let count = u16::try_from(values.len()).expect("capability count validated before encoding");
    put_u16(out, count);
    for value in values {
        put_text(out, value);
    }
}

pub(crate) fn read_capabilities(
    reader: &mut Reader<'_>,
    field: &'static str,
) -> Result<Vec<String>> {
    let count = usize::from(reader.u16()?);
    if count > MAX_CAPABILITIES {
        return Err(CellError::TooManyCapabilities {
            field,
            actual: count,
            maximum: MAX_CAPABILITIES,
        });
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(reader.text("capability", MAX_CAPABILITY_LEN)?);
    }
    validate_capabilities(field, &values)?;
    Ok(values)
}
