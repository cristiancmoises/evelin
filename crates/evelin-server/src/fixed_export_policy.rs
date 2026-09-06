// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Startup validation and immutable runtime policy for fixed exports.
//!
//! This module never accepts a command, argv, environment, credential, or
//! remote path. Each public request is matched to one operator-defined Unix
//! socket and one pinned definition digest.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use evelin_config::{FixedExportPolicy, FixedExporter};
use evelin_keys::{AuthorizedKeys, FingerprintAllowList};
#[cfg(unix)]
use evelin_session::fixed_export::server::FixedExportBackendIdentity;
use evelin_session::fixed_export::{FixedExportFormat, FixedExportOpen};
// No backend identity can exist when Unix-domain sockets are unavailable.
// Keep disabled-policy validation usable; validate_socket fails closed below.
#[cfg(not(unix))]
use std::convert::Infallible as FixedExportBackendIdentity;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_EXPORTERS: usize = 64;
const MAX_CONCURRENT: usize = 8;

#[derive(Debug)]
pub struct ValidatedFixedExportRegistry {
    enabled: bool,
    exporters: Vec<Arc<ValidatedFixedExporter>>,
    slots: Arc<Semaphore>,
}

#[derive(Debug)]
pub struct ValidatedFixedExporter {
    pub id: String,
    pub socket_path: PathBuf,
    pub backend_identity: Option<FixedExportBackendIdentity>,
    pub format: FixedExportFormat,
    pub definition_sha256: [u8; 32],
    pub max_bytes: u64,
    pub ready_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_runtime: Duration,
    pub commit_timeout: Duration,
    allowed_clients: FingerprintAllowList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedExportAdmissionError {
    PolicyDenied,
    Busy,
}

#[derive(Debug, thiserror::Error)]
pub enum FixedExportPolicyError {
    #[error("fixed-export max_concurrent is outside the safe range")]
    InvalidConcurrency,
    #[error("too many fixed exporters")]
    TooManyExporters,
    #[error("fixed-export definition is invalid")]
    InvalidExporter,
    #[error("fixed-export identifiers or sockets are duplicated")]
    DuplicateExporter,
    #[error("fixed-export client allow-list is invalid")]
    InvalidClientAllowList,
    #[error("fixed-export socket failed validation")]
    InvalidSocket,
    #[cfg(not(unix))]
    #[error("fixed exports require Unix-domain sockets")]
    UnsupportedPlatform,
}

impl ValidatedFixedExportRegistry {
    pub fn from_config(
        policy: &FixedExportPolicy,
        authorized_keys: &AuthorizedKeys,
    ) -> Result<Self, FixedExportPolicyError> {
        if !(1..=MAX_CONCURRENT).contains(&policy.max_concurrent) {
            return Err(FixedExportPolicyError::InvalidConcurrency);
        }
        if policy.exporters.len() > MAX_EXPORTERS {
            return Err(FixedExportPolicyError::TooManyExporters);
        }

        let mut ids = HashSet::new();
        let mut sockets = HashSet::new();
        let mut exporters = Vec::with_capacity(policy.exporters.len());
        for configured in &policy.exporters {
            if !ids.insert(configured.id.clone()) || !sockets.insert(configured.socket_path.clone())
            {
                return Err(FixedExportPolicyError::DuplicateExporter);
            }
            exporters.push(Arc::new(validate_exporter(
                configured,
                authorized_keys,
                policy.enabled,
            )?));
        }

        Ok(Self {
            enabled: policy.enabled,
            exporters,
            slots: Arc::new(Semaphore::new(policy.max_concurrent)),
        })
    }

    /// Authorize one request and reserve a global slot without queueing.
    /// Disabled, unknown, mismatched, and unauthorized requests all return
    /// the same policy-denied value.
    pub fn admit(
        &self,
        open: &FixedExportOpen,
        peer_fingerprint: &[u8; 32],
    ) -> Result<(Arc<ValidatedFixedExporter>, OwnedSemaphorePermit), FixedExportAdmissionError>
    {
        if !self.enabled {
            return Err(FixedExportAdmissionError::PolicyDenied);
        }
        let Some(exporter) = self
            .exporters
            .iter()
            .find(|candidate| candidate.id == open.producer_id)
        else {
            return Err(FixedExportAdmissionError::PolicyDenied);
        };
        if exporter.format != open.expected_format
            || !constant_time_eq_32(
                &exporter.definition_sha256,
                &open.expected_definition_sha256,
            )
            || !exporter.allowed_clients.contains(peer_fingerprint)
        {
            return Err(FixedExportAdmissionError::PolicyDenied);
        }

        let permit = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| FixedExportAdmissionError::Busy)?;
        Ok((Arc::clone(exporter), permit))
    }
}

fn validate_exporter(
    configured: &FixedExporter,
    authorized_keys: &AuthorizedKeys,
    enabled: bool,
) -> Result<ValidatedFixedExporter, FixedExportPolicyError> {
    let format = FixedExportFormat::from_wire(configured.format)
        .map_err(|_| FixedExportPolicyError::InvalidExporter)?;
    if !valid_id(&configured.id)
        || configured.max_bytes == 0
        || !configured.socket_path.is_absolute()
        || !valid_timeout(configured.ready_timeout_seconds, 60)
        || !valid_timeout(configured.idle_timeout_seconds, 3_600)
        || !valid_timeout(configured.max_runtime_seconds, 86_400)
        // A multi-gigabyte client must fsync, run pg_restore --list, and
        // independently re-hash before committing. The per-exporter identity
        // allow-list and the global concurrency semaphore bound this longer
        // authenticated wait; deployments should still choose the smallest
        // value their storage can meet.
        || !valid_timeout(configured.commit_timeout_seconds, 7_200)
    {
        return Err(FixedExportPolicyError::InvalidExporter);
    }

    let definition_sha256 = decode_hex_32(&configured.definition_sha256)
        .ok_or(FixedExportPolicyError::InvalidExporter)?;
    if configured.allowed_client_fingerprints.is_empty() {
        return Err(FixedExportPolicyError::InvalidClientAllowList);
    }
    let mut seen_clients = HashSet::new();
    let mut allowed_clients = FingerprintAllowList::new();
    for encoded in &configured.allowed_client_fingerprints {
        let fingerprint =
            decode_hex_32(encoded).ok_or(FixedExportPolicyError::InvalidClientAllowList)?;
        if !seen_clients.insert(fingerprint) || !authorized_keys.contains(&fingerprint) {
            return Err(FixedExportPolicyError::InvalidClientAllowList);
        }
        allowed_clients.push(fingerprint);
    }

    let backend_identity = if enabled {
        Some(validate_socket(configured)?)
    } else {
        None
    };

    Ok(ValidatedFixedExporter {
        id: configured.id.clone(),
        socket_path: configured.socket_path.clone(),
        backend_identity,
        format,
        definition_sha256,
        max_bytes: configured.max_bytes,
        ready_timeout: Duration::from_secs(configured.ready_timeout_seconds),
        idle_timeout: Duration::from_secs(configured.idle_timeout_seconds),
        max_runtime: Duration::from_secs(configured.max_runtime_seconds),
        commit_timeout: Duration::from_secs(configured.commit_timeout_seconds),
        allowed_clients,
    })
}

fn valid_timeout(value: u64, maximum: u64) -> bool {
    (1..=maximum).contains(&value)
}

fn valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if !(1..=64).contains(&bytes.len())
        || (!bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit())
    {
        return false;
    }
    bytes[1..].iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    })
}

fn decode_hex_32(encoded: &str) -> Option<[u8; 32]> {
    if encoded.len() != 64 {
        return None;
    }
    let decoded = hex::decode(encoded).ok()?;
    decoded.try_into().ok()
}

fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut different = 0u8;
    for index in 0..32 {
        different |= left[index] ^ right[index];
    }
    different == 0
}

#[cfg(unix)]
fn validate_socket(
    configured: &FixedExporter,
) -> Result<FixedExportBackendIdentity, FixedExportPolicyError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let path = &configured.socket_path;

    if std::fs::canonicalize(path).map_err(|_| FixedExportPolicyError::InvalidSocket)?
        != path.as_path()
    {
        return Err(FixedExportPolicyError::InvalidSocket);
    }
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| FixedExportPolicyError::InvalidSocket)?;
    if !metadata.file_type().is_socket()
        || metadata.permissions().mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
        || metadata.uid() != configured.socket_owner_uid
    {
        return Err(FixedExportPolicyError::InvalidSocket);
    }

    let parent = path.parent().ok_or(FixedExportPolicyError::InvalidSocket)?;
    if std::fs::canonicalize(parent).map_err(|_| FixedExportPolicyError::InvalidSocket)? != parent {
        return Err(FixedExportPolicyError::InvalidSocket);
    }
    let parent_metadata =
        std::fs::symlink_metadata(parent).map_err(|_| FixedExportPolicyError::InvalidSocket)?;
    if !parent_metadata.file_type().is_dir()
        || parent_metadata.permissions().mode() & 0o022 != 0
        || parent_metadata.uid() != configured.socket_parent_uid
    {
        return Err(FixedExportPolicyError::InvalidSocket);
    }
    Ok(FixedExportBackendIdentity {
        socket_device: metadata.dev(),
        socket_inode: metadata.ino(),
        socket_owner_uid: metadata.uid(),
        socket_owner_gid: metadata.gid(),
        socket_mode: metadata.permissions().mode() & 0o7777,
        socket_links: metadata.nlink(),
        socket_ctime: metadata.ctime(),
        socket_ctime_nsec: metadata.ctime_nsec(),
        parent_device: parent_metadata.dev(),
        parent_inode: parent_metadata.ino(),
        parent_owner_uid: parent_metadata.uid(),
        parent_owner_gid: parent_metadata.gid(),
        parent_mode: parent_metadata.permissions().mode() & 0o7777,
        expected_peer_uid: configured.backend_peer_uid,
        expected_peer_gid: configured.backend_peer_gid,
    })
}

#[cfg(not(unix))]
fn validate_socket(
    _configured: &FixedExporter,
) -> Result<FixedExportBackendIdentity, FixedExportPolicyError> {
    Err(FixedExportPolicyError::UnsupportedPlatform)
}
