// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Linux staging for fixed-export client output.
//!
//! A transfer is written to a random, mode-0600 partial file in the final
//! destination's directory. Promotion hard-links the pinned partial inode into
//! an absent final name through an fd-bound `linkat(2)` operation and then
//! synchronizes the directory, so an existing regular file or symlink is never
//! overwritten. This module accepts only a local destination path and byte
//! slices; it has no remote-command API.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags};

use super::FixedExportFormat;

const POSTGRESQL_CUSTOM_MAGIC: &[u8; 5] = b"PGDMP";
const TAR_HEADER_LEN: usize = 512;
const TAR_USTAR_MAGIC_OFFSET: usize = 257;
const TAR_USTAR_MAGIC: &[u8; 5] = b"ustar";
const PREFIX_LEN: usize = TAR_USTAR_MAGIC_OFFSET + TAR_USTAR_MAGIC.len();
const RANDOM_SUFFIX_BYTES: usize = 16;
const PARTIAL_CREATE_ATTEMPTS: usize = 32;

/// Failures produced by secure local fixed-export staging.
#[derive(Debug)]
pub enum FixedExportStagingError {
    InvalidDestination,
    DestinationExists,
    RandomnessUnavailable,
    ByteCountOverflow,
    InvalidPostgresqlCustomFormat,
    InvalidForgejoTarPaxFormat,
    PartialIdentityChanged,
    Io(io::Error),
}

impl fmt::Display for FixedExportStagingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDestination => f.write_str("invalid fixed-export destination"),
            Self::DestinationExists => f.write_str("fixed-export destination already exists"),
            Self::RandomnessUnavailable => {
                f.write_str("operating-system randomness unavailable for fixed-export staging")
            }
            Self::ByteCountOverflow => f.write_str("fixed-export byte count overflow"),
            Self::InvalidPostgresqlCustomFormat => {
                f.write_str("fixed-export output is not PostgreSQL custom format")
            }
            Self::InvalidForgejoTarPaxFormat => {
                f.write_str("fixed-export output is not Forgejo pax-tar format")
            }
            Self::PartialIdentityChanged => f.write_str("fixed-export partial identity changed"),
            Self::Io(error) => write!(f, "fixed-export staging I/O: {error}"),
        }
    }
}

impl std::error::Error for FixedExportStagingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for FixedExportStagingError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Guarded mode-0600 partial output for one fixed export.
#[derive(Debug)]
pub struct FixedExportStaging {
    final_path: PathBuf,
    partial_path: PathBuf,
    final_name: OsString,
    partial_name: OsString,
    parent_directory: rustix::fd::OwnedFd,
    parent_device: u64,
    parent_inode: u64,
    file: Option<File>,
    created_device: u64,
    created_inode: u64,
    prefix: [u8; PREFIX_LEN],
    prefix_len: usize,
    total_bytes: u64,
    validated_format: Option<FixedExportFormat>,
    promoted: bool,
    retain_partial_on_failure: bool,
}

impl FixedExportStaging {
    /// Create a new partial beside an absent final destination.
    pub fn create(final_path: &Path) -> Result<Self, FixedExportStagingError> {
        let final_name = final_path
            .file_name()
            .ok_or(FixedExportStagingError::InvalidDestination)?
            .to_os_string();
        let parent = normalized_parent(final_path);
        let parent_directory = open_parent_directory(parent)?;
        let parent_file = File::from(parent_directory.try_clone()?);
        let parent_metadata = parent_file.metadata()?;
        if !parent_metadata.is_dir()
            || parent_metadata.uid() != rustix::process::geteuid().as_raw()
            || parent_metadata.permissions().mode() & 0o077 != 0
        {
            return Err(FixedExportStagingError::InvalidDestination);
        }
        match rustix::fs::openat(
            &parent_directory,
            &final_name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(existing) => {
                drop(existing);
                return Err(FixedExportStagingError::DestinationExists);
            }
            Err(error) if error == rustix::io::Errno::NOENT => {}
            Err(error) => return Err(FixedExportStagingError::Io(error.into())),
        }

        for _ in 0..PARTIAL_CREATE_ATTEMPTS {
            let suffix = random_hex_suffix()?;
            let partial_name = OsString::from(format!(".evelin-fixed-export-{suffix}.partial"));
            let partial_path = parent.join(&partial_name);
            let opened = rustix::fs::openat(
                &parent_directory,
                &partial_name,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            );
            let file = match opened {
                Ok(file) => File::from(file),
                Err(error) if error == rustix::io::Errno::EXIST => continue,
                Err(error) => return Err(FixedExportStagingError::Io(error.into())),
            };

            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            let metadata = file.metadata()?;
            if metadata.permissions().mode() & 0o777 != 0o600 {
                drop(file);
                let _ = rustix::fs::unlinkat(
                    &parent_directory,
                    &partial_name,
                    rustix::fs::AtFlags::empty(),
                );
                return Err(FixedExportStagingError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "partial file mode is not 0600",
                )));
            }

            return Ok(Self {
                final_path: final_path.to_path_buf(),
                partial_path,
                final_name,
                partial_name,
                parent_directory,
                parent_device: parent_metadata.dev(),
                parent_inode: parent_metadata.ino(),
                file: Some(file),
                created_device: metadata.dev(),
                created_inode: metadata.ino(),
                prefix: [0; PREFIX_LEN],
                prefix_len: 0,
                total_bytes: 0,
                validated_format: None,
                promoted: false,
                retain_partial_on_failure: false,
            });
        }

        Err(FixedExportStagingError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "unable to allocate a unique partial file",
        )))
    }

    /// Local partial path. Intended for diagnostics and cleanup validation.
    pub fn partial_path(&self) -> &Path {
        &self.partial_path
    }

    /// Local final path selected by the caller.
    pub fn final_path(&self) -> &Path {
        &self.final_path
    }

    /// Number of bytes written successfully to the partial.
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// After a server commit acknowledgement, retain the durable partial on
    /// every promotion error so an operator can recover it manually.
    pub fn retain_partial_on_failure(&mut self) {
        self.retain_partial_on_failure = true;
    }

    /// Append bytes while retaining enough of the first archive header for
    /// format-specific validation.
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), FixedExportStagingError> {
        let next_total = self
            .total_bytes
            .checked_add(
                u64::try_from(data.len())
                    .map_err(|_| FixedExportStagingError::ByteCountOverflow)?,
            )
            .ok_or(FixedExportStagingError::ByteCountOverflow)?;
        let file = self.file.as_mut().ok_or_else(|| {
            FixedExportStagingError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "partial file is closed",
            ))
        })?;
        file.write_all(data)?;

        if self.prefix_len < self.prefix.len() {
            let remaining = self.prefix.len() - self.prefix_len;
            let copy_len = remaining.min(data.len());
            let end = self.prefix_len + copy_len;
            self.prefix[self.prefix_len..end].copy_from_slice(&data[..copy_len]);
            self.prefix_len = end;
        }
        self.total_bytes = next_total;
        Ok(())
    }

    /// Validate that the streamed output begins with exact `PGDMP` magic.
    pub fn validate_postgresql_custom_format(&self) -> Result<(), FixedExportStagingError> {
        if self.prefix_len >= POSTGRESQL_CUSTOM_MAGIC.len()
            && self.prefix.get(..POSTGRESQL_CUSTOM_MAGIC.len()) == Some(POSTGRESQL_CUSTOM_MAGIC)
        {
            Ok(())
        } else {
            Err(FixedExportStagingError::InvalidPostgresqlCustomFormat)
        }
    }

    /// Validate the fixed wire format before invoking the stronger local
    /// purpose-specific validator.
    pub fn validate_format(
        &mut self,
        format: FixedExportFormat,
    ) -> Result<(), FixedExportStagingError> {
        let result = match format {
            FixedExportFormat::PostgreSqlCustom => self.validate_postgresql_custom_format(),
            FixedExportFormat::ForgejoTarPax => {
                if self.total_bytes >= TAR_HEADER_LEN as u64
                    && self.prefix_len >= PREFIX_LEN
                    && self.prefix.get(TAR_USTAR_MAGIC_OFFSET..PREFIX_LEN) == Some(TAR_USTAR_MAGIC)
                {
                    Ok(())
                } else {
                    Err(FixedExportStagingError::InvalidForgejoTarPaxFormat)
                }
            }
        };
        if result.is_ok() {
            self.validated_format = Some(format);
        }
        result
    }

    /// Flush userspace buffers and synchronize the partial's data and metadata.
    pub fn flush_and_sync(&mut self) -> Result<(), FixedExportStagingError> {
        let file = self.file.as_mut().ok_or_else(|| {
            FixedExportStagingError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "partial file is closed",
            ))
        })?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    }

    /// Make the already-created partial directory entry durable before the
    /// client tells the server that the archive is locally committed.  The
    /// file contents and metadata must be synchronized first.
    pub fn sync_parent_directory(&self) -> Result<(), FixedExportStagingError> {
        self.verify_parent_identity()?;
        self.verify_partial_name_is_owned()?;
        rustix::fs::fsync(&self.parent_directory)
            .map_err(|error| FixedExportStagingError::Io(error.into()))
    }

    /// Duplicate the pinned partial descriptor for an independent full-file
    /// verification. The duplicate refers to the created inode even if a
    /// same-uid local process later changes the directory entry.
    pub(super) fn verification_file(&self) -> Result<File, FixedExportStagingError> {
        let file = self.file.as_ref().ok_or_else(|| {
            FixedExportStagingError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "partial file is closed",
            ))
        })?;
        let metadata = file.metadata()?;
        if metadata.dev() != self.created_device
            || metadata.ino() != self.created_inode
            || !metadata.is_file()
            || metadata.permissions().mode() & 0o777 != 0o600
        {
            return Err(FixedExportStagingError::PartialIdentityChanged);
        }
        file.try_clone().map_err(FixedExportStagingError::Io)
    }

    /// Validate, synchronize, and atomically promote without replacing any
    /// entry that appeared at the destination after staging began.
    pub fn promote(mut self) -> Result<PathBuf, FixedExportStagingError> {
        match self.validated_format {
            Some(format) => self.validate_format(format)?,
            None => self.validate_postgresql_custom_format()?,
        }
        self.flush_and_sync()?;
        self.verify_parent_identity()?;
        self.verify_partial_name_is_owned()?;
        let file = self.file.as_ref().ok_or_else(|| {
            FixedExportStagingError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "partial file is closed",
            ))
        })?;
        let pinned_path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        rustix::fs::linkat(
            CWD,
            &pinned_path,
            &self.parent_directory,
            &self.final_name,
            AtFlags::SYMLINK_FOLLOW,
        )
        .map_err(|error| FixedExportStagingError::Io(error.into()))?;

        // The final name now refers to the pinned file descriptor, never to a
        // source pathname that could have been exchanged after validation.
        rustix::fs::fsync(&self.parent_directory)
            .map_err(|error| FixedExportStagingError::Io(error.into()))?;
        self.unlink_partial_if_owned();
        self.promoted = true;
        // The final link was already durably recorded. Failure to persist the
        // best-effort removal of the redundant partial must not downgrade a
        // durable final archive into an ambiguous post-ACK error.
        let _ = rustix::fs::fsync(&self.parent_directory);
        drop(self.file.take());
        Ok(self.final_path.clone())
    }

    fn verify_parent_identity(&self) -> Result<(), FixedExportStagingError> {
        let metadata = File::from(self.parent_directory.try_clone()?).metadata()?;
        if !metadata.is_dir()
            || metadata.dev() != self.parent_device
            || metadata.ino() != self.parent_inode
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(FixedExportStagingError::PartialIdentityChanged);
        }
        Ok(())
    }

    fn verify_partial_name_is_owned(&self) -> Result<(), FixedExportStagingError> {
        let current = rustix::fs::openat(
            &self.parent_directory,
            &self.partial_name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| FixedExportStagingError::PartialIdentityChanged)?;
        let current = File::from(current);
        let metadata = current
            .metadata()
            .map_err(|_| FixedExportStagingError::PartialIdentityChanged)?;
        if metadata.dev() != self.created_device
            || metadata.ino() != self.created_inode
            || !metadata.is_file()
            || metadata.permissions().mode() & 0o777 != 0o600
        {
            return Err(FixedExportStagingError::PartialIdentityChanged);
        }
        Ok(())
    }

    fn cleanup_partial_if_owned(&self) {
        if self.promoted || self.retain_partial_on_failure {
            return;
        }
        self.unlink_partial_if_owned();
    }

    fn unlink_partial_if_owned(&self) {
        let Ok(current) = rustix::fs::openat(
            &self.parent_directory,
            &self.partial_name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        let current = File::from(current);
        let Ok(metadata) = current.metadata() else {
            return;
        };
        if metadata.dev() == self.created_device && metadata.ino() == self.created_inode {
            let _ = rustix::fs::unlinkat(
                &self.parent_directory,
                &self.partial_name,
                rustix::fs::AtFlags::empty(),
            );
        }
    }
}

impl Drop for FixedExportStaging {
    fn drop(&mut self) {
        self.cleanup_partial_if_owned();
    }
}

fn normalized_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn open_parent_directory(parent: &Path) -> Result<rustix::fd::OwnedFd, FixedExportStagingError> {
    let (root, relative) = if parent.is_absolute() {
        let relative = parent
            .strip_prefix(Path::new("/"))
            .map_err(|_| FixedExportStagingError::InvalidDestination)?;
        (Path::new("/"), relative)
    } else {
        (Path::new("."), parent)
    };
    let root_directory = rustix::fs::open(
        root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|error| FixedExportStagingError::Io(error.into()))?;
    let relative = if relative.as_os_str().is_empty() {
        Path::new(".")
    } else {
        relative
    };
    rustix::fs::openat2(
        &root_directory,
        relative,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|error| FixedExportStagingError::Io(error.into()))
}

fn random_hex_suffix() -> Result<String, FixedExportStagingError> {
    let mut random = [0u8; RANDOM_SUFFIX_BYTES];
    let mut source =
        File::open("/dev/urandom").map_err(|_| FixedExportStagingError::RandomnessUnavailable)?;
    source
        .read_exact(&mut random)
        .map_err(|_| FixedExportStagingError::RandomnessUnavailable)?;
    let mut encoded = String::with_capacity(RANDOM_SUFFIX_BYTES * 2);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in random {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(encoded)
}
