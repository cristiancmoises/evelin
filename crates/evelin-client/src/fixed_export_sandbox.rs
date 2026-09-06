// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Mandatory pre-runtime Landlock policy for the fixed-export receiver.
//!
//! This module deliberately handles filesystem access only. It does not add
//! Landlock network rules, so the receiver can make its one outbound Evelin
//! connection. No seccomp claim is made here.

#![forbid(unsafe_code)]

use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum SandboxEnforcement {
    FullyEnforced,
    PartiallyEnforced,
    NotEnforced,
}

#[derive(Debug, Clone)]
pub struct FixedExportSandboxPolicy {
    pub destination_parent: PathBuf,
    pub validator_program: Option<PathBuf>,
}

mod sealed {
    pub(super) struct Seal;
}

#[must_use = "retain this proof until the fixed-export Tokio runtime is built"]
pub struct FixedExportPreRuntimeSandbox {
    _seal: sealed::Seal,
}

impl Drop for FixedExportPreRuntimeSandbox {
    fn drop(&mut self) {}
}

#[derive(Debug)]
pub enum FixedExportSandboxError {
    Installation(std::io::Error),
    PartiallyEnforced,
    NotEnforced,
}

impl std::fmt::Display for FixedExportSandboxError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Installation(error) => write!(formatter, "Landlock installation failed: {error}"),
            Self::PartiallyEnforced => formatter.write_str("Landlock is only partially enforced"),
            Self::NotEnforced => formatter.write_str("Landlock is not enforced"),
        }
    }
}

impl std::error::Error for FixedExportSandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Installation(error) => Some(error),
            Self::PartiallyEnforced | Self::NotEnforced => None,
        }
    }
}

pub fn install_fixed_export_pre_runtime(
    policy: &FixedExportSandboxPolicy,
) -> Result<FixedExportPreRuntimeSandbox, FixedExportSandboxError> {
    validate_fixed_export_policy_shape(policy).map_err(FixedExportSandboxError::Installation)?;
    validate_fixed_export_process_shape().map_err(FixedExportSandboxError::Installation)?;
    token_from_enforcement(install(policy))
}

fn validate_fixed_export_policy_shape(policy: &FixedExportSandboxPolicy) -> std::io::Result<()> {
    if policy
        .validator_program
        .as_ref()
        .is_some_and(|validator| validator.starts_with(&policy.destination_parent))
    {
        return Err(std::io::Error::other(
            "fixed-export validator must be outside the writable destination directory",
        ));
    }
    Ok(())
}

/// File descriptions opened before Landlock retain their authority.  The
/// fixed-export receiver therefore refuses pre-existing threads and every
/// descriptor except narrowly-scoped standard streams before sealing the
/// process.  Config, identity, and trust descriptors have already been
/// consumed and dropped by this point.
fn validate_fixed_export_process_shape() -> std::io::Result<()> {
    use std::os::unix::fs::FileTypeExt;

    let tasks = numeric_proc_entries("/proc/self/task")?;
    if tasks.entries.len() != 1 {
        return Err(std::io::Error::other(
            "fixed-export Landlock requires single-threaded pre-runtime startup",
        ));
    }

    for descriptor in 0..=2 {
        let path = PathBuf::from(format!("/proc/self/fd/{descriptor}"));
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(std::io::Error::new(
                    error.kind(),
                    "fixed-export could not inspect a standard descriptor",
                ));
            }
        };
        let file_type = metadata.file_type();
        let safe_stream = file_type.is_fifo() || (descriptor != 0 && file_type.is_socket());
        let safe_null = file_type.is_char_device()
            && std::fs::read_link(&path)
                .map(|target| target == std::path::Path::new("/dev/null"))
                .unwrap_or(false);
        if !safe_stream && !safe_null {
            return Err(std::io::Error::other(
                "fixed-export standard descriptors must be pipes, sockets, or /dev/null",
            ));
        }
    }

    let descriptors = numeric_proc_entries("/proc/self/fd")?;
    if descriptors
        .entries
        .iter()
        .any(|descriptor| *descriptor > 2 && *descriptor != descriptors.directory_fd)
    {
        return Err(std::io::Error::other(
            "fixed-export refuses unexpected pre-existing file descriptors",
        ));
    }
    Ok(())
}

struct NumericProcEntries {
    entries: Vec<i32>,
    directory_fd: i32,
}

fn numeric_proc_entries(path: &str) -> std::io::Result<NumericProcEntries> {
    use std::mem::MaybeUninit;
    use std::os::fd::AsRawFd;

    let directory = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let directory_fd = directory.as_raw_fd();
    let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
    let mut reader = rustix::fs::RawDir::new(&directory, &mut buffer);
    let mut entries = Vec::new();
    while let Some(entry) = reader.next() {
        let entry = entry.map_err(std::io::Error::from)?;
        let bytes = entry.file_name().to_bytes();
        if matches!(bytes, b"." | b"..") {
            continue;
        }
        let encoded = std::str::from_utf8(bytes)
            .map_err(|_| std::io::Error::other("non-numeric proc entry"))?;
        let number = encoded
            .parse::<i32>()
            .map_err(|_| std::io::Error::other("non-numeric proc entry"))?;
        entries.push(number);
    }
    Ok(NumericProcEntries {
        entries,
        directory_fd,
    })
}

fn token_from_enforcement(
    result: std::io::Result<SandboxEnforcement>,
) -> Result<FixedExportPreRuntimeSandbox, FixedExportSandboxError> {
    match result {
        Ok(SandboxEnforcement::FullyEnforced) => Ok(FixedExportPreRuntimeSandbox {
            _seal: sealed::Seal,
        }),
        Ok(SandboxEnforcement::PartiallyEnforced) => {
            Err(FixedExportSandboxError::PartiallyEnforced)
        }
        Ok(SandboxEnforcement::NotEnforced) => Err(FixedExportSandboxError::NotEnforced),
        Err(error) => Err(FixedExportSandboxError::Installation(error)),
    }
}

fn install(policy: &FixedExportSandboxPolicy) -> std::io::Result<SandboxEnforcement> {
    use landlock::{
        ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
        path_beneath_rules,
    };

    // ABI V3 is required because staging creates, truncates, unlinks, and
    // hard-links a pinned regular file. A V1/V2 kernel therefore reports
    // partial enforcement and is rejected.
    let abi = ABI::V3;
    let read_file = AccessFs::ReadFile;
    let read_execute = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute;
    let pinned_execute = AccessFs::ReadFile | AccessFs::Execute;
    let destination_access = AccessFs::ReadFile
        | AccessFs::ReadDir
        | AccessFs::WriteFile
        | AccessFs::RemoveFile
        | AccessFs::MakeReg
        | AccessFs::Refer
        | AccessFs::Truncate;
    let null_access = AccessFs::ReadFile | AccessFs::WriteFile;

    // Configuration, trust data, and the client identity are synchronously
    // loaded from pinned descriptors before this gate. Deliberately do not
    // allow their paths: the validator child inherits Landlock and must not be
    // able to reopen any client secret.
    let mut read_paths = vec![PathBuf::from("/dev/urandom")];
    for candidate in [
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
        "/etc/host.conf",
        "/etc/gai.conf",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/ssl/openssl.cnf",
        "/usr/lib/ssl/openssl.cnf",
    ] {
        let path = PathBuf::from(candidate);
        if path.exists() {
            read_paths.push(path);
        }
    }

    let mut pinned_execute_paths = Vec::new();
    if let Some(path) = policy.validator_program.as_ref() {
        pinned_execute_paths.push(path.clone());
        // The validator is execve'd through its pinned /proc/self/fd entry.
        // ReadDir is intentionally omitted so it cannot enumerate descriptors.
        pinned_execute_paths.push(PathBuf::from("/proc/self/fd"));
    }
    // Dynamic loaders and libraries may be resolved lazily after the sandbox
    // is installed. They remain strictly read/execute-only.
    let mut execute_paths = Vec::new();
    for candidate in ["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/gnu/store"] {
        let path = PathBuf::from(candidate);
        if path.exists() {
            execute_paths.push(path);
        }
    }

    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|error| std::io::Error::other(format!("Landlock handle_access: {error:?}")))?
        .create()
        .map_err(|error| std::io::Error::other(format!("Landlock create: {error:?}")))?
        .add_rules(path_beneath_rules(&read_paths, read_file))
        .map_err(|error| std::io::Error::other(format!("Landlock add read rules: {error:?}")))?
        .add_rules(path_beneath_rules(&pinned_execute_paths, pinned_execute))
        .map_err(|error| {
            std::io::Error::other(format!("Landlock add pinned exec rules: {error:?}"))
        })?
        .add_rules(path_beneath_rules(&execute_paths, read_execute))
        .map_err(|error| std::io::Error::other(format!("Landlock add exec rules: {error:?}")))?
        .add_rules(path_beneath_rules(
            std::slice::from_ref(&policy.destination_parent),
            destination_access,
        ))
        .map_err(|error| {
            std::io::Error::other(format!("Landlock add destination rule: {error:?}"))
        })?
        .add_rules(path_beneath_rules(
            &[PathBuf::from("/dev/null")],
            null_access,
        ))
        .map_err(|error| std::io::Error::other(format!("Landlock add /dev/null rule: {error:?}")))?
        .restrict_self()
        .map_err(|error| std::io::Error::other(format!("Landlock restrict_self: {error:?}")))?;

    Ok(match status.ruleset {
        RulesetStatus::FullyEnforced => SandboxEnforcement::FullyEnforced,
        RulesetStatus::PartiallyEnforced => SandboxEnforcement::PartiallyEnforced,
        RulesetStatus::NotEnforced => SandboxEnforcement::NotEnforced,
    })
}

#[cfg(test)]
mod tests {
    use super::{FixedExportSandboxError, SandboxEnforcement, token_from_enforcement};

    #[test]
    fn proof_is_emitted_only_for_full_enforcement() {
        assert!(token_from_enforcement(Ok(SandboxEnforcement::FullyEnforced)).is_ok());
        assert!(matches!(
            token_from_enforcement(Ok(SandboxEnforcement::PartiallyEnforced)),
            Err(FixedExportSandboxError::PartiallyEnforced)
        ));
        assert!(matches!(
            token_from_enforcement(Ok(SandboxEnforcement::NotEnforced)),
            Err(FixedExportSandboxError::NotEnforced)
        ));
        assert!(matches!(
            token_from_enforcement(Err(std::io::Error::other("probe failure"))),
            Err(FixedExportSandboxError::Installation(_))
        ));
    }

    #[test]
    fn validator_cannot_overlap_writable_destination() {
        use super::{FixedExportSandboxPolicy, validate_fixed_export_policy_shape};

        let outside = FixedExportSandboxPolicy {
            destination_parent: "/private/exports".into(),
            validator_program: Some("/usr/bin/pg_restore".into()),
        };
        assert!(validate_fixed_export_policy_shape(&outside).is_ok());

        let overlapping = FixedExportSandboxPolicy {
            destination_parent: "/private/exports".into(),
            validator_program: Some("/private/exports/pg_restore".into()),
        };
        assert!(validate_fixed_export_policy_shape(&overlapping).is_err());
    }
}
