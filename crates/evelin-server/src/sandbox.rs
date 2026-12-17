// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Filesystem sandbox for `evelin-server` based on Landlock
//! (Linux ≥ 5.13).

#![forbid(unsafe_code)]

/// Effective Landlock enforcement reported by the kernel.
///
/// Callers must not collapse partial enforcement into success when the
/// sandbox is a security boundary.  In particular, the dedicated
/// fixed-export server requires [`SandboxEnforcement::FullyEnforced`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)] // mirror Landlock's security-relevant status names
pub enum SandboxEnforcement {
    FullyEnforced,
    PartiallyEnforced,
    NotEnforced,
}

mod sealed {
    pub(super) struct FixedExportSeal;
}

/// Sealed proof that fully enforced Landlock was installed on the current
/// thread before a fixed-export runtime was created.
///
/// The private seal prevents callers from constructing a proof token.  The
/// only constructor is [`install_fixed_export_pre_runtime`].
#[must_use = "the proof must be retained until the fixed-export runtime is built"]
pub struct FixedExportPreRuntimeSandbox {
    _seal: sealed::FixedExportSeal,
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

/// Install mandatory Landlock and emit an unforgeable pre-runtime proof only
/// when the kernel reports complete enforcement.
pub fn install_fixed_export_pre_runtime(
    policy: &SandboxPolicy,
) -> Result<FixedExportPreRuntimeSandbox, FixedExportSandboxError> {
    fixed_export_token_from_enforcement(install_fixed_export(policy))
}

/// Make the dedicated fixed-export process non-dumpable before any identity
/// key is loaded.  This is intentionally idempotent so startup can establish
/// the property before configuration-dependent work and the sandbox gate can
/// verify it again immediately before restriction.
#[cfg(target_os = "linux")]
pub fn enforce_fixed_export_non_dumpable() -> std::io::Result<()> {
    use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};

    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    if dumpable_behavior()? != DumpableBehavior::NotDumpable {
        return Err(std::io::Error::other(
            "fixed-export process remained dumpable after PR_SET_DUMPABLE",
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn enforce_fixed_export_non_dumpable() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "fixed-export non-dumpable enforcement is Linux-only",
    ))
}

fn fixed_export_token_from_enforcement(
    result: std::io::Result<SandboxEnforcement>,
) -> Result<FixedExportPreRuntimeSandbox, FixedExportSandboxError> {
    match result {
        Ok(SandboxEnforcement::FullyEnforced) => Ok(FixedExportPreRuntimeSandbox {
            _seal: sealed::FixedExportSeal,
        }),
        Ok(SandboxEnforcement::PartiallyEnforced) => {
            Err(FixedExportSandboxError::PartiallyEnforced)
        }
        Ok(SandboxEnforcement::NotEnforced) => Err(FixedExportSandboxError::NotEnforced),
        Err(error) => Err(FixedExportSandboxError::Installation(error)),
    }
}

#[derive(Debug, Clone, Default)]
pub struct SandboxPolicy {
    pub identity_key: Option<std::path::PathBuf>,
    pub authorized_keys: Option<std::path::PathBuf>,
    pub filecopy_roots: Vec<std::path::PathBuf>,
    /// Validated dedicated directories: append/create/remove regular files
    /// for same-directory log rotation, without read or execute permission.
    pub log_paths: Vec<std::path::PathBuf>,
    /// Exact pre-existing AF_UNIX sockets for server-defined exporters.
    /// The producer and its database remain outside this process.
    pub fixed_export_sockets: Vec<std::path::PathBuf>,
    /// v1.9.1: when [shell] enable = true, the shell command's
    /// path must be in the Landlock allowed-execute set or
    /// spawn() will fail with ENOENT after privilege drop. The
    /// server's main() populates this field from cfg.shell when
    /// shell is enabled. None = no shell support, omit from
    /// ruleset.
    pub shell_command: Option<std::path::PathBuf>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SandboxProfile {
    /// Preserve the historical ABI-v1, best-effort behavior for ordinary
    /// Evelin instances.  Callers of this profile do not receive a sealed
    /// fixed-export proof.
    Compatibility,
    /// Mandatory fixed-export boundary.  ABI v3 is the minimum because v2
    /// added cross-directory REFER mediation and v3 added TRUNCATE mediation.
    FixedExport,
}

#[cfg(target_os = "linux")]
pub fn install(policy: &SandboxPolicy) -> std::io::Result<SandboxEnforcement> {
    install_with_profile(policy, SandboxProfile::Compatibility)
}

#[cfg(target_os = "linux")]
fn install_fixed_export(policy: &SandboxPolicy) -> std::io::Result<SandboxEnforcement> {
    enforce_fixed_export_non_dumpable()?;
    validate_fixed_export_policy_shape(policy)?;
    validate_fixed_export_process_shape()?;
    install_with_profile(policy, SandboxProfile::FixedExport)
}

#[cfg(target_os = "linux")]
fn validate_fixed_export_policy_shape(policy: &SandboxPolicy) -> std::io::Result<()> {
    if !policy.filecopy_roots.is_empty()
        || !policy.log_paths.is_empty()
        || policy.shell_command.is_some()
    {
        return Err(std::io::Error::other(
            "fixed-export sandbox policy contains a generic writable or executable surface",
        ));
    }
    Ok(())
}

/// Landlock cannot revoke authority held by file descriptions opened before
/// restriction. New threads inherit the restriction, so the dedicated gate
/// refuses pre-existing threads and every descriptor except tightly-scoped
/// standard I/O. Silently closing descriptors would hide a launcher error and
/// could corrupt its protocol.
#[cfg(target_os = "linux")]
fn validate_fixed_export_process_shape() -> std::io::Result<()> {
    use std::os::unix::fs::FileTypeExt;

    let tasks = numeric_proc_entries("/proc/self/task")?;
    if tasks.entries.len() != 1 {
        return Err(std::io::Error::other(
            "fixed-export Landlock requires single-threaded pre-runtime startup",
        ));
    }

    for descriptor in 0..=2 {
        let path = std::path::PathBuf::from(format!("/proc/self/fd/{descriptor}"));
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

#[cfg(target_os = "linux")]
struct NumericProcEntries {
    entries: Vec<i32>,
    directory_fd: i32,
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn install_with_profile(
    policy: &SandboxPolicy,
    profile: SandboxProfile,
) -> std::io::Result<SandboxEnforcement> {
    use landlock::{
        ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
        path_beneath_rules,
    };

    let abi = match profile {
        SandboxProfile::Compatibility => ABI::V1,
        SandboxProfile::FixedExport => ABI::V3,
    };

    let mut ro_paths: Vec<std::path::PathBuf> = vec![
        std::path::PathBuf::from("/dev/urandom"),
        std::path::PathBuf::from("/etc/resolv.conf"),
        std::path::PathBuf::from("/etc/hosts"),
    ];
    if let Some(p) = policy.identity_key.as_ref() {
        ro_paths.push(p.clone());
    }
    if let Some(p) = policy.authorized_keys.as_ref() {
        ro_paths.push(p.clone());
    }
    ro_paths.extend(policy.fixed_export_sockets.iter().cloned());

    // v1.9.1: when shell support is enabled, add the standard
    // system paths needed to exec bash and let it run as a login
    // shell. Each path is added only if it exists at startup, so
    // a system without /lib64 (32-bit-only) doesn't fail to
    // restrict.
    let mut exec_paths: Vec<std::path::PathBuf> = Vec::new();
    if let Some(shell) = policy.shell_command.as_ref() {
        // The shell binary itself + standard exec/lib dirs need
        // both Read and Execute (loader needs to mmap libs as
        // executable, exec needs Execute on the binary).
        exec_paths.push(shell.clone());
        for sys in &[
            "/bin",
            "/usr/bin",
            "/usr/local/bin",
            "/sbin",
            "/usr/sbin",
            "/lib",
            "/lib64",
            "/lib/x86_64-linux-gnu",
            "/usr/lib",
            "/usr/lib64",
            "/usr/lib/x86_64-linux-gnu",
        ] {
            let p = std::path::PathBuf::from(sys);
            if p.exists() {
                exec_paths.push(p);
            }
        }

        // Read-only paths the shell needs (init scripts, NSS,
        // ld.so config, terminfo, /proc bits). No execute.
        for sys in &[
            "/etc/profile",
            "/etc/profile.d",
            "/etc/bash.bashrc",
            "/etc/environment",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/nsswitch.conf",
            "/etc/passwd",
            "/etc/group",
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/localtime",
            "/etc/terminfo",
            "/usr/share/terminfo",
            "/lib/terminfo",
            "/proc/self",
            "/proc/sys/kernel/osrelease",
            "/proc/sys/kernel/ostype",
            "/proc/meminfo",
            "/proc/cpuinfo",
            "/proc/stat",
            "/proc/uptime",
            "/proc/loadavg",
            "/proc/version",
        ] {
            let p = std::path::PathBuf::from(sys);
            if p.exists() {
                ro_paths.push(p);
            }
        }
    }

    // `/tmp` is historical compatibility surface.  A dedicated fixed-export
    // server has no temporary-file producer (it connects to an exact Unix
    // socket), so granting the whole shared temporary tree would defeat the
    // purpose of its sealed filesystem boundary.
    let mut rw_paths: Vec<std::path::PathBuf> = vec![std::path::PathBuf::from("/dev/null")];
    if profile == SandboxProfile::Compatibility {
        rw_paths.push(std::path::PathBuf::from("/tmp"));
    }
    rw_paths.extend(policy.filecopy_roots.iter().cloned());

    // v1.9.1: when shell is enabled, /dev/pts must be RW (TTY
    // master/slave I/O) and the shell user's home dir for
    // bash history + .bashrc.
    if policy.shell_command.is_some() {
        for sys in &["/dev/pts", "/dev/tty", "/var/log", "/run"] {
            let p = std::path::PathBuf::from(sys);
            if p.exists() {
                rw_paths.push(p);
            }
        }
    }

    let read_access = match profile {
        SandboxProfile::Compatibility => AccessFs::from_read(abi),
        SandboxProfile::FixedExport => AccessFs::ReadFile.into(),
    };
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| std::io::Error::other(format!("Landlock handle_access: {e:?}")))?
        .create()
        .map_err(|e| std::io::Error::other(format!("Landlock create: {e:?}")))?
        .add_rules(path_beneath_rules(&ro_paths, read_access))
        .map_err(|e| std::io::Error::other(format!("Landlock add_rules RO: {e:?}")))?
        .add_rules(path_beneath_rules(
            &exec_paths,
            AccessFs::from_read(abi) | AccessFs::Execute,
        ))
        .map_err(|e| std::io::Error::other(format!("Landlock add_rules EXEC: {e:?}")))?
        .add_rules(path_beneath_rules(&rw_paths, AccessFs::from_all(abi)))
        .map_err(|e| std::io::Error::other(format!("Landlock add_rules RW: {e:?}")))?
        .add_rules(path_beneath_rules(
            &policy.log_paths,
            AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::RemoveFile,
        ))
        .map_err(|e| std::io::Error::other(format!("Landlock add_rules audit: {e:?}")))?
        .restrict_self()
        .map_err(|e| std::io::Error::other(format!("Landlock restrict_self: {e:?}")))?;

    let enforcement = match status.ruleset {
        RulesetStatus::FullyEnforced => {
            tracing::info!("Landlock sandbox: fully enforced");
            SandboxEnforcement::FullyEnforced
        }
        RulesetStatus::PartiallyEnforced => {
            tracing::warn!("Landlock sandbox: partially enforced");
            SandboxEnforcement::PartiallyEnforced
        }
        RulesetStatus::NotEnforced => {
            tracing::warn!("Landlock sandbox: NOT enforced (kernel too old or LSM disabled)");
            SandboxEnforcement::NotEnforced
        }
    };
    Ok(enforcement)
}

#[cfg(not(target_os = "linux"))]
pub fn install(_policy: &SandboxPolicy) -> std::io::Result<SandboxEnforcement> {
    tracing::warn!("Landlock sandbox is Linux-only; running without filesystem confinement");
    Ok(SandboxEnforcement::NotEnforced)
}

#[cfg(not(target_os = "linux"))]
fn install_fixed_export(_policy: &SandboxPolicy) -> std::io::Result<SandboxEnforcement> {
    Ok(SandboxEnforcement::NotEnforced)
}

#[cfg(test)]
mod tests {
    use super::{FixedExportSandboxError, SandboxEnforcement, fixed_export_token_from_enforcement};

    #[test]
    fn sealed_fixed_export_token_is_emitted_only_for_full_enforcement() {
        assert!(fixed_export_token_from_enforcement(Ok(SandboxEnforcement::FullyEnforced)).is_ok());
        assert!(matches!(
            fixed_export_token_from_enforcement(Ok(SandboxEnforcement::PartiallyEnforced)),
            Err(FixedExportSandboxError::PartiallyEnforced)
        ));
        assert!(matches!(
            fixed_export_token_from_enforcement(Ok(SandboxEnforcement::NotEnforced)),
            Err(FixedExportSandboxError::NotEnforced)
        ));
        assert!(matches!(
            fixed_export_token_from_enforcement(Err(std::io::Error::other("probe failure"))),
            Err(FixedExportSandboxError::Installation(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fixed_export_abi_handles_refer_and_truncate() {
        use landlock::{ABI, Access, AccessFs};

        let handled = AccessFs::from_all(ABI::V3);
        assert!(handled.contains(AccessFs::Refer));
        assert!(handled.contains(AccessFs::Truncate));
        assert!(!AccessFs::from_all(ABI::V1).contains(AccessFs::Refer));
        assert!(!AccessFs::from_all(ABI::V1).contains(AccessFs::Truncate));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fixed_export_policy_shape_rejects_generic_paths_and_shells() {
        use super::{SandboxPolicy, validate_fixed_export_policy_shape};

        assert!(validate_fixed_export_policy_shape(&SandboxPolicy::default()).is_ok());

        let mut policy = SandboxPolicy::default();
        policy.filecopy_roots.push("/srv/files".into());
        assert!(validate_fixed_export_policy_shape(&policy).is_err());

        let mut policy = SandboxPolicy::default();
        policy.log_paths.push("/var/log/evelin.log".into());
        assert!(validate_fixed_export_policy_shape(&policy).is_err());

        let policy = SandboxPolicy {
            shell_command: Some("/bin/sh".into()),
            ..SandboxPolicy::default()
        };
        assert!(validate_fixed_export_policy_shape(&policy).is_err());
    }
}
