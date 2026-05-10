// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Filesystem sandbox for `evelin-server` based on Landlock
//! (Linux ≥ 5.13).

#![forbid(unsafe_code)]

#[derive(Debug, Clone, Default)]
pub struct SandboxPolicy {
    pub identity_key: Option<std::path::PathBuf>,
    pub authorized_keys: Option<std::path::PathBuf>,
    pub filecopy_roots: Vec<std::path::PathBuf>,
    pub log_paths: Vec<std::path::PathBuf>,
    /// v1.9.1: when [shell] enable = true, the shell command's
    /// path must be in the Landlock allowed-execute set or
    /// spawn() will fail with ENOENT after privilege drop. The
    /// server's main() populates this field from cfg.shell when
    /// shell is enabled. None = no shell support, omit from
    /// ruleset.
    pub shell_command: Option<std::path::PathBuf>,
}

#[cfg(target_os = "linux")]
pub fn install(policy: &SandboxPolicy) -> std::io::Result<bool> {
    use landlock::{
        path_beneath_rules, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, ABI,
    };

    let abi = ABI::V1;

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

    let mut rw_paths: Vec<std::path::PathBuf> = vec![
        std::path::PathBuf::from("/tmp"),
        std::path::PathBuf::from("/dev/null"),
    ];
    rw_paths.extend(policy.filecopy_roots.iter().cloned());
    rw_paths.extend(policy.log_paths.iter().cloned());

    // v1.9.1: when shell is enabled, /dev/pts must be RW (TTY
    // master/slave I/O) and the shell user's home dir for
    // bash history + .bashrc.
    if policy.shell_command.is_some() {
        for sys in &[
            "/dev/pts",
            "/dev/tty",
            "/var/log",
            "/run",
        ] {
            let p = std::path::PathBuf::from(sys);
            if p.exists() {
                rw_paths.push(p);
            }
        }
    }

    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| std::io::Error::other(format!("Landlock handle_access: {e:?}")))?
        .create()
        .map_err(|e| std::io::Error::other(format!("Landlock create: {e:?}")))?
        .add_rules(path_beneath_rules(&ro_paths, AccessFs::from_read(abi)))
        .map_err(|e| std::io::Error::other(format!("Landlock add_rules RO: {e:?}")))?
        .add_rules(path_beneath_rules(&exec_paths, AccessFs::from_read(abi) | AccessFs::Execute))
        .map_err(|e| std::io::Error::other(format!("Landlock add_rules EXEC: {e:?}")))?
        .add_rules(path_beneath_rules(&rw_paths, AccessFs::from_all(abi)))
        .map_err(|e| std::io::Error::other(format!("Landlock add_rules RW: {e:?}")))?
        .restrict_self()
        .map_err(|e| std::io::Error::other(format!("Landlock restrict_self: {e:?}")))?;

    let enforced = match status.ruleset {
        RulesetStatus::FullyEnforced => {
            tracing::info!("Landlock sandbox: fully enforced");
            true
        }
        RulesetStatus::PartiallyEnforced => {
            tracing::warn!("Landlock sandbox: partially enforced");
            true
        }
        RulesetStatus::NotEnforced => {
            tracing::warn!(
                "Landlock sandbox: NOT enforced (kernel too old or LSM disabled)"
            );
            false
        }
    };
    Ok(enforced)
}

#[cfg(not(target_os = "linux"))]
pub fn install(_policy: &SandboxPolicy) -> std::io::Result<bool> {
    tracing::warn!(
        "Landlock sandbox is Linux-only; running without filesystem confinement"
    );
    Ok(false)
}
