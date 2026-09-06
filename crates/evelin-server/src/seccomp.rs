// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Optional **seccomp-bpf** syscall filter for `evelin-server`,
//! Linux only.
//!
//! ## Why
//!
//! Landlock (in `sandbox.rs`) confines filesystem access. This
//! seccomp installer confines syscalls only on the calling thread
//! and on threads/processes subsequently created by it. It does not
//! retroactively filter Tokio workers that already exist. Callers
//! must not present a post-runtime install as process-wide coverage.
//!
//! ## Why deny-list, why log-mode default
//!
//! A complete *allow-list* of syscalls for a Tokio-backed
//! server is hundreds of entries long, depends on glibc/musl
//! version and Rust toolchain version, and one missed entry
//! kills the server in production with no recovery path. We
//! ship a curated **deny-list** of syscalls a network daemon
//! has no business calling — `mount`, `umount2`, `ptrace`,
//! `kexec_load`, `pivot_root`, `bpf`, `add_key`, etc — and
//! default to `SECCOMP_RET_LOG` (audit log only, syscall still
//! succeeds).
//!
//! Operators can opt into `SeccompMode::Kill` after they've
//! deployed in log-mode, watched `dmesg` / auditd for spurious
//! hits, and convinced themselves the deny-list is correct for
//! their workload. There is no "kill on first deploy" footgun.
//!
//! ## What this is NOT
//!
//! - Not a replacement for Landlock. Both should be used.
//! - Not an allow-list — we don't claim to enumerate all
//!   syscalls the server *can* make.
//! - Not a sandbox against same-UID attackers. seccomp filters
//!   inherit across exec; an attacker who compromises the
//!   process inherits the same filter.
//! - The current installer does not use a thread-synchronizing
//!   seccomp operation. Fixed-export therefore rejects `log` and
//!   `kill` modes until all runtime workers can be verifiably filtered.
//! - Not a defense against kernel bugs that let an attacker
//!   bypass seccomp entirely (BPF JIT bugs, etc).
//!
//! ## References
//!
//! - kernel.org Documentation/userspace-api/seccomp_filter.rst
//! - https://man7.org/linux/man-pages/man2/seccomp.2.html

#![forbid(unsafe_code)]

/// Operator-controlled enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeccompMode {
    /// Filter not installed. The server runs without any
    /// syscall confinement. Default for v0.3 to keep upgrades
    /// safe.
    #[default]
    Off,
    /// Filter installed in `SECCOMP_RET_LOG` mode: forbidden
    /// syscalls succeed but emit an audit-log entry. Recommended
    /// first deployment so you can verify the filter doesn't
    /// match anything in your normal workload before flipping
    /// to Kill.
    Log,
    /// Filter installed in `SECCOMP_RET_KILL_PROCESS` mode: any
    /// forbidden syscall instantly terminates the process group
    /// with `SIGSYS`. Production hardening.
    Kill,
}

#[cfg(target_os = "linux")]
pub fn install(mode: SeccompMode) -> std::io::Result<bool> {
    use seccompiler::{SeccompAction, SeccompFilter, SeccompRule, TargetArch};
    use std::collections::BTreeMap;

    if mode == SeccompMode::Off {
        tracing::info!("seccomp: disabled");
        return Ok(false);
    }

    // Curated deny-list. Each (libc syscall name, libc number)
    // pair is a syscall that a network daemon has no business
    // calling. Sources: kernel man pages + Mozilla / Google
    // production seccomp policies.
    //
    // Numbers are x86_64 syscall numbers from
    // `<asm/unistd_64.h>`. We hard-code rather than use a
    // libc-name lookup so we don't depend on the local
    // toolchain's number resolution at runtime.
    let denied: &[(i64, &str)] = &[
        (165, "mount"),      // mount(2)
        (166, "umount2"),    // umount2(2)
        (155, "pivot_root"), // pivot_root(2)
        (101, "ptrace"),     // ptrace(2)
        (246, "kexec_load"), // kexec_load(2)
        (320, "kexec_file_load"),
        (321, "bpf"),      // bpf(2) — block writing new BPF
        (217, "getdents"), // legacy form (we use getdents64)
        (139, "sysfs"),    // sysfs(2) — deprecated, no use
        (167, "swapon"),
        (168, "swapoff"),
        (169, "reboot"),
        (170, "sethostname"),
        (171, "setdomainname"),
        (172, "iopl"),
        (173, "ioperm"),
        (174, "create_module"),
        (175, "init_module"),
        (176, "delete_module"),
        (139, "sysfs"),
        (248, "add_key"),
        (249, "request_key"),
        (250, "keyctl"),
        (134, "uselib"),
        (153, "vhangup"),
        // process_vm_readv / writev — same-UID memory access
        // bypassing ptrace. Block both.
        (310, "process_vm_readv"),
        (311, "process_vm_writev"),
        // perf_event_open — useful only for profiling, often a
        // privesc surface in older kernels.
        (298, "perf_event_open"),
    ];

    let action = match mode {
        SeccompMode::Off => unreachable!(),
        SeccompMode::Log => SeccompAction::Log,
        SeccompMode::Kill => SeccompAction::KillProcess,
    };

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for (nr, _name) in denied {
        // No argument matchers — block the syscall entirely.
        rules.insert(*nr, Vec::new());
    }

    // Default action for everything NOT in the deny-list:
    // allow. This is the inverse of an allow-list filter.
    let filter = SeccompFilter::new(rules, SeccompAction::Allow, action, TargetArch::x86_64)
        .map_err(|e| std::io::Error::other(format!("seccomp build: {e}")))?;

    let prog: seccompiler::BpfProgram = filter
        .try_into()
        .map_err(|e| std::io::Error::other(format!("seccomp compile: {e}")))?;

    seccompiler::apply_filter(&prog)
        .map_err(|e| std::io::Error::other(format!("seccomp apply: {e}")))?;

    let mode_str = match mode {
        SeccompMode::Log => "log",
        SeccompMode::Kill => "kill",
        SeccompMode::Off => unreachable!(),
    };
    tracing::info!(
        "seccomp filter installed: {} denied syscalls, mode={}",
        denied.len(),
        mode_str
    );
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
pub fn install(_mode: SeccompMode) -> std::io::Result<bool> {
    tracing::warn!("seccomp is Linux-only; running without syscall confinement");
    Ok(false)
}

/// Parse a config string (`"off" | "log" | "kill"`) into a mode.
pub fn parse_mode(s: &str) -> Result<SeccompMode, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "off" | "" => Ok(SeccompMode::Off),
        "log" => Ok(SeccompMode::Log),
        "kill" => Ok(SeccompMode::Kill),
        other => Err(format!("seccomp mode must be off|log|kill, got {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mode_accepts_canonical() {
        assert_eq!(parse_mode("off").unwrap(), SeccompMode::Off);
        assert_eq!(parse_mode("log").unwrap(), SeccompMode::Log);
        assert_eq!(parse_mode("kill").unwrap(), SeccompMode::Kill);
        assert_eq!(parse_mode("").unwrap(), SeccompMode::Off);
    }

    #[test]
    fn parse_mode_is_case_insensitive() {
        assert_eq!(parse_mode("OFF").unwrap(), SeccompMode::Off);
        assert_eq!(parse_mode("Log").unwrap(), SeccompMode::Log);
        assert_eq!(parse_mode("KILL").unwrap(), SeccompMode::Kill);
    }

    #[test]
    fn parse_mode_trims_whitespace() {
        assert_eq!(parse_mode("  log  ").unwrap(), SeccompMode::Log);
    }

    #[test]
    fn parse_mode_rejects_garbage() {
        assert!(parse_mode("yes").is_err());
        assert!(parse_mode("enforce").is_err());
        assert!(parse_mode("audit").is_err());
    }

    #[test]
    fn off_mode_is_default() {
        let m: SeccompMode = Default::default();
        assert_eq!(m, SeccompMode::Off);
    }

    /// Smoke test: building the filter in Log mode shouldn't
    /// fail to compile to BPF. We don't `apply` here because
    /// applying would affect this test process for the rest of
    /// the test run.
    #[cfg(target_os = "linux")]
    #[test]
    fn log_mode_filter_compiles() {
        use seccompiler::{SeccompAction, SeccompFilter, SeccompRule, TargetArch};
        use std::collections::BTreeMap;

        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        rules.insert(165, Vec::new()); // mount

        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Log,
            TargetArch::x86_64,
        )
        .expect("build filter");
        let _prog: seccompiler::BpfProgram = filter.try_into().expect("compile filter");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kill_mode_filter_compiles() {
        use seccompiler::{SeccompAction, SeccompFilter, SeccompRule, TargetArch};
        use std::collections::BTreeMap;

        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        rules.insert(165, Vec::new());

        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::KillProcess,
            TargetArch::x86_64,
        )
        .expect("build filter");
        let _prog: seccompiler::BpfProgram = filter.try_into().expect("compile filter");
    }
}
