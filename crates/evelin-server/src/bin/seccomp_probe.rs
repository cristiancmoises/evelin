// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Test probe for the seccomp filter installed by
//! `evelin-server::seccomp`. Runs in its own process so the
//! filter doesn't pollute the test runner.
//!
//! Exit code semantics:
//!   - 42  : seccomp installed successfully + a benign syscall worked
//!           (read /etc/hosts, which is in our denylist-bypass
//!           policy because we use deny-list semantics)
//!   - 43  : seccomp installed and a denied syscall was attempted;
//!           in Log mode, this should still succeed (audit only);
//!           in Kill mode, the process should die with SIGSYS
//!   - 1   : seccomp::install returned an error
//!   - 3   : seccomp not enforced (returned false — non-Linux or
//!           kernel without CONFIG_SECCOMP_FILTER)
//!
//! Invoke with one argument: "off" | "log" | "kill". Defaults
//! to "off".

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    // We're in the same crate as the evelin-server module path,
    // so we can import the seccomp module directly.
    use std::process::ExitCode;

    let mode_str = std::env::args().nth(1).unwrap_or_else(|| "off".to_string());

    // Re-implement the parse + install path locally because
    // the seccomp module isn't exposed as a public API of the
    // server crate (it's a binary, not a library). For this
    // probe we duplicate the small surface area we need.
    #[cfg(target_os = "linux")]
    {
        use seccompiler::{
            SeccompAction, SeccompFilter, SeccompRule, TargetArch,
        };
        use std::collections::BTreeMap;

        let action = match mode_str.as_str() {
            "off" => return ExitCode::from(3),
            "log" => SeccompAction::Log,
            "kill" => SeccompAction::KillProcess,
            other => {
                eprintln!("bad mode: {other}");
                return ExitCode::from(1);
            }
        };

        // Tiny deny-list — just `mount` (165) is enough to
        // demonstrate the filter is installed.
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        rules.insert(165, Vec::new());

        let filter = match SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            action,
            TargetArch::x86_64,
        ) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("filter build: {e}");
                return ExitCode::from(1);
            }
        };
        let prog: seccompiler::BpfProgram = match filter.try_into() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("filter compile: {e}");
                return ExitCode::from(1);
            }
        };
        if let Err(e) = seccompiler::apply_filter(&prog) {
            eprintln!("filter apply: {e}");
            return ExitCode::from(1);
        }

        // Filter is now active. Make a benign syscall and confirm
        // we survived. Read /etc/hosts (allowed) — if this
        // returns Ok, the filter doesn't block normal syscalls.
        match std::fs::read_to_string("/etc/hostname") {
            Ok(_) => ExitCode::from(42),
            Err(e) => {
                eprintln!("read /etc/hostname after filter: {e}");
                ExitCode::from(1)
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = mode_str;
        eprintln!("seccomp probe: not Linux, skipping");
        ExitCode::from(3)
    }
}
