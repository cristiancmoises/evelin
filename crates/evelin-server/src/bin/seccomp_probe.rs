// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Test probe for representative seccomp filter application.
//! Runs in its own process so the filter does not affect the test
//! runner. It uses a small x86_64 policy, not the server's full
//! policy, and does not attempt a denied syscall or establish
//! that all production threads are confined.
//!
//! Exit code semantics:
//!   - 42  : seccomp installed successfully + a benign syscall worked
//!           (read /etc/hostname, allowed by this deny-list)
//!   - 1   : invalid mode, filter construction/application failure,
//!           or failure reading /etc/hostname after application
//!   - 3   : off mode or a non-Linux platform
//!
//! Invoke with one argument: "off" | "log" | "kill". Defaults
//! to "off".

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    use std::process::ExitCode;

    let mode_str = std::env::args().nth(1).unwrap_or_else(|| "off".to_string());

    // Exercise seccompiler directly with a representative policy.
    // The server's private module is not imported by this binary.
    #[cfg(target_os = "linux")]
    {
        use seccompiler::{SeccompAction, SeccompFilter, SeccompRule, TargetArch};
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

        // Tiny x86_64 deny-list containing `mount` (165). Filter
        // application is checked below; mount itself is not attempted.
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        rules.insert(165, Vec::new());

        let filter =
            match SeccompFilter::new(rules, SeccompAction::Allow, action, TargetArch::x86_64) {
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
        // we survived. Read /etc/hostname (allowed) — if this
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
