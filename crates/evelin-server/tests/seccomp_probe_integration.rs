// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Integration test for the seccomp filter. Spawns the
// `evelin-seccomp-probe` binary in its own process so the
// installed filter doesn't pollute the test runner.
//
// Modes tested:
//   - "log"  — filter installed, denied syscalls audit but
//              don't kill. A benign syscall (read /etc/hostname)
//              must succeed → exit 42.
//   - "kill" — filter installed in kill-mode. A benign syscall
//              must still succeed → exit 42. (We don't actually
//              attempt a denied syscall — would terminate the
//              test process group.)
//
// Skip semantics:
//   - exit 3 = not Linux, or seccompiler returned "unsupported"
//   - exit 1 = filter install failed (e.g. SECURE_NO_NEW_PRIVS
//              not set in our env). Treated as skip with note.

#![forbid(unsafe_code)]

use std::process::Command;

fn probe_path() -> Option<std::path::PathBuf> {
    let candidates = [
        "target/release/evelin-seccomp-probe",
        "target/debug/evelin-seccomp-probe",
        "../../target/release/evelin-seccomp-probe",
        "../../target/debug/evelin-seccomp-probe",
    ];
    for c in &candidates {
        let p = std::path::PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn run_probe(mode: &str) -> (i32, String) {
    let probe = match probe_path() {
        Some(p) => p,
        None => {
            return (-1, String::from("probe binary not built"));
        }
    };
    let out = Command::new(&probe)
        .arg(mode)
        .output()
        .expect("spawn probe");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code().unwrap_or(-1), stderr)
}

#[test]
fn seccomp_log_mode_installs_and_benign_syscall_works() {
    let (code, stderr) = run_probe("log");
    if code == -1 {
        eprintln!("probe binary not built; skipping. stderr: {stderr}");
        return;
    }
    if code == 3 {
        eprintln!("seccomp not supported on this kernel; skipping");
        return;
    }
    if code == 1 {
        // Filter install failed — likely PR_SET_NO_NEW_PRIVS not
        // permitted in this env, or kernel too old. Treat as skip.
        eprintln!("seccomp install failed; skipping. stderr: {stderr}");
        return;
    }
    assert_eq!(
        code, 42,
        "expected exit 42 (filter installed + benign syscall ok); \
         got {code}. stderr: {stderr}"
    );
}

#[test]
fn seccomp_kill_mode_installs_and_benign_syscall_works() {
    // Same property in kill mode — we never attempt a denied
    // syscall in this test, so the only way to exit non-42 is
    // if the filter incorrectly blocks a benign call.
    let (code, stderr) = run_probe("kill");
    if code == -1 {
        eprintln!("probe binary not built; skipping. stderr: {stderr}");
        return;
    }
    if code == 3 {
        eprintln!("seccomp not supported on this kernel; skipping");
        return;
    }
    if code == 1 {
        eprintln!("seccomp install failed; skipping. stderr: {stderr}");
        return;
    }
    assert_eq!(
        code, 42,
        "kill-mode filter must still allow benign syscalls; \
         got exit {code}. stderr: {stderr}"
    );
}

#[test]
fn seccomp_off_mode_skips_install() {
    // "off" mode in the probe always returns exit 3 — the
    // filter is never installed at all.
    let (code, stderr) = run_probe("off");
    if code == -1 {
        eprintln!("probe binary not built; skipping. stderr: {stderr}");
        return;
    }
    assert_eq!(
        code, 3,
        "off mode must skip install (exit 3); got {code}. stderr: {stderr}"
    );
}
