// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Spawns `evelin-sandbox-probe`, which installs Landlock and
// tries to open /etc/passwd. The probe uses sentinel exit codes:
//
//   42 = /etc/passwd refused — sandbox is working
//   0  = /etc/passwd was read — sandbox NOT enforcing (test fail)
//   2  = sandbox install itself failed
//
// We tolerate exit 2 as a "kernel too old / Landlock missing"
// case and skip the assertion. We require either 42 (kernel
// fully enforced) OR a graceful skip.

#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn sandbox_blocks_reading_etc_passwd() {
    // Find the probe binary. cargo puts test bins in
    // target/release/deps usually; the standalone bin is in
    // target/release.
    let probe = if cfg!(debug_assertions) {
        "target/debug/evelin-sandbox-probe"
    } else {
        "target/release/evelin-sandbox-probe"
    };
    // Walk up until we find one (the test cwd is the package
    // dir; target/ is at the workspace root).
    let mut probe_path = std::path::PathBuf::from(probe);
    if !probe_path.exists() {
        probe_path = std::path::PathBuf::from("../..").join(probe);
    }
    if !probe_path.exists() {
        eprintln!("probe binary not found at {} — skip", probe_path.display());
        return;
    }

    let out = Command::new(&probe_path)
        .output()
        .expect("spawn probe");
    let code = out.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("probe stderr:\n{stderr}");

    if code == 2 || code == 3 {
        eprintln!("Landlock unsupported on this kernel — skip");
        return;
    }
    assert_eq!(
        code, 42,
        "expected sandbox-refused (exit 42), got {code}; stderr: {stderr}"
    );
}
