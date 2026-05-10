// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Tiny test binary: installs Landlock with a strict policy,
// then attempts to open /etc/passwd. Used by
// `tests/sandbox_blocks_etc_passwd.rs` which spawns this and
// asserts the open fails.

#[allow(dead_code)]
#[path = "../sandbox.rs"]
mod sandbox;

fn main() {
    let policy = sandbox::SandboxPolicy::default();
    let enforced = match sandbox::install(&policy) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("sandbox install failed: {e}");
            std::process::exit(2);
        }
    };
    if !enforced {
        eprintln!("sandbox NOT enforced — kernel too old or LSM disabled");
        std::process::exit(3); // sentinel = skip
    }
    eprintln!("sandbox installed and enforced");
    match std::fs::read_to_string("/etc/passwd") {
        Ok(_) => {
            eprintln!("/etc/passwd READ SUCCEEDED — sandbox not enforcing");
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("/etc/passwd read refused as expected: {e}");
            std::process::exit(42);
        }
    }
}
