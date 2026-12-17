// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

fn main() {
    let rustc = std::env::var_os("RUSTC").expect("Cargo sets RUSTC");
    let output = std::process::Command::new(rustc)
        .arg("--version")
        .output()
        .expect("query build compiler");
    assert!(output.status.success(), "query build compiler failed");
    let version = String::from_utf8(output.stdout).expect("rustc version is UTF-8");
    println!(
        "cargo:rustc-env=EVELIN_LINUX_RUSTC_VERSION={}",
        version.trim()
    );
    println!("cargo:rerun-if-env-changed=RUSTC");
}
