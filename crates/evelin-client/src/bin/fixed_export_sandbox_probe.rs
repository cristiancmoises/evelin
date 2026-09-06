// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[path = "../fixed_export_sandbox.rs"]
mod fixed_export_sandbox;
#[cfg(target_os = "linux")]
#[path = "../fixed_export_sandbox_probe.rs"]
mod implementation;

#[cfg(target_os = "linux")]
fn main() {
    implementation::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("fixed_export_sandbox_probe requires Linux");
    std::process::exit(1);
}
