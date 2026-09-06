// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#[path = "../forgejo_archive.rs"]
mod forgejo_archive;
#[path = "../forgejo_export_sandbox.rs"]
mod forgejo_export_sandbox;

#[cfg(target_os = "linux")]
#[path = "../fixed_export_forgejo_tar_helper.rs"]
mod implementation;

#[cfg(target_os = "linux")]
fn main() {
    implementation::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("evelin-fixed-export-forgejo-tar requires Linux");
    std::process::exit(1);
}
