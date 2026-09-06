// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#[cfg(target_os = "linux")]
#[path = "../fixed_export_pg_dump_helper.rs"]
mod implementation;

#[cfg(target_os = "linux")]
fn main() {
    implementation::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("evelin-fixed-export-pg-dump requires Linux");
    std::process::exit(1);
}
