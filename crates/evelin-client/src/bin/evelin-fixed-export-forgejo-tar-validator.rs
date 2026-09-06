// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Standalone entry point for the same compiled Forgejo tar validator used by
//! the fixed-export client. It accepts no arguments and never extracts data.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use evelin_session::fixed_export::forgejo_tar::{ForgejoTarLimits, validate_forgejo_tar};
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::process;

#[cfg(target_os = "linux")]
fn main() {
    if std::env::args_os().len() != 1 {
        process::exit(64);
    }
    let mut input = io::stdin().lock();
    match validate_forgejo_tar(&mut input, ForgejoTarLimits::default()) {
        Ok(receipt) => {
            println!(
                "archive_members={} regular_bytes={} source_uid={} source_gid={}",
                receipt.members, receipt.regular_bytes, receipt.source_uid, receipt.source_gid
            );
        }
        Err(_) => process::exit(65),
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("evelin-fixed-export-forgejo-tar-validator requires Linux");
    std::process::exit(1);
}
