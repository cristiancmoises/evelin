// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Spawns `evelin-sandbox-probe`, which installs Landlock and
// tries to open /etc/passwd. The probe uses sentinel exit codes:
//
//   42 = /etc/passwd refused on the original thread and runtime workers
//   0  = /etc/passwd was read — sandbox NOT enforcing (test fail)
//   2  = sandbox install itself failed
//   3  = Landlock was not enforced
//   4  = Landlock was only partially enforced
//   5  = a post-Landlock runtime worker escaped confinement
//
// We tolerate exit 2, 3, or 4 as unavailable/insufficient Landlock
// and skip the assertion. Fail-closed services distinguish these
// states and reject all three; this compatibility probe requires
// either 42 (fully enforced) or a graceful skip.

#![forbid(unsafe_code)]

use std::process::Command;

fn sandbox_probe_path() -> Option<std::path::PathBuf> {
    let probe = if cfg!(debug_assertions) {
        "target/debug/evelin-sandbox-probe"
    } else {
        "target/release/evelin-sandbox-probe"
    };
    let direct = std::path::PathBuf::from(probe);
    if direct.exists() {
        return Some(direct);
    }
    let workspace_relative = std::path::PathBuf::from("../..").join(probe);
    workspace_relative.exists().then_some(workspace_relative)
}

#[test]
fn sandbox_blocks_reading_etc_passwd() {
    use std::os::unix::fs::PermissionsExt;

    // Find the probe binary. cargo puts test bins in
    // target/release/deps usually; the standalone bin is in
    // target/release.
    let Some(probe_path) = sandbox_probe_path() else {
        eprintln!("sandbox probe binary not found — skip");
        return;
    };

    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );
    let probe_root = std::env::temp_dir().join(format!("evelin-server-sandbox-{suffix}"));
    std::fs::create_dir(&probe_root).expect("create sandbox probe root");
    std::fs::set_permissions(&probe_root, std::fs::Permissions::from_mode(0o700))
        .expect("secure sandbox probe root");
    let denied_tmp_path = probe_root.join("outside-file");
    let refer_source = probe_root.join("refer-source");
    let refer_destination = probe_root.join("refer-destination");
    std::fs::write(&denied_tmp_path, b"must remain intact").expect("write truncate probe");
    std::fs::write(&refer_source, b"must not be linked").expect("write refer probe");

    let out = Command::new(&probe_path)
        .env("EVELIN_SANDBOX_PROBE_TMP_PATH", &denied_tmp_path)
        .env("EVELIN_SANDBOX_PROBE_REFER_SOURCE", &refer_source)
        .env("EVELIN_SANDBOX_PROBE_REFER_DESTINATION", &refer_destination)
        .output()
        .expect("spawn probe");
    let code = out.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("probe stderr:\n{stderr}");

    let preserved = std::fs::read(&denied_tmp_path).expect("read preserved truncate probe");
    let refer_created = refer_destination.exists();
    std::fs::remove_dir_all(&probe_root).expect("clean sandbox probe root");

    if matches!(code, 2..=4) {
        eprintln!("Landlock unavailable or not fully enforced on this kernel — skip");
        return;
    }
    assert_eq!(
        code, 42,
        "expected sandbox-refused (exit 42), got {code}; stderr: {stderr}"
    );
    assert_eq!(preserved, b"must remain intact");
    assert!(!refer_created, "sandbox allowed an outside hard link");
}

#[test]
fn fixed_export_gate_rejects_inherited_file_and_directory_descriptors() {
    let Some(probe_path) = sandbox_probe_path() else {
        eprintln!("sandbox probe binary not found — skip");
        return;
    };
    let root = tempfile::tempdir().expect("create inherited-descriptor probe root");
    let file = root.path().join("outside-file");
    std::fs::write(&file, b"must remain intact").expect("write inherited file probe");

    let output = Command::new("/bin/sh")
        .arg("-c")
        .arg(
            "exec 8<\"$EVELIN_SANDBOX_PROBE_INHERITED_DIR\"; \
             exec 9<>\"$EVELIN_SANDBOX_PROBE_INHERITED_FILE\"; \
             exec \"$EVELIN_SANDBOX_PROBE_BIN\"",
        )
        .env("EVELIN_SANDBOX_PROBE_BIN", &probe_path)
        .env("EVELIN_SANDBOX_PROBE_INHERITED_DIR", root.path())
        .env("EVELIN_SANDBOX_PROBE_INHERITED_FILE", &file)
        .output()
        .expect("spawn inherited-descriptor probe");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "fixed-export gate accepted inherited descriptors: {stderr}"
    );
    assert!(
        stderr.contains("unexpected pre-existing file descriptors"),
        "unexpected gate failure: {stderr}"
    );
    assert_eq!(
        std::fs::read(&file).expect("read inherited file probe"),
        b"must remain intact"
    );
}
