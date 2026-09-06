// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn fixed_export_sandbox_precedes_runtime_and_reaches_workers() {
    use std::os::unix::fs::PermissionsExt;

    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(format!("evelin-fixed-export-probe-{suffix}"));
    let destination = root.join("destination");
    let secrets = root.join("secrets");
    std::fs::create_dir(&root).expect("create probe root");
    std::fs::create_dir(&destination).expect("create probe destination");
    std::fs::create_dir(&secrets).expect("create probe secret directory");
    std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o700))
        .expect("secure probe destination");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700))
        .expect("secure probe secrets");
    let secret = secrets.join("identity-like-secret");
    std::fs::write(&secret, b"must not be visible to validator workers")
        .expect("write probe secret");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe listener");
    let listener_addr = listener.local_addr().expect("probe listener address");

    let probe = env!("CARGO_BIN_EXE_fixed_export_sandbox_probe");
    let output = Command::new(probe)
        .env("EVELIN_FIXED_EXPORT_PROBE_DESTINATION", &destination)
        .env("EVELIN_FIXED_EXPORT_PROBE_SECRET", &secret)
        .env(
            "EVELIN_FIXED_EXPORT_PROBE_LISTENER",
            listener_addr.to_string(),
        )
        .output()
        .expect("spawn sandbox probe");
    drop(listener);
    std::fs::remove_dir_all(&root).expect("clean probe files");
    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if matches!(code, 2..=4) {
        eprintln!("Landlock unavailable for probe: {stderr}");
        return;
    }
    assert_eq!(code, 42, "sandbox probe failed with {code}: {stderr}");
    assert!(stderr.contains("workers inherited full Landlock"));
}

#[test]
fn fixed_export_sandbox_rejects_inherited_file_and_directory_descriptors() {
    use std::os::unix::fs::PermissionsExt;

    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(format!("evelin-fixed-export-fd-probe-{suffix}"));
    let destination = root.join("destination");
    let secrets = root.join("secrets");
    std::fs::create_dir(&root).expect("create inherited-descriptor probe root");
    std::fs::create_dir(&destination).expect("create probe destination");
    std::fs::create_dir(&secrets).expect("create probe secrets");
    std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o700))
        .expect("secure probe destination");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700))
        .expect("secure probe secrets");
    let secret = secrets.join("identity-like-secret");
    let inherited_file = root.join("outside-file");
    std::fs::write(&secret, b"probe secret").expect("write probe secret");
    std::fs::write(&inherited_file, b"must remain intact").expect("write inherited file");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe listener");
    let listener_addr = listener.local_addr().expect("probe listener address");
    let probe = env!("CARGO_BIN_EXE_fixed_export_sandbox_probe");

    let output = Command::new("/bin/sh")
        .arg("-c")
        .arg(
            "exec 8<\"$EVELIN_FIXED_EXPORT_INHERITED_DIR\"; \
             exec 9<>\"$EVELIN_FIXED_EXPORT_INHERITED_FILE\"; \
             exec \"$EVELIN_FIXED_EXPORT_PROBE_BIN\"",
        )
        .env("EVELIN_FIXED_EXPORT_PROBE_BIN", probe)
        .env("EVELIN_FIXED_EXPORT_INHERITED_DIR", &root)
        .env("EVELIN_FIXED_EXPORT_INHERITED_FILE", &inherited_file)
        .env("EVELIN_FIXED_EXPORT_PROBE_DESTINATION", &destination)
        .env("EVELIN_FIXED_EXPORT_PROBE_SECRET", &secret)
        .env(
            "EVELIN_FIXED_EXPORT_PROBE_LISTENER",
            listener_addr.to_string(),
        )
        .output()
        .expect("spawn inherited-descriptor probe");
    drop(listener);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "client gate accepted inherited descriptors: {stderr}"
    );
    assert!(
        stderr.contains("unexpected pre-existing file descriptors"),
        "unexpected gate failure: {stderr}"
    );
    assert_eq!(
        std::fs::read(&inherited_file).expect("read inherited file"),
        b"must remain intact"
    );
    std::fs::remove_dir_all(&root).expect("clean inherited-descriptor probe root");
}
