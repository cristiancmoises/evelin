// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

use std::process::Command;

#[test]
fn local_fingerprint_does_not_require_a_network_connection() {
    let directory = tempfile::tempdir().unwrap();
    let identity = directory.path().join("server.key");
    let public_key = evelin_keys::generate_identity_file(&identity).unwrap();
    let expected = hex::encode(public_key.fingerprint());

    for (format, text) in [
        ("text", format!("{expected}\n")),
        (
            "known-hosts",
            format!("server.invalid:2200  evelin-pk  {expected}\n"),
        ),
        (
            "pretty",
            format!(
                "host:        server.invalid:2200\nfingerprint: {expected}\n\n\
                 Share this fingerprint through an authenticated channel.\n\
                 To pin, set in client.toml:\n  server_fingerprint = \"{expected}\"\n"
            ),
        ),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_evelin-keyscan"))
            .arg("--identity")
            .arg(&identity)
            .args(["--format", format, "server.invalid:2200"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, text.as_bytes());
        assert!(result.stderr.is_empty());
    }
}

#[test]
fn local_known_hosts_label_cannot_inject_a_second_line() {
    let directory = tempfile::tempdir().unwrap();
    let identity = directory.path().join("server.key");
    evelin_keys::generate_identity_file(&identity).unwrap();
    for label in [
        "",
        "server.invalid:2200\nother.invalid:2200",
        "server.invalid:2200 other.invalid:2200",
        "server.invalid:2200\u{2003}other.invalid:2200",
        "server.invalid:2200\u{1b}",
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_evelin-keyscan"))
            .arg("--identity")
            .arg(&identity)
            .args(["--format", "known-hosts", label])
            .output()
            .unwrap();
        assert!(!result.status.success(), "{label:?}");
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn unreadable_or_malformed_identity_produces_no_fingerprint() {
    let directory = tempfile::tempdir().unwrap();
    let identity = directory.path().join("invalid.key");
    for contents in [None, Some("invalid identity\n")] {
        if let Some(contents) = contents {
            std::fs::write(&identity, contents).unwrap();
        }
        let result = Command::new(env!("CARGO_BIN_EXE_evelin-keyscan"))
            .arg("--identity")
            .arg(&identity)
            .arg("server.invalid:2200")
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}

#[cfg(unix)]
#[test]
fn world_readable_identity_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let identity = directory.path().join("server.key");
    evelin_keys::generate_identity_file(&identity).unwrap();
    std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o644)).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_evelin-keyscan"))
        .arg("--identity")
        .arg(&identity)
        .arg("server.invalid:2200")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}
