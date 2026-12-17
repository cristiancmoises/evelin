// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Integration test for the evelin-multisig-verify binary.
//
// This test signs a manifest with a real ML-DSA-87 key, writes
// the public key, signature, and manifest to disk, invokes the
// release binary as a subprocess, and asserts:
//
//   - exit 0 on a valid signature with matching fingerprint;
//   - exit 0 on a valid signature with no fingerprint check;
//   - exit 4 when the fingerprint check fails;
//   - exit 2 when the signature is corrupted;
//   - exit 3 when the message is corrupted (sig now invalid);
//   - exit 3 when the pubkey file has the wrong length.
//
// We run against the release-profile binary because the workflow
// builds with --release; if the binary is missing the test is
// skipped with a clear message rather than failing.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
use evelin_crypto::sig::SigSecretKey;
use evelin_crypto::sig::generate_keypair_os;

fn locate_binary() -> Option<PathBuf> {
    // CARGO_BIN_EXE_evelin-multisig-verify is set by `cargo test` when
    // the binary is part of the same crate. That makes the build
    // dependency explicit.
    if let Some(p) = option_env!("CARGO_BIN_EXE_evelin-multisig-verify") {
        return Some(PathBuf::from(p));
    }
    // Fall back to scanning target/{debug,release}.
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    for prof in ["release", "debug"] {
        let p = Path::new(manifest_dir)
            .join("..")
            .join("..")
            .join("target")
            .join(prof)
            .join("evelin-multisig-verify");
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn run(
    bin: &Path,
    pubkey: &Path,
    message: &Path,
    signature: &Path,
    expected_fp: Option<&str>,
) -> i32 {
    let mut cmd = Command::new(bin);
    cmd.arg("--pubkey")
        .arg(pubkey)
        .arg("--message")
        .arg(message)
        .arg("--signature")
        .arg(signature);
    if let Some(fp) = expected_fp {
        cmd.arg("--expected-fingerprint").arg(fp);
    }
    let out = cmd.output().expect("spawn evelin-multisig-verify");
    out.status
        .code()
        .unwrap_or_else(|| panic!("subprocess died from signal: {:?}", out.status))
}

#[test]
fn multisig_verify_end_to_end() {
    let Some(bin) = locate_binary() else {
        eprintln!("skipping: evelin-multisig-verify binary not built yet");
        return;
    };

    let dir = std::env::temp_dir().join(format!(
        "evelin-multisig-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // Set up: real signer, real signature on a real manifest.
    let sk = generate_keypair_os();
    let pk = sk.public_key();
    let pk_path = dir.join("pk");
    let manifest_path = dir.join("MANIFEST");
    let sig_path = dir.join("sig");

    let manifest = b"deadbeefdeadbeefdeadbeefdeadbeef  evelin-v0.1.0.tar.gz\n";
    let signature = sk.sign(manifest).unwrap();

    std::fs::write(&pk_path, pk.to_bytes().as_ref()).unwrap();
    std::fs::write(&manifest_path, manifest).unwrap();
    std::fs::write(&sig_path, signature.0.as_ref()).unwrap();

    let fp_hex = hex::encode(pk.fingerprint());

    // === 1. Valid sig + correct fingerprint → exit 0 ===
    assert_eq!(
        run(&bin, &pk_path, &manifest_path, &sig_path, Some(&fp_hex)),
        0,
        "valid signature with matching fingerprint must verify",
    );

    // === 2. Valid sig, no fingerprint check → exit 0 ===
    assert_eq!(
        run(&bin, &pk_path, &manifest_path, &sig_path, None),
        0,
        "valid signature with no fingerprint check must verify",
    );

    // === 3. Valid sig but wrong expected fingerprint → exit 4 ===
    let wrong_fp = "0000000000000000000000000000000000000000000000000000000000000000";
    assert_eq!(
        run(&bin, &pk_path, &manifest_path, &sig_path, Some(wrong_fp)),
        4,
        "fingerprint mismatch must exit 4",
    );

    // === 4. Corrupted signature → exit 2 ===
    let corrupted_sig_path = dir.join("sig.bad");
    let mut sig_bytes = signature.0.as_ref().to_vec();
    sig_bytes[0] ^= 0xFF;
    std::fs::write(&corrupted_sig_path, &sig_bytes).unwrap();
    assert_eq!(
        run(&bin, &pk_path, &manifest_path, &corrupted_sig_path, None),
        2,
        "corrupted signature must exit 2",
    );

    // === 5. Tampered message → exit 2 (sig over old message no longer valid) ===
    let tampered_path = dir.join("MANIFEST.bad");
    std::fs::write(&tampered_path, b"different content\n").unwrap();
    assert_eq!(
        run(&bin, &pk_path, &tampered_path, &sig_path, None),
        2,
        "tampered message must exit 2",
    );

    // === 6. Wrong-length pubkey file → exit 3 (usage error) ===
    let short_pk_path = dir.join("pk.short");
    std::fs::write(&short_pk_path, b"too short").unwrap();
    assert_eq!(
        run(&bin, &short_pk_path, &manifest_path, &sig_path, None),
        3,
        "wrong-length pubkey must exit 3",
    );

    // === 7. Missing pubkey file → exit 3 ===
    let nonexistent = dir.join("does-not-exist");
    assert_eq!(
        run(&bin, &nonexistent, &manifest_path, &sig_path, None),
        3,
        "missing pubkey must exit 3",
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn private_wrapper_fixture() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;

    let fixture = tempfile::Builder::new()
        .prefix("evelin-multisig-wrapper-")
        .tempdir()
        .unwrap();
    std::fs::set_permissions(fixture.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["keys", "signatures", "bin"] {
        let path = fixture.path().join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    fixture
}

#[cfg(unix)]
fn write_private_fixture(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;

    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(unix)]
fn write_signer_slot(root: &Path, slot: u32, signer: &SigSecretKey, message: &[u8]) -> String {
    let public_key = signer.public_key();
    let signature = signer.sign(message).unwrap();
    write_private_fixture(
        &root.join("keys").join(format!("{slot}.pk")),
        public_key.to_bytes().as_ref(),
    );
    write_private_fixture(
        &root.join("signatures").join(format!("{slot}.sig")),
        signature.0.as_ref(),
    );
    hex::encode(public_key.fingerprint())
}

#[cfg(unix)]
fn write_all_signers_policy(root: &Path, signers: &[(&str, &str)]) {
    let required = signers.len();
    let mut policy =
        format!("[policy]\nm = {required}\nn = {required}\nmin_jurisdictions = {required}\n");
    for (index, (fingerprint, jurisdiction)) in signers.iter().enumerate() {
        policy.push_str(&format!(
            "\n[[signers]]\nslot = {}\njurisdiction = \"{jurisdiction}\"\nstatus = \"active\"\nfingerprint = \"{fingerprint}\"\n",
            index + 1
        ));
    }
    write_private_fixture(&root.join("signers.toml"), policy.as_bytes());
}

#[cfg(unix)]
fn run_release_wrapper(
    root: &Path,
    bin: &Path,
    tag: &str,
    mutation: Option<(&Path, u32)>,
) -> std::process::Output {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    // The helper controls only mutation timing. Every crypto decision is made
    // by the actual built verifier with its original arguments untouched.
    let helper = root.join("bin/evelin-multisig-verify");
    write_private_fixture(
        &helper,
        br#"#!/bin/sh
set -eu
umask 077
if [ -n "${EVELIN_TEST_REPLACEMENT_MANIFEST:-}" ]; then
    calls=0
    if [ -f "$EVELIN_TEST_CALLS_FILE" ]; then
        IFS= read -r calls < "$EVELIN_TEST_CALLS_FILE"
    fi
    calls=$((calls + 1))
    printf '%s\n' "$calls" > "$EVELIN_TEST_CALLS_FILE"
    if [ "$calls" -eq "$EVELIN_TEST_MUTATION_CALL" ]; then
        cp "$EVELIN_TEST_REPLACEMENT_MANIFEST" "$EVELIN_TEST_ORIGINAL_MANIFEST"
    fi
fi
exec "$EVELIN_TEST_REAL_VERIFIER" "$@"
"#,
    );
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let original_path = std::env::var_os("PATH").expect("test tool PATH");
    let path = std::env::join_paths(
        std::iter::once(root.join("bin")).chain(std::env::split_paths(&original_path)),
    )
    .unwrap();
    let wrapper = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/multisig-verify.sh");
    // This Unix wrapper fixture requires Bash 4 or newer, just like the
    // production script; the bounded wait uses Rust rather than GNU timeout.
    let mut command = Command::new("bash");
    command
        .arg(wrapper)
        .arg("--tag")
        .arg(tag)
        .arg("--signers")
        .arg(root.join("signers.toml"))
        .arg("--signatures")
        .arg(root.join("signatures"))
        .arg("--keys")
        .arg(root.join("keys"))
        .env_clear()
        .env("PATH", path)
        .env("HOME", root)
        .env("TMPDIR", root)
        .env("LC_ALL", "C")
        .env("EVELIN_TEST_REAL_VERIFIER", bin);
    if let Some(libraries) = std::env::var_os("LD_LIBRARY_PATH") {
        command.env("LD_LIBRARY_PATH", libraries);
    }
    if let Some((replacement, call)) = mutation {
        command
            .env("EVELIN_TEST_REPLACEMENT_MANIFEST", replacement)
            .env(
                "EVELIN_TEST_ORIGINAL_MANIFEST",
                root.join("signatures/MANIFEST"),
            )
            .env("EVELIN_TEST_MUTATION_CALL", call.to_string())
            .env("EVELIN_TEST_CALLS_FILE", root.join("verifier-calls"));
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn release verification wrapper");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut timed_out = false;
    loop {
        if child.try_wait().expect("poll release wrapper").is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().expect("kill timed-out release wrapper");
            timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // Only this bounded fixture's finite verifier descendants inherit the
    // pipes. Its diagnostics are smaller than the pipe buffer.
    let output = child.wait_with_output().expect("reap release wrapper");
    assert!(
        !timed_out,
        "release wrapper exceeded 10 seconds: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
#[cfg(unix)]
fn multisig_wrapper_rejects_one_signer_in_two_fingerprint_case_variants() {
    let bin = locate_binary().expect("built evelin-multisig-verify is required");
    let fixture = private_wrapper_fixture();
    let root = fixture.path();
    let manifest = b"# Evelin v-case release manifest (SHA256SUMS format)\n0000000000000000000000000000000000000000000000000000000000000000  dummy-artifact\n";
    write_private_fixture(&root.join("signatures/MANIFEST"), manifest);
    let signer = SigSecretKey::from_seed(&[0x51; 32]);
    let fingerprint = write_signer_slot(root, 1, &signer, manifest);
    write_signer_slot(root, 2, &signer, manifest);
    let uppercase = fingerprint.to_ascii_uppercase();
    assert_ne!(fingerprint, uppercase, "fixture must have case-varying hex");
    write_all_signers_policy(root, &[(&fingerprint, "BR"), (&uppercase, "US")]);

    for (slot, expected) in [(1, &fingerprint), (2, &uppercase)] {
        assert_eq!(
            run(
                &bin,
                &root.join("keys").join(format!("{slot}.pk")),
                &root.join("signatures/MANIFEST"),
                &root.join("signatures").join(format!("{slot}.sig")),
                Some(expected),
            ),
            0,
            "both files must contain the same valid actual signer"
        );
    }
    let output = run_release_wrapper(root, &bin, "v-case", None);
    assert_eq!(
        output.status.code(),
        Some(1),
        "one signer satisfied two votes: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("fingerprint appears in more than one slot")
    );
}

#[test]
#[cfg(unix)]
fn multisig_wrapper_rejects_manifest_replaced_after_tag_check() {
    let bin = locate_binary().expect("built evelin-multisig-verify is required");
    let fixture = private_wrapper_fixture();
    let root = fixture.path();
    let requested = b"# Evelin v-requested release manifest (SHA256SUMS format)\n0000000000000000000000000000000000000000000000000000000000000000  dummy-artifact\n";
    let signed_other = b"# Evelin v-other release manifest (SHA256SUMS format)\n0000000000000000000000000000000000000000000000000000000000000000  dummy-artifact\n";
    write_private_fixture(&root.join("signatures/MANIFEST"), requested);
    let replacement = root.join("replacement-MANIFEST");
    write_private_fixture(&replacement, signed_other);
    let signer = SigSecretKey::from_seed(&[0x52; 32]);
    let fingerprint = write_signer_slot(root, 1, &signer, signed_other);
    write_all_signers_policy(root, &[(&fingerprint, "BR")]);
    assert_eq!(
        run(
            &bin,
            &root.join("keys/1.pk"),
            &replacement,
            &root.join("signatures/1.sig"),
            Some(&fingerprint),
        ),
        0,
        "the replacement really is signed by the expected signer"
    );

    let output = run_release_wrapper(root, &bin, "v-requested", Some((&replacement, 1)));
    assert_eq!(
        std::fs::read(root.join("signatures/MANIFEST")).unwrap(),
        signed_other
    );
    assert_eq!(
        std::fs::read_to_string(root.join("verifier-calls")).unwrap(),
        "1\n"
    );
    assert_eq!(
        output.status.code(),
        Some(2),
        "a different signed tag was accepted as requested: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("CRYPTO FAIL"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("signature verification failed"));
}

#[test]
#[cfg(unix)]
fn multisig_wrapper_rejects_signatures_on_different_manifests_with_the_same_tag() {
    let bin = locate_binary().expect("built evelin-multisig-verify is required");
    let fixture = private_wrapper_fixture();
    let root = fixture.path();
    let first = b"# Evelin v-mixed release manifest (SHA256SUMS format)\n0000000000000000000000000000000000000000000000000000000000000000  first-dummy-artifact\n";
    let second = b"# Evelin v-mixed release manifest (SHA256SUMS format)\n1111111111111111111111111111111111111111111111111111111111111111  second-dummy-artifact\n";
    write_private_fixture(&root.join("signatures/MANIFEST"), first);
    let replacement = root.join("replacement-MANIFEST");
    write_private_fixture(&replacement, second);
    let fingerprint1 = write_signer_slot(root, 1, &SigSecretKey::from_seed(&[0x53; 32]), first);
    let signer2 = SigSecretKey::from_seed(&[0x54; 32]);
    let fingerprint2 = write_signer_slot(root, 2, &signer2, first);
    assert_ne!(fingerprint1, fingerprint2);
    write_all_signers_policy(root, &[(&fingerprint1, "BR"), (&fingerprint2, "US")]);
    let positive = run_release_wrapper(root, &bin, "v-mixed", None);
    assert_eq!(
        positive.status.code(),
        Some(0),
        "two distinct actual signers on one manifest must verify: {}{}",
        String::from_utf8_lossy(&positive.stdout),
        String::from_utf8_lossy(&positive.stderr)
    );
    assert!(String::from_utf8_lossy(&positive.stdout).contains("OK: 2-of-2-of-2 signatures"));
    assert_eq!(write_signer_slot(root, 2, &signer2, second), fingerprint2);
    for (slot, message, expected) in [
        (1, root.join("signatures/MANIFEST"), &fingerprint1),
        (2, replacement.clone(), &fingerprint2),
    ] {
        assert_eq!(
            run(
                &bin,
                &root.join("keys").join(format!("{slot}.pk")),
                &message,
                &root.join("signatures").join(format!("{slot}.sig")),
                Some(expected),
            ),
            0,
            "each different manifest must have its own valid actual signer"
        );
    }

    let output = run_release_wrapper(root, &bin, "v-mixed", Some((&replacement, 2)));
    assert_eq!(
        std::fs::read(root.join("signatures/MANIFEST")).unwrap(),
        second
    );
    assert_eq!(
        std::fs::read_to_string(root.join("verifier-calls")).unwrap(),
        "2\n"
    );
    assert_eq!(
        output.status.code(),
        Some(2),
        "no single manifest had both signatures: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("CRYPTO FAIL"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("signature verification failed"));
}
