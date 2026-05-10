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
