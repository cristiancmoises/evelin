// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// evelin-multisig-verify: cryptographic step of the multi-signer
// release-verification flow.
//
// Reads:
//   --pubkey  <path>  raw ML-DSA-87 public key (binary, exactly
//                     ML_DSA_87_PK_LEN bytes)
//   --message <path>  message that was signed (typically the
//                     SHA256SUMS manifest of a release)
//   --signature <path> ML-DSA-87 signature (binary)
//   --expected-fingerprint <hex>   (optional)
//                     refuse to verify if the public key's
//                     SHA-256 fingerprint differs from this hex
//
// Exit codes:
//   0 — signature valid and (if requested) fingerprint matches
//   2 — signature invalid (Poly1305-style — nothing to interpret)
//   3 — usage error / missing file / bad encoding
//   4 — public key fingerprint does not match expected
//
// This binary intentionally has zero output on success and
// concise diagnostics on failure, so the calling shell script
// can grep stderr for human-readable status.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use evelin_crypto::sig::SigSignature;
use evelin_crypto::{SigPublicKey, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN};

#[derive(Debug, Parser)]
#[command(name = "evelin-multisig-verify", version)]
struct Args {
    /// Path to the raw ML-DSA-87 public key.
    #[arg(long)]
    pubkey: PathBuf,

    /// Path to the message that was signed.
    #[arg(long)]
    message: PathBuf,

    /// Path to the raw ML-DSA-87 signature.
    #[arg(long)]
    signature: PathBuf,

    /// If set, reject when the pubkey's SHA-256 fingerprint
    /// differs from this hex string.
    #[arg(long)]
    expected_fingerprint: Option<String>,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

fn run() -> Result<(), ExitCode> {
    let args = Args::parse();

    let pk_bytes = std::fs::read(&args.pubkey).map_err(|e| {
        eprintln!("read pubkey {}: {e}", args.pubkey.display());
        ExitCode::from(3)
    })?;
    if pk_bytes.len() != ML_DSA_87_PK_LEN {
        eprintln!(
            "pubkey {}: length {}, expected {ML_DSA_87_PK_LEN}",
            args.pubkey.display(),
            pk_bytes.len()
        );
        return Err(ExitCode::from(3));
    }
    let mut pk_arr = Box::new([0u8; ML_DSA_87_PK_LEN]);
    pk_arr.copy_from_slice(&pk_bytes);
    let pk = SigPublicKey::from_bytes(&pk_arr).map_err(|e| {
        eprintln!("decode pubkey: {e}");
        ExitCode::from(3)
    })?;

    if let Some(expected_hex) = args.expected_fingerprint.as_deref() {
        let actual = pk.fingerprint();
        let actual_hex = hex::encode(actual);
        if !actual_hex.eq_ignore_ascii_case(expected_hex.trim()) {
            eprintln!(
                "pubkey fingerprint mismatch: expected {expected_hex}, got {actual_hex}"
            );
            return Err(ExitCode::from(4));
        }
    }

    let msg = std::fs::read(&args.message).map_err(|e| {
        eprintln!("read message {}: {e}", args.message.display());
        ExitCode::from(3)
    })?;

    let sig_bytes = std::fs::read(&args.signature).map_err(|e| {
        eprintln!("read signature {}: {e}", args.signature.display());
        ExitCode::from(3)
    })?;
    if sig_bytes.len() != ML_DSA_87_SIG_LEN {
        eprintln!(
            "signature {}: length {}, expected {ML_DSA_87_SIG_LEN}",
            args.signature.display(),
            sig_bytes.len()
        );
        return Err(ExitCode::from(3));
    }
    let mut sig_arr = Box::new([0u8; ML_DSA_87_SIG_LEN]);
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = SigSignature(sig_arr);

    pk.verify(&msg, &sig).map_err(|_| {
        eprintln!("signature verification failed");
        ExitCode::from(2)
    })?;

    Ok(())
}
