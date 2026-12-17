// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Passphrase-wrapped identity-file format (v2).
//
// On-disk layout (UTF-8 text, line-oriented):
//
//   evelin-identity v2
//   kdf=argon2id m=65536 t=3 p=1
//   salt=<32 hex>          (16 bytes)
//   nonce=<24 hex>         (12 bytes)
//   ciphertext=<96 hex>    (32-byte seed + 16-byte Poly1305 tag)
//
// The wrapping key is derived from the passphrase via
// Argon2id with the parameters declared on line 2 (default
// m=64MiB, t=3, p=1 — OWASP "first-recommended" interactive
// settings as of 2024).
//
// The AEAD is ChaCha20-Poly1305 with associated-data
// `b"evelin-identity-v2"`. A wrong passphrase produces a
// Poly1305 tag mismatch and is reported as
// `Error::Config("identity file: incorrect passphrase ...")`.

use std::fs;
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use getrandom::SysRng;
use getrandom::rand_core::TryRng;
use zeroize::Zeroize;

use evelin_core::{Error, Result};
use evelin_crypto::SigSecretKey;

const HEADER_V2: &str = "evelin-identity v2";
const AAD: &[u8] = b"evelin-identity-v2";

/// Argon2id parameters used by Evelin v0.1 wrapped identity files.
/// Mirrors OWASP 2024 interactive defaults.
#[derive(Debug, Clone, Copy)]
pub struct WrapParams {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub p_cost: u32,
}

impl Default for WrapParams {
    fn default() -> Self {
        Self {
            m_cost: 64 * 1024, // 64 MiB
            t_cost: 3,
            p_cost: 1,
        }
    }
}

/// Write `sk` to `path`, wrapped under `passphrase`.
///
/// Refuses to overwrite an existing file. On Unix, the file is
/// created with mode 0o600.
pub fn write_identity_file_passphrase(
    path: &Path,
    sk: &SigSecretKey,
    passphrase: &str,
    params: WrapParams,
) -> Result<()> {
    if path.exists() {
        return Err(Error::Config(format!(
            "identity file already exists: {}",
            path.display()
        )));
    }

    // Generate fresh salt and nonce from the OS.
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    SysRng
        .try_fill_bytes(&mut salt)
        .map_err(|e| Error::Config(format!("OS RNG failure: {e}")))?;
    SysRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|e| Error::Config(format!("OS RNG failure: {e}")))?;

    // Derive the 32-byte wrap key with Argon2id.
    let mut wrap_key = [0u8; 32];
    derive_wrap_key(passphrase.as_bytes(), &salt, params, &mut wrap_key)?;

    // Encrypt the 32-byte seed under the wrap key.
    let seed = sk.to_seed();
    let cipher = ChaCha20Poly1305::new((&wrap_key).into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &seed,
                aad: AAD,
            },
        )
        .map_err(|_| Error::Config("internal: AEAD encrypt failed".into()))?;

    // Zeroize sensitive buffers before they go out of scope.
    wrap_key.zeroize();

    let body = format!(
        "{HEADER_V2}\n\
         kdf=argon2id m={} t={} p={}\n\
         salt={}\n\
         nonce={}\n\
         ciphertext={}\n",
        params.m_cost,
        params.t_cost,
        params.p_cost,
        hex::encode(salt),
        hex::encode(nonce_bytes),
        hex::encode(&ct),
    );

    write_with_secure_perms(path, body.as_bytes())?;
    let _ = seed; // dropped via SigSecretKey's own zeroize hook
    Ok(())
}

/// Load and unwrap an identity file written by
/// `write_identity_file_passphrase`. Returns `Error::Config`
/// if the file is malformed, the version is unsupported, or
/// the passphrase is incorrect (Poly1305 tag mismatch).
pub fn load_identity_file_passphrase(path: &Path, passphrase: &str) -> Result<SigSecretKey> {
    let s = super::read_secure_identity_file(path)?;
    let mut lines = s.lines();

    let header = lines
        .next()
        .ok_or_else(|| Error::Config("identity file: missing header".into()))?;
    if header.trim() != HEADER_V2 {
        return Err(Error::Config(format!(
            "identity file: expected {HEADER_V2}, got {header:?}"
        )));
    }

    // kdf=argon2id m=N t=N p=N
    let kdf_line = lines
        .next()
        .ok_or_else(|| Error::Config("identity file: missing kdf line".into()))?;
    let params = parse_kdf_line(kdf_line)?;

    let salt_vec = parse_hex_field(lines.next(), "salt", 16)?;
    let nonce_vec = parse_hex_field(lines.next(), "nonce", 12)?;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_vec);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);

    let ct_line = lines
        .next()
        .ok_or_else(|| Error::Config("identity file: missing ciphertext line".into()))?;
    let ct = parse_kv(ct_line, "ciphertext")?;
    let ct_bytes = hex::decode(ct)
        .map_err(|_| Error::Config("identity file: ciphertext not valid hex".into()))?;
    if ct_bytes.len() != 32 + 16 {
        return Err(Error::Config(format!(
            "identity file: ciphertext length {}, expected 48",
            ct_bytes.len()
        )));
    }

    // Derive the wrap key, then decrypt.
    let mut wrap_key = [0u8; 32];
    derive_wrap_key(passphrase.as_bytes(), &salt, params, &mut wrap_key)?;

    let cipher = ChaCha20Poly1305::new((&wrap_key).into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct_bytes,
                aad: AAD,
            },
        )
        .map_err(|_| {
            Error::Config(
                "identity file: incorrect passphrase or corrupted file (AEAD verify failed)".into(),
            )
        })?;
    wrap_key.zeroize();

    if pt.len() != 32 {
        return Err(Error::Config(format!(
            "identity file: decrypted seed length {}, expected 32",
            pt.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&pt);
    let sk = SigSecretKey::from_seed(&seed);
    seed.zeroize();
    Ok(sk)
}

fn derive_wrap_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    p: WrapParams,
    out: &mut [u8; 32],
) -> Result<()> {
    let params = Params::new(p.m_cost, p.t_cost, p.p_cost, Some(32))
        .map_err(|e| Error::Config(format!("invalid Argon2id params: {e:?}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon
        .hash_password_into(passphrase, salt, out)
        .map_err(|e| Error::Config(format!("Argon2id failed: {e:?}")))?;
    Ok(())
}

fn parse_kdf_line(line: &str) -> Result<WrapParams> {
    // Expected: "kdf=argon2id m=N t=N p=N"
    let body = line
        .strip_prefix("kdf=argon2id")
        .ok_or_else(|| Error::Config(format!("identity file: bad kdf line {line:?}")))?
        .trim();
    let mut m = None;
    let mut t = None;
    let mut p = None;
    for tok in body.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("m=") {
            m =
                Some(v.parse::<u32>().map_err(|_| {
                    Error::Config(format!("identity file: bad m_cost value {v:?}"))
                })?);
        } else if let Some(v) = tok.strip_prefix("t=") {
            t =
                Some(v.parse::<u32>().map_err(|_| {
                    Error::Config(format!("identity file: bad t_cost value {v:?}"))
                })?);
        } else if let Some(v) = tok.strip_prefix("p=") {
            p =
                Some(v.parse::<u32>().map_err(|_| {
                    Error::Config(format!("identity file: bad p_cost value {v:?}"))
                })?);
        } else {
            return Err(Error::Config(format!(
                "identity file: unknown kdf token {tok:?}"
            )));
        }
    }
    Ok(WrapParams {
        m_cost: m.ok_or_else(|| Error::Config("identity file: missing m_cost".into()))?,
        t_cost: t.ok_or_else(|| Error::Config("identity file: missing t_cost".into()))?,
        p_cost: p.ok_or_else(|| Error::Config("identity file: missing p_cost".into()))?,
    })
}

fn parse_kv<'a>(line: &'a str, key: &str) -> Result<&'a str> {
    let prefix = format!("{key}=");
    line.trim()
        .strip_prefix(&prefix)
        .ok_or_else(|| Error::Config(format!("identity file: expected {key}= line, got {line:?}")))
}

fn parse_hex_field(line: Option<&str>, key: &str, expected_len: usize) -> Result<Vec<u8>> {
    let line = line.ok_or_else(|| Error::Config(format!("identity file: missing {key} line")))?;
    let v = parse_kv(line, key)?;
    let bytes =
        hex::decode(v).map_err(|_| Error::Config(format!("identity file: {key} not valid hex")))?;
    if bytes.len() != expected_len {
        return Err(Error::Config(format!(
            "identity file: {key} length {}, expected {expected_len}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn write_with_secure_perms(path: &Path, body: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(body)?;
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(body)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use evelin_crypto::sig::generate_keypair_os;

    fn fast_params() -> WrapParams {
        // Reduced for unit tests to keep CI fast.
        WrapParams {
            m_cost: 8 * 1024, // 8 MiB
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn passphrase_roundtrip() {
        let dir = super::super::test_support::tempdir();
        let path = dir.path().join("id.evelin.enc");
        let sk = generate_keypair_os();
        let pk_fp = sk.public_key().fingerprint();

        write_identity_file_passphrase(&path, &sk, "correct horse battery staple", fast_params())
            .unwrap();

        let loaded = load_identity_file_passphrase(&path, "correct horse battery staple").unwrap();
        assert_eq!(loaded.public_key().fingerprint(), pk_fp);
    }

    #[cfg(unix)]
    #[test]
    fn wrapped_identity_loader_rejects_symlink_path() {
        use std::os::unix::fs::symlink;

        let dir = super::super::test_support::tempdir();
        let identity = dir.path().join("identity");
        let sk = generate_keypair_os();
        write_identity_file_passphrase(&identity, &sk, "passphrase", fast_params()).unwrap();
        let alias = dir.path().join("identity-link");
        symlink(&identity, &alias).unwrap();

        assert!(matches!(
            load_identity_file_passphrase(&alias, "passphrase"),
            Err(Error::Config(_))
        ));
    }

    #[test]
    fn wrong_passphrase_rejected() {
        let dir = super::super::test_support::tempdir();
        let path = dir.path().join("id.evelin.enc");
        let sk = generate_keypair_os();

        write_identity_file_passphrase(&path, &sk, "the right passphrase", fast_params()).unwrap();

        let res = load_identity_file_passphrase(&path, "the WRONG passphrase");
        assert!(matches!(res, Err(Error::Config(msg)) if msg.contains("incorrect passphrase")));
    }

    #[test]
    fn refuses_to_overwrite() {
        let dir = super::super::test_support::tempdir();
        let path = dir.path().join("id.evelin.enc");
        let sk = generate_keypair_os();
        write_identity_file_passphrase(&path, &sk, "x", fast_params()).unwrap();
        let sk2 = generate_keypair_os();
        let res = write_identity_file_passphrase(&path, &sk2, "y", fast_params());
        assert!(matches!(res, Err(Error::Config(_))));
    }

    #[test]
    fn malformed_header_rejected() {
        let dir = super::super::test_support::tempdir();
        let path = dir.path().join("id.evelin.enc");
        std::fs::write(&path, "evelin-identity v9\n").unwrap();
        // Make the perms 0o600 so the perm check doesn't fire first.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        let res = load_identity_file_passphrase(&path, "anything");
        assert!(matches!(res, Err(Error::Config(_))));
    }

    #[test]
    fn ciphertext_corruption_rejected() {
        let dir = super::super::test_support::tempdir();
        let path = dir.path().join("id.evelin.enc");
        let sk = generate_keypair_os();
        write_identity_file_passphrase(&path, &sk, "passphrase", fast_params()).unwrap();

        // Trim the trailing newline, then flip the last hex char of the ciphertext.
        let mut s = std::fs::read_to_string(&path).unwrap();
        while matches!(s.chars().last(), Some(c) if c.is_whitespace()) {
            s.pop();
        }
        let last_hex = s.pop().expect("non-empty file");
        let corrupted = if last_hex == 'a' { 'b' } else { 'a' };
        s.push(corrupted);
        s.push('\n');
        std::fs::write(&path, s).unwrap();
        // Restore 0o600 since std::fs::write may use umask defaults.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(&path, perms).unwrap();
        }

        let res = load_identity_file_passphrase(&path, "passphrase");
        assert!(
            matches!(&res, Err(Error::Config(msg)) if msg.contains("AEAD verify failed")),
            "expected AEAD verify failure, got {res:?}",
        );
    }
}
