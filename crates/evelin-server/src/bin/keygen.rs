// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// evelin-keygen: produce a fresh ML-DSA-87 identity key file
// at the given path. Refuses to overwrite an existing file.
//
// Usage:
//   evelin-keygen --out /etc/evelin/server.key
//   evelin-keygen --out ~/.config/evelin/id --passphrase-from-env EVELIN_PASS
//   evelin-keygen --out ~/.config/evelin/id --passphrase-from-fd 0
//
// When a passphrase is supplied, the identity file is written
// in the v2 format: Argon2id-derived wrapping key,
// ChaCha20-Poly1305 AEAD-encrypted seed material. See
// evelin_keys::wrap for the on-disk format.

#![forbid(unsafe_code)]

use std::io::Read;
use std::path::PathBuf;

use clap::Parser;
use evelin_core::{Error, Result};
use evelin_crypto::sig::generate_keypair_os;
use evelin_keys::{
    generate_identity_file, write_identity_file_passphrase, WrapParams,
};

#[derive(Debug, Parser)]
#[command(name = "evelin-keygen", version)]
struct Args {
    /// Path to write the identity-key file.
    #[arg(short, long)]
    out: PathBuf,

    /// Read passphrase from this environment variable. If
    /// neither --passphrase-from-env nor --passphrase-from-fd
    /// is given, the file is written unencrypted (v1 format).
    #[arg(long)]
    passphrase_from_env: Option<String>,

    /// Read passphrase (terminated by newline or EOF) from this
    /// file descriptor. Pass 0 for stdin.
    #[arg(long)]
    passphrase_from_fd: Option<i32>,

    /// Argon2id memory cost in KiB (default 65536 = 64 MiB).
    #[arg(long, default_value_t = 64 * 1024)]
    argon2_m: u32,

    /// Argon2id time cost / iterations (default 3).
    #[arg(long, default_value_t = 3)]
    argon2_t: u32,

    /// Argon2id parallelism (default 1).
    #[arg(long, default_value_t = 1)]
    argon2_p: u32,
}

fn main() -> Result<()> {
    let args = Args::parse();

    let passphrase = match (
        args.passphrase_from_env.as_deref(),
        args.passphrase_from_fd,
    ) {
        (Some(_), Some(_)) => {
            return Err(Error::Config(
                "specify at most one of --passphrase-from-env, --passphrase-from-fd"
                    .into(),
            ));
        }
        (Some(var), None) => {
            let v = std::env::var(var).map_err(|_| {
                Error::Config(format!(
                    "passphrase env var ${var} is unset or non-UTF-8"
                ))
            })?;
            if v.is_empty() {
                return Err(Error::Config(format!(
                    "passphrase env var ${var} is empty"
                )));
            }
            Some(v)
        }
        (None, Some(fd)) => Some(read_passphrase_from_fd(fd)?),
        (None, None) => None,
    };

    let pk_fp_hex;
    let path_disp = args.out.display().to_string();

    match passphrase {
        None => {
            let pk = generate_identity_file(&args.out)?;
            pk_fp_hex = hex::encode(pk.fingerprint());
            println!("wrote identity to {path_disp} (unencrypted)");
        }
        Some(pp) => {
            let sk = generate_keypair_os();
            let pk_fp = sk.public_key().fingerprint();
            let params = WrapParams {
                m_cost: args.argon2_m,
                t_cost: args.argon2_t,
                p_cost: args.argon2_p,
            };
            write_identity_file_passphrase(&args.out, &sk, &pp, params)?;
            pk_fp_hex = hex::encode(pk_fp);
            println!(
                "wrote identity to {path_disp} (passphrase-wrapped, argon2id m={} t={} p={})",
                args.argon2_m, args.argon2_t, args.argon2_p
            );
        }
    }
    println!("fingerprint: {pk_fp_hex}");
    Ok(())
}

fn read_passphrase_from_fd(fd: i32) -> Result<String> {
    // We only allow stdin (fd 0). Arbitrary fds would require
    // unsafe FromRawFd which is forbidden.
    if fd != 0 {
        return Err(Error::Config(format!(
            "--passphrase-from-fd: only stdin (0) is supported in v0.1; got {fd}"
        )));
    }
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    if buf.ends_with('\n') {
        buf.pop();
        if buf.ends_with('\r') {
            buf.pop();
        }
    }
    if buf.is_empty() {
        return Err(Error::Config("passphrase from stdin is empty".into()));
    }
    Ok(buf)
}
