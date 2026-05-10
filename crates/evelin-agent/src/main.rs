// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Evelin agent: holds unlocked identity keys in memory and
//! responds to local sign requests over a Unix socket.
//!
//! Equivalent of `ssh-agent` + `ssh-add`, sized down for v0.1.
//!
//! ## Wire protocol
//!
//! Length-prefixed binary frames over a SOCK_STREAM Unix socket.
//! The frame header is `u32 length BE | u8 op`. The op byte
//! determines the semantics of the rest:
//!
//! ### Op 0x01 — `LIST_FINGERPRINTS` (request)
//!
//!   request:  no payload
//!   reply:    op=0x81, payload = u32 N | for i in 0..N { 32 bytes fp }
//!
//! ### Op 0x02 — `SIGN` (request)
//!
//!   request:  payload = 32 bytes fp | u32 msg_len | msg
//!   reply:    op=0x82, payload = u32 sig_len | sig
//!     or   :  op=0xff, payload = u8 errcode | u32 reason_len | reason
//!
//! Reply ops have the high bit set. Errors are op=0xff.
//!
//! ## Trust model
//!
//! The socket lives in `$XDG_RUNTIME_DIR/evelin-agent.sock`
//! by default, mode 0600 (only the owning UID can connect).
//! The agent does not authenticate clients beyond the Unix
//! permission check — anyone who can `connect()` to the socket
//! gets to sign. This matches OpenSSH's model.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tracing::{info, warn};

use evelin_agent::proto::{
    decode_sign_request, encode_list_reply, encode_sign_error, encode_sign_reply, OP_LIST,
    OP_SIGN,
};

#[derive(Debug, Parser)]
#[command(name = "evelin-agent", version)]
struct Args {
    /// Path to a single identity key to load. May be repeated.
    /// At least one is required.
    #[arg(long)]
    identity: Vec<PathBuf>,

    /// Read passphrase from this env var if any of the loaded
    /// identities are wrapped.
    #[arg(long)]
    passphrase_from_env: Option<String>,

    /// Where to bind the Unix socket. Default
    /// `$XDG_RUNTIME_DIR/evelin-agent.sock`.
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Maximum concurrent client connections.
    #[arg(long, default_value_t = 32)]
    max_connections: usize,
}

fn main() -> evelin_core::Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")))
        .with_writer(std::io::stderr)
        .init();

    if args.identity.is_empty() {
        return Err(evelin_core::Error::Config(
            "evelin-agent: pass at least one --identity <PATH>".into(),
        ));
    }

    // Load identities. For wrapped keys, read the passphrase
    // from the env var if requested.
    let passphrase = args
        .passphrase_from_env
        .as_ref()
        .and_then(|var| std::env::var(var).ok());

    let mut keys: Vec<evelin_crypto::SigSecretKey> = Vec::new();
    for path in &args.identity {
        let key = match passphrase.as_ref() {
            Some(p) => evelin_keys::load_identity_file_passphrase(path, p)?,
            None => evelin_keys::load_identity_file(path)?,
        };
        info!(
            path = %path.display(),
            fingerprint = %hex::encode(key.public_key().fingerprint()),
            "loaded identity"
        );
        keys.push(key);
    }

    let sock_path = args.socket.unwrap_or_else(default_socket_path);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(evelin_core::Error::Io)?;

    rt.block_on(async move {
        let _ = std::fs::remove_file(&sock_path); // best-effort cleanup
        if let Some(parent) = sock_path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let listener = UnixListener::bind(&sock_path)?;
        // Tighten permissions to 0600.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                &sock_path,
                std::fs::Permissions::from_mode(0o600),
            )?;
        }
        info!(socket = %sock_path.display(), keys = keys.len(), "evelin-agent listening");

        let keys = Arc::new(keys);
        let sem = Arc::new(tokio::sync::Semaphore::new(args.max_connections));

        // SIGTERM/SIGINT cleanup.
        let cleanup_path = sock_path.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut sigterm = signal(SignalKind::terminate()).ok();
                let mut sigint = signal(SignalKind::interrupt()).ok();
                tokio::select! {
                    _ = async { if let Some(s) = sigterm.as_mut() { s.recv().await; } else { std::future::pending::<()>().await } } => {}
                    _ = async { if let Some(s) = sigint.as_mut() { s.recv().await; } else { std::future::pending::<()>().await } } => {}
                }
            }
            let _ = std::fs::remove_file(&cleanup_path);
            std::process::exit(0);
        });

        loop {
            let (sock, _addr) = listener.accept().await?;
            let permit = match Arc::clone(&sem).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    warn!("agent: max_connections reached, rejecting");
                    drop(sock);
                    continue;
                }
            };
            let keys2 = Arc::clone(&keys);
            tokio::spawn(async move {
                if let Err(e) = serve_one(sock, &keys2).await {
                    warn!(error = %e, "agent client ended with error");
                }
                drop(permit);
            });
        }
    })
}

async fn serve_one(
    mut sock: UnixStream,
    keys: &[evelin_crypto::SigSecretKey],
) -> std::io::Result<()> {
    loop {
        let mut hdr = [0u8; 5];
        if sock.read_exact(&mut hdr).await.is_err() {
            return Ok(()); // peer closed
        }
        let len = u32::from_be_bytes(hdr[..4].try_into().unwrap()) as usize;
        let op = hdr[4];
        if len > 1 + 32 + 4 + 1024 * 1024 {
            warn!(len, "agent: oversize frame, dropping");
            return Ok(());
        }
        let body_len = len.saturating_sub(1); // op byte already read
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            sock.read_exact(&mut body).await?;
        }

        let reply = match op {
            OP_LIST => {
                let fps: Vec<[u8; 32]> = keys
                    .iter()
                    .map(|k| k.public_key().fingerprint())
                    .collect();
                encode_list_reply(&fps)
            }
            OP_SIGN => match decode_sign_request(&body) {
                Ok((fp, msg)) => match keys
                    .iter()
                    .find(|k| k.public_key().fingerprint() == fp)
                {
                    Some(key) => match key.sign(&msg) {
                        Ok(sig) => encode_sign_reply(sig.0.as_ref()),
                        Err(e) => encode_sign_error(4, &format!("sign failed: {e}")),
                    },
                    None => encode_sign_error(1, "fingerprint not held by this agent"),
                },
                Err(e) => encode_sign_error(2, &format!("malformed sign request: {e}")),
            },
            other => encode_sign_error(3, &format!("unknown op: 0x{other:02x}")),
        };
        sock.write_all(&reply).await?;
        sock.flush().await?;
    }
}

fn default_socket_path() -> PathBuf {
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
        return PathBuf::from(rt).join("evelin-agent.sock");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".evelin-agent.sock");
    }
    PathBuf::from("/tmp/evelin-agent.sock")
}
