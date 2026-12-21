// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![forbid(unsafe_code)]

use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use evelin_core::{Error, Result};
use evelin_crypto::sig;
use evelin_handshake::{ClientHandshake, HELLO_SERVER_LEN};
use evelin_keys::load_identity_file;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Parser)]
#[command(name = "evelin-keyscan", version)]
struct Args {
    /// Server host:port. With --identity, used only as an output label.
    addr: String,

    /// Read the fingerprint from this local unencrypted server identity file.
    #[arg(long, value_name = "FILE")]
    identity: Option<PathBuf>,

    /// Output format.
    #[arg(long, default_value = "text")]
    format: Format,

    /// Network connection and read timeout in seconds.
    #[arg(long, default_value_t = 10)]
    timeout: u64,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Format {
    Text,
    Pretty,
    KnownHosts,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let fingerprint = if let Some(identity) = &args.identity {
        if args.addr.is_empty()
            || args
                .addr
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(Error::Config(
                "server address label must be a nonempty single field".into(),
            ));
        }
        load_identity_file(identity)?.public_key().fingerprint()
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(Error::Io)?
            .block_on(observe_remote(&args))?
    };

    let fingerprint = hex::encode(fingerprint);
    match args.format {
        Format::Text => println!("{fingerprint}"),
        Format::Pretty => {
            println!("host:        {}", args.addr);
            println!("fingerprint: {fingerprint}");
            println!();
            if args.identity.is_some() {
                println!("Share this fingerprint through an authenticated channel.");
            } else {
                println!("VERIFY THIS via a second channel before pinning.");
            }
            println!("To pin, set in client.toml:");
            println!(r#"  server_fingerprint = "{fingerprint}""#);
        }
        Format::KnownHosts => println!("{}  evelin-pk  {fingerprint}", args.addr),
    }
    Ok(())
}

async fn observe_remote(args: &Args) -> Result<[u8; 32]> {
    let timeout = Duration::from_secs(args.timeout);

    // Use a *throwaway* identity for this connection. We only
    // need to send a syntactically-valid HelloClient; we will
    // never finish the handshake.
    let mut rng = evelin_crypto::os_rng();
    let throwaway = sig::generate_keypair(&mut rng);

    let allow_anything = |_fp: &[u8; 32]| -> Result<()> { Ok(()) };
    let (_st, hc_bytes) = ClientHandshake::start(throwaway, &allow_anything, None)?;

    let mut sock = tokio::time::timeout(timeout, TcpStream::connect(&args.addr))
        .await
        .map_err(|_| Error::Config(format!("connect timeout: {}", args.addr)))??;
    sock.set_nodelay(true)?;

    sock.write_all(&hc_bytes).await?;
    sock.flush().await?;

    let mut hs_buf = vec![0u8; HELLO_SERVER_LEN];
    tokio::time::timeout(timeout, sock.read_exact(&mut hs_buf))
        .await
        .map_err(|_| Error::Config(format!("read timeout: {}", args.addr)))?
        .map_err(|error| {
            if error.kind() == ErrorKind::UnexpectedEof {
                Error::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "server closed before sending its identity; ask the operator for the fingerprint",
                ))
            } else {
                Error::Io(error)
            }
        })?;

    // This observation does not authenticate the peer.
    let hs = evelin_handshake::messages::HelloServer::decode(&hs_buf, false)?;
    Ok(hs.id_pk.fingerprint())
}
