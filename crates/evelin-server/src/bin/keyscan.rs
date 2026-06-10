// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// evelin-keyscan: connect to an Evelin server, run *just* the
// first half of the handshake, extract the server's identity
// fingerprint, and print it. Does not complete the handshake;
// the connection is dropped right after the server's
// HelloServer arrives.
//
// Equivalent of `ssh-keyscan` — useful for first-contact when
// you don't yet have the server fingerprint to pin in
// `client.toml` and you need a way to learn it without
// authenticating.
//
// Usage:
//   evelin-keyscan host:port
//
// Output formats (selected with --format):
//
//   text  (default):  bare 64-char hex fingerprint
//   pretty        :   pretty multi-line summary
//   known-hosts   :   "host:port  evelin-pk  <fingerprint>"
//                     suitable to append to ~/.config/evelin/known_hosts
//
// SECURITY NOTE: this is first-contact discovery, identical in
// trust model to `ssh-keyscan`. The fingerprint you learn this
// way *was not authenticated*. An active attacker on the path
// can MITM you. Always cross-check the fingerprint via a second
// channel (the operator reads it to you, displays it on a
// status page, etc.) before pinning.

#![forbid(unsafe_code)]

use std::time::Duration;

use clap::{Parser, ValueEnum};
use evelin_core::{Error, Result};
use evelin_crypto::sig;
use evelin_handshake::{ClientHandshake, HELLO_SERVER_LEN};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Parser)]
#[command(name = "evelin-keyscan", version)]
struct Args {
    /// host:port to scan.
    addr: String,

    /// Output format.
    #[arg(long, default_value = "text")]
    format: Format,

    /// Connection + read timeout in seconds.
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
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(Error::Io)?;
    rt.block_on(run(args))
}

async fn run(args: Args) -> Result<()> {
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
        .map_err(|_| Error::Config(format!("read timeout: {}", args.addr)))??;

    // Decode the HelloServer to extract the server's identity
    // public key. We do NOT verify the server's signature —
    // there's no way to verify it without already trusting the
    // public key, which is precisely what we're trying to learn.
    let hs = evelin_handshake::messages::HelloServer::decode(&hs_buf, false)?;
    let fp = hs.id_pk.fingerprint();
    let fp_hex = hex::encode(fp);

    match args.format {
        Format::Text => println!("{fp_hex}"),
        Format::Pretty => {
            println!("host:        {}", args.addr);
            println!("fingerprint: {fp_hex}");
            println!();
            println!("VERIFY THIS via a second channel before pinning.");
            println!("To pin, set in client.toml:");
            println!("  server_fingerprint = \"{fp_hex}\"");
        }
        Format::KnownHosts => {
            println!("{}  evelin-pk  {fp_hex}", args.addr);
        }
    }

    drop(sock); // close the half-finished handshake politely
    Ok(())
}
