// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// hello.rs — Rust SDK hello-evelin example.
//
//   cargo run --example hello -- /tmp/e2e/keys/client.key 127.0.0.1 22000 <server-fingerprint>

use std::env;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let identity = args.next().unwrap_or_else(|| "/tmp/evelin/id".into());
    let host = args.next().unwrap_or_else(|| "127.0.0.1".into());
    let port: u16 = args
        .next()
        .unwrap_or_else(|| "22000".into())
        .parse()
        .unwrap_or(22000);
    let fingerprint = match args
        .next()
        .and_then(|s| hex::decode(s).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    {
        Some(fp) => fp,
        None => {
            eprintln!("usage: hello <identity> <host> <port> <64-hex-server-fingerprint>");
            return ExitCode::from(1);
        }
    };

    println!("hello-evelin (Rust SDK)");

    let client = match evelin::Client::builder().identity_path(&identity) {
        Ok(b) => b.pin_fingerprint(&fingerprint).build(),
        Err(e) => {
            eprintln!("identity load failed: {e}");
            return ExitCode::from(1);
        }
    };

    let session = match client.connect(&host, port).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("connect failed: {e}");
            return ExitCode::from(2);
        }
    };

    eprintln!(
        "peer fingerprint: {}",
        hex::encode(session.peer_fingerprint())
    );

    let out = match session.run("echo Quantum-secured!").await {
        Ok(o) => o,
        Err(e) => {
            eprintln!("run failed: {e}");
            return ExitCode::from(3);
        }
    };

    print!("{}", out.stdout);
    println!("[exit={}, {} bytes]", out.exit_code, out.stdout_bytes.len());
    if out.exit_code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(out.exit_code as u8)
    }
}
