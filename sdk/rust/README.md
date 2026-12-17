# Evelin Rust SDK

[Português brasileiro](README.pt-BR.md)

The native Rust SDK uses Evelin's protocol crates directly, with async/await;
it does not load the `libevelin` C ABI. Its package version is independently
maintained at **1.4.0**. The current source uses the handshake API and requires
explicit server identity pins.

## Run the example

From the repository root, with a client identity already authorized on the
server and a server fingerprint verified through a trusted independent channel:

```sh
cargo run --locked --manifest-path sdk/rust/Cargo.toml --example hello -- \
  /absolute/path/client.key 127.0.0.1 22000 REPLACE_WITH_64_HEX_DIGITS
```

The arguments are the identity path, host, port and **required 64-hex server
fingerprint**, in that order. The fingerprint is SHA-256 of the encoded
ML-DSA-87 public key. The example rejects a missing, malformed or wrong-length
fingerprint and prints its usage instead of connecting. On success it runs
`echo Quantum-secured!`; the server must permit that command.

## Pinning behavior

Configure at least one expected fingerprint with `ClientBuilder::pin_fingerprint`
or `ClientBuilder::pin_from_known_hosts` before calling `build()` and
`Client::connect()`.

- No configured pins: `connect()` returns `Error::Auth` before opening a TCP
  socket. It does not automatically trust the first server it sees.
- A server outside the pin set: the handshake returns an authentication error
  and no usable session is created.
- A matching pin: the normal authenticated handshake proceeds; the server must
  also authorize the client's identity.

`pin_fingerprint` accepts a 32-byte fingerprint. The SDK's `pin_from_known_hosts`
reads one 64-hex fingerprint per line, with optional `#` comments; this is a
pin-list format, not the CLI client's address-to-fingerprint `known_hosts`
format. Invalid lines are ignored, and a file that yields no valid pins still
causes the connection to fail closed.

This native parser still ignores invalid lines. The C ABI's
`evln_client_known_hosts` instead rejects an entire malformed list; its stricter
parser and full-handshake deadline must not be assumed for this separate SDK.

## Session and channel ownership

Dropping a `Session` aborts its inbound-rejector task and releases that task's
connection reference. A streaming `Channel` returned by `Session::open_exec`
owns its connection reference independently and remains usable after the
`Session` is dropped. Drop any remaining channels to release the application's
last transport owner.

After the last application owner is released, an idle transport shuts down
through the existing multiplexer lifetime path. Keep the Tokio runtime running
so task cleanup can execute. This does not provide a bounded teardown deadline
for a record send or flush already blocked on transport I/O.

The API and additional examples are documented in
[`src/lib.rs`](src/lib.rs). Generate the SDK documentation with:

```sh
cargo doc --locked --manifest-path sdk/rust/Cargo.toml --no-deps
```
