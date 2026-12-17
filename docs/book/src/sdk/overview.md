# SDK overview

[Português brasileiro](../pt-br/sdk/overview.md)

The native Rust SDK uses Evelin's protocol crates directly. The C SDK exposes
the `evln_*` interface in `sdk/c/include/evelin.h`. The Python, Go, Node.js,
Ruby, Java, Swift, .NET, Elixir, OCaml and Guile bindings use the C ABI.
Library discovery, packaging and toolchain requirements vary by binding and
platform.

For a C client, use the header distributed with your library and check the
runtime ABI with `evln_abi_version()`. The C example pins the server identity,
opens a session and calls `evln_session_run()` with a 4096-byte output buffer.
It prints the captured bytes and exit code, then frees the session and client.
For Rust, follow the native SDK's configuration and error handling.

| SDK | English, v4.4.0 | Português brasileiro, v4.4.0 |
| --- | --- | --- |
| C | [C SDK and examples](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/sdk/c/README.md) | [SDK C e exemplos](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/sdk/c/README.pt-BR.md) |
| Rust | [Rust SDK](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/sdk/rust/README.md) | [SDK Rust](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/sdk/rust/README.pt-BR.md) |
