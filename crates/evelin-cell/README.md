# Evelin Cell Extension

[Português brasileiro](README.pt-BR.md)

`evelin-cell` is a separately versioned, post-handshake extension for binding
Security Ops OS cell policy to an authenticated Evelin session. Its current
extension version is 1; the crate package version is 0.1.0.

It adds three bounded canonical objects without changing the existing Evelin
protocol-v1 or protocol-v2 handshake:

- `CellSessionContext` records the effective backend, transport, policy and
  template digests, generations, rollback counter, capabilities, identities,
  and channel purpose.
- `ContextBindingFrame` is an ML-DSA-87 signature over that context's
  domain-separated digest, the final Evelin handshake transcript hash, the
  directional role, and both exact authenticated public keys. Both peers must
  send and verify a frame before dispatching cell operations.
- `DelegatedIdentityManifest` gives a cell a bounded identity signed by one
  explicitly configured ML-DSA trust root. Verification requires exact subject
  and cell policy, a caller-supplied trusted time, maximum lifetime, minimum
  generations and rollback counter, and a revocation set.

Every decode is length bounded, rejects unknown versions and enums, rejects
trailing data, and accepts only one canonical representation. Capabilities are
strictly sorted and unique; wildcards are forbidden.

The handshake transcript hash is not secret. This crate uses it only as signed
channel-binding input. It does not derive keys from the transcript hash and
does not provide a data-plane exporter. Adding such an exporter requires a
separate change inside Evelin's secret KDF boundary.

Esquema cells share the host Linux kernel. This protocol binding does not turn
an Esquema container into a virtual-machine boundary, and post-quantum
authentication does not protect a compromised endpoint from its own plaintext.

Run the crate gates with:

```sh
cargo fmt -p evelin-cell -- --check
cargo check -p evelin-cell --all-targets
cargo clippy -p evelin-cell --all-targets -- -D warnings
cargo test -p evelin-cell
```
