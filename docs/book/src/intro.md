# Evelin

> A post-quantum secure communication protocol — an SSH replacement at NIST security level 5.

Evelin replaces SSH with a modern protocol built around the new
NIST post-quantum standards: **ML-KEM-1024** (FIPS 203) for key
encapsulation and **ML-DSA-87** (FIPS 204) for digital signatures.
It runs server, client, agent, multisig verification, and a stable
**libevelin** C ABI that 12 language SDKs bind to.

## Why post-quantum, why now?

A sufficiently capable quantum computer breaks Curve25519 and
RSA. We don't know when one will arrive, but we know that
**adversaries record-and-decrypt-later**: anything you send today
is collectable today and decryptable tomorrow. NIST's selection
of ML-KEM and ML-DSA in 2024 closed the algorithm question. The
operational question — how to deploy them — is why evelin exists.

## What's in v1.4.0

- Full **libevelin** C ABI v1 — stable foundation for the SDK matrix.
- **12 language SDKs** binding to libevelin: C, Rust, Python, Go, Node,
  Ruby, Java (FFM), Swift, .NET (LibraryImport), Elixir (Rustler NIF),
  OCaml (ctypes), Guile Scheme.
- New **filecopy progress UX** with bytes/percent/ETA/rate.
- **Man pages** for every binary plus `evelin.conf(5)`.
- This documentation site.

## What hasn't changed (and why that's good)

The crypto core is unchanged byte-for-byte from v1.3. The wire
protocol is wire-compatible with v1.2 and v1.3 clients. Tamarin
and ProVerif models, all formal lemmas, six fuzz targets, MIRI
cleanliness, `forbid(unsafe_code)` across the whole workspace —
all preserved.

> **Quantum-secured!** — every successful connection logs this
> banner. It's both a sanity check and a reminder of what the
> protocol is for.
