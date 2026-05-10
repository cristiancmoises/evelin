<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Security-critical dependency audit — v0.3.0

This document lists every dependency that participates in
Evelin's cryptographic, sandboxing, or filesystem-confinement
paths, with its pinned version and the role it plays.
Companion to `verification/sbom-v0.3.0.json`.

## Method

- All version data taken from `Cargo.lock` of the v0.3.0 source
  tarball. These versions are bit-for-bit reproducible because
  the lockfile is included in the release.
- "Security-critical" means: a regression in this crate could
  result in confidentiality, integrity, or availability loss
  on its own (no application-level mistake required).
- For each crate we list the **role** in our threat model and
  the **defense-in-depth** measure that catches an upstream
  regression if the crate ships one.

## Cryptographic primitives

| Crate | Version | Role | Defense-in-depth |
|---|---|---|---|
| `ml-kem` | 0.3.0 | ML-KEM-1024 KEM (FIPS 203). Provides `shared_secret` post-handshake. | Tamarin model proves protocol-level secrecy independent of crate impl. |
| `ml-dsa` | 0.1.0-rc.9 | ML-DSA-87 signatures (FIPS 204). Authenticates both peers. | MITM adversarial test (`mitm_adversarial.rs`, 10 cases) — every byte-flip in the signature region is rejected. |
| `chacha20poly1305` | 0.10.1 | AEAD record-layer cipher (RFC 8439). | RFC 8439 §2.8.2 KAT (`rfc8439_kat.rs`, 4 cases) — byte-exact ciphertext + tag agreement against the canonical spec vector. |
| `chacha20` | 0.9.1 | Underlying stream cipher. | Pulled transitively by `chacha20poly1305`; same KAT covers it. |
| `poly1305` | 0.8.0 | MAC half of the AEAD. | KAT covers tag generation; negative byte-flip tests exercise verification. |
| `sha2` | 0.10.9 | SHA-256 for fingerprints, prefix-resume validation, transcript hashes. SHA-512 for HKDF. | Workspace-wide; used by handshake transcript. Tampering produces unverifiable transcripts (caught by MITM tests). |
| `hkdf` | 0.12.4 | Session-key derivation (HKDF-SHA-512) and ratchet (HKDF-SHA-256). | Ratchet KAT (`evelin-record::tests::auto_ratchet_at_byte_threshold_round_trips`) crosses 8 ratchet boundaries with end-to-end byte agreement. |
| `argon2` | 0.5.3 | Identity-key passphrase wrapping (Argon2id). | `evelin-keys::wrap` has positive + negative roundtrip tests covering wrong passphrase rejection, ciphertext corruption rejection. |
| `subtle` | 2.6.1 | Constant-time comparators (used by some crypto crates internally). | Our own `evelin-keys::ct_match` uses hand-rolled constant-time comparator with `compiler_fence`+`#[inline(never)]`, independent of `subtle`. |
| `getrandom` | 0.2.17, 0.4.2 | OS RNG plumbing. | Operating-system entropy is the floor; if `getrandom` regresses we lose forward secrecy of newly-generated keys, but past sessions are unaffected. |
| `zeroize` | 1.x (transitive via ml-kem) | Wipes secret material on drop. | `Aead` has its own `Drop` impl that explicitly zeroizes the key bytes; doesn't rely on the crate's `Zeroize` derive. |
| `hex` | 0.4.3 | Encoding fingerprints / hashes for display. | Not security-critical (display only); used to format what other crates produced. |

## OS-level confinement

| Crate | Version | Role | Defense-in-depth |
|---|---|---|---|
| `landlock` | 0.4.4 | Filesystem allow-list (Linux ≥ 5.13). | `evelin-server-sandbox-probe` binary actively tests that `/etc/passwd` is unreadable when the sandbox is active. Skipped cleanly when kernel doesn't support Landlock. |
| `seccompiler` | 0.5.0 | seccomp-bpf syscall deny-list (Linux only, opt-in via config). | `evelin-server-seccomp-probe` binary tests both Log and Kill modes with a benign syscall after install. Default = `off`; operators opt into `log` first, then `kill`. |
| `rustix` | 0.38.44, 1.1.4 | All syscall plumbing (termios, openat2, getuid, etc) — provides safe wrappers so we keep `#![forbid(unsafe_code)]` workspace-wide. | Two versions because some deps still pin 0.38; both provided by RustCrypto's own auditing. |

## Async runtime

| Crate | Version | Role | Defense-in-depth |
|---|---|---|---|
| `tokio` | 1.52.2 | I/O event loop, spawn, channels, time. | Massive upstream maintenance + RustSec watch. |

## Workspace local crates (always 0.3.0 in this release)

`evelin-core`, `evelin-crypto`, `evelin-handshake`, `evelin-record`,
`evelin-keys`, `evelin-channel`, `evelin-session`, `evelin-server`,
`evelin-client`, `evelin-config`, `evelin-hsm`, `evelin-agent`.

## Known RUSTSEC advisories at v0.3.0

None known at release. The v0.3.0 lockfile was generated
fresh; if `cargo-audit` later flags an advisory, it will be
documented here in a v0.3.1 patch release.

## How an auditor verifies this list

1. Open `Cargo.lock` from the source tarball.
2. Confirm every crate listed above with its version.
3. For each, run `cargo tree -p <crate>` to confirm the dep
   path matches the role described.
4. For the cryptographic ones, run the KAT/MITM/ratchet tests
   listed under "Defense-in-depth".
5. Cross-check with `verification/sbom-v0.3.0.json` (CycloneDX
   1.5 format) for tooling that consumes SBOMs natively.

## Reproducibility

`verification/sbom-v0.3.0.json` is bit-for-bit reproducible
across runs of `scripts/generate-sbom.py` against the same
`Cargo.lock`. Two consecutive runs at v0.3.0 release time
produced identical SHA-256:

```
814768aae28d5fb6913944484c18f48ed3be7e2ad6b9ca66421f19ff2e5983cd
```
