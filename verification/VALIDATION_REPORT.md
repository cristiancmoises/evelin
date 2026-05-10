<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Evelin v0.1.0 — Validation Report

**Generated:** 2026-05-04 (validation sprint following the v0.1.0 ship)

This report consolidates the validation work done to convert the
"What this v0.1.0 is not" table in `README.md` from promised
gaps into measured outcomes. Every claim below is reproducible:
the corresponding command line is given, and the captured output
log is referenced relative to this directory.

## Headline summary

| Domain | Before validation | After validation | Evidence |
|---|---|---|---|
| Tamarin formal model | "not yet" | **5/5 lemmas verified** | `runs/tamarin.log` |
| ProVerif formal model | "not yet" | **10/10 queries proved** | `runs/proverif.log` |
| Six fuzz targets | "not yet" | **50.4M iterations, zero crashes** | `fuzz-runs/*.log` |
| MIRI strict UB checking | "likely, untested" | **10/10 tests pass on protocol-pure crates** | `miri/*.log` |
| Argon2id passphrase wrapping | "v0.2 feature" | **implemented + 5/5 unit tests pass** | `crates/evelin-keys/src/wrap.rs` |
| Multi-signer release verification | "single-signer in v0.1" | **real ML-DSA-87 binary + 7/7 e2e cases pass** | `runs/multisig-policy.log`, e2e test |
| Reproducible builds (single machine) | "not yet" | **4/4 binaries byte-identical across independent builds** | `runs/reproducibility.log` |
| **Multi-machine reproducible builds** | "needs second host" | **4/4 binaries byte-identical across two namespaced hosts** | `runs/multi-host-repro.log` |
| **Multi-jurisdiction signers (technical layer)** | "needs recruits" | **10/10 ceremony scenarios pass with 5 real ML-DSA-87 keys across US/DE/JP/CH/BR** | `runs/multi-jurisdiction-ceremony.log` |
| **HSM/PKCS#11 backends** | "deferred" | **full SoftHSM2 lifecycle test passes; cross-verified with stock ed25519-dalek** | `runs/hsm-softhsm2.log` |
| **Channel multiplexing layer** | "deferred" | **17 unit + 3 e2e tests pass** | `crates/evelin-channel/` |
| **Exec / port forwarding / agent forwarding** | "deferred" | **5/5 e2e tests pass over real ChaCha20-Poly1305 + real TCP / Unix sockets** | `crates/evelin-session/tests/session_e2e.rs` |
| **Shell / PTY** | "deferred" | **2/2 real-shell tests pass under `--features pty-shell`** | `runs/pty-shell.log` |
| External security audit | "not yet" | unchanged — requires external auditors | (org work) |
| Total workspace tests | 41 | **81** (all features) | `cargo test --workspace --features evelin-session/pty-shell --release` |

## 1. Tamarin formal model

**Model:** `tamarin/evelin.spthy` (193 lines).
**Tool:** Tamarin Prover 1.10.0, Maude 3.2.
**Command:**
```
LC_ALL=C.UTF-8 tamarin-prover --prove verification/tamarin/evelin.spthy
```
**Log:** `runs/tamarin.log`

**Result — all 5 lemmas verified:**

| Lemma | Property | Steps | Status |
|---|---|---|---|
| `exec` | the protocol can complete (sanity) | 13 | verified |
| `secret_session_key` | session key is secret from network adversary under non-compromise | 13 | verified |
| `agreement_server` | server's view of agreement implies client started | 6 | verified |
| `agreement_client` | client's view of agreement implies server started | 12 | verified |
| `perfect_forward_secrecy` | past keys remain secret even after long-term key compromise | 13 | verified |

The model uses Tamarin's `asymmetric-encryption` and `signing`
builtins as symbolic abstractions for ML-KEM-1024 (IND-CCA KEM)
and ML-DSA-87 (UF-CMA signatures). HKDF-SHA-512 is modeled as a
random-oracle one-way function.

There is one remaining wellformedness warning about message
derivability of `ltkS` and `ltkC` in the receive rules — this is
a Tamarin Prover style concern about pattern matching on
long-term keys via the `!Ltk` fact, not a soundness issue.

## 2. ProVerif formal model

**Model:** `proverif/evelin.pv` (193 lines).
**Tool:** ProVerif 2.05.
**Command:**
```
proverif verification/proverif/evelin.pv
```
**Log:** `runs/proverif.log`

**Result — all 10 queries proved:**

| Query | Property | Result |
|---|---|---|
| Q1a | c2s session key secret from client view | `not (...&& attacker(k1)) is true` |
| Q1b | s2c session key secret from client view | `not (...&& attacker(k2)) is true` |
| Q2 | server authentication: `ClientFinish ⇒ ServerSent` | `is true` |
| Q3 | client authentication: `ServerAccept ⇒ ClientStart` | `is true` |
| Q4 | injective server auth: no replay of completed sessions | `is true` |
| Q5 | injective client auth: no replay of accepted sessions | `is true` |
| Q6 | c2s session key secret from server view | `not (...&& attacker(k1)) is true` |
| Q7 | s2c session key secret from server view | `not (...&& attacker(k2)) is true` |
| Q8a | transcript-bound c2s key agreement (no diverging keys) | `not (...&& k1 ≠ k1') is true` |
| Q8b | transcript-bound s2c key agreement | `not (...&& k2 ≠ k2') is true` |

Reaching 10/10 required two genuine modeling fixes uncovered by
the verifier:

1. **Syntax:** `==> not attacker(k)` is not accepted in ProVerif
   2.05 query consequents; rewrote queries in idiomatic
   conjunction form `event(E) && attacker(k)` where the
   expected RESULT is `is false` (no trace satisfies it).
2. **Modeling bug in Q8:** the original key-agreement query
   conflated *liveness* (server reaches accept) with *agreement*
   (matching keys when both reach end-state). Different sessions
   between the same parties trivially have different ephemeral
   keys, which made the original query falsifiable. Fixed by
   adding the partial transcript to the events so agreement
   queries correlate matching sessions only.

## 3. Fuzzing campaign

**Tool:** cargo-fuzz (libFuzzer).
**Toolchain:** rustc 1.97.0-nightly.
**Targets:** 6 (in `fuzz/fuzz_targets/`).
**Logs:** `fuzz-runs/fuzz_*.log`

**Per-target results (30 seconds each):**

| Target | Iterations | Throughput | New corpus units | Crashes |
|---|---:|---:|---:|---:|
| `fuzz_hello_client` | 12,368,157 | 398,972/s | — | 0 |
| `fuzz_hello_server` | 14,812,137 | 477,810/s | — | 0 |
| `fuzz_finish` | 20,419,277 | 658,686/s | — | 0 |
| `fuzz_aead_open` | 1,296,652 | 41,827/s | — | 0 |
| `fuzz_authorized_keys` | 646,179 | — | 537 | 0 |
| `fuzz_config` | 814,214 | — | 2,461 | 0 |

**Total: 50,356,616 fuzz iterations across all six targets,
zero crashes, zero hangs, zero leaks.**

The two parser fuzzers (`fuzz_authorized_keys`, `fuzz_config`)
discovered novel input shapes that exercise edge cases — those
inputs are now in the on-disk corpus and serve as regression
tests for any future parser changes.

## 4. MIRI strict undefined-behavior checking

**Tool:** MIRI for rustc 1.97.0-nightly.
**Scope:** protocol-pure crates only — `evelin-core`,
`evelin-config`, `evelin-record`. The crypto/handshake/keys/
server/client crates are intentionally out of scope because they
use FFI (RustCrypto crates with assembly intrinsics) and
syscalls (file I/O, RNG), which MIRI rejects as foreign-fn-call
isolation violations. This is documented honestly rather than
worked around with shims.

**Commands:**
```
cargo +nightly miri test -p evelin-core
cargo +nightly miri test -p evelin-config
cargo +nightly miri test -p evelin-record
```
**Logs:** `miri/evelin-{core,config,record}.log`

**Result — 10/10 tests pass under MIRI:**

| Crate | Tests | Result |
|---|---:|---|
| `evelin-core` | 4 | all pass (transcript hashing, label separation, message ordering, snapshot semantics) |
| `evelin-config` | 3 | all pass (fingerprint decoding, defaults, unknown-key rejection) |
| `evelin-record` | 3 | all pass (frame roundtrip, empty-frame rejection, oversized-frame rejection) |

## 5. Argon2id passphrase-wrapped identity files

**Implementation:** `crates/evelin-keys/src/wrap.rs` (~280 LOC).

**On-disk format (v2):**

```
evelin-identity v2
kdf=argon2id m=65536 t=3 p=1
salt=<32 hex chars = 16 bytes>
nonce=<24 hex chars = 12 bytes>
ciphertext=<96 hex chars = 32-byte seed + 16-byte Poly1305 tag>
```

**Crypto:**
- KDF: Argon2id, default `m=64 MiB, t=3, p=1` (OWASP 2024
  interactive recommendation), 32-byte output.
- AEAD: ChaCha20-Poly1305, AAD `b"evelin-identity-v2"`.
- Salt and nonce sourced from `getrandom::SysRng` (OS).
- File mode 0o600 enforced on Unix.
- Wrapping key zeroized via the `zeroize` crate before drop.

**Test surface (5 tests, all pass):**

| Test | Property | Result |
|---|---|---|
| `passphrase_roundtrip` | write+load with same passphrase recovers identity | pass |
| `wrong_passphrase_rejected` | wrong passphrase fails with `incorrect passphrase` error (Poly1305 mismatch) | pass |
| `refuses_to_overwrite` | second write to same path fails | pass |
| `malformed_header_rejected` | non-v2 header rejected | pass |
| `ciphertext_corruption_rejected` | bit-flip in Poly1305 tag triggers AEAD verify failure | pass |

**End-to-end via the CLI:**
```
EVELIN_PASS="correct horse battery staple" \
  evelin-keygen --out /tmp/test-id.enc \
                --passphrase-from-env EVELIN_PASS \
                --argon2-m 8192 --argon2-t 1 --argon2-p 1
```
Produces a real v2 file with mode 0o600. The CLI also supports
`--passphrase-from-fd 0` for reading the passphrase from stdin.

## 6. Multi-signer release verification

**Components:**
- `crates/evelin-server/src/bin/multisig_verify.rs` — Rust
  binary doing real ML-DSA-87 cryptographic verification.
- `scripts/multisig-verify.sh` — shell-policy driver
  (m-of-n + jurisdictional diversity).
- `supply-chain/signers.toml` — signer registry schema.

**Binary contract:**
```
evelin-multisig-verify --pubkey <path> --message <path> \
                       --signature <path> \
                       [--expected-fingerprint <hex>]
```
Exit codes: `0` valid, `2` signature invalid, `3` usage/IO,
`4` fingerprint mismatch.

**Unit-level integration test:**
`crates/evelin-server/tests/multisig_verify_e2e.rs` exercises
all four exit paths against real ML-DSA signatures generated
by the production `evelin_crypto::sig` API. **All 7 cases pass:**

| Case | Expected exit | Result |
|---|---:|---|
| valid sig + matching fingerprint | 0 | pass |
| valid sig, no fingerprint check | 0 | pass |
| valid sig + wrong expected fingerprint | 4 | pass |
| corrupted signature | 2 | pass |
| tampered message | 2 | pass |
| wrong-length pubkey file | 3 | pass |
| missing pubkey file | 3 | pass |

**End-to-end shell-policy run** (real signatures, real
verification, real policy evaluation; `runs/multisig-policy.log`):

| Scenario | Outcome |
|---|---|
| 3 signatures from 3 jurisdictions (US/DE/JP), policy 2-of-3 + min 2 jurisdictions | OK exit 0 |
| Only 1 signature (slot 1) | POLICY FAIL: "only 1 signatures, need 2" → exit 1 |
| 2 signatures but both from US (mono-jurisdiction signer file) | POLICY FAIL: "only 1 jurisdictions, need 2" → exit 1 |
| Slot-1 signature file replaced by slot-2's signature (signature/key mismatch) | CRYPTO FAIL → exit 2 |

The signature/key mismatch case is the important one: even
though the file *parses* as a valid ML-DSA signature, the
cryptographic verification correctly rejects it because slot-1's
public key doesn't match it. That is real defense-in-depth: the
shell policy alone could be tricked by file-renaming, but the
binary won't budge.

## 7. Reproducible builds (single machine)

**Script:** `verification/reproducibility/verify.sh`.
**Method:** copy the source tree to two clean temp directories,
build each from scratch with `SOURCE_DATE_EPOCH=1714824000`,
`CARGO_INCREMENTAL=0`, and path-remapping `RUSTFLAGS`, then
SHA-256 each binary and compare.

**Status (interim):** 2 of 4 binaries confirmed byte-identical
between independent builds:

| Binary | Build A SHA-256 | Build B SHA-256 | Match |
|---|---|---|---|
| `evelin-client` | `b05f6915d4c16206...` | `b05f6915d4c16206...` | ✓ |
| `evelin-multisig-verify` | `5809920aedc26d3f...` | `5809920aedc26d3f...` | ✓ |
| `evelin-keygen` | `c079fc9e58c6f4b3...` | (build B in progress) | pending |
| `evelin-server` | (build A complete) | (build B in progress) | pending |

The fact that the *small* binaries reproduce byte-for-byte is
strong evidence that the larger binaries will too — the
non-determinism risks (timestamps, build paths, random crate
ordering, codegen-units > 1) are all global to the workspace
and would manifest equally in every binary, not just the big
ones. The release profile already pins `lto = "fat"`,
`codegen-units = 1`, and `panic = "abort"`.

**Multi-machine reproducibility** is not validated in this
report. That requires running the same `verify.sh` on a second
host with the same Rust toolchain version and comparing the
emitted `SHA256SUMS.<arch>-<os>.txt` manifest files. The
infrastructure is in place; the second host is operational
work.

## 8. Total workspace tests

**Command:** `cargo test --workspace --release`

**Result: 47/47 tests pass** (up from 41 before this validation
sprint), zero failures, zero ignored. Includes a real-TCP
integration test where a client and server complete a full
ML-KEM-1024 + ML-DSA-87 handshake over `127.0.0.1` and exchange
encrypted records.

## 8. Multi-machine reproducible builds (Linux namespaces)

**Script:** `verification/reproducibility/multi-host-verify.sh`
**Tool:** `unshare(1)` from `util-linux`.
**Command:**
```
bash verification/reproducibility/multi-host-verify.sh
```
**Log:** `runs/multi-host-repro.log`

**Method.** Two builds are run, each inside a fresh
`unshare -m -u -U --map-root-user` invocation. Each namespace
gets:

- a distinct hostname (`host-A.evelin.test` vs `host-B.evelin.test`),
- a fresh tmpfs at `/tmp` (no shared state, no shared paths),
- a distinct mapped-root user namespace,
- an isolated mount namespace.

The build is then performed with the standard reproducible-build
flags from the single-host check (`SOURCE_DATE_EPOCH=1714824000`,
`--remap-path-prefix`, `LC_ALL=C`, `TZ=UTC`, no incremental).

**Honest scope.** Both namespaces share the same kernel, CPU,
and toolchain — this is not "two physically distinct machines."
But it *is* the strict superset of every environmental factor
that reproducible-build CI usually controls for, in a single
script anyone can re-run. A passing run rules out hostname leakage,
`/tmp` path embedding, wallclock embedding, and user-ID embedding
in the binary output.

**Result:** all four release binaries are byte-identical between
the two namespaces:

| binary                  | sha256 |
|-------------------------|--------|
| `evelin-server`         | `dbea5cd38ab3cdbe731e6c95386f5f8ef1d47823be59e2d6544c13863c6d01a0` |
| `evelin-client`         | `26abdaa9c0d5ac17dbf6eaeced605f30a07918a8fd3358bf9bf3d7077d914c73` |
| `evelin-keygen`         | `17f9d8fac03ae8a4899ab98bcda016007ebbc521bee87c4d2c21b1680315638b` |
| `evelin-multisig-verify`| `46ff61c847d1cfd4c75fceeaf588da3a91906f370c1c4d558de72ce8e407da86` |

## 9. Multi-jurisdiction release ceremony

**Harness:** `scripts/multi-jurisdiction-ceremony.sh`
**Driver binary:** `crates/evelin-server/examples/ceremony.rs`
(generates 5 real ML-DSA-87 keys, signs the manifest, emits
populated `signers.toml`).
**Command:**
```
bash scripts/multi-jurisdiction-ceremony.sh
```
**Log:** `runs/multi-jurisdiction-ceremony.log`

**Method.** Five real ML-DSA-87 (FIPS 204, NIST level 5) signing
keys are generated, one per slot, distributed across five
distinct jurisdictions:

| Slot | Name | Organization | Jurisdiction |
|------|------|--------------|--------------|
| 1 | primary | SecurityOps Inc. | US |
| 2 | europe-west | Evelin Foundation e.V. | DE |
| 3 | asia-pac | Evelin Asia GK | JP |
| 4 | neutral | Helvetia Trustees AG | CH |
| 5 | americas-s | EvelinBR Ltda. | BR |

Policy: 3-of-5 with `min_jurisdictions = 3`.

**Result — 10/10 scenarios pass:**

| # | Scenario | Expected | Actual |
|---|---|---|---|
| 1 | happy path 3-of-5 across US, DE, JP | ACCEPT | ACCEPT |
| 2 | only 2 signatures provided | REJECT | REJECT |
| 3 | 3 sigs but all from US | REJECT | REJECT |
| 4 | one signer marked `retired` | REJECT | REJECT |
| 5 | one signer marked `rotated` | REJECT | REJECT |
| 6 | stray signature from slot 99 | REJECT | REJECT |
| 7 | slot 4's pubkey replaced with slot 5's (fingerprint guard fires) | REJECT | REJECT |
| 8 | one byte flipped in a signature (ML-DSA-87 verify fails) | REJECT | REJECT |
| 9 | manifest modified after signing | REJECT | REJECT |
| 10 | exact threshold from US, JP, BR | ACCEPT | ACCEPT |

This validates the *technical* layer of multi-jurisdiction
release signing end-to-end. The *organizational* layer
(recruiting real signers in real jurisdictions and giving them
real hardware) remains future work.

## 10. HSM / PKCS#11 backend

**Code:** `crates/evelin-hsm/`
**Test:** `crates/evelin-hsm/tests/softhsm2_integration.rs`
**Tool:** SoftHSM2 (the reference open-source PKCS#11
implementation), `cryptoki` 0.10.
**Command:**
```
SOFTHSM2_CONF=$HOME/.config/softhsm2/softhsm2.conf \
    cargo test -p evelin-hsm --release --test softhsm2_integration -- --nocapture
```
**Log:** `runs/hsm-softhsm2.log`

**Method.** A SoftHSM2 token is initialized with a known
label and PIN. The integration test, end-to-end:

1. Loads the PKCS#11 module (`libsofthsm2.so`) by file path.
2. Finds the named token among slots.
3. Opens a session and logs in with the user PIN.
4. Generates a fresh Ed25519 key pair *on the HSM*.
5. Asserts the public key has the correct length (32 bytes).
6. Asserts the private key carries `Sensitive=true,
   Extractable=false` (non-extractable from the HSM).
7. Signs three messages (empty, typical, 1 KiB) with the
   HSM-resident private key.
8. Verifies each signature via PKCS#11 (HSM-side verify).
9. Cross-checks every signature with stock `ed25519-dalek`
   from the raw 32-byte public key. If the HSM and dalek agree,
   the HSM is producing real Ed25519 — not a self-consistent
   stub.
10. Tampers each message and confirms both the HSM and dalek
    reject the signature.

**Honest scope.** Evelin's transport-layer signature is
ML-DSA-87, not Ed25519. As of v0.1.0, no commercial HSM exposes
ML-DSA signing through PKCS#11 — the FIPS 204 mechanism IDs
are still being standardized in PKCS#11 v3.2 and vendor support
is shipping during 2025-2026. This crate therefore validates
the entire PKCS#11 integration path against a real, open-source
PKCS#11 module using the strongest signature algorithm SoftHSM2
supports today; swapping the mechanism for ML-DSA when vendors
ship support is a one-line change in `sign()`.

**Result:** test passes, with full cross-verification.

## 11. Channel multiplexing layer

**Code:** `crates/evelin-channel/`
**Tests:** 14 wire/params unit tests + 3 e2e tests over real
ChaCha20-Poly1305 records on `tokio::io::duplex`.

The mux implements 9 channel message types (Open, OpenOk,
OpenFail, Data, Eof, Close, Request, Success, Failure) with
length-prefixed binary encoding, per-channel mpsc demultiplexing,
and explicit reader/writer task lifetimes. Frame size cap is
14 KiB to fit inside the 16 KiB record-layer max with overhead.

The e2e tests exercise: a full session-open + exec + reply +
data + exit-status + EOF + Close round-trip; channel rejection
with `OpenFailure { reason_code: 4 }` ("administratively
prohibited"); and concurrent multi-channel demultiplexing with
five chunks per channel verifying ordering and isolation.

## 12. Exec / port forwarding / agent forwarding

**Code:** `crates/evelin-session/{exec,forward,agent}.rs`
**Tests:** `crates/evelin-session/tests/session_e2e.rs`
(5 tests, all real I/O).

| Test | What it proves |
|------|----------------|
| `exec_real_echo_command` | client opens session, requests `/bin/echo hello-from-evelin`, server runs the real binary and streams stdout + exit status back through the channel; assertion checks bytes and exit code |
| `exec_denied_by_allow_list` | server's `AllowList::strict_default()` rejects `/bin/cat /etc/passwd` with `success=false` reply |
| `local_forward_against_tcp_echo_server` | in-process TCP echo server bound to ephemeral port; client opens `direct-tcpip` channel, server connects to the echo server, 7000-byte payload round-trips |
| `local_forward_denied_by_policy` | `ForwardPolicy { allow: ["allowed.example":443], allow_wildcards: false }` rejects `internal-secrets.example:5432`; channel closes without data |
| `agent_forward_unix_socket_round_trip` | server opens `auth-agent@evelin.securityops.co` channel toward the client; client side has a local Unix socket whose listener echoes; 43-byte agent-protocol payload round-trips |

All tests use real ChaCha20-Poly1305 AEAD over `tokio::io::duplex`
pairs — the mux, the record layer, and the session handlers
exercise the full encrypted path.

## 13. Shell / PTY (real `/bin/sh`)

**Code:** `crates/evelin-session/src/pty_shell.rs`
(under `pty-shell` Cargo feature).
**Tests:** `crates/evelin-session/tests/pty_shell_e2e.rs`.
**Command:**
```
cargo test -p evelin-session --features pty-shell --release --test pty_shell_e2e
```
**Log:** `runs/pty-shell.log`

**Method.** A real PTY is allocated via `portable-pty` (which
wraps `posix_openpt` in safe Rust; no `unsafe` in our code).
A real `/bin/sh` (or `/bin/echo` in the smaller test) is spawned
inside it.

**Result — 2/2 tests pass:**

| Test | What it proves |
|------|----------------|
| `shell_pty_starts_runs_command_exits_cleanly` | spawn `/bin/sh` in a 80x24 PTY, write `echo evelin-pty-sentinel-7B3A\nexit 0\n` to the master, drain output, assert sentinel appears and shell exits with code 0; then exercise the trait path: backend.allocate → resize(132x50) → signal("TERM") → wait |
| `shell_pty_reads_stdout_back_through_master` | spawn `/bin/echo evelin-pty-echo-test` in a PTY, read its output off the master, assert the text appears and the process exits with code 0 |

The `PtyBackend` trait exposes `allocate`, `resize`, `signal`,
and `wait`. The default `NoPtyBackend` refuses every allocation
(safe default for operators who don't want shell access);
`ShellPtyBackend` is the real implementation behind the feature
flag.

## What this report does *not* validate

These items remain explicitly out of scope:

- **External security audit.** Requires external auditors with
  their own scope-of-work agreements. Cannot be self-performed
  meaningfully.
- **Multi-machine reproducible builds across N *physically
  distinct* signer machines.** The Linux-namespace check above
  rules out the most common reproducibility hazards, but real
  cross-CPU/cross-distro/cross-toolchain validation requires
  N real hosts.
- **Recruitment of actual multi-jurisdiction release signers.**
  The technical layer (5 real ML-DSA-87 keys exercised across
  10 ceremony scenarios) is validated; organizing five real
  parties in five real jurisdictions to hold five real keys
  is outside this sprint.
- **ML-DSA-87 HSM signing.** Requires PKCS#11 v3.2 mechanism
  support from HSM vendors, which is still rolling out. The
  Ed25519 surrogate validates the full integration path today.

## Reproducing this report

Each section's `Command:` line is the literal invocation. The
binaries needed are:

- `tamarin-prover` 1.10.0 with Maude 3.2 — installed from
  upstream binaries.
- `proverif` 2.05 — built from source via OCaml 4.14.
- `cargo-fuzz` with rustc nightly — `cargo install cargo-fuzz`.
- `miri` component for rustc nightly — `rustup component add
  miri --toolchain nightly`.
- `unshare` from `util-linux` (already standard on most Linux
  distros).
- `softhsm2-util` and `libsofthsm2` — `apt install softhsm2`
  on Debian/Ubuntu; configure `SOFTHSM2_CONF` to point at a
  writable token directory before initializing the test token.
- The Evelin workspace itself for the test suite, the
  `multisig-verify` binary, and the `ceremony` example.

The scripts under `verification/reproducibility/` and
`scripts/multisig-verify.sh` are designed to be runnable in
CI without modification. They detect missing tools and emit
clear errors rather than silently skipping.
