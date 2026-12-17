<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Evelin audit checklist

Use this document as a review map, not an audit certification. Each item lists the
property to verify and the test (or other artifact) that
demonstrates it. When an item has no test, that's a known
gap — it's listed here so you can decide whether to require
one before deployment.

The checklist is organized by attacker capability, mirroring
`docs/THREAT-MODEL.md`. Within each section, items are roughly
ordered by impact.

Convention:

- **Test:** `path/to/test.rs::function_name` — runnable by
  `cargo test --workspace --release --no-fail-fast`.
- **Probe:** a binary or script that demonstrates the property.
- **Inspection:** human reading of source/docs; no automated
  enforcement.
- **Gap:** no enforcement mechanism currently. Document and
  decide.

## 4.5.0 development regression map

These entries identify executed or executable checks, not independent review,
cryptographic certification or proof of all interleavings. Final release evidence
must identify the exact source, environment, exit codes and remaining skips.

| Property | Reproducer / regression |
|---|---|
| Receive cancellation retains partial prefix/body and ratchet progress | `evelin-record::canceled_receive_resumes_prefix_and_body_across_ratchet` |
| Authentication failure makes reception terminal | `evelin-record::failed_authentication_permanently_poison_receiver` |
| Canceled/failed sends cannot reuse ambiguous state | `evelin-record::canceled_sends_refuse_reuse_without_advancing_nonce_again`, `canceled_flush_refuses_further_writes`, `failed_write_poison_sender_but_size_rejection_does_not` |
| Partial vectored writes retain byte-identical framing and bounded fallback | `evelin-record::vectored_partial_writes_preserve_wire_and_buffered_fallback`, `vectored_write_zero_poison_sender` |
| Optional OrderingRing lock-order contention completes | `parallel_aead::producer_and_delivery_make_progress_under_contention`; this helper is not on the live receiver path |
| Active mux readers drain ready bursts; stalled readers close within bounded retries | `mux_e2e::ready_bulk_transport_does_not_starve_active_channel_reader`, `ready_bulk_transport_closes_stalled_data_reader_with_bounded_retry` |
| Missing cryptographic verifier fails closed; signing failures preserve prior outputs | `python3 -m unittest discover -s scripts/tests -p 'test_release_tools.py'` |
| Packaged example parses and denies management features | `evelin-config::packaged_server_example_parses_with_management_features_denied` |
| Interactive CLI exits after remote shell exit without another local keystroke; authenticated old/new operations | `scripts/tests/cli-compatibility.py` with actual old/new binary directories; old-client failures remain in the report |
| Native probe/startup tests execute Cargo's actual binary paths and fail missing binaries | `seccomp_probe_integration`, `sandbox_blocks_etc_passwd`, `v13_features_e2e` |

The bulk mux fixtures retain a five-second optimized deadline. Debug builds use
20 seconds because independently measured debug decryption of their 16 MiB
fixture alone exceeded five seconds. Payload, closure and fairness assertions
are unchanged. A skipped unavailable SoftHSM2 module is not HSM validation.
The Loom models cover their bounded toy state machines, not every production
race. Non-Linux runtime and sandbox coverage remains target-specific.

## A. Network attacker (passive + active MITM on the TCP socket)

### A1. Cipher suite is post-quantum

- [x] **Inspection:** `crates/evelin-handshake/src/lib.rs` uses
  `ml-kem` (FIPS 203) and `ml-dsa` (FIPS 204) crates exclusively
  for handshake key exchange and authentication. ChaCha20-Poly1305
  for the record AEAD. No classical EC primitives in the
  handshake path.
- [x] **Test:** `crates/evelin-handshake/tests/handshake_e2e.rs::roundtrip_against_real_cryptos`

### A2. Active MITM cannot impersonate the server

- [x] **Test:** `crates/evelin-handshake/tests/handshake_e2e.rs::wrong_server_signature_is_rejected`
  — the client's `allow` callback receives the wrong
  fingerprint and refuses; if it doesn't, the server's
  ML-DSA-87 signature over the transcript fails verification.

### A3. Active MITM cannot impersonate a client

- [x] **Test:** `crates/evelin-handshake/tests/handshake_e2e.rs::client_unauthorized_is_rejected`
  — server's `allow` callback returns `Unauthorized` and the
  handshake terminates before any session keys are derived.

### A4. Replayed handshake fails

- [x] **Inspection:** Per-handshake `client_nonce` and
  `server_nonce` (32 bytes each, contributed by both sides)
  enter the transcript hash. A replayed `HelloClient` would
  match a previous transcript only if the server picked the
  same nonce — astronomically unlikely (2⁻²⁵⁶).

### A5. Record-layer tampering is detected

- [x] **Test:** `crates/evelin-record/src/lib.rs::tests::send_recv_roundtrip`
  + the AEAD's authentication tag fails on any byte flip.
- [x] **Test:** `crates/evelin-crypto/src/aead.rs::tests::ciphertext_tampering_fails_open`

### A6. Out-of-order records are rejected

- [x] **Test:** `crates/evelin-crypto/src/aead.rs::tests::out_of_order_fails_open`
  — the per-direction sequence counter is part of the nonce;
  a reordered record decrypts with the wrong nonce.

### A7. Forward secrecy: compromise of long-term identity does
   not reveal past session traffic

- [x] **Inspection:** Session keys are derived from
  ML-KEM-1024's `shared_secret`, which is independent of the
  long-term ML-DSA-87 identity keys. Compromise of the
  identity allows future-impersonation but reveals nothing
  about past session bytes.
- [x] **Inspection:** `Aead::ratchet()` HKDFs a fresh key from
  the current key bytes, then zeroizes the old key.
  Post-ratchet compromise reveals nothing about pre-ratchet
  ciphertexts because HKDF is one-way.

### A8. Direction confusion is impossible

- [x] **Test:** `crates/evelin-crypto/src/aead.rs::tests::direction_tag_separates_keys`
  — the same key with a different direction tag in the nonce
  cannot decrypt; the cipher fails the AEAD tag check.

## B. Authenticated peer (client behaving badly inside the tunnel)

### B1. Authenticated client cannot exec arbitrary commands

- [x] **Inspection:** `evelin-server/src/main.rs` constructs an
  `AllowList` from `[exec] allow = [...]` and rejects any
  command not on the list with `Denied`.
- [x] **Test:** `crates/evelin-session/tests/session_e2e.rs::exec_denied_by_allow_list`

### B2. Authenticated client cannot escape the filecopy
   `[allow_roots]`

- [x] **Test:** `crates/evelin-session/tests/filecopy_adversarial.rs`
  — five adversarial tests covering `..` traversal, absolute
  path with prefix collision, symlink at the destination,
  setuid bit on upload, and corrupted upload SHA mismatch.
- [x] **Test:** `crates/evelin-session/tests/filecopy_openat2_adversarial.rs::upload_with_symlink_in_intermediate_component_is_refused`
  — Linux ≥ 5.6 only; covers TOCTOU swap on intermediate path
  components.

### B3. Authenticated client cannot bind arbitrary ports via
   reverse-forward

- [x] **Inspection:** `evelin-server/src/main.rs` constructs a
  `ReverseForwardPolicy` from `[reverse_forward] allow`; any
  bind not on the list is rejected with `OpenFail`.

### B4. Authenticated client cannot connect to arbitrary
   targets via direct-tcpip

- [x] **Inspection:** `evelin-server/src/main.rs` constructs a
  `ForwardPolicy` from `[forward] allow`; any open not on the
  list is rejected with `OpenFail`.
- [x] **Test:** `crates/evelin-session/tests/session_e2e.rs::local_forward_denied_by_policy`

### B5. Authenticated client cannot escalate via setuid in
   filecopy

- [x] **Test:** `crates/evelin-session/tests/filecopy_adversarial.rs::upload_with_setuid_bit_strips_it`
  — the `SAFE_MODE_MASK = 0o0777` clamps any client-supplied
  mode bits, stripping setuid/setgid/sticky.

### B6. Authenticated client cannot stuff bogus channel-data
   sizes

- [x] **Inspection:** `evelin-channel/src/wire.rs` enforces
  `MAX_DATA_LEN = 14 * 1024` for `ChannelMsg::Data` and
  `MAX_PARAM_LEN = 64 * 1024` for `Open` params; oversize
  messages are protocol errors that drop the connection.

### B7. Authenticated client cannot forge a "from server"
   identity

- [x] **Inspection:** Channel messages are *symmetric* —
  there's no protocol-level distinction between "client said"
  and "server said" inside the encrypted tunnel. The server's
  *application logic* (allow-lists, policy gates) decides
  whether to honor a given client request. This is documented;
  multi-tenant deployments must run separate server processes
  per tenant.

## C. Server-root attacker (process running as the server's
   UID gets compromised)

### C1. Compromised server process cannot read arbitrary files
   on Linux ≥ 5.13

- [x] **Probe:** `crates/evelin-server/src/bin/sandbox_probe.rs`
  installs the Landlock sandbox with a strict allow-list and
  attempts to read `/etc/passwd`. Returns sentinel exit 42 if
  refused, exit 0 if read succeeded.
- [x] **Test:** `crates/evelin-server/tests/sandbox_blocks_etc_passwd.rs`
  spawns the probe; asserts exit 42, OR skips on exit 3
  (Landlock not enforced — kernel too old or LSM disabled).

### C2. Compromised server process cannot write arbitrary
   files

- [x] Same as C1 — Landlock applies to writes too.

### C3. Compromised server process cannot exfiltrate the
   identity key by file read

- [x] **Inspection:** Identity key is loaded once into memory
  at startup; the file path is in the Landlock RO allow-list
  but the process drops the file handle after `load_identity_file`.
  An attacker who reads the in-memory key can extract it; one
  who can only read the file gets the same bytes the operator
  put there (mitigation: passphrase-wrapped identity files).

### C4. Compromised server cannot establish outbound
   connections to arbitrary hosts

- [ ] **Gap:** Landlock does not gate network access.
  `seccomp` filtering is **deferred to v0.3** because shipping
  a complete syscall allow-list without breaking Tokio internals
  requires more validation than this sprint affords.
  Mitigation: deploy behind an egress firewall.

## D. Local attacker (someone with the same UID as the
   client/agent)

### D1. Same-UID attacker can hijack the agent socket

- [x] **Inspection:** This is the same trust boundary as
  OpenSSH's `ssh-agent`. The socket is mode 0600, which
  protects against other-UID attackers but not same-UID.
  Documented in `docs/THREAT-MODEL.md` and in the agent docs.

### D2. Forwarded-agent socket on the server side

- [x] **Inspection:** `/tmp/evelin-agent-fwd-<pid>-<chan>.sock`,
  mode 0600. Same trust model as D1: anyone running as the
  server's UID can use it. Multi-tenant deployments must run
  separate server processes per tenant (one UID per tenant).

### D3. `.evelin.partial` files in writable allow-roots

- [x] **Inspection:** If `[filecopy] roots` includes a
  directory writable by an untrusted user, that user can
  pre-place a `.evelin.partial` and trick the server into
  appending to it. The prefix-SHA check defends against
  *content* injection (the attacker would have to know the
  bytes the legitimate uploader is sending), but a DoS via
  filling the disk is still possible. Documented in
  `docs/SECURITY-FILECOPY.md` §3.3.

## E. Side channels

### E1. SHA digests are compared in constant time

- [x] **Inspection + test:** `evelin-session::filecopy::constant_time_eq_32`
  XORs both arrays and ORs the byte-difference into a single
  accumulator, returning the comparison only at the end. Used
  for both upload checksum and resume prefix-SHA.

### E2. ML-DSA / ML-KEM constant-time

- [x] **Inspection:** Delegated to the `ml-kem` and `ml-dsa`
  crates (RustCrypto). Their constant-time properties are the
  responsibility of those upstreams.

### E3. AEAD constant-time

- [x] **Inspection:** Delegated to `chacha20poly1305` (RustCrypto).
  Their tag verification is constant-time by design.

### E4. Timing on `allow` callback

- [ ] **Gap:** A server's `allow` callback that does a hash-map
  lookup or string-equality check on the fingerprint is
  *probably* not constant-time. An attacker who could measure
  per-handshake timing could in principle distinguish "valid
  fingerprint structure" from "invalid". Impact is bounded
  because the caller's choice of allow callback is outside our
  control; we document the recommendation to use a constant-time
  comparator (`subtle::ConstantTimeEq`) in the THREAT-MODEL.md.

## F. Build supply chain

### F1. Reproducible source tarball

- [x] **Probe:** Two consecutive runs of the canonical
  `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@1714824000 -czf …`
  produce the same SHA-256.
- [x] **Documented in** `verification/VERIFICATION_STATUS.md` and the per-release audit reports shipped with each release.

### F2. No `unsafe` Rust

- [x] **Inspection:** Every crate's `lib.rs` carries
  `#![forbid(unsafe_code)]`. Every syscall goes through
  `rustix` or `landlock` wrappers (which encapsulate the unsafe
  internally).
- [x] **Probe:** `grep -r 'unsafe ' crates/*/src` returns
  no matches.

### F3. No Clippy warnings on the canonical build

- [x] **CI:** Forgejo Actions workflow `clippy.yml` runs
  `cargo clippy --workspace --all-targets -- -D warnings`. A
  Clippy warning is a build failure.

### F4. MIRI-clean

- [x] **CI:** `miri.yml` runs `cargo +nightly miri test
  --workspace`. v0.1.0 status: clean.
  v0.2.0: needs re-run after `Aead::ratchet`+`Drop` additions.
  **Gap until that re-run completes.**

### F5. cargo-audit / cargo-deny

- [x] **CI:** `audit.yml` runs `cargo audit` and
  `cargo deny check` on every push.

## G. Cryptographic correctness

### G1. ML-KEM-1024 is correctly used

- [x] **Test:** `crates/evelin-crypto/src/kem.rs::tests::*`
  — keygen → encap → decap → shared-secret-equals.

### G2. ML-DSA-87 is correctly used

- [x] **Test:** `crates/evelin-crypto/src/sig.rs::tests::*`
  — keygen → sign → verify; tampered message fails verify.

### G3. HKDF derives the same keys on both sides

- [x] **Test:** `crates/evelin-crypto/src/kdf.rs::tests::*`

### G4. Ratchet derives matching keys on both sides

- [x] **Test:** `crates/evelin-crypto/src/aead.rs::tests::ratchet_keeps_both_ends_in_sync`
- [x] **Test:** `crates/evelin-crypto/src/aead.rs::tests::ratchet_matches_directional_wire_vectors`
  checks the first ciphertext and tag in two successive epochs in each direction.
- [x] **Test:** `crates/evelin-record/src/lib.rs::tests::auto_ratchet_at_byte_threshold_round_trips`
  — 8 KiB of payload through 32 records crosses 8 ratchet
  boundaries; bytes round-trip end-to-end.

### G5. Key replacement and previous-key secrecy

- [x] **Test:** `crates/evelin-crypto/src/aead.rs::tests::ratchet_rejects_old_key_for_new_records`
  checks that a cipher initialized with the old key rejects a record
  encrypted after the key change.
- [x] **Previous-key secrecy under the modeled disclosure rules.** In 4.5.1
  development, Tamarin 1.10.0 (Maude 3.2) verified
  `v02_ratchet_forward_secrecy` (all 15 primary lemmas verified, exit 0) after
  adding the standard pre-handshake identity-compromise boundary without
  changing protocol rules. [Results](../verification/VERIFICATION_STATUS.md).

## H. Application-layer integrity

### H1. Filecopy upload integrity

- [x] **Test:** `crates/evelin-session/tests/filecopy_e2e.rs::filecopy_upload_then_download_roundtrip_over_real_tcp`
- [x] **Test:** `crates/evelin-session/tests/filecopy_resume_e2e.rs::resume_upload_completes_correctly`
  — final file is byte-identical to the source after resume.
- [x] **Matching digests under the modeled disclosure rules.** In 4.5.1
  development, Tamarin 1.10.0 (Maude 3.2) verified
  `v02_filecopy_content_integrity` (all 15 primary lemmas verified, exit 0)
  under explicit pre-handshake identity-compromise and pre-verification active
  `c2s` traffic-key disclosure boundaries.

### H2. Filecopy download integrity

- [x] **Test:** Same as H1; the server-emitted SHA is verified
  client-side against the running digest.

### H3. Resume cannot inject bytes via prefix-SHA forgery

- [x] **Test:** `crates/evelin-session/tests/filecopy_resume_e2e.rs::resume_upload_rejects_wrong_prefix_sha`
  — a tampered `.partial` makes the prefix-SHA mismatch and
  the server refuses with `ChecksumMismatch`.

### H4. Agent forwarding round-trip

- [x] **Test:** `crates/evelin-session/tests/agent_forward_e2e.rs::agent_forwarding_round_trip_over_real_tunnel`
  — full encrypted tunnel; the SIGN response from the agent
  is interoperable with stock ML-DSA verification.

### H5. Reverse forwarding round-trip

- [x] **Test:** `crates/evelin-session/tests/reverse_forward_e2e.rs::reverse_forward_round_trip_over_real_tcp`

### H6. ProxyJump (`-J`) actually nests two handshakes

- [x] **Test:** `crates/evelin-channel/src/stream.rs::tests::channel_stream_roundtrips_payload`
  — proves the AsyncRead/AsyncWrite adapter for nesting works
  end-to-end. A second-handshake-over-channel test would be
  even better but isn't currently in the suite.

## I. Documentation completeness

- [x] `README.md` — landing page
- [x] `docs/QUICKSTART.md` — install + connect + first-use
- [x] `docs/PROTOCOL.md` — formal byte layouts
- [x] `docs/THREAT-MODEL.md` — adversary capabilities + defenses
- [x] `docs/SECURITY-FILECOPY.md` — sub-protocol-specific deep dive
- [x] `docs/OPERATING.md` — production deployment
- [x] `docs/AUDIT-CHECKLIST.md` — this document
- [x] `verification/VERIFICATION_STATUS.md` and the per-release audit reports shipped with each release — sprint outcome + tarball SHA

## Known gaps as of v0.2.0

- **C4** (server outbound-network confinement) — needs seccomp,
  deferred to v0.3.
- **E4** (timing on operator-provided `allow` callbacks) —
  documented; mitigation is operator's responsibility.
- **F4** (MIRI re-run after `Aead::ratchet`+`Drop` additions) —
  expected clean; not yet validated.
- **H6** (full nested-handshake test) — adapter is tested,
  full nest isn't.
- Tamarin / ProVerif models do not yet cover the new channel
  types added in v0.1 (`reverse-forward`, `filecopy`, `socks`)
  or v0.2 (`forward-agent`, `UploadResume`, `ratchet`). Models
  pre-date these channels; lemmas to refresh tracked in v0.3.
- Fuzz campaign for v0.2 surface (resume params, ratchet message
  decoder, known_hosts parser) — fuzz targets exist or are
  trivial to add; a 30-min × 6-target run is deferred to
  v0.3 CI.

If you find a gap not listed here that you think should be on
the checklist, please file an issue.
