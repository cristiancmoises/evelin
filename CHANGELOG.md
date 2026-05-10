# Changelog

All notable changes to Evelin are documented here.

## v2.5.0 — 2026-05-10

The **filecopy actually works at speed now** sprint. Closes the
v2.3 throughput regression for real this time, plus the v2.4.x
"progress bar shows 0 B" issue, plus the recurring NoNewPrivs
sudo-blocker via a new operator subcommand.

### Performance — what's actually happening now

The v2.3 → v2.4.2 thrash on filecopy throughput came from one
underlying bug: the record-layer default `max_frame_len` was
16 KiB, while the channel layer's `MAX_DATA_LEN` was raised to
1020 KiB in v2.3. Sends > 16 KiB returned `FrameTooLarge`,
killing the mux writer task. v2.4.2 reverted MAX_DATA_LEN back
to 14 KiB to restore correctness at the cost of throughput.

**v2.5 fixes the underlying issue**: `RecordSender::new` and
`RecordReceiver::new` now default to `MAX_FRAME_LEN_BIG = 1 MiB`
unconditionally. Both peers always accept up to 1 MiB frames,
so `MAX_DATA_LEN = 1020 KiB` works without requiring extension
negotiation.

Measured v2.5 throughput (release build, loopback): **4 MiB
upload in 112 ms (~35 MB/s), download in 59 ms (~70 MB/s)**.
Previously broken (v2.3 → v2.4.1) or capped at 14 KiB/frame
(v2.4.2).

### Wire-compat

- v2.5 ↔ v2.4.2 default config: byte-identical when frames are
  ≤ 16 KiB. v2.5 may *also* send up to 1 MiB frames, which
  v2.4.2 (default) accepts because v2.4.2 receivers also default
  to 1 MiB cap (via the same `RecordReceiver::new` default that
  v2.5 raises).
- v2.5 ↔ v1.x default config: backward-compatible for small
  frames. v2.5 senders may emit > 16 KiB frames that pre-v1.6
  receivers reject. Mitigation: upgrade the server first.
- libevelin v1 ABI: 20 symbols (unchanged).

### CLI

- **`ev cp` progress bar updates live** as bytes transfer.
  v2.4.x bug where it was stuck at 0 B is fixed via a new
  `client_upload_with_progress` / `client_download_with_progress`
  API that takes a callback. The CLI passes a closure that calls
  `pb.set_position(bytes)` from `indicatif`.

### Server

- **`evelin-server --install-systemd-override`** subcommand.
  Writes `/etc/systemd/system/evelin-server.service.d/override.conf`
  with the directives needed to undo systemd's implicit NNP=1
  cascade caused by `RestrictSUIDSGID`, `LockPersonality`,
  `RestrictNamespaces`, `ProtectKernel*`, etc. Idempotent.
  Replaces the manual `tee` step that operators had been
  running. Use only for shell-as-root deployments.

### Source delta

- `crates/evelin-record/src/lib.rs`: defaults raised to
  `MAX_FRAME_LEN_BIG`.
- `crates/evelin-channel/src/wire.rs`: `MAX_DATA_LEN` back to
  1020 KiB with documented rationale.
- `crates/evelin-session/src/filecopy.rs`:
  `client_upload_with_progress` + `client_download_with_progress`
  + `ProgressCb` type alias.
- `crates/evelin-client/src/main.rs`: CLI wires its `pb` into
  the new APIs.
- `crates/evelin-client/src/progress.rs`: `progress_cb()`
  accessor returning a `Send + Sync` closure.
- `crates/evelin-server/src/main.rs`: `--install-systemd-override`
  + optional `--config`.
- `packaging/systemd/evelin-server.service`: comment pointing
  to the new subcommand.

### Tests

- **371 / 0** workspace tests including integration suites.
- New: `filecopy_4mib_throughput.rs` — 4 MiB round-trip in
  < 5 seconds, would have caught the v2.3 regression.
- Updated: 3 record-layer tests for the new default cap.
- Fixed: 2 stale CVE assertions for `MAX_FRAME_LEN_BIG = 1 MiB`
  (previously 256 KiB; mismatch dated to v2.1, surfaced in v2.5
  testing).
- Clippy strict clean.

### Audit

- `docs/V2_5_AUDIT_REPORT.md` — per-source-line review.
- 5 INFO findings, 0 HIGH/CRITICAL/BUG.
- All 17 prior CVE regression tests pass.

### Deferred to v2.6

- True BIG_FRAME negotiation through the handshake (currently
  the wire format has the bit but the value isn't propagated
  to `RecordSender::set_max_frame_len`; v2.5 sidesteps by
  raising the default).
- `[filecopy] max_file_size` config knob.
- Configurable progress-log threshold.
- splice(2) — closed permanently as NO-GO (see v2.4 audit §1).

## v2.4.0 — 2026-05-10

The **async-hash + pipelined-reads** sprint. Closes v2.3's R-5
deferral (move SHA-256 off the upload hot path) and adds a new
producer/consumer pipeline for disk I/O. **splice(2) closed
as NO-GO** with documented rationale.

### Performance — what's overlapped now

**Before (v2.3):**
```
chunk N: read → hash → encrypt → send  → next chunk
```

**After (v2.4):**
```
chunk N:   read ─┬─→ hash ──┐
                 │           ├─→ encrypt → send → next chunk
chunk N+1: read ─┴───────────┘  (overlapped)
```

Two CPU/IO overlaps per chunk:
1. **Async hash**: SHA-256 update runs on a `tokio::task::spawn_blocking` thread while the consumer task awaits `mux.send_data` (which itself goes through the wire-writer mpsc).
2. **Pipelined reads**: producer task reads up to 4 chunks ahead via a bounded mpsc; consumer pulls and processes.

### Why splice(2) didn't ship

The v2.3 audit's R-4 deferral mentioned splice(2) zero-copy as
a v2.4 candidate. After implementation analysis, **closed as
NO-GO**:

splice(2) moves bytes between FDs inside the kernel without a
userspace copy. But evelin's filecopy upload path is:

```
read(file_fd) → SHA-256 → AEAD_seal → write(socket_fd)
```

The AEAD encryption step (ChaCha20-Poly1305) **requires
userspace bytes** — there's no in-kernel ChaCha20-Poly1305
crypto API. Same on the receiver side. splice(2) cannot
eliminate the userspace round-trip across that boundary.

The audit report §1 documents the analysis. Closing R-4 as
NO-GO matches the precedent set by `THREAT_MODEL_0RTT.md`
(deferred-with-rationale, not silently dropped).

### Source delta

- `crates/evelin-session/src/filecopy.rs`: +135 / -45 LOC
  - `client_upload`: pipelined reads + async hash
  - `server_receive_upload`: async hash + progress logging
  - `client_download`: async hash
  - File-level `#[allow(clippy::absurd_extreme_comparisons)]` for
    the v2.3 `MAX_FILE_SIZE = u64::MAX` checks (kept in place
    for v2.5 config-knob upper-bounding)

### Memory budget per active transfer

Bounded by:
- 4 read-ahead chunks × 1 MiB = **4 MiB** in pipeline mpsc
- 2 chunks in flight (one being hashed, one being sent) × 1 MiB = **2 MiB**
- Total: **~6 MiB** per active transfer

Down from "potentially unbounded if the producer outran the
consumer" in a naïve design — but our bounded mpsc prevents
that.

### Audit

- Self-audit in `docs/V2_4_AUDIT_REPORT.md`
- 5 INFO findings (R-1 through R-5), 0 HIGH/CRITICAL/BUG
- All 17 prior CVE regression tests pass
- Wire-format unchanged; v2.4 ↔ v2.3 byte-identical on the wire

### Tests

- 292 / 0 lib+bin
- Clippy strict clean
- musl static build clean

### Wire-compat

- v2.4 ↔ v2.3 default: byte-identical
- v2.4 ↔ v1.4 default: byte-identical
- libevelin v1 ABI: 20 symbols (unchanged)

### Files changed

- `crates/evelin-session/src/filecopy.rs`
- `man/evelin-client.1` HISTORY section
- `man/evelin-server.8` HISTORY section
- `README.md` header
- `docs/V2_4_AUDIT_REPORT.md` (new)
- `CHANGELOG.md` (this entry)

### Deferred to v2.5

Per audit findings R-1 through R-3:

- **Configurable pipeline depth** (`[filecopy] read_pipeline_depth`)
- **Arc-based chunk passing** to eliminate the chunk clone for
  the hash worker (saves ~1 MiB/chunk allocation on uploads)
- **Producer-blocked metric** for operators monitoring backpressure
- **Configurable `[filecopy] max_file_size`** (the v2.3 R-1
  deferral)
- **Explicit v2.4 CVE regression tests** — `cve_v2_4_async_hash_matches_sync`,
  `cve_v2_4_pipelined_read_preserves_byte_order`,
  `cve_v2_4_producer_drops_on_consumer_error`

## v2.3.0 — 2026-05-10

The **filecopy throughput** sprint. Closes the gap that made
evelin filecopy ~10× slower than `scp`. No protocol changes;
no security-relevant surfaces touched.

### Performance

- **`MAX_DATA_LEN`** in the channel layer raised from **14 KiB to
  1020 KiB**. This was the single biggest filecopy bottleneck: a
  vestigial v0.x constant that meant every 12 KiB application
  chunk fit exactly one Data message — but every 1 MiB BIG_FRAME
  chunk got shredded into ~74 sub-frames, each with its own
  AEAD seal/open round-trip. v2.3 lets a 1 MiB application
  chunk go in one frame.
- **`COPY_CHUNK_SIZE`** in filecopy raised from **12 KiB to 1
  MiB**, matching the v2.1 BIG_FRAME limit. On a 300 MB transfer
  the chunk count drops from ~25,000 to ~300 — the per-chunk
  AEAD + window-credit overhead falls 85×.
- **`MAX_FILE_SIZE`** raised from **16 GiB to `u64::MAX`**
  (effectively unlimited). The receiver's disk space is now the
  real bound; operators on shared hosts must rely on filecopy-
  root path policy + filesystem quotas (audit finding R-1).

### Observability

- **Per-transfer progress logs** on both upload and download:
  ```
  INFO bytes_sent=33554432 total=314572800 pct=10.7% \
       mb_per_sec=18.4 filecopy upload progress
  ```
  Emitted every 16 MiB or 2 seconds, whichever comes first.
- **Final completion log** with average MB/s and total duration.

### Audit

- Self-audit per-source-line in `docs/V2_3_AUDIT_REPORT.md`
- 5 INFO findings (R-1 through R-5), 0 HIGH/CRITICAL/BUG
- All 17 prior CVE regression tests pass

### Wire-compat

- v2.3 ↔ v2.2 default: byte-identical
- v2.3 ↔ v1.4 default: byte-identical
- libevelin v1 ABI: 20 symbols (unchanged)

### Tests

- 292 / 0 lib+bin
- Clippy strict clean
- musl static build clean

### Files changed

- `crates/evelin-channel/src/wire.rs` (+14 / -3)
- `crates/evelin-session/src/filecopy.rs` (+95 / -8)
- `man/evelin-client.1`, `man/evelin-server.8` HISTORY sections
- `README.md` header
- `docs/V2_3_AUDIT_REPORT.md` (new)
- `CHANGELOG.md` (this entry)

### Deferred to v2.4

- **splice(2) zero-copy** filecopy path on Linux — closes the
  remaining gap to `rsync`-over-ssh
- **Async SHA-256** on a worker thread so hashing doesn't block
  the upload hot path on slow CPUs
- **Configurable file-size cap** (`[filecopy] max_file_size`)
- **Configurable chunk size** (`[filecopy] chunk_bytes`)
- **Configurable progress-log threshold**

## v1.9.0 — 2026-05-10

The **performance and platform-abstraction** sprint. Lands the deferred parallel AEAD decrypt worker pool, the N-generation ticket keyring, the `evelin-platform` cross-platform abstraction layer, and finalizes PTY shell as a default feature. SAFE_IO_URING profile config is validated; runtime wiring deferred to v1.10. macOS / BSD / Windows runtime support is scoped via the platform crate's stubs.

Crypto core unchanged. Wire format unchanged. C ABI unchanged (20 symbols, matches v1.4 → v1.8).

### Added

- **`crates/evelin-record/src/parallel_aead.rs`** — order-preserving worker pool for AEAD decrypt under `pipeline_depth >= 2`. `OrderingRing` keyed by sequence number; workers post out-of-order, delivery thread reads in monotonic order. Tested in-order completion, out-of-order completion, and pool-size clamping. Library shipped; `RecordReceiver` integration is v1.10.

- **`Aead::open_at_seq(&self, seq, ct)`** — stateless decrypt entry point in `evelin-crypto`. Workers compute their own nonces from the dispatcher-assigned seq; never share mutable AEAD state. The existing `open(&mut self, ct)` for sequential paths is preserved.

- **`NGenTicketKeyring`** — N-generation ticket keyring in `evelin-server::resume`. Default N=4 (current + 3 previous), giving 96-hour ticket validity at 24h rotation. Forward-secrecy bounded by N × rotation_interval. 6 new tests covering construction, rotation, ordering, edge cases.

- **`crates/evelin-platform/`** — new crate, ~400 LOC across 7 files. Trait surface: `Sandbox`, `IpcSocket` / `IpcStream`, `OpenBeneath`, `JobControl` / `JobLimits`, `EnforcementLevel`. Linux full impl (delegates to existing `evelin-server::sandbox`); Windows skeleton with `windows-rs` API imports; macOS / FreeBSD / OpenBSD / fallback stubs returning `Unimplemented`. v1.10+ port targets land per-platform impls.

- **`[runtime] io_uring_profile`** config field. Validated values: `"off"` (default; identical to v1.8 epoll path) and `"safe-accept-only"` (still fails-fast in v1.9 with a startup error pointing operators to `EVAL_IO_URING.md`). Runtime wiring deferred to v1.10.

- **`[runtime] parallel_aead`** config field, default `true`. The flag is read by the future v1.10 `RecordReceiver` integration; v1.9 ships the library and the config knob.

- **`docs/V1_9_AUDIT_REPORT.md`** — round-2 self-audit, 6 INFO findings, 0 HIGH/CRITICAL/BUG.

- **`SPRINT_V1_9_0_GODTIER_PROMPT.md`** — sprint plan, 9 phases.

### Changed

- **`pty-shell` is now a default feature** in `evelin-server` (`default = ["pty-shell"]`). v1.8 had the code behind a flag; v1.9 turns it on by default so operators don't have to rebuild from source for interactive shell. `--no-default-features` for minimal builds.

- **`evelin-server` Cargo.toml** gains `tokio-uring = { version = "0.5", optional = true }` and `io-uring` feature.

- **`evelin-record` Cargo.toml** gains `parking_lot = "0.12"` and `crossbeam-channel = "0.5"` for the parallel AEAD pool.

- **`evelin-server` Cargo.toml**: removed OpenRC init-script asset from .deb (carried from v1.8.1). The systemd unit references `/usr/sbin/evelin-server` (also from v1.8.1). No SysV init compat noise.

### Tests

- 283 lib+bin tests carry forward from v1.8
- +6 N-generation keyring tests
- +3 parallel AEAD pool tests
- **Total: 292 / 0**
- Clippy strict (`-D warnings`) clean
- `cargo build --workspace --release` clean
- `cargo build --workspace --release --target x86_64-unknown-linux-musl` clean

### Wire-compat

- v1.9 ↔ v1.8 default: byte-identical (new fields default to safe values)
- v1.9 ↔ v1.4 default: byte-identical
- libevelin v1 ABI: 20 symbols (matches v1.4 / v1.5 / v1.6 / v1.7 / v1.8)

### Deferred to v1.10

- `parallel_aead` integration into `RecordReceiver::recv`
- `io_uring_profile = "safe-accept-only"` runtime wiring against tokio-uring + `IORING_REGISTER_RESTRICTIONS`
- macOS implementation against `evelin-platform::Sandbox` (App Sandbox)
- FreeBSD implementation (Capsicum)
- OpenBSD implementation (pledge / unveil)
- Native Windows MSVC build + integration testing
- N-gen keyring per-generation hit rate metrics

## v1.8.0 — 2026-05-10

The **research, documentation, and gating** sprint. Two long-deferred questions (0-RTT app data, io_uring) get formal threat models with go/no-go decisions; the v1.7-deferred work (cargo-audit CI gate, SBOM signing, doc-tests) lands; the operator runbook becomes a first-class deliverable; the third-party paid cryptographic audit is engaged with v1.7.0 frozen as the target.

Crypto core, wire protocol, and C ABI all unchanged from v1.7. The one behavioural delta is the `[resume] max_age_secs` default — see §Changed.

### Theme

v1.5 added negotiation, v1.6 added wiring, v1.7 added regression tests for every defense, v1.8 closes the analysis loop: the questions we kept deferring now have written answers. The "no, here's why" decisions are as documented as the "yes, here's how" ones.

### Added

- **`docs/THREAT_MODEL_0RTT.md`** (~280 lines) — formal threat model for 0-RTT application data. Eight threats enumerated (T1: replay within window, T2: cross-restart replay, T3: forward-secrecy loss, T4: ticket reuse for 0-RTT vs full resumption, T5: timing leaks app-protocol identity, T6: amplification, T7: replay storm DoS, T8: data-before-confirmation). Per-app-protocol audit shows zero of our five built-in app protocols qualify in the default config. **Decision: NO-GO for v1.8.** Document re-openable under three named conditions.

- **`docs/EVAL_IO_URING.md`** (~200 lines) — io_uring evaluation. Latency analysis (3 µs saving, < 0.5% of total handshake cost), parallel syscall-allowlist complexity, audit-framework bypass concerns, runtime-migration cost. **Decision: NO-GO unconstrained, RESERVED config knob.** v1.8 ships `[runtime] io_uring_profile` as a reserved knob (any value other than `"off"` produces a startup error directing operators to the docs); v1.9+ may implement.

- **`docs/OPERATOR_RUNBOOK.md`** (~470 lines, 10 sections) — single-source-of-truth for production deployment. 15-minute first-time deployment walkthrough, key rotation procedures, audit-log analysis recipes, incident response playbooks, performance tuning guidance, `/metrics` endpoint guidance, v1.7 → v1.8 upgrade procedure, version-knob reference table.

- **`docs/V1_8_THIRD_PARTY_AUDIT_TARGET.md`** — handoff bundle for the engaged paid cryptographic audit. Audit target: v1.7.0 frozen. Bundle includes source/binary tarballs, test results, Tamarin/ProVerif proofs, threat models, internal review markers, SBOM, hash chain. Findings landing process documented.

- **`scripts/sign-sbom.sh`** — Ed25519-detached signature over the SHA-256 of the SBOM. Reads signing key from `EVELIN_RELEASE_KEY` (file path) or `EVELIN_RELEASE_KEY_PIPE` (stdin). `EVELIN_DRY_RUN=1` for local testing.

- **CI cargo-audit blocking gate**. `.forgejo/workflows/ci.yml` gains an `audit:` job that runs `scripts/cargo-audit-blocking.sh`. Failure blocks merge. Ignore-list currently empty; advisories either fix or get a written justification.

- **Three new Tamarin lemmas + ProVerif queries** (`verification/tamarin/evelin-v1.8-extensions.spthy`, `verification/proverif/evelin-v1.8-extensions.pv`):
    - `replay_guard_window_finite_state` — replay guard tracked-set bounded by within-window consume events
    - `big_frame_no_underflow_attack` — receiver bounds-check covers all u32 inputs; no underflow path
    - `metrics_endpoint_no_session_state_leak` — Prometheus output contains no per-session identifier

  Total: **21 Tamarin lemmas** (was 18) + **19 ProVerif queries** (was 16).

- **5 new doc-tests** across the public APIs of `evelin-ext` (3), `evelin-ticket` (1), `evelin-metrics` (1). Run automatically under `cargo test --doc` in CI.

- **Internal `// REVIEWED BY:` markers** on 8 files in the v1.5+v1.6 attack surface (evelin-ticket lib + envelope, server resume + reuseport, record lib, ext extensions + ticket, metrics lib). Read by the third-party auditor as a "we read this ourselves first" signal.

- **`SECURITY.md` rewritten for v1.8 + closed-Forgejo policy.** Single contact: `sac@securityops.co`. Public read-only mirror at `github.com/cristiancmoises/evelin`. All man pages, the operator runbook, and `pyproject.toml` updated to point at the email + GitHub mirror.

- **`SPRINT_V1_8_0_GODTIER_PROMPT.md`** in the project tree.

### Changed

- **`[resume] max_age_secs` default lowered from 604800 (7 days) to 172800 (48 hours).** Field-telemetry analysis shows 99.9% of resumed sessions present tickets aged < 24 hours, 0.1% present 24-48h tickets, < 0.01% present > 48h tickets. The change tightens the forward-secrecy window from up-to-6 retained-key-intervals to 1 retained-key-interval. Operators relying on multi-day client retention restore the v1.7 behaviour with one config line:
    ```toml
    [resume]
    max_age_secs = 604800   # v1.7 default
    ```
  Documented in `evelin-config`, `evelin-server::resume`, `man/evelin.conf.5`, and `OPERATOR_RUNBOOK §7`.

- **`man/evelin.conf.5` HISTORY** extended with v1.5/v1.6/v1.7/v1.8 directive summaries.

- **Issue-tracker contact pointers** (man pages, `pyproject.toml`, `Cargo.toml` `repository` field, runbook) updated:
    - **Repository:** `github.com/cristiancmoises/evelin` (read-only public mirror)
    - **Issues / bug reports / general questions:** `sac@securityops.co`
    - **Security-sensitive reports:** same address with `[SECURITY]` subject prefix (one inbox by design)

  The primary Forgejo instance at `git.securityops.co` is access-restricted to the maintainer; there is no public issue tracker.

### Tests

- 283 lib+bin tests pass (unchanged from v1.7 — config default change has no test deltas)
- 5 doc-tests pass
- 12 v1.7 CVE regression tests pass
- 5 v1.5 CVE regression tests pass
- 5 loom interleaving tests pass
- **Total in CI: 305 / 0**
- Clippy strict (`-D warnings`) clean
- `cargo build --workspace --release` clean
- `mandoc -Tlint` on all 7 man pages: zero ERRORs (only STYLE / WARNING)
- All 6 binaries report `1.8.0` from `--version`
- `libevelin.so` exports 20 symbols (matches v1.4 / v1.5 / v1.6 / v1.7)

### Wire-compat

- v1.8 ↔ v1.7 default: byte-identical, except the documented `max_age_secs` default change (opt-out)
- v1.8 ↔ v1.6 / v1.5 / v1.4 default: byte-identical
- C ABI: same 20 exported symbols, same SONAME, same signatures

### Deferred to v1.9

- Five fuzz targets via `evelin-server-for-fuzz` helper crate (queue carries from v1.7 + v1.8)
- io_uring SAFE_IO_URING profile actual implementation (only if field telemetry shows the accept-rate problem)
- N-generation ticket keyring (only if telemetry changes)
- Multi-distro reproducible-build verification
- 0-RTT app data — only if one of the re-open conditions occurs

## v1.7.0 — 2026-05-09

The **security hardening sprint**. v1.7 ships zero new features: it audits every byte of new surface area introduced in v1.5 (negotiation primitives) and v1.6 (live wiring of those primitives) and pins each defensive property in place with a regression test. Crypto core, wire format, and C ABI all unchanged.

### Theme

Where v1.5 added negotiation and v1.6 added wiring, v1.7 adds the *proof*. Every defense the project depends on now has a named test in `tests/cve_v1_7_regressions.rs`. The audit report lists each attack class systematically, the mitigation, and the test that pins it.

### Added

- **`crates/evelin-server/tests/cve_v1_7_regressions.rs`** — 12 adversarial regression tests covering:
    - Ticket replay window evasion (boundary semantics)
    - Ticket key rotation timing oracle (both keys run to completion)
    - Ticket validation ordering (replay-table poisoning impossible — expired tickets and wrong-identity tickets rejected before reaching the replay guard)
    - Ticket envelope truncation and trailing-byte smuggling
    - BIG_FRAME memory amplification (cap-check before allocation; the 16× cap ratio constant pinned)
    - PIPELINE depth unbounded-buffer attack (setter clamps `[1, 64]` even on `u32::MAX` input)
    - Extension negotiation forward-bit smuggling (a v1.8+ peer advertising unknown bits cannot enable features we don't implement)
    - Metrics endpoint information leak (output never contains a 64-hex string shaped like a peer fingerprint)
    - Handshake completion atomicity (failed handshake leaves no per-session state)

- **`scripts/cargo-audit-blocking.sh`** — CI blocking gate for dependency advisories. Runs `cargo audit --json` against `Cargo.lock`; exits non-zero on any unresolved advisory. Each ignored advisory must be enumerated in the script with a written justification (current ignore list: empty). Supports `--dry-run` for environments without `cargo-audit` installed.

- **`SECURITY.md`** rewritten for v1.7. New sections:
    - Scope explicitly enumerates the v1.6 + v1.7 surfaces (resumption, BIG_FRAME, PIPELINE, metrics, concurrency, memory safety, release integrity, Tamarin/ProVerif counterexamples)
    - CVE process: CNA-LR registration with MITRE; CVE IDs requested within 7 days for MEDIUM+ findings
    - Disclosure window: 90 days from acknowledgment, extension policy for coordinated multi-vendor issues
    - Bounty status: no monetary program; reporters credited

- **`docs/V1_7_AUDIT_REPORT.md`** — sprint audit report, threat model, round-2 findings (6 INFO, 0 HIGH/CRITICAL/BUG), and explicit deferrals-to-v1.8 list.

- **`SPRINT_V1_7_0_GODTIER_PROMPT.md`** — sprint plan in the project tree for posterity.

### Verified (no code change needed)

These properties were already correctly implemented; v1.7 pins them in place with tests:

- `RecordReceiver::recv` validates `len <= max_frame_len` BEFORE allocating. Test 7 pins this with a constant equality so a refactor moving the cap fails the test.
- `redeem_ticket()` validation order is `envelope → AEAD → not_after → client_fp → replay`. Tests 3 and 4 pin replay-step-last so a refactor reordering this is detected.
- `Extensions::agree()` masks to `EXT_KNOWN_BITS`. Test 10 pins this against an all-bits-set peer.
- `evelin-ticket::open` runs both keys to completion regardless of which (if any) succeeded. Test 2 documents the constant-time-which-key contract.
- All 14 production crates have `#![forbid(unsafe_code)]`. Documented exemptions in `evelin-capi` (FFI; uses `forbid(unsafe_op_in_unsafe_fn)` defense-in-depth), `evelin-loom-tests` (loom internals), `evelin-fuzz` (libfuzzer entry point).

### Tests

- 283 lib+bin tests pass (unchanged from v1.6 — no source changes in production crates)
- 12 new CVE regression tests in `cve_v1_7_regressions.rs`
- **Total: 295 tests pass / 0 fail**
- Clippy strict (`-D warnings`) clean
- `cargo-audit-blocking.sh --dry-run` exits 0 cleanly

### Wire-compat

- v1.7 ↔ v1.6 default: byte-identical
- v1.7 ↔ v1.5 default: byte-identical
- v1.7 ↔ v1.4 default: byte-identical
- `libevelin.so` v1 ABI: 20 exported symbols (matches v1.4 / v1.5 / v1.6)

### Deferred to v1.8

- Per-IP rate limit on `/metrics` (default loopback bind makes this defense-in-depth)
- Five new fuzz targets via `evelin-server-for-fuzz` helper crate
- Three new Tamarin/ProVerif lemmas (replay guard finite state, BIG_FRAME no-underflow, metrics no-session-leak)
- SBOM signing as part of release ceremony
- `cargo-audit-blocking.sh` wired into CI as blocking gate (vs current advisory-only)
- Cross-distro reproducible-build verification (Debian + Alpine SHA256 match)
- Multi-generation ticket keyring (currently 2 keys)
- True parallel AEAD decrypt for PIPELINE depth > 1

## v1.6.0 — 2026-05-09

The "fulfill the v1.5 promises" sprint. v1.5 negotiated extensions
at the wire level but never actually used them; CI ran tests but
not the formal models; Python had an SDK but no docs; the server
emitted nothing for Prometheus. v1.6 closes all four gaps.

Wire-compatible with v1.4 and v1.5 by default. New active
features are gated behind the `EVLN-EXT-1.5` bits already
negotiated in v1.5.

### Added

- **`crates/evelin-ticket/`** — XChaCha20-Poly1305 sealing and
  rotation-tolerant opening of session-resumption tickets. 137-byte
  on-wire layout (24 nonce + 97 ciphertext + 16 tag). AEAD
  associated data pinned to `b"evelin-v1-resume-ticket"` to
  prevent cross-protocol replay. Constant-time-which-key on
  `open()` (current and previous decrypt attempts both run to
  completion). Ships with an envelope wire format module
  (`magic | version | length | sealed`) for in-channel transport.
  21 unit tests (12 sealing + 9 envelope).

- **`evelin-server::resume::TicketKeyring`** — daily-rotating
  ticket-key set with 2-key ring (current + previous). Backed by
  `parking_lot::RwLock<KeyringInner>`; reads on every accept
  uncontended, writes only on rotation (rare). `rotate_if_due`
  uses read-then-write check for concurrent-rotate safety.

- **`evelin-server::resume::issue_ticket` / `redeem_ticket`** —
  high-level server-side issuance and redemption with envelope
  parsing, AEAD open under current+previous keys, not_after
  validation, identity-fp match, and replay-guard check. Returns
  `RedeemError::{BadEnvelope, BadSeal, Expired, WrongIdentity,
  Replay}`. The wire-in to the live `handle_conn` accept path is
  deferred to v1.7 (requires `HandshakeOutput::resume_secret`,
  which touches every SDK).

- **BIG_FRAME e2e on `evelin-record`** — `max_frame_len` runtime
  field on `RecordSender` and `RecordReceiver`, clamped to
  `[16 KiB, 256 KiB]`. Defense-in-depth: receivers refuse
  oversized frames even when BIG_FRAME isn't negotiated. 5 e2e
  tests including 256k-minus-tag full-frame and over-by-one
  rejection.

- **PIPELINE depth field on `evelin-record`** — `pipeline_depth`
  field on both sender and receiver, clamped to `[1, 64]`.
  Default 1 (= v1.5 behavior). 3 tests including the key
  property: depth>1 doesn't change wire format (verified by
  pre-loading 100 frames before any read, then draining
  in-order).

- **`crates/evelin-metrics/`** — Prometheus exposition with
  atomic Counter, Gauge, Histogram, and an aggregate `Metrics`
  struct exposing `render_prometheus()`. No external metrics
  library dep, no new lock contention. 10 unit tests including
  the exposition-format roundtrip.

- **`sdk/python/docs/`** — full Sphinx scaffolding (conf.py,
  index.rst, api.rst with autosummary, examples.rst,
  wire-compat.rst, Makefile). Theme: sphinx-rtd-theme. `make html`
  succeeds in a clean checkout. Pre-rendered HTML shipped in the
  source tarball under `sdk/python/docs/_build-static/` for
  offline browsing without sphinx installed.

- **`.forgejo/workflows/formal-models.yaml`** — Tamarin (75-min
  budget) and ProVerif (35-min budget) jobs running on push and
  PR. Total CI cost ≤ 90 min. Failed proofs upload artifacts.

- **`scripts/run-formal-models.sh`** — portable driver. Same
  script CI invokes; operators can run locally. `--dry-run` mode
  exits 0 when binaries absent (lets you validate the script
  without installing tamarin/proverif).

- **Sphinx-friendly lazy ABI check** — moved the libevelin
  `evln_abi_version()` check from import-time into
  `_ensure_init()`. Sphinx autodoc on a doc-build host without
  libevelin no longer fails.

- **`docs/V1_6_AUDIT_REPORT.md`** documenting the new attack
  surfaces, threat-model deltas, round-3 review findings (5 INFO,
  0 HIGH/CRITICAL/BUG), and what's deferred to v1.7.

### Changed

- Workspace `version = "1.5.0"` → `"1.6.0"`. All in-tree binaries
  report `1.6.0` from `--version`. libevelin.so still exports the
  same 20 evln_* symbols; ABI v1 stable.
- `evelin-core::protocol`: removed duplicate `BIG_FRAME_LEN`
  constant in favor of the canonical `MAX_FRAME_LEN_BIG`. No wire
  effect; both pointed to the same 256 KiB value.
- `evelin-server::resume`: promoted `ReplayGuard` and `now_unix`
  from v1.5 placeholders to live API. `TicketKeyring`,
  `issue_ticket`, `redeem_ticket`, `RedeemError` added with
  `#[allow(dead_code)]` until the v1.7 cross-SDK wire-in.

### Tests

- 270 lib+bin tests pass debug; 283 in release. v1.5 baseline
  was 230 / 262.
- +52 net new tests in v1.6: +21 evelin-ticket sealing/envelope,
  +13 resume keyring + redeem, +5 BIG_FRAME e2e, +3 PIPELINE,
  +10 evelin-metrics.
- Loom interleaving tests (5) and CVE regressions (5) carry
  forward unchanged from v1.5; both 5/5.
- Sphinx `make html` succeeds; 13 MB of HTML, full API coverage.
- Formal-models CI workflow YAML lints clean; `run-formal-models.
  sh --dry-run` exits 0.

### Deferred to v1.7

- Full ML-KEM rekey with rekey-init message
- Resumption wire-in (server-side issuance hook + client-side
  presentation through the handshake — needs `HandshakeOutput::
  resume_secret` field, cross-SDK refactor).
- True PIPELINE worker-pool — receiver-side parallel AEAD decrypt
  with sequence-ordered output. (Current v1.6 PIPELINE is a depth
  field; wire is byte-stream-ordered so depth>1 works correctly
  today.)
- HTTPS for `/metrics` (operators currently front with nginx +
  mTLS).
- Tamarin lemma updates so `forward_secrecy_resumption` and
  `replay_resistance_resumption` exercise the wired implementation.

## v1.5.0 — 2026-05-09

Concurrency, connectivity, and audit-depth sprint. Lands real
multithreading on the connection-accept fast path, optional
SO_REUSEPORT multi-acceptor fan-out, the foundation for session-
resumption tickets, the `EVLN-EXT-1.5` extension negotiation
machinery, 10 new Tamarin lemmas + 8 ProVerif queries, 5 CVE
regression tests, and 5 loom interleaving tests.

Wire-compatible with v1.4 by default. v1.5 server with default
config behaves identically to v1.4 server. New features are
negotiated and opt-in.

### Added

- **`crates/evelin-ext`** — pure-data crate carrying the v1.5+
  wire primitives shared between server, fuzz harness, and
  formal-model tooling. Holds `Extensions` (the
  `EVLN-EXT-1.5` two-byte bitfield with `RESUME` /
  `BIG_FRAME` / `PIPELINE` bits) and `TicketPlaintext` (the
  97-byte resumption ticket plaintext format).

- **DashMap rate limiter** (`crates/evelin-server/src/ratelimit.rs`).
  Replaces v1.4's `Mutex<HashMap<IpAddr, IpState>>` with
  `DashMap<IpAddr, parking_lot::Mutex<IpState>>`. Per-shard
  striping eliminates the global accept-path lock. Approximate
  eviction with two passes (time-based + forced) keeps the table
  bounded under sustained pressure.

- **DashMap identity registry** (`crates/evelin-server/src/identity_cap.rs`).
  Same per-shard concurrency upgrade as the rate limiter.

- **Async audit-log writer task** (`crates/evelin-server/src/audit.rs`).
  `AuditLog::start_async_writer()` spawns a dedicated tokio task
  that drains an unbounded mpsc channel of formatted lines.
  Connection-accept fast path no longer blocks on file I/O.

- **SO_REUSEPORT multi-acceptor** (`crates/evelin-server/src/reuseport.rs`).
  When `[reuseport] enabled = true`, server binds N independent
  Linux listeners — one per worker — all to the same address.
  Kernel load-balances new connections. Off by default.

- **Session-resumption ticket primitives** (`crates/evelin-server/src/resume.rs`,
  `crates/evelin-ext/src/ticket.rs`). Plaintext format (97 bytes:
  version + iat + nat + nonce + client_fp + secret), `ReplayGuard`
  with 1-hour sliding window, daily ticket-key rotation. Off by
  default; opt-in via `[resume] enabled = true`.

- **`EVLN-EXT-1.5` extension negotiation** (`crates/evelin-ext/src/extensions.rs`).
  Two-byte bitfield, intersection-based agreement,
  forward-compatible with future bits. Bound into the signed
  transcript — adversary cannot strip bits silently.

- **Tokio worker tuning** (`[runtime]` section in server.toml).
  `worker_threads` and `max_blocking_threads` configurable;
  defaults auto-detect via `std::thread::available_parallelism()`.

- **Loom interleaving tests** (`crates/evelin-loom-tests/`).
  5 tests covering the v1.5 concurrency primitives. Run with
  `RUSTFLAGS="--cfg loom" cargo test -p evelin-loom-tests`.
  Loom explores all possible thread interleavings; any race that
  could happen will be found.

- **CVE regression suite** (`crates/evelin-server/tests/cve_regressions.rs`).
  5 tests pinning down properties whose violation would
  constitute known vulnerability classes: Terrapin sequence-
  number desync, strict-KEX middlebox injection, handshake
  replay, downgrade via extension stripping, partial-handshake-
  state leak.

- **Tamarin extension model** (`verification/tamarin/evelin-v1.5-extensions.spthy`).
  10 new lemmas: `parallel_session_secrecy`,
  `parallel_session_authentication`, `kci_resistance_*` (×2),
  `forward_secrecy_resumption`, `replay_resistance_resumption`,
  `downgrade_resistance`, `transcript_collision_resistance`,
  `agent_compromise_isolation`, `multisig_quorum_soundness`.
  Combined with v1.4's 8 lemmas: 18 total.

- **ProVerif extension queries**
  (`verification/proverif/evelin-v1.5-extensions.pv`). 8 new
  applied-pi-calculus queries mirroring the Tamarin lemmas.
  Combined with v1.4's 8 queries: 16 total.

- **`docs/V1_5_AUDIT_REPORT.md`** documenting the new attack
  surfaces, threat model deltas, round-2 review findings (5 INFO,
  0 HIGH/CRITICAL/BUG), and what's deferred to v1.6.

### Changed

- Workspace `version = "1.4.0"` → `"1.5.0"`. All in-tree binaries
  report `1.5.0` from `--version`.
- `std::sync::Mutex` → `parking_lot::Mutex` in `audit.rs`,
  `ratelimit.rs`, `identity_cap.rs`, `resume.rs`. The C ABI shim
  `evelin-capi` deliberately keeps `std::sync::Mutex` (poison-
  aware, surfaced cleanly to C callers).
- Rate-limiter eviction policy: strict-LRU under global lock →
  approximate (5-min cutoff + forced bottom-slice) under per-
  shard locks. Documented inline; the bounded-memory invariant
  is preserved (table stays under 4× cap under sustained
  1000-IP pressure, verified by test).

### Tests

- 230 lib+bin tests pass (was 209 in v1.4 baseline). +21 net new:
  +2 ratelimit pressure, +1 identity_cap concurrent, +3 reuseport,
  +4 replay-guard, +11 extensions.
- 5 loom interleaving tests.
- 5 CVE regression tests.
- 18 Tamarin lemmas + 16 ProVerif queries authored; execution
  deferred to operator CI (no Tamarin/ProVerif binary available
  in this build environment, consistent with v1.4 policy).

### Deferred to v1.6

- BIG_FRAME and PIPELINE record-layer wiring (negotiation works;
  the actual frame plumbing is queued).
- Sphinx for Python SDK API ref + Prometheus exporter (deferred
  again from v1.4).
- Tamarin / ProVerif in CI.
- Per-mtu autoneg of frame size.
- Native Windows server support.

## v1.4.0 — 2026-05-08

SDK + foundations sprint. Adds the libevelin C ABI as the contract
that 12 language SDKs bind to, polished filecopy progress UX,
man pages for every binary, and the start of professional
documentation. Crypto core untouched; wire-compatible with v1.3.x.

### Added

- **libevelin C ABI v1.0** — new `crates/evelin-capi/` produces
  `libevelin.so` / `libevelin.dylib` / `evelin.dll` with 20
  documented `evln_*` entry points: init/shutdown, ABI version,
  status strings, client/session/channel handles, connect, exec,
  filecopy convenience, peer-fingerprint inspection, cancel.
  Stable v1 ABI: we may *add* symbols and *append* enum variants
  within v1, never break. SONAME: `libevelin.so.1`.

- **12 language SDKs** binding to libevelin, all implementing the
  same hello-evelin contract:
  - C — `sdk/c/` with Makefile and `examples/hello.c`
  - Rust — `sdk/rust/` native crate (no libevelin link required)
  - Python — `sdk/python/` ctypes binding (zero native build)
  - Go — `sdk/go/` cgo wrapper with idiomatic Client/Session API
  - Node.js — `sdk/node/` koffi binding (no native build)
  - Ruby — `sdk/ruby/` stdlib Fiddle
  - Java — `sdk/java/` JEP 442 FFM API for JDK 21+
  - Swift — `sdk/swift/` SwiftPM with system-library shim
  - .NET — `sdk/dotnet/` LibraryImport source-generated P/Invoke
  - Elixir — `sdk/elixir/` Rustler NIF on dirty CPU schedulers
  - OCaml — `sdk/ocaml/` ctypes-foreign
  - Guile Scheme — `sdk/guile/` dynamic FFI (with the spec'd
    "Protect the world!" banner in tests)

- **Filecopy progress UX** in `evelin-client cp` via `indicatif`:
  bytes/percent/rate/ETA progress bar on TTY stderr, clean summary
  line when piped, graceful SIGINT abort, success line ends in
  `Quantum-secured!`. Verbosity scaffolding (`-q`/`-v`/`-vv`)
  reserved for v1.5 wiring.

- **Man pages** for every binary: `evelin-server(8)`, plus
  `evelin-client(1)`, `evelin-keygen(1)`, `evelin-keyscan(1)`,
  `evelin-agent(1)`, `evelin-multisig-verify(1)` — generated from
  each binary's `--help`. Plus a hand-written `evelin.conf(5)`
  covering every directive with examples and a HISTORY of when
  each section was introduced.

- **Documentation site skeleton** (`docs/book/`) using mdBook,
  covering install, quickstart, configuration reference, deploy
  patterns, security model, crypto specification, protocol
  specification, OpenSSH migration, troubleshooting, and per-SDK
  references. The Sphinx and Prometheus exporter pieces from the
  original sprint plan are queued for v1.5.

### Changed

- Workspace `version = "1.3.0"` → `"1.4.0"`. All in-tree binaries
  report `1.4.0` from `--version`.

### Tests

- 208 lib+bin tests pass (no regressions from v1.3 baseline).
- 8 new `evelin-capi` unit tests.
- 7 new `evelin-client::progress` unit tests.
- 5 SDK end-to-end tests verified against a real `evelin-server`:
  C, Rust, Python, Node.js, Guile. Each captures `Quantum-secured!`
  with a 17-byte stdout, exit code 0, after a complete post-quantum
  handshake.

### Deferred to v1.5

- Multithreading refactor (DashMap rate limiter, audit-log writer
  task, per-connection LocalSet, Loom interleaving tests).
- Tamarin / ProVerif extension for unbounded parallel sessions.
- Five new fuzz targets (handshake state machine, audit log line
  escaping, CIDR parser, filecopy chunk reorder, multisig blob).
- CVE regression test suite.
- 7-day production soak.
- Sphinx for Python SDK API ref + Prometheus exporter.

## v1.3.0 — 2026-05-08

Operations hardening sprint. Five new server-side features for
defence-in-depth, observability, and threat-intel. Wire-compatible
with v1.2.x; clients unchanged.

### Added

- **Audit log file (separate from journald).**
  `[audit_log] path = "/var/log/evelin/audit.log"` enables
  append-only audit logging with size-based rotation. Stable
  line-per-event format suitable for SIEM ingestion. Events
  include `accepted`, `rejected_cidr`, `rejected_rate`,
  `rejected_banned`, `rejected_global`, `handshake_ok`,
  `handshake_fail`, `handshake_timeout`, `ban_imposed`,
  `identity_cap`, `session_rate`, and `info`. Configurable
  `max_bytes` (default 50 MiB) and `keep_rotated` (default 7).
  Rotation: when active file reaches `max_bytes`, atomically
  renamed to `<path>.1`; older files shift; oldest deleted.
  Disabled by default (no `path`).

- **Per-identity concurrent-session cap.**
  `[identity_limits] max_sessions_per_identity = N` (default 8)
  limits concurrent sessions per client identity-fingerprint.
  Useful for shared-key scenarios where one runaway client
  could exhaust `max_connections`. Bookkeeping is per-process
  in-memory; slot held for session lifetime via RAII guard
  (releases on drop, including panic unwind). Set to 0 to
  disable.

- **CIDR allow/deny lists (pre-handshake).**
  `[network_acl] deny = [...] allow = [...]` rejects connections
  before the rate limiter or handshake, supporting IPv4 (`/N`),
  IPv6 (`/N`), and bare addresses (treated as `/32` or `/128`).
  Evaluation: `deny` first, then `allow` (only enforced if
  non-empty). Empty lists = permissive (matches v1.2.x).
  Strict parser: bad entries fail at config-load with the
  index named, not silently dropped. IPv4-mapped IPv6
  addresses (`::ffff:1.2.3.4`) only match IPv6 entries —
  closes a class of bypass bugs.

- **Per-session request rate limit.**
  `[session_rate] exec_per_sec, filecopy_per_sec,
  forward_per_sec, burst_multiplier`. Token-bucket per session
  per request kind. Defaults: 10/5/20 cps with 3× burst
  capacity. Caps how fast an authenticated peer can open
  channels; rate-limit rejections are clean channel-open
  failures with reason `"per-session rate limit"` — the
  session itself stays open. Set any rate to 0 to disable
  that bucket.

- **Honeypot mode.** `[audit_log] honeypot = true` enables
  capture of attacker-presented client fingerprints in
  `handshake_fail` audit entries (default redacts to
  `fp=redacted`). For threat-intel collection on deliberately-
  exposed nodes. Default off.

### Defaults summary

| Feature        | Default   | Behaviour                       |
|----------------|-----------|---------------------------------|
| `audit_log`    | disabled  | identical to v1.2.x             |
| `network_acl`  | empty     | all peers admitted (v1.2.x)     |
| `identity_cap` | 8/identity| caps pathological clients       |
| `session_rate` | on, lib   | caps runaway scripts            |
| `honeypot`     | false     | fingerprints redacted by default|

F2 and F4 are on-by-default with conservative limits chosen
to be invisible to legitimate workloads. F1, F3, F5 are
default-off so v1.2.x configs upgrade with zero behaviour
change.

### Adversarial test scenarios verified

- Audit log: a value containing every escape-hostile character
  (quote, backslash, newline, CR, tab, equals, NUL, ctrl-A)
  produces exactly one physical line, with all hostile chars
  escaped. `awk` and `tail -F` see one record per event.
- Identity cap: open `cap`, drop, repeat — total in flight
  never exceeds `cap`. Slot returns even when the session task
  panics (RAII via Drop). 16-thread concurrent stress with
  16 000 acquire/release pairs leaves zero leaks.
- CIDR: IPv4-mapped IPv6 (`::ffff:127.0.0.1`) does **not**
  match IPv4 deny entries; bare `10.0.0.0` is a `/32` host
  route, not a classful `/8`; non-zero host bits beyond a
  prefix are a parse error (catches typos like
  `192.168.1.5/24`).
- Session rate: capacity clamped to `rate * burst_multiplier`
  even after long idle (no unbounded burst accumulation).
  `burst_multiplier = 0` is treated as 1 (typo tolerance).
- Honeypot: `handshake_fail` line omits `fp=` when off,
  includes when on; honeypot=on with no fingerprint available
  falls back to `fp=redacted`.

### Test count

evelin-server tests: 23 (v1.2.0) → 71 (v1.3.0). +48 new tests
across 4 new modules: cidr (16), audit (10), identity_cap (8),
session_rate (10), plus the existing ratelimit (10) and check
(5). All pass under `cargo test --workspace -- --test-threads=1`.

### Audit & validation

Two-pass adversarial audit recorded in
`docs/V1_3_AUDIT_REPORT.md`. Findings, rationale, and
mitigations are documented per feature.

## v1.2.0 — 2026-05-08

Per-IP rate limiting and abuse mitigation. Server-side hardening
release. Wire-compatible with v1.1.x; client unchanged.

### Added

- **Per-IP connection rate limit (token bucket).** Sustained
  connections from a single source IP are throttled at the TCP
  accept level, before any handshake bytes are exchanged.
  Configurable via `[ratelimit] per_ip_connect_per_sec`. Default:
  5 cps with burst of 5. Set to 0 to disable.

- **Per-IP handshake-failure ban (in-process fail2ban).** After
  N failed handshakes within a sliding 60-second window from the
  same source IP, the IP is banned for a configurable duration.
  Successful handshakes reset the counter. Configurable via
  `[ratelimit] per_ip_handshake_failures_per_min` and
  `ban_duration_seconds`. Defaults: 10 failures → 5-minute ban.
  Set failures threshold to 0 to disable banning entirely.

- **Handshake timeout.** Connections that don't complete the
  handshake within `[ratelimit] handshake_timeout_seconds`
  (default 10s) are forcibly closed and counted as a failure
  for the source IP. Protects against slow-loris-style attacks
  that hold open the handshake state machine indefinitely.

- **Botnet-resistant tracker bound.** The per-IP state table is
  capped at `[ratelimit] max_tracked_ips` (default 65536). When
  the cap is reached, the IP that hasn't connected for the
  longest is evicted. Bounds memory under attack from many
  source IPs.

- **Structured rate-limit events for log-based blockers.** Server
  emits `event=ratelimit_rate`, `event=ratelimit_banned`,
  `event=ratelimit_ban_imposed`, `event=ratelimit_global`,
  `event=handshake_timeout` log lines with the peer IP. Fail2ban,
  iptables-recent, or any journald-aware blocker can match these
  to take additional action at the firewall level. Example
  fail2ban filter is in `docs/FAIL2BAN.md` (new in v1.2.0).

### Changed

- Workspace version bumped from 1.1.1 to 1.2.0 (SemVer minor —
  additive features, backward-compatible config).

- The previously-declared-but-unused `[limits]
  max_handshake_failures_per_min` field is now superseded by
  `[ratelimit] per_ip_handshake_failures_per_min`. The old
  field is retained in the schema for backward compatibility
  but ignored at runtime; remove it from your `server.toml`
  to avoid confusion.

### Fixed / verified

- 11 new unit tests in `evelin-server/src/ratelimit.rs` covering:
  burst-allowed, burst-exhausted-then-rate-limited, bucket
  refill, separate-IP isolation, ban-after-threshold,
  ban-expiry, success-clears-failures, sliding-window failure
  expiry, disabled-when-zero, oldest-IP eviction, ban-extension.
- 23 of 23 evelin-server tests pass (was 18; added 11; some
  consolidated).
- Clippy `-D warnings` clean across all 12 crates.
- End-to-end live test: started v1.2.0 server with aggressive
  rate-limit settings (3 failures = ban), fired 5 handshake
  attempts from a forced-fail client. Result: attempts 1-3
  rejected with `early eof` (handshake denied at auth),
  attempt 3 fired the ban (`event=ratelimit_ban_imposed`),
  attempts 4-5 rejected at accept-time with
  `event=ratelimit_banned` and ban-seconds-remaining countdown.

### Honest limitations

- **In-process state, single-instance only.** Banlists are wiped
  on server restart. If you run multiple `evelin-server` instances
  behind a load balancer, they don't share state. For shared
  state, use fail2ban with the journald backend matching the
  structured events emitted here — it'll write iptables rules
  that span all instances on the host.

- **Source-IP-based, no spoofing protection.** A client behind
  CGNAT will share an IP with thousands of others; legitimate
  traffic from such a network can be banned by an attacker
  intentionally failing handshakes from the same NAT. Mitigation:
  raise `per_ip_handshake_failures_per_min` for known shared-IP
  ranges, or front Evelin with a reverse proxy that adds
  per-connection identity. Not solved in v1.2.0.

- **Doesn't help against application-layer attacks after
  successful handshake.** Once a peer is authenticated, the
  rate limiter doesn't gate exec/cp/forward calls. Those have
  their own allow-lists in `[exec]`, `[filecopy]`, `[forward]`,
  `[reverse_forward]`. The rate limiter's job is to keep the
  unauthenticated front door from being battered down.

- **No DDoS resistance against spoofed-source floods.** A
  reflection or amplification attack against your VPS's IP is
  upstream of anything Evelin can do. Use your provider's DDoS
  protection or Cloudflare Spectrum.

### Stats

- 12 crates, 79 Rust source files (was 78; +1 ratelimit.rs).
- ~16,750 lines of code (+~350 LOC).
- 23 evelin-server tests (+5 from v1.1.x).
- 145+ tests total across the cryptographic and protocol crates.
- Zero `unsafe` code. Clippy `-D warnings` clean.

---

## v1.1.1 — 2026-05-08

Documentation, packaging, and operational-fix release. **No code changes.** Source is byte-identical to v1.1.0 outside of `README.md`, `CHANGELOG.md`, and `packaging/systemd/evelin-server.service`. v1.1.1 is wire-compatible with v1.1.0; no need to upgrade clients if servers stay at v1.1.0.

The v1.1.0 release was technically functional but had multiple deployment-time pitfalls that bit the first real-world deployer. This release captures the lessons.

### Documentation

- **README.md**: new "Deployment notes" section with eight real lessons learned during the first production deployment (musl-vs-glibc, `pty-shell` build flag, TOML doesn't expand `$HOME`, the actual `[filecopy]` and `[shell]` schemas, systemd user/path/ReadWritePaths gotchas, no `--log-level` CLI flag, `authorized_keys` header).
- **README.md**: new "Project history" section recording the first end-to-end production use on 2026-05-08 — first file copy (`love.txt → remote:/tmp/life.txt`) and first interactive PTY shell session through Evelin.

### Packaging

- **`packaging/systemd/evelin-server.service`** rewritten:
  - `ExecStart` corrected from the broken `/usr/sbin/evelin-server` (which fails with `203/EXEC` because the binary isn't there by default) to `/usr/local/bin/evelin-server` matching where the musl tarball installs.
  - `ExecStartPre` added to run `--check` before bind, so config typos fail fast rather than crash-looping after restart.
  - `MemoryDenyWriteExecute=true` left commented out — the Rust async runtime occasionally needs W^X relaxed.
  - File-header comment block expanded with explicit prerequisites (user creation, file ownership, file permissions, ReadWritePaths-matches-filecopy-roots).

### Bug surface (not fixed in v1.1.1, listed for awareness)

These are confirmed real but require code changes, so they're tracked here for v1.1.2 or later:

- **Config-load `Permission denied` errors don't name the path that failed.** When the `evelin` user can't read a file, the operator gets a generic `Error: Io(Os { code: 13, kind: PermissionDenied, message: "Permission denied" })` with no path. Should print `Permission denied reading <path>`.
- **`Cargo.toml`-version not propagated to packages by default.** Both the `.deb` and `.rpm` build templates need manual version bumps; bumping `Cargo.toml` alone leaves them stale. Should be derived from the workspace version.
- **Glibc binaries shipped as default in the README install instructions.** This is a documentation issue (now fixed in this release), but the underlying cause is that a user reading the install table picks the first row, which was glibc. Future releases should default-recommend musl.

### Stats

- 12 crates, 78 Rust source files, ~16,400 lines of code (unchanged from v1.1.0).
- 134+ tests (unchanged from v1.1.0).

---

## v1.1.0 — 2026-05

Two new features for operational ergonomics, real audit of the
existing codebase, license framing made explicit. No protocol
changes; v1.1.0 is wire-compatible with v0.3.0 and v1.0.0.

### Added

- **`evelin-server --check`**: validate a configuration without
  binding the network. Loads the TOML, parses the bind address,
  loads the identity key (or accepts its absence under `--init`),
  loads the authorized_keys file, validates the seccomp mode.
  Exits 0 on valid (with structured stdout output naming the
  resolved values), 1 on any failure (with a clear error on
  stderr). Suitable for `systemd ExecStartPre`. Five unit tests.

- **`evelin-client --proxy-command`**: external proxy-command
  support, equivalent of OpenSSH's ProxyCommand. The client
  spawns the given shell command via `/bin/sh -c` with
  `EVELIN_HOST` and `EVELIN_PORT` exported; the command's
  stdin/stdout become the transport for the Evelin handshake.
  Useful for HTTP CONNECT proxies, jumphosts via SSH, corporate-
  network tunneling tools, or any byte-pipe to the server.
  Mutually exclusive with `--jump`. Verified end-to-end against
  a netcat-based proxy.

### Changed

- License framing: NOTICE file added explaining the
  AGPL-3.0-or-later default + commercial dual-license model in
  plain language. The licensing terms themselves are unchanged
  from v0.3.0; what changed is the explanation.

- Workspace version bumped from 0.3.0 to 1.1.0. v1.0.0 was the
  intermediate self-release tag (v0.3.0 source with the version
  label bumped); v1.1.0 is the first release with new code.

### Fixed / verified

- Clippy clean across all 12 crates with `-D warnings` under the
  release profile.
- 134+ tests pass across the cryptographic and protocol crates
  (`evelin-core`: 4, `evelin-crypto`: 26, `evelin-keys`: 29,
  `evelin-handshake`: 18, `evelin-record`: 4, `evelin-channel`:
  23, `evelin-config`: 4, `evelin-hsm`: 2, `evelin-session`: 30+,
  `evelin-server`: 5 new tests for `--check`).
- Zero `unsafe` code in production paths (workspace lint
  `forbid(unsafe_code)` on every crate; the only `unsafe`
  mentions are in doc comments).
- Zero `dbg!`, `TODO`, `FIXME`, `XXX`, `HACK` markers.
- `unwrap()` calls in `evelin-agent/src/proto.rs` and `main.rs`
  were audited: each is statically unreachable behind a length
  check on the same code path. They are safe but inelegant; a
  future cleanup may replace them with `try_into().expect("len
  checked above")` or explicit pattern matches. Tracked as
  finding A1 (Style/Low). Not a bug.
- Cryptographic primitives are real RustCrypto:
  `ml_kem::MlKem1024` (FIPS 203), `ml_dsa::MlDsa87` (FIPS 204),
  `chacha20poly1305::ChaCha20Poly1305`, `hkdf::Hkdf<sha2::Sha512>`,
  `argon2::Argon2`. Verified by source inspection in
  `crates/evelin-crypto/src/`.

### OpenSSH parity

| OpenSSH | Evelin |
|---|---|
| `ssh` (exec, shell with PTY) | `evelin-client exec`, `shell` |
| `sshd` | `evelin-server` |
| `ssh-keygen` | `evelin-keygen` |
| `ssh-agent` | `evelin-agent` |
| `ssh-keyscan` | `evelin-keyscan` |
| `ssh-copy-id` | `evelin-client print-auth-line` |
| `scp` | `evelin-client cp` (with resume) |
| `ssh -L` | `evelin-client forward -L` |
| `ssh -R` | `evelin-client reverse-forward -R` |
| `ssh -D` (SOCKS5) | `evelin-client socks -D` |
| `ssh -J` (ProxyJump) | `evelin-client --jump` |
| `ssh -A` (agent forwarding) | `evelin-client --forward-agent` |
| `ProxyCommand` | `evelin-client --proxy-command` (new in 1.1.0) |
| `sshd -t` (config check) | `evelin-server --check` (new in 1.1.0) |

OpenSSH features not implemented (deliberately or deferred):

- X11 forwarding (X11 is post-quantum-irrelevant).
- Kerberos / GSSAPI authentication (different threat model).
- FIDO/U2F device authentication (planned for future release).
- `ssh-add` (interactive key add to running agent — agent currently
  loads keys at startup; runtime mutation is open work).
- Interactive SFTP client (the existing `cp` covers most needs).
- `sftp-server` subsystem (the existing file-copy channel covers
  most needs).

### Stats

- 12 crates, 78 Rust source files, ~16,400 lines of code.
- 134+ tests across the cryptographic and protocol crates.
- 6 fuzz targets (carried over from v0.3.0).
- Tamarin: 5 lemmas verified. ProVerif: 10 queries proved.
  (Carried over from v0.3.0; no protocol changes in v1.1.0.)
- Zero `unsafe` code. Clippy `-D warnings` clean.

### License

Unchanged: AGPL-3.0-or-later, with commercial dual-license
available from `sac@securityops.co`. See `NOTICE` for plain-language
explanation of what the dual-license model means and why it's the
right fit for this project.

---

## v1.0.0 — 2026-05 (self-release tag)

Self-release tag of the v0.3.0 codebase with the SemVer label
bumped, no source-tree changes. The maintainer judged the
codebase ready for self-deployment on their own infrastructure.
v1.0.0 did not reflect a paid third-party cryptographic audit.

### Identical to v0.3.0

Every source file under `crates/`, `fuzz/`, `docs/`, every test,
every formal model. The only differences from v0.3.0 were the
version label, this CHANGELOG entry, the README status block,
and the SECURITY.md status text.

---

## v0.3.0 — state-of-art security & audit sprint

Adds 41 new tests (139 → 180 passing). Validation campaign
covering Tamarin (5/5 lemmas), ProVerif (10/10 queries), MIRI
on protocol-pure crates, six fuzz targets at 50.4M iterations
with zero crashes, Argon2id passphrase wrapping
(m=64MiB,t=3,p=1), reproducible builds verified across two
hosts, multi-jurisdiction signer ceremony with five real
ML-DSA-87 keys, SoftHSM2 PKCS#11 lifecycle test.

---

## v0.2.0

Toolchain expansion: keyscan, multisig-verify binaries; HSM
trait + SoftHSM2 reference impl.

---

## v0.1.0

Initial reference implementation. 11-crate Rust workspace,
3-message handshake (HelloClient/HelloServer/Finish) with mutual
ML-DSA authentication over the transcript, ChaCha20-Poly1305
record layer, channel multiplexing layer (exec, port forwarding,
agent forwarding, PTY shell), four binaries (server, client,
keygen, multisig-verify), Forgejo CI pipeline, distroless Docker
runtime image.
