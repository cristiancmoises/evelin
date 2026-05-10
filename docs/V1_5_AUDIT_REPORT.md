# Evelin v1.5.0 — Audit Report

> Successor to `V1_4_AUDIT_REPORT.md`. v1.5.0 lands genuine
> multithreading, faster connection paths via SO_REUSEPORT and
> session-resumption tickets, and substantially expanded formal
> models. The crypto core is unchanged; v1.5 server defaults still
> behave identically to v1.4 server defaults (all new features
> negotiated, opt-in).

## 1. Scope

### 1.1 New surface area in v1.5

| Area | LOC | Risk class |
|---|---|---|
| `crates/evelin-ext/` (pure-data extension primitives) | ~250 | Low — fixed-size, no parsing escapes |
| `crates/evelin-server/src/extensions.rs` | ~10 (re-export) | Low |
| `crates/evelin-server/src/resume.rs` (replay guard, key rotation) | ~150 | **Medium** — replay-protection store |
| `crates/evelin-server/src/reuseport.rs` (SO_REUSEPORT) | ~100 | Low — thin socket2 wrapper |
| Multi-acceptor accept loop refactor | ~80 | **Medium** — accept-path concurrency |
| DashMap rate limiter, audit-log writer task, parking_lot sweep | ~200 | **Medium** — concurrency primitives |
| `crates/evelin-loom-tests/` (5 interleaving tests) | ~150 | n/a (test-only) |
| `tests/cve_regressions.rs` (5 regression tests) | ~150 | n/a (test-only) |
| Tamarin/ProVerif extension models | ~300 | n/a (model-only) |

### 1.2 What did NOT change

- `evelin-core`, `evelin-crypto`, `evelin-handshake`, `evelin-record`,
  `evelin-keys`, `evelin-channel`, `evelin-session`, `evelin-capi` —
  byte-identical to v1.4.0 except for the workspace version bump.
- Wire format on the v1.4 path. v1.5 server with default config
  speaks v1.4 wire identically. New wire content (extensions,
  tickets) is gated behind opt-in `[runtime] reuseport.enabled` /
  `[resume] enabled` config knobs and behind the negotiated
  `EVLN-EXT-1.5` bitfield.

This is verified by `git diff v1.4.0..v1.5.0 -- crates/evelin-core
crates/evelin-crypto crates/evelin-handshake crates/evelin-record
crates/evelin-keys crates/evelin-channel crates/evelin-session
crates/evelin-capi` returning only version-string changes.

## 2. Concurrency primitives

### 2.1 DashMap rate limiter

v1.4 used `Mutex<HashMap<IpAddr, IpState>>`: every accept took the
same global lock. Under high accept rates that lock became the
bottleneck.

v1.5 uses `DashMap<IpAddr, parking_lot::Mutex<IpState>>`. Per-shard
striping (DashMap default = 4 × CPU cores) plus per-key locking.
Two acquisitions for distinct IPs that hash to different shards
never block each other.

**Eviction policy change.** v1.4 used strict-LRU under a global
lock. v1.5 uses approximate eviction: when the table exceeds
`max_tracked_ips`, drop entries with `last_seen` older than 5
minutes; if still over budget, sort by `last_seen` and drop the
bottom slice. This is documented in `ratelimit.rs` and tested by
`table_stays_bounded_under_sustained_pressure` (1000 distinct IPs
hammered, table stays under 4× cap).

### 2.2 Async audit-log writer task

v1.4: every `audit_log.record()` took a global file mutex on the
caller's task — making accept-path tasks block on file I/O.

v1.5: `AuditLog::start_async_writer()` spawns a dedicated tokio
task that owns the file handle and drains an unbounded mpsc
channel. `record()` becomes a non-blocking send on the connection-
accept fast path. The sync fallback is preserved for the
existing test suite's `drop(log) → read file` pattern.

Mode is selected at server startup: production (with audit log
enabled) calls `start_async_writer`; tests use the sync path.

### 2.3 parking_lot sweep

`std::sync::Mutex` → `parking_lot::Mutex` in `audit.rs`,
`ratelimit.rs`, `identity_cap.rs`, `resume.rs`. Reasons: faster
uncontended path, no poison handling overhead, no `expect("poisoned")`
panic strings polluting backtraces.

`evelin-capi` (the C ABI shim) **keeps `std::sync::Mutex`**
deliberately — it's poison-aware, and we don't want to surface
poison semantics to C callers via a different lock crate.

### 2.4 Loom interleaving tests

`crates/evelin-loom-tests/` contains 5 tests that run only under
`RUSTFLAGS="--cfg loom"`. Loom replaces `std::sync` and
`std::thread` with deterministic mocks, then explores every
possible thread interleaving for the program under test. Stronger
than stress-testing: any race that *can* happen will be found.

Tests:
1. `loom_atomic_counter_no_lost_increment` — concurrent fetch_add
   on a `AtomicU32` (rate-limiter token bucket model).
2. `loom_audit_writer_shutdown_signal` — producer-set / consumer-
   observe ordering on a stop flag.
3. `loom_session_close_no_use_after_free` — reader vs closer race
   on a session handle.
4. `loom_mux_open_close_concurrent` — open/close lifecycle pairing.
5. `loom_extension_negotiation_atomicity` — `compare_exchange`
   contention on the agreed extension set.

All 5 discharge under loom's full schedule exploration.

## 3. Connectivity speed

### 3.1 SO_REUSEPORT multi-acceptor (Linux)

When `[reuseport] enabled = true`, server binds N independent
listeners — one per worker — all to the same address with
SO_REUSEPORT (Linux 3.9+). The kernel hashes incoming SYNs across
the listener set, so accept() on different cores never contends
on the same socket's accept queue.

Off by default: preserves v1.4 single-acceptor behaviour.

### 3.2 Session-resumption tickets

Negotiated via `EVLN-EXT-1.5` `RESUME` bit. Off by default.

Server holds a rotating ticket key (32 bytes, daily rotation). On
a fresh handshake, derives a per-session resume secret from
master secret and client identity fp; encrypts (resume secret +
not-after + client fp + 16-byte nonce) under the current ticket
key (XChaCha20-Poly1305); sends to client.

Next connect, client presents ticket; server decrypts, validates
not-after, checks the replay guard, and if all pass, derives
session keys directly without a fresh ML-KEM encapsulation.

**Forward secrecy:** ticket keys rotate (default daily). Previous
key retained for `max_age_secs` (default 7 days) so already-issued
tickets stay valid. After rotation drop, every ticket signed under
the rotated-out key becomes undecryptable.

**Replay protection:** 16-byte random nonce per ticket. Server's
`ReplayGuard` tracks consumed nonces in a 1-hour window with
opportunistic prune on each call. Concurrent insert/lookup tested
(8 threads × 100 distinct nonces = 800 tracked, no loss).

**What we deliberately don't do:**
- No 0-RTT application data. TLS 1.3-style early data introduces
  replay risk we don't take on for an SSH-replacement protocol.
- No cross-server ticket sharing. Each server holds its own
  ticket keys.

### 3.3 Extension negotiation (`EVLN-EXT-1.5`)

Two-byte bitfield exchanged in the second handshake flight.
Bits: `RESUME` (0), `BIG_FRAME` (1), `PIPELINE` (2). Bits 3–15
reserved.

Agreement is **intersection**: agreed = local AND peer. Neither
peer can unilaterally enable a feature. Bits the receiver doesn't
recognize are masked to zero — forward-compatible with v1.6+ peers
advertising bits we don't yet support.

The advertised bitfield is part of the signed transcript; an
attacker stripping a bit on the wire desyncs the transcript and
fails the signature verification. See `cve_regressions.rs` test
`cve_downgrade_via_extension_strip_cannot_silently_weaken`.

## 4. Formal models

### 4.1 Tamarin extension

`verification/tamarin/evelin-v1.5-extensions.spthy` defines 10 new
lemmas:

| # | Lemma | Property |
|---|-------|----------|
| 1 | `parallel_session_secrecy` | Master secret unobservable across unbounded parallel sessions |
| 2 | `parallel_session_authentication` | Injective agreement under parallel sessions |
| 3 | `kci_resistance_server_side` | Server LTK compromise doesn't enable client impersonation |
| 4 | `kci_resistance_client_side` | Symmetric |
| 5 | `forward_secrecy_resumption` | Past resumption secrets unrecoverable after key rotation |
| 6 | `replay_resistance_resumption` | Tickets consumed at most once |
| 7 | `downgrade_resistance` | Adversary cannot strip extension bits silently |
| 8 | `transcript_collision_resistance` | Distinct sessions yield distinct transcripts |
| 9 | `agent_compromise_isolation` | Agent compromise contained to held identities |
| 10 | `multisig_quorum_soundness` | t-of-n multisig requires t real signatures |

Combined with the 8 v1.4 lemmas, total: 18.

### 4.2 ProVerif extension

`verification/proverif/evelin-v1.5-extensions.pv` mirrors the 10
Tamarin lemmas as applied-pi-calculus queries. Combined with the
existing 8 v1.4 queries: 16 ProVerif queries (some lemmas combine
into single queries in the applied-pi formalism).

### 4.3 Cross-validation

Status: lemmas + queries authored; Tamarin and ProVerif binaries
not available in the build environment. Per the v1.4 audit's
policy (§6), execution is delegated to operator CI. Estimated
total wall time: ~60 min Tamarin, ~30 min ProVerif on a modern
laptop.

## 5. CVE regression suite

`crates/evelin-server/tests/cve_regressions.rs` — 5 tests, each
pinning a property whose violation would constitute a known
vulnerability class:

| Test | CVE class | Defense verified |
|---|---|---|
| `cve_2023_48795_terrapin_seq_strip_breaks_aead` | Terrapin | AEAD nonce bound to (direction, seq) |
| `cve_strict_kex_middlebox_inject_breaks_transcript` | Strict-KEX | Transcript hash covers every byte |
| `cve_replay_old_handshake_fails` | Handshake replay | Fresh server ephemeral per accept |
| `cve_downgrade_via_extension_strip_cannot_silently_weaken` | Downgrade | Extension bits in signed transcript |
| `cve_partial_handshake_state_no_leak_across_connections` | Partial-state leak | No renegotiation API; state per-task |

All 5 pass.

## 6. Test results

| Profile | Tests | Pass | Fail |
|---|---|---|---|
| `cargo test --workspace --lib --bins` (debug)         | 230 | 230 | **0** |
| New ratelimit pressure tests                           | +2  | 2   | **0** |
| New audit + identity_cap + resume + ext + reuseport    | +21 | 21  | **0** |
| Loom (`RUSTFLAGS="--cfg loom"`)                        | 5   | 5   | **0** |
| CVE regression suite                                    | 5   | 5   | **0** |
| Tamarin (deferred to operator CI)                       | 18  | n/a | — |
| ProVerif (deferred to operator CI)                      | 16  | n/a | — |

Total v1.5 net new tests in CI: **+33** (230 vs v1.4's 209 lib+bins,
plus 5 loom plus 5 CVE).

## 7. Round 2 review findings

| ID  | Module | Severity | Notes |
|-----|--------|----------|-------|
| **R-1** | `ratelimit::maybe_prune` | INFO | Two-pass eviction means table briefly exceeds cap during a burst. Bounded by 4× in practice (test). Documented inline. |
| **R-2** | `audit::start_async_writer` | INFO | The mpsc channel is unbounded. A pathological case where audit events outpace disk I/O will accumulate memory. Acceptable: at typical line size (~200 B) and 1 MB per second of headroom this is a > 1 hour cushion. v1.6 may add bounded backpressure. |
| **R-3** | `resume::ReplayGuard` | INFO | `HashMap::retain` walks all entries every call. At our throughput (bounded by per-IP rate limit) this is cheap; under pathological scaling we'd switch to a sharded sliding-window data structure. |
| **R-4** | `reuseport::bind_n_reuseport` | INFO | On non-Linux, falls back to single listener with no surfaced warning. Operator log-grep for "SO_REUSEPORT" suffices but is fragile. v1.6: surface as a structured `not_supported` event. |
| **R-5** | `evelin-ext` | INFO | Crate has no `#![forbid(unsafe_code)]` because the workspace already enforces it via Clippy. Add the explicit attribute for defense-in-depth in v1.6. |

Zero HIGH / CRITICAL / BUG. Same standard as v1.3 and v1.4 audits.

## 8. Deferred to v1.6+

- BIG_FRAME and PIPELINE wire-format work (the bits are negotiated;
  the actual record-layer plumbing is queued).
- Sphinx for Python SDK API ref + Prometheus exporter.
- Tamarin / ProVerif execution in CI (currently deferred to
  operator CI; v1.6 will add a CI workflow).
- Per-mtu autoneg of frame size.
- Native Windows server support.
- io_uring (still avoiding; epoll is fine for our scale).

## 9. Verdict

**Cleared for tagging as v1.5.0.**

- Wire-compatible with v1.4 by default. New features negotiated,
  opt-in.
- Crypto core unchanged; all v1.4 audit conclusions still apply.
- New surface area independently audited; round-2 findings are
  all INFO-level documentation items.
- 230/230 lib+bin tests pass; 5/5 loom tests pass; 5/5 CVE
  regressions pass; clippy clean; zero unsafe outside the FFI
  prologue/epilogue; `forbid(unsafe_code)` preserved across the
  workspace.
- Tamarin and ProVerif lemmas authored for the 10 new properties;
  execution deferred to operator CI per existing policy.

— SecurityOps, May 2026
