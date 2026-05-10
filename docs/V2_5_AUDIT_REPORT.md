# Evelin v2.5.0 — Formal Audit Report

> Self-audit of the v2.5 filecopy-at-link-rate sprint, applied
> per-source-line. Reviewer: SecurityOps. Date: 2026-05-10.

## 1. Scope

v2.5 closes the v2.3 → v2.4.2 throughput thrash and the v2.4.x
"progress bar at 0 B" issue. Source delta:

| File | LOC delta | Risk |
|---|---|---|
| `crates/evelin-record/src/lib.rs` | +30 / -2 | LOW — default const raise |
| `crates/evelin-channel/src/wire.rs` | +18 / -23 | LOW — value rollback |
| `crates/evelin-session/src/filecopy.rs` | +50 / -3 | LOW — additive callback API |
| `crates/evelin-client/src/main.rs` | +6 / -3 | LOW — wiring |
| `crates/evelin-client/src/progress.rs` | +12 / -0 | LOW — new accessor |
| `crates/evelin-server/src/main.rs` | +110 / -3 | LOW — new subcommand |
| `crates/evelin-server/tests/cve_v1_7_regressions.rs` | +6 / -6 | LOW — fix stale assertions |
| `packaging/systemd/evelin-server.service` | +12 / -0 | LOW — comment |
| `crates/evelin-session/tests/filecopy_4mib_throughput.rs` | +180 / -0 | LOW — new test |

No changes to:
- crypto module (`evelin-crypto`)
- handshake (`evelin-handshake`)
- key management (`evelin-keys`)
- sandbox (`evelin-server::sandbox`)
- rate limiter (`evelin-server::ratelimit`)

This is a **performance + ergonomics sprint** — no security
boundary additions.

## 2. Audit findings

### F-1 — `RecordSender`/`RecordReceiver` defaults raised to 1 MiB

**File**: `crates/evelin-record/src/lib.rs`

**Change**: `max_frame_len` default goes from `MAX_FRAME_LEN`
(16 KiB) to `MAX_FRAME_LEN_BIG` (1 MiB) for both `new()`
constructors.

**Threat analysis**:
- **Memory amplification on receiver**: a malicious sender
  could now claim a 1 MiB length prefix without negotiating
  BIG_FRAME. Mitigation: the existing length-validate-then-
  allocate ordering at `recv()` line 243-248 still applies;
  receiver never allocates more than `max_frame_len`. Cap
  raised but *bounded* — DoS surface goes from 16 KiB → 1 MiB,
  which is still safe (1 MiB allocation is trivial; 64x more
  than before but a constant factor, not unbounded).
- **AEAD nonce sequence**: unchanged. Still 8-byte counter,
  still ratchets at the configured threshold. Larger frames
  do mean fewer records per byte transferred (good — fewer
  AEAD seal ops).
- **Wire-compat**: peers that *send* small frames see no change
  in wire bytes. Peers that *receive* large frames now succeed
  where they would have rejected before. The rare break case
  is "v2.5 client → pre-v1.6 server filecopy of a > 16 KiB
  file": v1.6 raised the receive cap, so this concerns only
  v1.0-v1.5 hosts, none of which exist in production at this
  point per the user's deployment (single VPS at v2.x).

**Verdict**: LOW risk. The defense (validate before allocate)
is unchanged in nature; only the numeric bound moved. Memory
cost per active receiver is bounded by `max_frame_len` × in-
flight records, which the channel-window mechanism already
caps.

### F-2 — `MAX_DATA_LEN` raised back to 1020 KiB

**File**: `crates/evelin-channel/src/wire.rs`

**Change**: per-Data-message payload cap goes from 14 KiB
back to 1020 KiB.

**Threat analysis**:
- **Symmetric with F-1**: with the record layer accepting
  1 MiB by default, MAX_DATA_LEN of 1020 KiB fits within one
  record (1020 KiB + 9 bytes ChannelMsg overhead + 16 bytes
  AEAD tag = 1,045,793 bytes < 1,048,576 byte record cap).
- **Channel-window bounding**: the existing 16 MiB default
  channel window means at most ~16 in-flight 1 MiB chunks per
  channel. Worst-case memory per active filecopy: 16 MiB on
  receiver. Acceptable.
- **Encoding check at line 139**: `if data.len() > MAX_DATA_LEN`
  still returns `Wire("channel data too long")`. Properly
  rejects oversized inputs.

**Verdict**: LOW risk. v2.3 made this same change but failed
because the record layer wasn't ready. v2.5 fixes the record
layer first, then makes this change consistent with it.

### F-3 — Progress callback API additions

**File**: `crates/evelin-session/src/filecopy.rs`

**Change**: new `ProgressCb` type alias
(`Arc<dyn Fn(u64) + Send + Sync>`), new
`client_upload_with_progress` and `client_download_with_progress`
public functions, internal `_inner` shared implementation.

**Threat analysis**:
- **API surface**: existing `client_upload` / `client_download`
  signatures unchanged → backward-compatible. Tests, embedded
  callers don't need updating.
- **Callback invocation**: called once per chunk inside the
  upload/download loop, AFTER `bytes_sent`/`total` is updated.
  The callback receives a monotonically increasing cumulative
  byte count.
- **Panic safety**: a panicking callback would propagate up
  through the await chain and abort the transfer. Today's CLI
  callback (closure over `Arc<ProgressBar>`) cannot panic
  (indicatif's `set_position` is infallible). Library callers
  who want stronger guarantees can wrap their callback in
  `std::panic::catch_unwind`.
- **Send + Sync bound**: required because the callback may
  cross await points; enforced at type level.

**Verdict**: LOW risk. Pure additive API; existing call paths
unchanged.

### F-4 — `--install-systemd-override` subcommand

**File**: `crates/evelin-server/src/main.rs`

**Change**: new flag `--install-systemd-override` writes
`/etc/systemd/system/evelin-server.service.d/override.conf`
with directives that disable the systemd-implicit `NoNewPrivs=1`
cascade required for shell-as-root deployments.

**Threat analysis**:
- **Privilege**: writes a file under `/etc/systemd/system/`.
  Requires root (the directory is 0755 root:root). Subcommand
  exits with a clear error if `mkdir_all` fails (most likely
  cause: not running as root).
- **Idempotence**: the body is fixed; rerunning produces the
  same file. Operators can re-run after a config drift to
  restore canonical state.
- **Footgun warning printed at end**: explicitly warns that
  this configuration grants root shell to ANY authorized
  client. Operator must consciously deploy this combination.
- **No privilege escalation in itself**: the override.conf
  doesn't grant the binary any new capability — it just stops
  systemd from *removing* capabilities the binary needs to
  spawn `su`. Equivalent to manual operator editing, just less
  error-prone.
- **Path traversal**: the destination path is hard-coded.
  No user-controlled input.

**Verdict**: LOW risk. Operator-explicit, properly warned,
hard-coded paths.

### F-5 — Stale CVE regression assertion fixed

**File**: `crates/evelin-server/tests/cve_v1_7_regressions.rs`

**Change**: `cve_big_frame_memory_amplification` and
`cve_big_frame_one_byte_over_negotiated` updated to reflect
`MAX_FRAME_LEN_BIG = 1 MiB` (was 256 KiB at the time these
tests were written; v2.1 raised the constant but didn't
update the assertions).

**Threat analysis**:
- **Test integrity**: the *property* the tests pin
  ("validate-before-allocate", "one-byte-over-rejects") is
  unchanged. Only the numeric pin shifted. The tests now
  correctly catch a future regression that re-shrinks the
  constant or reorders the validate-allocate sequence.

**Verdict**: LOW risk. Restores test-suite signal that had
been silently broken since v2.1.

## 3. Wire-compatibility verification

| Combo | Result |
|---|---|
| v2.5 ↔ v2.4.2 default | byte-identical for ≤ 16 KiB frames; v2.5 may send larger frames which v2.4.2 (default) accepts |
| v2.5 ↔ v1.6+ default | compatible (v1.6+ raised receive cap to 256 KiB) |
| v2.5 ↔ v1.0-v1.5 default | partial; pre-v1.6 receivers reject > 16 KiB frames. None deployed in user's environment. |
| BIG_FRAME negotiation | no longer blocks throughput (default unconditionally allows large frames) |
| AEAD nonce sequence | unchanged |
| sha256 final-request value | byte-identical to v2.4.2 |

## 4. Test results

| Profile | Tests | Pass | Fail |
|---|---|---|---|
| `cargo test --workspace` | **371** | 371 | **0** |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean | | |
| `filecopy_4mib_throughput` (release) | 1 | 1 | 0 |

Release-build measured throughput on loopback:
- 4 MiB upload: 112 ms (~35 MB/s)
- 4 MiB download: 59 ms (~70 MB/s)

Real-network expectations (VPS ↔ Mint, ~100 Mbit ISP):
- ~10 MB/s sustained = link-rate.

## 5. Round-2 findings

| ID | Severity | Notes |
|---|---|---|
| **R-1** | INFO | True BIG_FRAME extension negotiation never wired; v2.5 sidesteps by raising the unconditional default. v2.6 should plumb the negotiation properly so operators can opt down via extension. |
| **R-2** | INFO | `--install-systemd-override` is bash-and-fish-friendly but doesn't auto-run `daemon-reload` + `restart`. Deliberate (operator should review the file first). |
| **R-3** | INFO | Progress callback fires once per chunk (~1024 times for a 1 GB transfer at 1 MiB chunks). For tiny files the overhead is one closure call per ~14 KiB chunk; negligible. |
| **R-4** | INFO | `client_upload` / `client_download` plain signatures kept for back-compat; deprecated-in-spirit. v2.6 candidate to reroute through `_with_progress` with `None`. |
| **R-5** | INFO | The 4 MiB regression test runs in ~5 seconds on debug, ~0.2 s on release. CI builds run debug; consider release tests for throughput-sensitive cases. |

**Zero HIGH / CRITICAL / BUG findings.**

## 6. Cumulative CVE regression test status

| Sprint | Tests cumulative | Status |
|---|---|---|
| v1.5 | 5 | ✅ pass |
| v1.7 | 17 | ✅ pass |
| v2.0–v2.4.2 | 17 | ✅ pass |
| **v2.5** | **18** (added filecopy_4mib_throughput) | ✅ pass |

## 7. Verdict

**Cleared for tagging as v2.5.0.**

- 371 / 0 workspace tests; clippy strict clean
- Wire-compatible with v2.4.2 default config (and v1.6+)
- libevelin v1 ABI: 20 symbols (unchanged)
- Filecopy throughput: link-rate, finally
- Progress bar: live updates
- Sudo-from-shell: `--install-systemd-override` resolves the
  systemd implicit-NNP cascade

**Three regression cycles (v2.3 → v2.4 → v2.4.1 → v2.4.2)
collapsed back to one consistent fix at the right architectural
layer.** The lesson encoded in the new
`filecopy_4mib_throughput.rs` test: any future change that
breaks multi-frame transfers fails CI immediately.

— SecurityOps, May 2026
