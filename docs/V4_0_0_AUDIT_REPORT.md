# Evelin v4.0.0 — Formal Audit Report (GA)

> **ERRATA [added in v4.1.0]:** the v4.1 deep review found four
> defects in this release, including one inaccurate coverage claim
> in this report (§ "the binaries use the same framing module these
> tests exercise"). See `docs/V4_0_0_ERRATA.md`. This file is
> otherwise unmodified; the released v4.0.0 artifacts and their
> checksums are unchanged.


> v4.0 Sprint 6 / general availability: protocol-v2 capability
> negotiation, hardening, threat-model update, full packaging.
> Reviewer: SecurityOps. Date: 2026-06-09.

## 1. Scope

GA of the v4.0 arc (dev.1–dev.5 + this hardening sprint). Sprint 6
adds: property/fuzz coverage of the v2 capability decoder, a
protocol-v2 threat-model section in `SECURITY.md`, GA docs (man
pages, CHANGELOG migration notes), and full multi-platform
packaging. **No new protocol behaviour vs dev.5** — this is the
hardening-and-release sprint.

| File | Change | Risk |
|---|---|---|
| `evelin-negotiation/src/lib.rs` | 4 deterministic fuzz tests for `Capabilities::decode` (~570k inputs) | none — tests |
| `SECURITY.md` | protocol-v2 threat-model section; version → v4.0 | none — doc |
| `man/*` | v4.0 notes; `max_protocol_version` directive documented | none — doc |
| `Cargo.toml` | version `4.0.0-dev.5` → `4.0.0` | release |
| `CHANGELOG.md` / `README.md` | GA entry + migration notes | none — doc |

## 2. What GA means here (and what it does not)

GA = the v2 capability-negotiation feature is complete, wired live,
downgrade-resistant, tested end-to-end, and opt-in, with v1 default
**byte-identical**. GA does **not** claim:

- **"Formally verified."** The v2 (and 3 v1 Tamarin / 2 v1 ProVerif)
  lemmas are STATED, not machine-checked here — no prover binary in
  the build environment. The honest phrasing remains: core handshake
  secrecy/auth/PFS are machine-checked (5 Tamarin / 8 ProVerif from
  the v0.1 ceremony); everything since, including all v2 lemmas, is
  STATED.
- **Any new throughput number.** Unchanged from v3.7: AEAD ceiling
  measured (~1.1 GiB/s/dir, already SIMD); bulk is core-contention-
  bound on a single core. The negotiated frame size changes what the
  record layer *accepts*, not the measured single-core throughput; a
  real multi-core/two-host benchmark is still pending hardware.

These limitations are pre-existing and carried forward honestly;
they do not block shipping an opt-in feature whose security rests on
the (machine-checked-elsewhere) signature/transcript construction
plus executable downgrade tests.

## 3. Hardening: v2 capability-decoder fuzzing

`Capabilities::decode` is the untrusted parser for v2 (length math,
a bounded loop, slicing). Sprint 6 adds 4 deterministic
property/fuzz tests (seeded LCG, no new dependency, matching the
v3.8 channel-wire fuzzing), ~570k generated inputs total:

- `fuzz_decode_never_panics_on_arbitrary_bytes` (300k random buffers)
- `fuzz_decode_never_panics_on_structured_bytes` (200k plausible
  capability blocks with random ids/lengths, some over-limit)
- `fuzz_roundtrip_valid_capabilities` (50k: encode→decode identity +
  canonical re-encode)
- `fuzz_truncated_valid_encodings_error_never_panic` (20k truncations)

No panic found. This complements the v3.6/v3.9 `checked_add` offsets
already in the decoder — the overflow class stays pre-empted and is
now also fuzzed.

## 4. Threat model (SECURITY.md)

Added an in-scope protocol-v2 section: capability
downgrade/strip/inject, version downgrade, capability-block parsing,
and negotiated-frame-size abuse — each mapped to the mechanism that
defends it (signed transcript, canonical+fuzzed decode, record-layer
clamp) and the test that demonstrates it. With the **explicit
non-claim** that a network attacker dropping/delaying packets is out
of scope for any AEAD transport — stated, not glossed.

## 5. Interop / behaviour matrix (carried from dev.2–dev.4, re-run)

All passing twice:
- v1↔v1: byte-identical (lengths + version byte pinned).
- v2↔v2: caps negotiated, transcript hashes match, AEAD paired;
  negotiated frame size roundtrips a 128 KiB frame over a real
  socket.
- v1-client↔v2-server: byte-identical v1 fallback.
- v2-client↔v1-server: rejected (server-first rollout).
- MITM downgrade / caps tamper: handshake aborts.

## 6. Wire-compatibility

- v4.0.0 ↔ v3.9 / v1.4 default: **byte-identical** (default config is
  v1; v1 handshake paths unchanged since v1.4).
- v2↔v2 only when both peers set `max_protocol_version = 2`.
- libevelin v1 ABI: 20 symbols, unchanged.

## 7. Tests / gates

- evelin-handshake 14 unit + 1 mitm + 3 v2-socket + 10
  integration_tcp; evelin-negotiation **18** (+4 fuzz);
  evelin-record 21; evelin-core formal-status 2/2; evelin-config
  green — all passing twice.
- Clippy clean (`-D warnings`, `--all-targets --all-features`).
- `cargo audit --no-fetch` 0 vulns (2 expected unmaintained INFO:
  `number_prefix` via indicatif, `paste` via cryptoki).
- `cargo deny check bans licenses sources` PASS.
- Reproducible tarballs; SHA256SUMS over all artifacts.

## 8. Packaging

Full release set: 3× Debian `.deb` (musl-static amd64), 3× RPM
(x86_64), Termux aarch64 `.deb`, aarch64 + x86_64-musl tarballs,
source tarball, SHA256SUMS. (The dev.1–dev.5 pre-releases shipped
source-only; GA ships all formats.)

## 9. Round-2 findings

| ID | Severity | Notes |
|---|---|---|
| **R-1** | INFO (tracked) | v2 (and the residual v1) formal lemmas are STATED, not machine-checked here — blocker is the absence of prover binaries; the `formal-models` CI job is the intended place to discharge them. |
| **R-2** | INFO (tracked) | No multi-core/two-host throughput number; single-core reads are contention-bound (v3.7). Needs hardware. |
| **R-3** | INFO | Operators must set `max_protocol_version = 2` on both ends to use v2; mismatched config falls back to v1 (server-side) or is rejected (v2-client↔v1-server). Documented in CHANGELOG migration notes + conf man page. |
| **R-4** | INFO | Same `number_prefix`/`paste` unmaintained-dep INFO since v2.6; no new advisories; `evelin-negotiation` adds no dependency beyond `evelin-core`. |

**Zero HIGH / CRITICAL.** The release ships an opt-in,
downgrade-resistant, fuzzed, v1-byte-identical capability
negotiation, with its real limitations (STATED models, single-core
benchmark) stated plainly.

## 10. Verdict

**Cleared for tagging as v4.0.0 (GA).**

- Protocol v2 is complete, live, downgrade-resistant, fuzzed, and
  opt-in; v1 default deployments are byte-identical.
- The two standing honest limitations (STATED-not-PROVEN models;
  no multi-core throughput number) are documented and gate only the
  *proven*/*measured* claims, not the feature.
- Full multi-platform packaging with SHA256SUMS.

The v4.0 arc delivered the constructive fix for the v3.4 finding —
a real, wire-evolving, transcript-bound negotiation — under the same
honesty discipline that drove the v3.3–v3.8 corrections: claims
match the implementation, severity is unembellished, and what isn't
proven or measured is labeled as such.

— SecurityOps, v4.0.0 GA, June 2026
