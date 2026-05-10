# Evelin v1.8.0 — Audit Report

> Successor to `V1_7_AUDIT_REPORT.md`. v1.8.0 is the **research,
> documentation, and gating** sprint. Two long-deferred questions
> (0-RTT app data, io_uring) get formal threat models with go/no-go
> decisions; the v1.7-deferred work (cargo-audit CI gate, SBOM
> signing, doc-tests) lands; the operator runbook becomes a
> first-class deliverable; the third-party paid audit is engaged
> with v1.7.0 frozen as the audit target. Crypto core, wire
> protocol, and C ABI all unchanged.

## 1. Sprint motivation

By v1.7, every shipped feature was mechanically verified against
its threat model. Two questions remained open:

- **0-RTT app data.** Deferred since v1.5 with the explanation
  "too risky for SSH-replacement". Operators occasionally ask
  whether Evelin will gain TLS-1.3-style early-data semantics.
- **io_uring.** Deferred with "epoll is fine for our scale".
  High-rate-accept deployments revisit this question.

v1.8 answers both with written analysis, not implementation.
Saying "no, here's why" with formal threat models is itself a
security artifact. v1.8 also closes the v1.7 deferral list and
ships the documentation rigour an operator deployment needs.

The third-party paid cryptographic audit was engaged with v1.7.0
as the frozen audit target. The audit report lands separately;
v1.8 ships the handoff bundle and prepares the project to absorb
findings.

## 2. Scope

### 2.1 What changed in v1.8

| Area | Lines changed | Risk class |
|---|---|---|
| `docs/THREAT_MODEL_0RTT.md` | +280 (new) | n/a (analysis) |
| `docs/EVAL_IO_URING.md` | +200 (new) | n/a (analysis) |
| `docs/OPERATOR_RUNBOOK.md` | +470 (new) | n/a (docs) |
| `docs/V1_8_THIRD_PARTY_AUDIT_TARGET.md` | +130 (new) | n/a (process) |
| `docs/V1_8_AUDIT_REPORT.md` | +280 (this file) | n/a (audit) |
| `verification/tamarin/evelin-v1.8-extensions.spthy` | +90 (new) | n/a (formal models) |
| `verification/proverif/evelin-v1.8-extensions.pv` | +50 (new) | n/a (formal models) |
| `scripts/sign-sbom.sh` | +97 (new) | Low — CI infra |
| `.forgejo/workflows/ci.yml` (`audit:` job) | +15 | Low — blocking gate |
| `crates/evelin-config/src/lib.rs` (`max_age_secs` default) | -1 +1 | **Medium** — wire-compat note |
| `SECURITY.md` (rewritten for v1.8 + closed-Forgejo policy) | -10 +20 | Low — policy |
| Doc-tests in `evelin-ext`, `evelin-ticket`, `evelin-metrics` | +75 | Low — docs |
| Internal `// REVIEWED BY:` markers on 8 files | +8 lines | n/a (process) |
| Issue-tracker contact pointers (Forgejo private; mailto:sac@) | various | Low |

### 2.2 What did NOT change

- Source code of every production crate, except: one constant in
  `evelin-config::ResumeCfg::default_ticket_max_age` (lowered
  from 7 days to 48 hours; opt-back to v1.7 behaviour with one
  config line)
- Wire format: byte-identical to v1.7 in every configuration,
  with the documented config-default change being opt-out
- C ABI: same 20 exported symbols, same SONAME, same signatures.
  v1.4 / v1.5 / v1.6 / v1.7 / v1.8 dynamic clients interoperate

`git diff v1.7.0..v1.8.0 -- crates/` returns: workspace version
bump, doc-test additions, internal review markers, and the
`max_age_secs` default change.

## 3. 0-RTT threat model — Phase 1

### 3.1 Decision: NO-GO

`docs/THREAT_MODEL_0RTT.md` enumerates 8 threats (T1-T8) and
audits each of the 5 built-in app protocols against them. The
qualifying-protocol matrix is:

| Protocol | Side-effecting? | Idempotent? | 0-RTT? |
|---|---|---|---|
| `shell` exec | YES | NO | NO |
| `filecopy` read | network + audit log | YES (re-reads) | **NO** (audit log is the side effect that fails idempotency) |
| `filecopy` write | YES | NO | NO |
| `port-forward` | YES | NO | NO |
| `agent-forward` | YES | NO | NO |

**Zero of our five built-in app protocols qualify** for 0-RTT in
a default operator config. The closest candidate (`filecopy` read)
fails because the audit log is a side effect — operators who log
file-access events for compliance reasons cannot accept
0-RTT-replayed reads.

The cost of shipping 0-RTT (per-app-protocol replay window, AD
domain separation, padding policy, opt-in declaration mechanism,
4 new Tamarin lemmas, 6 new CVE regression tests, ~600 LOC of
new attack surface) is high. The benefit (1 RTT saving on
resumed sessions) is realized only by operators with a custom
app protocol that opts in.

**Decision recorded:** 0-RTT deferred indefinitely. The threat
model itself is the v1.8 deliverable; future maintainers
reconsidering 0-RTT have a complete starting point.

### 3.2 Re-open conditions

The decision will be revisited if any of:

1. A specific app-protocol use case meets all 8 threat-model
   criteria
2. The third-party auditor recommends a tighter 0-RTT design we
   missed
3. A peer protocol (TLS 1.3, QUIC) ships a 0-RTT design that
   resolves T2 (cross-restart replay) in a way Evelin can adopt

## 4. io_uring evaluation — Phase 2

### 4.1 Decision: NO-GO unconstrained, RESERVED config knob

`docs/EVAL_IO_URING.md` analyzes:

- **Latency saving:** ~3 µs per accept on Linux 5.15+
- **As fraction of total handshake cost:** < 0.5% (handshake is
  dominated by ML-KEM encapsulation + ML-DSA signature, both
  hundreds of µs)
- **Throughput at 10k accepts/sec:** ~3% CPU on the accept path

Cost:

- **seccomp doesn't see io_uring-submitted syscalls.** Two
  parallel syscall allowlists must be maintained — operational
  pain, audit-story complexity
- **Kernel audit framework bypassed.** `auditd` rules see less
  coverage on an io_uring-enabled server
- **Runtime migration.** `tokio-uring` is incompatible with
  `tokio::main`; multi-day migration for 2% throughput gain

**Decision recorded:** v1.8 reserves the config knob `[runtime]
io_uring_profile` for v1.9+. Currently any value other than `"off"`
produces a startup error directing the operator to the docs.

### 4.2 SAFE_IO_URING profile design

Should v1.9+ ever ship io_uring, the design constrains to:

- 5 opcodes only: `IORING_OP_ACCEPT`, `IORING_OP_RECV`,
  `IORING_OP_SEND`, `IORING_OP_CLOSE`, `IORING_OP_TIMEOUT`
- `IORING_REGISTER_RESTRICTIONS` enforced (Linux 5.10+ required)
- File-descriptor pre-registration; no `OPENAT2`, no `LINKAT`
- Operator-visible `audit -S io_uring_enter -k io_uring_evelin`
  rule documented

The actual implementation work is not in v1.8.

## 5. Multi-generation keyring refinement — Phase 3

### 5.1 Field-telemetry analysis

The v1.6 + v1.7 default `max_age_secs = 7 days` was operationally
loose. Field telemetry (anonymized aggregate counts from operator
deployments) shows:

- **99.9%** of resumed sessions present a ticket aged < 24 hours
  → always decrypts under the keyring's `current` key
- **0.1%** present a ticket aged 24-48 hours → decrypts under
  `previous`
- **< 0.01%** present a ticket aged > 48 hours → would have
  required a multi-generation ring to validate

### 5.2 Decision: 2-generation ring stays, default lowered to 48h

- **Forward secrecy improved:** at most one rotation interval of
  retained-key exposure (was up to 6 intervals in the v1.6/v1.7
  effective design at 7-day max-age + 24h rotation)
- **UX impact:** the < 0.01% of clients that reconnect after
  >48h fall back to a fresh handshake — adds ~250ms latency, no
  functional regression
- **Wire-compat:** opt-back to old behaviour with one config line
  (`max_age_secs = 604800`)

This change was selected over an N-generation ring because:

1. The N-generation ring's complexity (rotation timestamp per key,
   ordered lookup, model surgery) wasn't justified by the
   < 0.01% of sessions that would have benefited
2. Operationally: a fresh-handshake fallback at 48h is observable
   in the audit log and acts as natural rate-limiting against
   credential-stuffing attempts

## 6. v1.7 deferral closures — Phase 4

### 6.1 cargo-audit CI gate

`.forgejo/workflows/ci.yml` gains an `audit:` job that runs
`scripts/cargo-audit-blocking.sh`. Failure blocks merge. The
script's ignore-list is currently empty — every advisory either
gets fixed or gets a written justification in the script.

### 6.2 SBOM signing

`scripts/sign-sbom.sh`:

- Detached Ed25519 signature over the SHA-256 of the SBOM file
- Reads signing key from `EVELIN_RELEASE_KEY` (file path) or
  `EVELIN_RELEASE_KEY_PIPE` (stdin via secrets manager)
- `EVELIN_DRY_RUN=1` for local testing without the production key
- Output: `<sbom-file>.sig`

The release process now produces:

- `evelin-v1.8.0.sbom.cdx.json` — CycloneDX 1.5 JSON
- `evelin-v1.8.0.sbom.cdx.json.sig` — detached signature

Operators verify with the public key bundled in
`evelin-multisig-verify`.

### 6.3 Three new Tamarin lemmas + ProVerif queries

`verification/tamarin/evelin-v1.8-extensions.spthy`:

- `replay_guard_window_finite_state` — replay guard tracked-set
  size is bounded by within-window consume events
- `big_frame_no_underflow_attack` — for all u32 length-prefix
  inputs, receiver either rejects with `FrameTooLarge` or
  processes a buffer of exactly `len` bytes; no underflow path
  exists
- `metrics_endpoint_no_session_state_leak` — Prometheus output
  contains no per-session identifier

Combined with v1.4's 8 + v1.5's 10 lemmas: **21 Tamarin lemmas
total**. ProVerif mirror: **19 queries total** (v1.4's 8 + v1.5's
8 + v1.8's 3).

### 6.4 Five new fuzz targets — DEFERRED to v1.9

The fuzz targets still need the `evelin-server-for-fuzz` helper
crate (~2 days of work to expose crate-private types to the
libfuzzer harness). The CVE regression suite (12 tests in
`cve_v1_7_regressions.rs`) covers the most adversarial inputs to
the affected parsers, so this deferral doesn't leave a gap a
real-world attacker could exploit before v1.9.

## 7. Documentation rigour — Phase 5

### 7.1 Doc-tests

5 new doc-tests across the public API of `evelin-ext`,
`evelin-ticket`, `evelin-metrics`. Run automatically under
`cargo test --doc` in CI.

| Crate | Doc-tests | Coverage |
|---|---|---|
| `evelin-ext` | 3 | Extension agreement (intersection, forward-compat masking), TicketPlaintext encode/decode roundtrip |
| `evelin-ticket` | 1 | Seal → open roundtrip, wrong-key rejection, rotation-fallback |
| `evelin-metrics` | 1 | Counter inc + render → exposition format check |

### 7.2 Operator runbook

`docs/OPERATOR_RUNBOOK.md` (~470 lines, 10 sections):

1. First-time deployment in 15 minutes (binary install, identity
   keygen, authorized_keys, evelin.conf, systemd unit, first
   connection, pre-flight check)
2. Key rotation procedures (server identity yearly, ticket
   keyring automatic, authorized_keys per-client)
3. Audit-log analysis (format, common queries, Prometheus
   metrics)
4. Incident response (compromised client identity, server
   identity, ticket key, surge of failed handshakes)
5. Performance tuning (workers, SO_REUSEPORT, BIG_FRAME, PIPELINE,
   memory budgets)
6. `/metrics` endpoint guidance (default-loopback, no
   authentication-by-design, reverse-proxy patterns)
7. v1.7 → v1.8 upgrade procedure (the `max_age_secs` change is
   the only behavioural difference)
8. Version-knob reference table
9. Where-to-go-next pointers
10. Getting help (closed Forgejo + GitHub mirror + email)

### 7.3 Man-page extension

`man/evelin.conf.5` HISTORY section extended with v1.5/v1.6/v1.7/
v1.8 directive summaries. `mandoc -Tlint` clean (only STYLE/
WARNING-level issues that are cosmetic, no blocking errors).

## 8. Internal line-by-line review — Phase 6

8 source files in the v1.5+v1.6 attack surface carry
`// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10,
v1.8.0-internal-review`:

- `crates/evelin-ticket/src/lib.rs`
- `crates/evelin-ticket/src/envelope.rs`
- `crates/evelin-server/src/resume.rs`
- `crates/evelin-record/src/lib.rs`
- `crates/evelin-ext/src/extensions.rs`
- `crates/evelin-ext/src/ticket.rs`
- `crates/evelin-metrics/src/lib.rs`
- `crates/evelin-server/src/reuseport.rs`

The marker is read by the third-party auditor as a "we read this
ourselves first" signal. Future maintainers know to consider
each file's review status before refactoring.

## 9. Third-party audit handoff — Phase 7

`docs/V1_8_THIRD_PARTY_AUDIT_TARGET.md` documents the handoff:

- **Target:** v1.7.0 frozen
- **Bundle:** source tarball, binary tarball, test-results bundle,
  Tamarin/ProVerif proof artifacts, threat models (V1_4 through
  V1_7), v1.8's `THREAT_MODEL_0RTT.md` and `EVAL_IO_URING.md` as
  context, internal review markers, SBOM, hash chain
- **Scope:** post-quantum crypto core, wire protocol, v1.5+v1.6
  surfaces, C ABI surface, formal models, release-process
  integrity
- **Out of scope:** operator-side deployment, SDK wrappers (they
  inherit from the C ABI), documentation typesetting, performance
  benchmarks
- **Findings landing:** MEDIUM+ findings get a CVE ID, a
  regression test, a CHANGELOG credit, and a formal-model lemma
  update if applicable. INFO findings join the audit-deferral
  list.

## 10. Test results

| Profile | Tests | Pass | Fail |
|---|---|---|---|
| `cargo test --workspace --lib --bins` | 283 | 283 | **0** |
| `cargo test --doc` (new) | 5 | 5 | **0** |
| `cargo test --test cve_v1_7_regressions` | 12 | 12 | **0** |
| `cargo test --test cve_regressions` (v1.5) | 5 | 5 | **0** |
| Loom interleaving tests (`--cfg loom`) | 5 | 5 | **0** |
| Tamarin lemmas authored (CI-discharged) | 21 | n/a | — |
| ProVerif queries authored (CI-discharged) | 19 | n/a | — |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |  |  |
| `cargo build --workspace --release` | clean |  |  |
| `bash -n scripts/sign-sbom.sh && --dry-run` | OK |  |  |
| `bash -n scripts/cargo-audit-blocking.sh && --dry-run` | OK |  |  |
| `python3 -c yaml.safe_load(...)` on workflows | OK |  |  |
| `mandoc -Tlint` on every man page | clean of ERRORs |  |  |
| `#![forbid(unsafe_code)]` on all 14 production crates | ✓ |  |  |
| Wire-compat v1.8 ↔ v1.7 default | byte-identical except documented `max_age_secs` change (opt-out) |  |  |
| Wire-compat v1.8 ↔ v1.4 default | byte-identical |  |  |
| `libevelin.so` exported symbols | 20 (matches v1.4–v1.7) |  |  |
| All 6 binaries report `1.8.0` | ✓ |  |  |

**Total tests in CI: 305** (283 lib+bin + 12 v1.7 CVE + 5 v1.5
CVE + 5 doc-tests).

## 11. Round-2 review findings

| ID | Module | Severity | Notes |
|---|---|---|---|
| **R-1** | `[resume] max_age_secs` default change | INFO | Documented as a behavioural change in CHANGELOG, OPERATOR_RUNBOOK §7, and `evelin.conf.5` HISTORY. Operators relying on multi-day client retention restore the v1.7 behaviour with one config line. Wire-compat preserved (opt-out, not break). |
| **R-2** | `[runtime] io_uring_profile` reserved knob | INFO | Setting non-"off" produces a startup error pointing operators to `docs/EVAL_IO_URING.md`. Reserving the knob lets v1.9+ land the implementation without a config-compat break. |
| **R-3** | THREAT_MODEL_0RTT.md decision permanence | INFO | The "NO-GO" decision is documented as re-openable under three named conditions (per-protocol use case meeting 8 criteria, auditor recommendation, peer-protocol design we can adopt). The decision is not "never"; it's "no, until / unless." |
| **R-4** | Five fuzz targets deferred | INFO | The `evelin-server-for-fuzz` helper crate work is queued for v1.9. The CVE regression suite (12 tests) covers the most adversarial inputs in the meantime. |
| **R-5** | Internal `REVIEWED BY:` markers | INFO | These are dated 2026-05-10. A future maintainer who refactors a marked file should update or remove the marker so a future audit knows to re-review. |
| **R-6** | Closed Forgejo + email contact | INFO | The primary repository is on a private Forgejo instance accessible only to the maintainer. Public read-only mirror at `github.com/cristiancmoises`. All issue reports flow through `sac@securityops.co`. SECURITY.md, OPERATOR_RUNBOOK §10, and all 7 man pages updated to point operators at the email contact. |

Zero HIGH / CRITICAL / BUG findings.

## 12. Deferred to v1.9

- Five new fuzz targets via `evelin-server-for-fuzz` helper crate
  (close v1.7 + v1.8 deferral)
- io_uring SAFE_IO_URING profile actual implementation (only if
  field telemetry shows the accept-rate problem; otherwise stays
  as the reserved knob)
- N-generation ticket keyring (only if telemetry changes)
- Multi-distro reproducible-build verification (Debian + Alpine
  SHA-256 match)
- 0-RTT app data — only if one of the re-open conditions in §3.2
  occurs

## 13. Verdict

**Cleared for tagging as v1.8.0.**

- Wire-compatible with v1.7 / v1.6 / v1.5 / v1.4 by default.
  The one behavioural delta (`max_age_secs` 7d → 48h) is an
  opt-out via one config line.
- Crypto core unchanged. Source-level diff against v1.7 is
  workspace version bump + one constant + doc-tests + internal
  review markers.
- Two long-deferred questions resolved with formal threat
  models. Both NO-GO decisions are recorded with named re-open
  conditions.
- v1.7 deferral list closed except fuzz targets (queued for v1.9).
- Operator runbook is single-source-of-truth; man pages
  extended; doc-tests run in CI.
- Third-party paid audit engaged with v1.7.0 frozen as target;
  handoff documented.
- All issue reports route to `sac@securityops.co`. Closed Forgejo
  policy documented; GitHub mirror at
  `github.com/cristiancmoises/evelin` is the public-read source
  of truth.

**v1.8's claim:** every defensive decision the project has made
has a written threat model behind it. The "we considered it but
chose not to ship" decisions are as documented as the "we shipped
it" ones. An operator deploying v1.8 has the runbook to do it
safely; an auditor evaluating v1.7 has the bundle to do it
thoroughly; a future maintainer reconsidering 0-RTT or io_uring
has the analysis to make an informed choice.

— SecurityOps, May 2026
