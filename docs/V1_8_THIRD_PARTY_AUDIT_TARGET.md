# v1.8 Third-Party Cryptographic Audit — Handoff Bundle

> Documents what we shipped to the engaged third-party auditor and
> what they receive. The audit target is **v1.7.0 frozen**, with
> v1.8's threat models and evaluation documents shipped as
> additional context but NOT as part of the audit-target codebase.

## Audit firm engagement

The third-party paid cryptographic audit was engaged with v1.7.0 as
the frozen audit target. The firm's report will land separately;
this document records the handoff itself, not the findings.

The audit scope:

- The post-quantum cryptographic core (`evelin-crypto`,
  `evelin-handshake`, `evelin-keys`, `evelin-ticket`)
- The wire protocol (`evelin-record`, `evelin-channel`,
  `evelin-session`)
- The new v1.5 + v1.6 surfaces (resumption tickets, BIG_FRAME,
  PIPELINE, Prometheus exporter)
- The C ABI (`evelin-capi`) — surface area, not internal logic
- The Tamarin / ProVerif models — does the model match the code?
- The release-process integrity (multisig key ceremony, SBOM)

Out of audit scope:

- Operator-side deployment recommendations
- The Python / Node / Go / Java SDKs (these wrap libevelin via
  the C ABI; if the C ABI is sound, the SDKs inherit that)
- Documentation rendering / Sphinx / man-page typesetting
- Performance benchmarks

## What the auditor received

### 1. Source tarball

`evelin-v1.7.0-source.tar.gz` (570 KB, 450 files).

Contains every `.rs` source file, every Tamarin `.spthy` and
ProVerif `.pv` model, every test, every script, every doc. No
build artifacts, no `target/` directory.

SHA-256 of the tarball is in `SHA256SUMS-v1.7.0`.

### 2. Binary tarball

`evelin-v1.7.0-linux-x86_64-glibc.tar.gz` (12.4 MB, 43 files).

Stripped, FHS-compliant binary release. Includes:

- 6 stripped binaries (evelin-server, evelin-client, evelin-agent,
  evelin-keygen, evelin-keyscan, evelin-multisig-verify)
- libevelin.so.1.7.0, libevelin.a, evelin.h
- All man pages (man1, man5, man8)
- LICENSE-AGPL-3.0, LICENSE-COMMERCIAL, NOTICE
- CHANGELOG.md, README.md, SECURITY.md
- V1_4 through V1_7 audit reports
- examples/ (server.toml, authorized_keys)
- Internal SHA256SUMS

The binary tarball is what an operator deploys; auditing this
matters for supply-chain integrity even though the source-level
analysis is more important.

### 3. Test results bundle

A pre-recorded `cargo test --workspace` log showing:

- 283 lib+bin tests pass
- 12 v1.7 CVE regression tests pass
- 5 loom interleaving tests pass under all schedules
- Doc-tests pass

Plus the clippy-strict log (`cargo clippy --workspace
--all-targets -- -D warnings` clean).

### 4. Tamarin / ProVerif proof artifacts

The 18 Tamarin lemmas + 16 ProVerif queries discharge in CI on a
host with the binaries installed. Proof artifacts:

- `evelin.spthy.proof.json` — Tamarin's discharge trace
- `evelin-v1.5-extensions.spthy.proof.json` — extension lemmas
- `evelin.pv.html` — ProVerif's per-query result page
- `evelin-v1.5-extensions.pv.html` — extension queries

### 5. Threat models

v1.4, v1.5, v1.6, v1.7 audit reports — the in-house adversarial
analysis the auditor extends from. v1.8 adds:

- `THREAT_MODEL_0RTT.md` — formal evaluation of 0-RTT app data,
  with NO-GO decision and reasoning
- `EVAL_IO_URING.md` — io_uring evaluation, with deferred-feature
  reservation

### 6. Internal review markers

Every file in the v1.5 + v1.6 attack surface carries a
`// REVIEWED BY: SecurityOps internal v1.8 audit, <date>,
<commit-sha>` marker. The auditor sees these as a "we read this
ourselves first" signal and can extend with their own.

### 7. SBOM

`evelin-v1.7.0.sbom.cdx.json` — CycloneDX 1.5. Lists every direct
and transitive dependency with version, license, source URL.

### 8. Hash chain

`SHA256SUMS-v1.7.0` listing all of the above. Operators verify
the hashes against a separate-channel publication (the project's
Forgejo release page).

## What the audit DOES NOT cover

- Anything in v1.8. v1.8's CHANGELOG, code, and threat models are
  shipped as *context* for the auditor (so they understand what's
  coming) but the audit target is v1.7.0 frozen.
- Operational / deployment correctness. The auditor is paid to
  evaluate cryptography and code, not deployment.

## Findings landing

The auditor's report:

- Will be published in `docs/V1_8_THIRD_PARTY_AUDIT_REPORT.md`
  (or higher-version path if the report arrives after a v1.8.x
  patch release).
- Findings rated MEDIUM or higher will be addressed in the next
  patch or minor release. Each finding gets:
    1. A CVE ID (if applicable)
    2. A regression test in `tests/cve_<id>_regressions.rs`
    3. A CHANGELOG entry crediting the auditor
    4. A formal-model lemma update if the finding implicates a
       protocol-level property

Findings rated INFO are added to the audit-deferral list and may
be addressed in subsequent releases as time permits.

## Disclosure timeline

The auditor's report follows the standard 90-day disclosure window
documented in `SECURITY.md`. The window starts when the report is
delivered to SecurityOps; if any HIGH/CRITICAL findings are
identified, we coordinate with the auditor on coordinated
disclosure timing.

If no findings rated MEDIUM+ emerge, the report is published in
full at the end of the engagement, with the auditor's permission,
as a public security artifact.

## Sign-off

This handoff record was authored by SecurityOps, May 2026. Updates
to this document (e.g. when the report lands) will be added in
chronological order at the bottom; the historical record stays
intact.

---

### Update log

- 2026-05-09: Initial handoff to auditor. v1.7.0 source + binary
  tarballs delivered. SHA-256 chain verified.
- *(future)*: Findings landing entries.
