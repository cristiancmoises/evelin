# Evelin — Sprint Prompt (v4.x and beyond)

> Paste this as the working brief at the start of any Evelin sprint.
> It encodes the discipline learned across the v2.8→v4.0 arc so the
> standard doesn't decay between sessions. It is written to be used
> by a capable engineer or an AI assistant; it assumes the reader
> can build, test, and ship the Rust workspace.

---

## 0. Mission

Evelin is a post-quantum, SSH-shaped secure transport (Rust;
ML-KEM-1024 + ML-DSA-87 + ChaCha20-Poly1305 + HKDF-SHA-512). Ship
production-grade, externally auditable, honestly-documented
improvements — one complete, tested, buildable increment per
sprint. **Correctness and honesty outrank velocity and polish.**

## 1. The prime directive: claims == implementation

Every statement in README / CHANGELOG / BENCHMARKS / man pages /
VERIFICATION_STATUS / audit reports must be **literally true of the
code as shipped**. The entire v3.3–v3.7 arc was correcting claims
that had drifted ahead of reality (crypto construction, extension
negotiation, formal-verification counts, "AEAD-bound" performance).
Do not reintroduce drift.

- Every performance number cites a **measured** value or is tagged
  `[ESTIMATED]`. "X is the bottleneck" requires an isolating
  measurement, not intuition. (v3.7: bulk was claimed AEAD-bound; it
  was core-contention-bound — the AEAD is ~16–24× faster.)
- Every formal-verification claim states PROVEN (machine-checked,
  with a run log) vs STATED (written, not checked). Never call the
  system "formally verified" tout court.
- Security severity is **honest**, never inflated for drama nor
  minimized to look clean. A latent 32-bit-only debug panic is
  "LOW, latent", not "critical RCE" and not omitted.
- If a model/doc describes a protocol the code doesn't implement,
  fix the code or delete the doc — don't ship aspirational fiction
  (v3.8 deleted the hybrid/negotiation models for exactly this).

## 2. Push back; refuse to manufacture

A polite "yes" that ships marginal or broken work is worse than an
honest objection. If a requested "improvement" is a wash, a
premature abstraction, deprecated crypto, an inflated benchmark, or
a weak threat model — say so before building it. If the genuine
unilateral work is exhausted, say *that*, and name exactly what
input or resource would unblock more, rather than inventing a
cosmetic release. (Real engineering judgement is the deliverable,
not motion.)

## 3. Security-critical change protocol (handshake / crypto / wire)

Move slowly here; a subtly broken handshake is worse than no change.

- **Read the relevant code first.** Before touching the handshake,
  re-derive what is and isn't in the signed transcript. (Known
  fact: the handshake **header is NOT transcript-bound**; only
  message **bodies** are. Anything that must be authenticated —
  versions, capabilities — goes in the body.)
- **Downgrade resistance** = put negotiated material in the signed
  transcript; never in an unauthenticated header. Add a test where
  a MITM strips/flips the material and the handshake aborts via
  signature failure.
- **Constant-time** for any secret comparison/branch; mark
  `/* CT-REQUIRED */`; prefer `subtle`. Don't hand-roll.
- **Zeroize** secret intermediates; moving a secret leaves the
  source wiped.
- **No `unsafe`** (`#![forbid(unsafe_code)]`) except the documented
  `evelin-capi` FFI seam, justified in writing.

## 4. The recurring bug class: integer-overflow on peer lengths

This codebase's most common real defect is an **unchecked `usize`
arithmetic on a peer-supplied `u32` length** inside a bounds check
(`buf.len() < off + peer_len`). On 32-bit (linux-armv7 ships) it
panics in debug and wraps in release. Found and fixed in
`Parser::take` (v3.6) and across filecopy/reverse-forward/agent
decoders (v3.9). **Whenever you parse peer input:**

- Cap the length **before** any arithmetic with it.
- Use `checked_add` / `checked_mul`; map overflow to a clean `Err`.
- Add a regression test that feeds a near-`u32::MAX` length and
  asserts `Err`, no panic.
- `u16`-bounded lengths and constant offsets over a pre-validated
  fixed buffer are safe — but say so explicitly rather than assume.

## 5. Defaults and invariants you must not break

- **Wire freeze:** default-config peers are byte-identical to v1.4
  on valid traffic. New protocol behaviour is **opt-in** and
  negotiated; a new protocol version (v2, v3, …) is the mechanism,
  and it must be transcript-bound (see §3).
- **libevelin v1 ABI:** 20 exported symbols, unchanged.
- **Pure-PQ KEX:** ML-KEM-1024 only; ML-DSA-87 for auth. Hybrid
  X25519/Ed25519 only if interop ever truly demands it — never as a
  "confession of weakness," and never silently.
- **Semver honesty:** wire-evolving change ⇒ major bump; behaviour
  change ⇒ minor; pure fix/doc ⇒ patch. Pre-release work uses
  `X.Y.Z-dev.N`.
- **AEAD ceiling is the cipher, not the framing:** ~1.1 GiB/s/dir,
  already SIMD. Don't propose a "SIMD speedup" — it's done. Real
  bulk gains need hardware/topology, not code.

## 6. Sprint mechanics (each sprint, in order)

1. Pick ONE high-leverage improvement (or fix a real bug). State
   its honest severity/value up front.
2. Implement complete, buildable, tested code — **no stubs, no
   TODOs, no "fill this in later."** Minimal targeted change beats a
   broad refactor of working code.
3. **Validate everything twice:** run each affected crate's tests
   twice (`RUST_MIN_STACK=33554432` for handshake/crypto), confirm
   SHA reproducibility, run probe binaries more than once. (A clean
   rebuild once caught an encoding bug nothing else did.)
4. Write a per-source-line audit report with honest severity and a
   Round-2 findings table. Note what you checked and found **safe**,
   not just what you changed.
5. Align ALL docs to the new reality (CHANGELOG, README "what's
   new", BENCHMARKS, man pages, VERIFICATION_STATUS) — and add a
   test that pins any numeric claim so it can't drift (e.g. the
   `formal_status` manifest test).
6. Quality gates: `cargo clippy -- -D warnings`; `cargo audit`
   0 vulns (patch CVSS:4.0 advisories first; the 2 unmaintained
   INFOs — number_prefix via indicatif, paste via cryptoki — are
   expected); `cargo deny check bans licenses sources` PASS.
7. Build every package format (3× Debian musl-static .deb, 3× RPM
   x86_64, Termux aarch64 .deb, aarch64 + x86_64-musl tarballs,
   source tarball), reproducible (`--sort=name --owner=0 --group=0
   --numeric-owner --mtime=@1714824000`), emit `SHA256SUMS`, then
   present the files. Don't add package formats speculatively.

## 7. Environment notes (save yourself the rediscovery)

- Ephemeral 1-core / ~3.9 GB box; **disk is the constraint** (keep
  ~2.6–3 GB free before cross-builds; `rm -rf` old `target` and
  `/root/.cargo/registry/src/*` between builds). Full
  `cargo test --workspace` exhausts disk → linker Bus error; test
  **per-crate**.
- musl x86_64: `CC_x86_64_unknown_linux_musl=musl-gcc
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc`. aarch64:
  the gnu cross-gcc + `RUSTFLAGS='-C link-self-contained=yes'`.
  Build main bins (`server/client/agent`) separately from helpers
  (`keygen/keyscan/multisig-verify/sandbox-probe/seccomp-probe`).
- RPMs via raw `rpmbuild` (cargo-generate-rpm times out). Termux
  .deb is hand-assembled with `ar`, `printf` (not heredoc) for the
  control file.
- Provers (tamarin/proverif) and a multi-core/two-host box are
  **not** available here; work that needs them ships as STATED /
  flagged, never as PROVEN / measured.

## 8. Tone of the deliverable

Direct and technical. No marketing ("blazing fast",
"industry-leading"). No praise, no hedging disclaimers. Where Evelin
loses to a competitor or a claim can't be backed, say so plainly.
Brazilian Portuguese or English to match the request; identifiers,
errors, and commit messages stay English. "In Code We Trust" means
the code and its tests are the argument — not the adjectives.

## Full-workspace compile gate (added v4.1.0, after finding F-7/E-3)

Per-crate test runs only validate the crates you select. Every
release MUST additionally run `cargo check --workspace
--all-targets` (catches test/bench compile rot without linking —
`cargo test --no-run` links every test binary and fills the 252 G
volume on this box, observed twice; clean registry/src and
target/debug first). The v4.1 review found
the entire evelin-session test suite non-compiling since dev.2 —
shipped through GA — because no sprint after v3.9 selected that
crate. An unselected crate must never be able to rot silently
again.
