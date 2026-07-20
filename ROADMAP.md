# Roadmap

This roadmap is directional, maintained by the maintainer, and items ship only when they pass the project's audit discipline — nothing lands ahead of its tests, its clippy/audit/deny gates, and an honest STATED-vs-PROVEN label.

It carries **no dates and no version-number promises**. Every item below is grounded in an explicit statement already in this repository, and the grounding is cited next to it. If you want to check an item, read the cited file — it is the source of truth, not this page. Items with no such statement do not appear here, per the project's claims policy (see `docs/SPRINT_PROMPT.md`: never state what has not been verified).

## Near term

### Machine-check the STATED formal models

`verification/VERIFICATION_STATUS.md` is the single source of truth for formal-model status. It records 5 Tamarin lemmas and 8 ProVerif queries machine-checked in the v0.1 ceremony, and the following as **STATED, not PROVEN** (written and parsing, but never run through a prover to completion in this repository's CI):

- 3 Tamarin lemmas + 2 ProVerif queries on the primary handshake model (ratchet forward secrecy, agent binding, filecopy content integrity), added in v0.2.1;
- 4 Tamarin lemmas + 3 ProVerif queries modeling the shipped v2 capability negotiation (`evelin-v2-negotiation.spthy`, `evelin-v2-negotiation.pv`), added in v4.0.

The path is already named in-repo: `verification/VERIFICATION_STATUS.md` designates `.forgejo/workflows/formal-models.yaml` (which exists in-tree) as "the intended place to turn STATED lemmas into PROVEN ones", and the changelog states that promotion "needs `tamarin-prover`/`proverif` run to completion in a release ceremony", with run logs referenced and the manifest test keeping the counts honest. Until that happens, the project refuses the phrase "formally verified" for these properties.

### A real multi-core / two-host bulk-throughput measurement

The published throughput numbers are single-core loopback. The changelog's v4.0 GA limitations state plainly: "bulk is core-contention-bound on a single core" and "a real multi-core/two-host benchmark is still pending hardware"; v3.8's scope note lists "a real end-to-end throughput number (needs multi-core/two-host)" as work requiring resources outside the build environment. `README.md` carries the same limitation into GA. This item is the measurement itself — an honest number from hardware where client and server do not share a core — before any optimization claims are made on top of it.

## Medium term

### Wire the negotiated REKEY capability to an asymmetric ML-KEM rekey

Protocol v2 negotiates a `REKEY` capability that is deliberately **reserved, not wired**. `README.md`: "`REKEY` is negotiated/exposed but reserved for a future asymmetric ML-KEM rekey (not wired to the always-on ratchet — that would be ceremony)." The changelog documents the same decision and notes "`out.negotiated.rekey` is available for when that protocol lands." This item is that landing: an actual asymmetric ML-KEM re-encapsulation gated by the already-negotiated flag. The existing unconditional symmetric ratchet stays as it is (see non-goals below).

### A paid third-party cryptographic audit

`SECURITY.md`: "There has been no paid third-party cryptographic audit. The author welcomes community review and intends to commission a paid audit after operational experience accumulates." `docs/THREAT-MODEL.md` scores "Independent third-party audit" at 0, "Not yet performed", and `COMPARISON.md` lists the third-party audit as "none completed" among the rows where OpenSSH wins. Commissioning that audit — and publishing its findings under the existing embargo and credit terms — is on this roadmap because the repo says so in three places.

### Reduce per-chunk memory copies on the bulk path

`docs/BENCHMARKS.md`: "The bulk path's real bottleneck is per-chunk memory copies (`send_data` → `ChannelMsg::encode` → `Aead::seal`), tracked for a future sprint." This is the named next performance lever after the in-place seal work (which is already proven by test). Any claimed gain here must arrive with a reproducible benchmark, per the same file's measurement discipline.

### A same-host comparative benchmark against OpenSSH

`COMPARISON.md` deliberately makes **no comparative performance claims**, because none have been measured on the same host; `docs/BENCHMARKS.md` carries a "Not yet measured" section for a comparative benchmark against OpenSSH's `chacha20-poly1305@openssh.com` on the same loopback "to quantify the post-quantum overhead". Running that benchmark and replacing the expectation with a measurement would let the comparison document state performance facts in both directions.

## Long term

### Non-Linux platform ports through `evelin-platform`

`docs/PLATFORM_BUILDS.md` records macOS, Windows, FreeBSD, OpenBSD, and NetBSD as **not supported**, with a single root cause: Linux-specific syscalls (Landlock, seccomp-bpf, `openat2` with `RESOLVE_BENEATH`, Unix-domain agent IPC) without platform-conditional alternatives. The same document scopes the path forward per platform (macOS App Sandbox, FreeBSD Capsicum, OpenBSD pledge/unveil, Windows named pipes), explicitly so that a contributor willing to do the porting work has the scope in hand. The `crates/evelin-platform` crate already ships the trait surface (`Sandbox`, `IpcSocket`/`IpcStream`, `OpenBeneath`, `JobControl`) with a full Linux implementation as the audit reference and non-Linux platform files that do not yet enforce the sandbox — a compiling Windows skeleton plus macOS/FreeBSD/OpenBSD stubs whose calls return `Unimplemented`. The crate's own contract is that a new platform must achieve "functionally equivalent security guarantees, not necessarily identical syscall paths." The port work is filling those in without weakening the sandbox guarantees the Linux build enforces. No commitment on ordering or which platform lands first.

### io_uring accept-path profile — strictly conditional

`[runtime].io_uring_profile` exists in the config as a **reserved** knob: `docs/OPERATOR_RUNBOOK.md` documents that any value other than `"off"` is a startup error. The changelog records the evaluation and decision: "NO-GO unconstrained, RESERVED config knob", with the constrained `safe-accept-only` profile to be implemented "only if field telemetry shows the accept-rate problem". That condition is part of the item: if the telemetry never shows the problem, this ships never, and that outcome is fine.

## Explicit non-goals

These are decided against in the repository, with the decision and its reasoning written down. They are listed so nobody reads their absence above as an oversight.

- **SSH wire compatibility.** `README.md`: "The wire protocol is **not** SSH-compatible and never will be." The user-facing toolchain shape stays deliberately OpenSSH-like; the wire does not.
- **A hybrid classical+PQ key exchange.** `verification/VERIFICATION_STATUS.md` states the project's design "explicitly rules out" a hybrid X25519 KEX — the KEX is pure post-quantum. `COMPARISON.md` states the trade-off without spin: no classical backstop is "a deliberate design position … a real single-point-of-failure trade-off, not a strict win."
- **A generic 0-RTT facility.** `docs/THREAT_MODEL_0RTT.md` records the full analysis and the decision: "We are not the right entity to ship a generic 0-RTT facility for an unknown future use case." Its sign-off names exactly three conditions under which the decision "will be re-opened": a specific app-protocol use case that meets all eight of the document's threat-model criteria, a third-party auditor recommending a tighter 0-RTT design the project missed, or a peer protocol (TLS 1.3, QUIC) shipping a 0-RTT design that resolves cross-restart replay in a way Evelin can adopt. Absent one of those, it stays closed.
- **Gating the always-on symmetric ratchet behind the REKEY flag.** The changelog: "Gating an always-on ratchet behind a flag would be ceremony." The ratchet stays unconditional; the reserved `REKEY` capability is for the future asymmetric rekey only (see medium term).
- **Unconstrained io_uring.** The recorded decision is "NO-GO unconstrained" — only the constrained, telemetry-conditional profile above is even on the table.
- **Formal models ahead of shipping code.** v3.8 deleted the aspirational extension/hybrid model files because they modeled a protocol Evelin does not ship; `verification/VERIFICATION_STATUS.md` preserves the rule: new models are added when the code they describe is implemented and reachable over the wire, "not carried ahead of it". A test (`formal_status_manifest_matches_model_files`) enforces that the deleted files stay absent and the counts stay honest.
