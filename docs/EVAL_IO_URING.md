# io_uring Evaluation — v1.8

> **Status: NO-GO unconstrained, RESERVED config knob for v1.9+.**
> This document records the evaluation of io_uring as an
> alternative to epoll on the accept path, the syscall-surface
> analysis, the constrained-profile design, and the deferral
> reasoning.

## Summary

io_uring is Linux's async I/O facility (introduced in 5.1, mature
in 5.10+). It batches syscalls into submission queue entries
(SQEs) processed by the kernel asynchronously, with completions
collected via completion queue entries (CQEs).

For a server like Evelin, the appeal is the accept-path latency:
a single `io_uring_enter` covers `accept4 + recv + send` instead
of three separate syscall round-trips.

The cost is two-fold: (1) the existing seccomp-bpf filter doesn't
see io_uring-submitted syscalls, requiring a parallel allowlist;
(2) tokio's io_uring support requires a separate runtime
(`tokio-uring`) incompatible with our existing `tokio::main`
configuration.

This document evaluates the cost-benefit and concludes: **the
benefit is < 2% of total handshake cost in our workload, the
cost is a doubling of the syscall-allowlist surface, and the
implementation requires a runtime migration.** v1.8 ships a
**reserved config knob** (`[runtime] io_uring_profile`) so v1.9+
can land the implementation without a wire/config-compat break,
but does not implement the feature.

## What we'd gain

### Latency

On Linux 5.15+ kernels, single-accept latency:

- epoll path: 4-6 µs (epoll_wait → accept4 → return)
- io_uring path: 2-3 µs (single io_uring_enter, kernel-side
  batching)

**Savings: ~3 µs per accept.**

### Throughput

At sustained 10k accepts/sec:

- epoll: 50 ms/sec spent in syscall overhead
- io_uring: 20 ms/sec
- **Saving: 30 ms/sec ≈ 3% CPU on the accept path**

But the accept path is not the bottleneck. Per-handshake cost:

| Step | Cost |
|---|---|
| accept (epoll) | 5 µs |
| AEAD setup | 50 µs |
| ML-KEM encapsulation | 200 µs |
| ML-DSA signature | 350 µs |
| **Total per handshake** | **605 µs** |

The accept-path saving (3 µs) is < 0.5% of total handshake cost.

### When would io_uring matter?

The 3 µs / accept saving becomes material at ≥ 100k accepts/sec.
Evelin's design target is 1-10k concurrent sessions per server,
with handshake rate proportional to churn. We're nowhere near
the regime where io_uring-vs-epoll is on the critical path.

## What we'd lose

### Syscall-surface complexity (the big one)

io_uring is a syscall-multiplexer. The kernel offers
`io_uring_register(IORING_REGISTER_RESTRICTIONS)` (Linux 5.10+)
to constrain which opcodes a given ring can submit. But:

1. Our existing **seccomp-bpf filter doesn't see io_uring-submitted
   syscalls**. seccomp intercepts at the syscall-entry boundary;
   io_uring SQEs are processed kernel-side without re-entering
   the syscall path.

2. Therefore, an io_uring-enabled server would need a **second
   allowlist** maintained alongside the seccomp profile. The two
   lists must be kept in sync; a divergence (an opcode allowed
   in io_uring but blocked by seccomp, or vice versa) is a
   confusing operator-debug scenario.

3. Restrictions must be set BEFORE the first SQE — i.e. in the
   server's startup phase. The existing seccomp setup happens
   after privilege drop; io_uring restrictions would happen
   during the same startup phase but at a different point in
   the sequence.

### Audit-log complexity

The kernel's audit framework (`auditd`, `audit -k <rule>`) sees
syscalls. io_uring-submitted syscalls bypass `auditd` by default.
Operators who run `auditd` rules for compliance (`-S openat -k
file_access` etc.) would see *less* coverage on an
io_uring-enabled Evelin server than on an epoll-enabled one.

The fix is to add `audit -S io_uring_enter -k io_uring` and parse
the `aux_data` field of the resulting audit records — but this
is an entirely new audit-record format unfamiliar to most
operators.

### Runtime migration

tokio's io_uring story is `tokio-uring`, a separate runtime
crate that wraps io_uring. It's NOT a drop-in replacement for
`tokio::main`:

- Different runtime types
- Different I/O traits (no more `AsyncReadExt`)
- Compatibility shim exists but adds another dep

A migration plan would be:

1. Migrate one binary at a time (e.g. `evelin-server` first)
2. Keep `evelin-client` and `evelin-agent` on `tokio::main` —
   they don't have the syscall-rate problem
3. Maintain conditional compilation: `tokio::main` on non-Linux,
   `tokio_uring` on Linux ≥ 5.10

This is several days of careful work for ~2% throughput at the
margin.

### Library churn

`tokio-uring` is at version 0.5 as of this writing. tokio
mainline is 1.x. Async-runtime version skew has been a recurring
operational pain across the Rust ecosystem; we want fewer
async-runtime dependencies, not more.

## The constrained io_uring profile

If we were to ship io_uring in v1.9+, the design would be:

### `[runtime] io_uring_profile` config knob

Three values:

- `"off"` (default): use epoll, identical to v1.5-v1.8.
- `"safe-accept-only"`: enable io_uring with a strict allowlist
  permitting only `IORING_OP_ACCEPT` and `IORING_OP_RECV` /
  `IORING_OP_SEND` against pre-registered file descriptors. No
  filesystem ops (`OPENAT2`, `LINKAT`, etc.). No memory ops
  (`MMAP`, etc.). No signalfd. Approximately 5 opcodes total.
- `"unconstrained"`: full io_uring, no restrictions. **Disabled
  in non-debug builds**. We never want operators to opt into
  this in production.

### Kernel feature detection

Server startup probes for:

1. `io_uring_setup` available (Linux 5.1+)
2. `IORING_REGISTER_RESTRICTIONS` supported (Linux 5.10+)
3. `IORING_REGISTER_FILES` for FD pre-registration (Linux 5.5+)

If any feature is missing, the server logs a warning and falls
back to epoll. **No silent feature degradation** — operator must
either upgrade the kernel or accept the warning.

### Allowlist enforcement

The set of permitted opcodes:

- `IORING_OP_ACCEPT` — what we're here for
- `IORING_OP_RECV` — handshake bytes
- `IORING_OP_SEND` — handshake response
- `IORING_OP_CLOSE` — clean session shutdown
- `IORING_OP_TIMEOUT` — handshake timeout

That's it. No `OPENAT2`, no `READ_FIXED`, no `WRITE_FIXED` against
arbitrary FDs (only against pre-registered FDs). No
`STATX`/`FSYNC`/etc.

Operators who run an explicit `audit -S io_uring_enter -k
io_uring_evelin` rule see exactly this opcode set and nothing
more.

### Why we still don't ship it in v1.8

1. **The auditor.** v1.7 is the third-party audit target. Adding
   io_uring to v1.8 mid-audit would reset the audit clock.
2. **The benefit doesn't reach our workload.** 2% improvement at
   10k accepts/sec is below the noise floor of a well-tuned
   Linux box.
3. **The complexity exceeds the benefit.** Two parallel
   allowlists, runtime migration, library churn — all for a
   feature operators don't ask for.

## Decision

**v1.8: NO-GO unconstrained, NO-GO constrained.**

**v1.8 reserves the config knob** so a v1.9+ implementation can
land without a wire-config break. The knob is parsed and
validated; any value other than `"off"` produces a startup error
with the message:

> `[runtime] io_uring_profile = "..." is reserved but not
> implemented in v1.8. Set to "off" or remove the entry.`

This is honest: operators see exactly what's planned and what's
shipped.

## What v1.8 ships instead

- This document (`docs/EVAL_IO_URING.md`)
- The `[runtime] io_uring_profile` config knob (parsed, validated,
  errors if non-"off")
- A note in `docs/OPERATOR_RUNBOOK.md` explaining the deferral

## Sign-off

This evaluation was authored by SecurityOps, May 2026. It will be
re-opened in any of these scenarios:

1. A v1.9+ sprint targets accept-rate scaling (10x+ current target)
2. The third-party audit recommends io_uring as a hardening
   measure (unlikely — the audit story argues the opposite)
3. Linux's seccomp gains coverage of io_uring-submitted syscalls
   without the parallel-allowlist complication (kernel work
   in progress; tracking issue:
   `https://lore.kernel.org/io-uring/...`)
