# 0-RTT Application Data — Threat Model and Decision

> **Status: NO-GO for v1.8.** This document records the analysis,
> the threat enumeration, the per-app-protocol replay-window
> design that would have been required, and the reasoning behind
> the decision to defer 0-RTT to v1.9+ at earliest.
>
> **Audience:** the third-party cryptographic auditor evaluating
> v1.7+v1.8, future maintainers reconsidering 0-RTT, and operators
> who would consume the feature if it shipped.

## Summary

Evelin v1.5–v1.7 supports session-resumption tickets that skip the
ML-KEM encapsulation on a warm reconnect. Each prior audit
(v1.5 §10, v1.6 §10) listed "0-RTT app data" as deferred because
the resumed handshake still requires a server confirmation
exchange before the client may send application bytes.

A "0-RTT" or "early-data" extension would let the client send
application bytes encrypted under a key derived from the
resumption secret, in the same TCP segments as the resumption
ticket — saving one round-trip on every resumed session.

This document evaluates whether that gain justifies the new attack
surface. **The conclusion is no: the safety conditions are
narrow enough that only one of the five built-in app protocols
(read-only filecopy) qualifies, and even that has subtle
audit-log replay issues.** v1.8 ships the threat model itself as
a security artifact, not the feature.

## Threat enumeration

Each threat is stated as: who the attacker is, what they can do,
what the protocol-level defense (or absence) would be, and the
verdict.

### T1 — Replay of 0-RTT app data within the replay window

**Attacker model.** Network MITM with full read/write access
between client and server. Captures the client's first flight
(ticket + 0-RTT app data) at time `t0`. Replays at time `t1 < t0
+ window`.

**Defense.** The replay guard rejects nonces seen within the
window. **For 0-RTT to be safe, the replay window must be SEPARATE
from the existing resumption-ticket replay window**, because:

1. The existing replay window (1 hour) is sized for "ticket
   redemption" — a low-rate event.
2. 0-RTT app data lives at request rate — potentially many per
   session, each requiring its own replay-protection nonce.
3. If we tried to reuse the ticket-redemption window for 0-RTT
   replay, the table would grow O(requests) rather than
   O(resumptions) — DoS by table-fill becomes practical.

A correct design needs a per-app-protocol replay window with the
window size tuned to the protocol's request rate.

**Verdict.** UNSAFE without per-app-protocol replay window. The
data structure is implementable (one DashMap per protocol) but
adds significant operational complexity and a new attack surface
(see T7).

### T2 — Replay of 0-RTT app data across server restarts

**Attacker model.** Same as T1, but waits for the server to
restart (or fails over to a peer in a multi-server deployment).

**Defense.** The replay guard is in-memory by default. Persisting
the replay set across restarts requires either:

1. A disk-backed table with fsync semantics (slow, complicates
   the audit-log writer's existing async model)
2. A distributed consensus layer between server instances (way
   beyond v1.x scope)

**Verdict.** UNSAFE without persistence or eventual consistency.

The TLS 1.3 RFC's response is to set the 0-RTT replay window to
a small multiple of the server's clock skew tolerance — but TLS
1.3 has the same issue and the IETF working group explicitly
documents that 0-RTT replay is a known weakness application
protocols MUST tolerate.

We don't want to inherit that "MUST tolerate" property. SSH's
threat model is stronger than HTTPS's.

### T3 — Forward-secrecy loss

**Attacker model.** Records all 0-RTT data on the wire. Later
compromises the server and recovers the resumption-secret keyring.

**Defense.** 0-RTT is sealed under a key derived from the
resumption secret. The resumption secret is forward-secret only
*after* the originating session's master secret has been wiped
(which happens at session end in our v1.5+ implementation).
**However**, the *ticket key* (the XChaCha20-Poly1305 key used to
seal the resumption ticket) protects the resumption secret only
until the ticket key is rotated out.

Concretely: a 0-RTT byte sealed at time `t0` is recoverable by an
attacker who compromises the server at time `t1` if and only if
the ticket key from `t0` is still in the keyring at `t1`. With the
v1.6 default 7-day `max_age_secs` and 24-hour rotation, that's a
6-day exposure window for any individual byte.

**Verdict.** UNSAFE for the prior 6 days of 0-RTT traffic in the
default configuration. The v1.8 reduction of `max_age_secs` to
48 hours (Phase 3 of this sprint) tightens this to ~2 days — but
2 days is still a meaningful exposure window for byte-granular
plaintext recovery.

### T4 — Resumption ticket reuse for 0-RTT vs full resumption

**Attacker model.** Captures a resumption ticket. Tries to present
it both as a normal resumption ticket AND as a 0-RTT-bearing
ticket, hoping for protocol confusion.

**Defense.** The `evelin-ticket::seal()` function binds the
associated data `b"evelin-v1-resume-ticket"`. For 0-RTT, the AD
must change to `b"evelin-v1-resume-ticket-0rtt"` — the AEAD will
then reject any cross-mode presentation.

**Verdict.** SAFE-WITH-CONDITIONS — the AD domain separation must
be implemented as the *first* step of any 0-RTT design. Failure
to do so reintroduces a cross-protocol replay attack we already
pinned defenses against (see `evelin-ticket::tests::ad_binding_prevents_cross_protocol_replay`).

### T5 — Side-channel: 0-RTT timing leaks app-protocol identity

**Attacker model.** Network observer (no MITM, just packet
timing/sizes). Knows that the server runs multiple app protocols
(shell, filecopy, port-forward, agent, metrics-pull).

**Defense.** Without padding, 0-RTT bytes have a predictable
size distribution per protocol:

- `shell` exec command: 10-200 bytes
- `filecopy` read header: ~100 bytes (file path + offsets)
- `port-forward` SYN-equivalent: ~30 bytes
- `agent-forward`: ~50 bytes
- `metrics-pull`: ~40 bytes

A passive observer can fingerprint which app protocol the client
opened by the size of the 0-RTT segment alone.

**Verdict.** UNSAFE without padding. SSH's threat model
historically has not promised protocol-identity hiding, but
shipping a feature that *worsens* protocol identity leakage is
a regression.

The defense (padding to a uniform size, or to power-of-2 buckets)
is implementable but adds another budget for padding-cost vs
information-leak tradeoffs.

### T6 — 0-RTT amplification

**Attacker model.** Sends one 0-RTT packet from a spoofed source
IP, hoping the server emits more bytes than were sent —
weaponizing the server as a UDP-style amplification vector.

**Defense.** Evelin runs over TCP exclusively. TCP's three-way
handshake prevents source-IP spoofing in the unmodified protocol.
0-RTT atop TCP retains TCP's source-IP authentication.

**Verdict.** SAFE.

### T7 — DoS via 0-RTT replay storm

**Attacker model.** Captures one valid 0-RTT presentation. Replays
it at high rate (e.g. 100k req/sec from a botnet).

**Defense.** Each replayed presentation must:

1. Open the AEAD (cheap — ~50 ns per attempt)
2. Look up the nonce in the per-app-protocol replay window
3. Reject as replay

The cost is dominated by the AEAD open. Per-IP rate limit (already
in `evelin-server::ratelimit`) stops a single attacker from
exhausting CPU.

The replay window itself needs to be O(1) lookup — a hash table,
not a linear scan. We already have that.

**Verdict.** SAFE-WITH-CONDITIONS — replay rejection must be O(1)
and the per-IP rate limit must apply to 0-RTT-bearing presentations
on the same per-source-IP bucket as full handshakes. Otherwise an
attacker could establish high-rate 0-RTT replay traffic from a
single IP under the rate-limit threshold for full handshakes.

### T8 — 0-RTT data accepted before client identity verified

**Attacker model.** Possesses (somehow — by past compromise, by
ticket theft) a resumption ticket. Uses it to send 0-RTT data
that has side effects on the server before the server has
authenticated the client identity beyond "presented a valid
ticket".

**Defense.** This is the deepest issue. A resumption ticket
authenticates that the client *previously* completed a full
handshake — but a stolen ticket presents that proof to a
different attacker. Until the resumption-handshake-finish
exchange completes, the server has *no* recourse if the ticket
turns out to be stolen.

In a non-0-RTT resumption flow, the server confirms the resume
secret with the client (round-trip 2) before processing any app
data. In 0-RTT, the server processes app data in round-trip 1,
*before* round-trip 2's confirmation has even been received.

**Verdict.** UNSAFE in design — but acceptable IFF the app
protocol explicitly opts in via a `0rtt_safe = true` declaration,
and IFF the operation is read-only (no side effects beyond
network bytes) AND idempotent.

## Per-app-protocol audit

Applying the criteria from T8: which of our five built-in app
protocols can opt into 0-RTT?

| Protocol | Side-effecting? | Idempotent? | 0-RTT verdict |
|---|---|---|---|
| `shell` exec | YES (runs commands) | NO | NO |
| `filecopy` read | network + audit-log entry | YES (re-reads same bytes) | NO (audit log!) |
| `filecopy` write | YES (writes file) | NO | NO |
| `port-forward` (TCP forward) | YES (opens connection) | NO | NO |
| `agent-forward` | YES (signs data) | NO | NO |
| operator's custom `metrics-pull` | YES (consumes rate limit) | sort-of | NO |

**Of our five built-in protocols, ZERO qualify** for 0-RTT in a
default configuration.

The closest candidate (`filecopy` read) fails because the audit
log is a side effect: an operator who logs file-access events for
compliance reasons cannot accept 0-RTT-replayed reads — the
replay would write a duplicate audit-log entry, distorting their
audit trail.

## Implementation cost (for reference, not ship)

If we were to ship 0-RTT in v1.9, the work breakdown:

1. **Per-app-protocol replay window** — `crates/evelin-server/src/zero_rtt_replay.rs`,
   ~200 LOC. One DashMap per protocol, shard-keyed by nonce.
2. **AD domain separation** — one-line change in `evelin-ticket`,
   plus a new constant `b"evelin-v1-resume-ticket-0rtt"`.
3. **0-RTT extension bit** — add `EXT_ZERO_RTT = 0b1000` to
   `evelin-ext::extensions`. Wire-compat with v1.5–v1.8 (bit 3 is
   currently in the reserved range, so v1.x peers will mask it).
4. **Padding policy** — `evelin-record::padding` module, ~100 LOC.
   Uniform-bucket or random-padding scheme.
5. **App-protocol opt-in declaration** — `0rtt_safe = true` in
   the protocol's wire declaration. ~50 LOC across the five
   protocol modules.
6. **Tamarin model extension** — 4 new lemmas:
   `zero_rtt_replay_window_per_protocol`,
   `zero_rtt_no_cross_protocol_amplification`,
   `zero_rtt_padding_size_oblivious`,
   `zero_rtt_no_side_effect_before_confirm`.
7. **CVE regression suite** — 6 new tests in
   `tests/cve_zero_rtt_regressions.rs`.

Total: ~600 LOC across 8 modules + new formal-model coverage +
new test suite. Not enormous, but adds a meaningful audit
surface for a feature with no qualifying default app protocol.

## Decision

**v1.8: NO-GO.**

The cost-benefit analysis:

- **Benefit:** save 1 RTT (~30-200ms depending on network) on
  resumed sessions for app protocols that opt in.
- **Cost:** new attack surface (T1, T2, T3, T5, T7, T8 each
  introduce a new class of issue), new formal-model lemmas, new
  fuzz targets, new CVE regression suite, new operator
  configuration knobs, new audit-log semantics for replay, +600
  LOC.
- **Qualifying app protocols:** zero in the default config.

The benefit is realized only by operators who add a custom app
protocol that explicitly opts into 0-RTT — at which point the
operator should weigh the per-protocol replay risks themselves,
with our threat model as input. We are not the right entity to
ship a generic 0-RTT facility for an unknown future use case.

If a compelling concrete app-protocol use case emerges in field
deployment (e.g. a high-volume read-only metrics protocol where
the audit-log entry can be safely deduplicated by ticket nonce),
v1.9+ may revisit with the analysis updated to that specific
case.

## What v1.8 ships instead

This document. The data structures and AD domain separation are
designed but not implemented. The decision is documented so a
future maintainer reconsidering 0-RTT can pick up where we
stopped, and so the third-party auditor evaluating v1.7+v1.8 has
a clear answer for "why not 0-RTT?".

## Sign-off

This decision was authored by SecurityOps, May 2026, against
v1.8.0-pre. It will be re-opened only when one of:

1. A specific app-protocol use case meets all 8 threat-model
   criteria
2. The third-party auditor recommends a tighter 0-RTT design we
   missed
3. A peer protocol (TLS 1.3, QUIC) ships a 0-RTT design that
   resolves T2 (cross-restart replay) in a way Evelin can adopt
