<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Evelin threat model

This document describes what Evelin defends against, what it
does not, and *why* — organized by the kind of adversary you
are facing. It is meant for operators choosing whether to
deploy Evelin and for auditors evaluating the protocol.

If you find a gap not described here, that is itself a finding.
File an issue or write us at security@securityops.co.

## 1. Adversaries and capabilities

We model six kinds of adversary, in order of decreasing
typical privilege.

### 1.1 Network observer (passive)

The adversary can read every byte that crosses the wire
between client and server, but cannot inject, modify, or drop
bytes. Examples: ISP monitoring, undersea cable tap, shared
LAN.

**Defenses (active):**

- All bytes after the handshake are encrypted with
  ChaCha20-Poly1305. The observer learns: connection length,
  start/end timestamps, byte counts in each direction, and
  the size pattern of records (which leaks coarse application
  behavior — see §3.1).
- Identity public keys are *not* sent in the clear. The
  client verifies the server's identity against a pinned
  fingerprint (config or `known_hosts`), and the server
  verifies the client against `authorized_keys`. Public keys
  are exchanged inside the handshake transcript, which itself
  is bound to ephemeral ML-KEM secrets — a passive observer
  cannot recover them.

**Quantum future:** the handshake uses ML-KEM-1024 (NIST cat 5)
for key agreement and ML-DSA-87 (NIST cat 5) for
authentication. A future quantum computer running Shor's
algorithm cannot recover the session keys from a recorded
transcript. "Harvest now, decrypt later" is defeated by
construction.

### 1.2 Network active attacker (machine-in-the-middle)

The adversary can additionally inject, modify, drop, and
reorder bytes. Examples: malicious BGP hijack, compromised
WiFi access point, state actor controlling the upstream.

**Defenses:**

- Mutual authentication: the handshake binds both sides'
  ML-DSA signatures to the full transcript including the
  ephemeral KEM ciphertext. A MITM trying to substitute its
  own keys produces a transcript that doesn't match what
  either party signed. The Tamarin lemmas `agreement_server`
  and `agreement_client` (machine-checked, v0.1 ceremony)
  capture this mutual-agreement property in the symbolic
  model; see `verification/VERIFICATION_STATUS.md`.
- AEAD with per-direction sequence-counter nonces: any
  modified, replayed, or reordered record fails decryption
  with `CryptoVerify`. The protocol contract is to drop the
  connection on any verify failure — there is no error
  recovery.
- Length-prefix framing rejects oversized records (> 16 KiB)
  before decryption; an adversary cannot exhaust receiver
  memory by sending a giant length prefix.

**Limitations:** an active attacker who terminates the TCP
connection mid-stream is observable to both sides, but they
can't tell whether the drop was malicious or accidental.

### 1.3 Authenticated peer (rogue client or rogue server)

The peer holds a legitimate identity key on the
authorized-keys list (server side) or a legitimate identity
key the client trusts (client side), but tries to do things
outside the authorized scope.

**Defenses (server-side, against rogue client):**

- `[exec] allow` is an exact-match allow-list of commands.
  An authenticated client cannot run `bash -c 'rm -rf /'`
  unless it's literally in the allow-list.
- `[forward] allow` is a `host:port` allow-list. Wildcards
  are off by default; the operator must opt in via
  `[forward] wildcards = true`.
- `[reverse_forward] allow` is a `host:port` allow-list for
  the bind side; the server refuses to bind ports that aren't
  on this list.
- `[filecopy] roots = [...]` is the only filesystem area an
  authenticated client can read or write. Path traversal
  beyond a root is rejected after `canonicalize` (see §3.2);
  on Linux ≥ 5.6 a strict-resolve probe via `openat2(BENEATH)`
  also catches symlink-swap attacks (§3.3).
- `[agent_forward] enable = false` by default. An authenticated
  client cannot force the server to allocate the per-session
  Unix socket without the operator opting in.
- `[shell] enable = false` by default. The server only spawns
  a real `/bin/sh` for clients when explicitly enabled.

**Defenses (client-side, against rogue server):**

- The client refuses to connect if the server's identity
  fingerprint doesn't match what's pinned in `client.toml`
  or in `known_hosts`. There is no automatic trust-on-first-use.
- The agent forwarding socket has mode 0600 and lives in
  `/tmp` (or `$XDG_RUNTIME_DIR`); only processes running as
  the same UID as the client can connect to it.

### 1.4 Server-side process compromise (sibling tenant)

A different process on the server side (different UID or same
UID running unprivileged code) tries to escalate via the
Evelin server's privileges or its open files.

**Defenses:**

- On Linux ≥ 5.13, the server installs a Landlock filesystem
  sandbox immediately after `bind()`, restricting itself to:
  identity key (RO), `authorized_keys` (RO), filecopy roots
  (RW), `/tmp` (RW), `/dev/null` (RW), `/dev/urandom` (RO),
  `/etc/resolv.conf` + `/etc/hosts` (RO). Anything else
  returns `EACCES` from the kernel. Once installed the policy
  cannot be loosened. See §3.4.
- Identity keys can be wrapped with Argon2id +
  ChaCha20-Poly1305 via `evelin-keygen --passphrase-from-env`
  or `--passphrase-from-fd` (v2 file format). A read-only
  copy on disk is useless without the passphrase.
- The current `evelin-hsm` PKCS#11 interface creates Ed25519
  keys for release-manifest signing. It does not hold ML-DSA
  transport identities or sign server handshake transcripts.

**Limitations:** a same-UID attacker who can `ptrace(2)` the
server can read its memory regardless of the sandbox. The
sandbox protects the *filesystem*; for full process isolation,
run Evelin in a container or a dedicated user.

### 1.5 Server-root attacker

An adversary with root on the server can read everything,
including identity keys at rest.

**Defenses (limited; this is the "we lose" case):**

- Wrapped identity keys: a snapshot of the disk is useless
  without the passphrase.
- Release-manifest keys created through `evelin-hsm` are marked
  private, sensitive and non-extractable. This does not protect
  the server's separate transport identity from a root attacker.
- For sessions established before identity-key compromise, the candidate
  handshake model verified secrecy of the session root under its stated
  assumptions. Traffic keys or plaintext retained during a compromise
  require separate incident assessment. See §3.5.

What we *don't* defend against: a root attacker who survives
in place can sign arbitrary handshake transcripts going
forward, until the operator rotates the identity key.

### 1.6 Quantum adversary (future)

An adversary in possession of a sufficiently large quantum
computer to run Shor's algorithm against the public-key parts
of the handshake.

**Defenses:**

- ML-KEM-1024 and ML-DSA-87 are both NIST PQC standards
  (FIPS 203 and FIPS 204) at security level 5. Shor doesn't
  apply.
- ChaCha20-Poly1305 needs only Grover's algorithm to attack;
  Grover gives a square-root speedup, so a 256-bit key has
  effectively 128-bit security against quantum brute force.
  This is well above the current threshold of practicality.

**Caveat:** The cryptographic *primitives* are standard; the
*protocol composition* is Evelin-specific and has been
modeled (but not proven by independent third parties yet).
See `verification/`.

## 2. Out-of-scope adversaries

Evelin does not attempt to defend against:

- Hardware-side-channel attacks (Spectre, Rowhammer, power
  analysis). The cryptographic primitives have constant-time
  implementations in the libraries we use, but Evelin itself
  has not been audited against side-channel leakage.
- Compromise of the authorized-keys file. If an attacker can
  add their key to `authorized_keys`, they are an
  authenticated peer (§1.3) and the policies in §1.3 apply,
  but the attacker chose to be there.
- Endpoint compromise. If the user's laptop is keylogged,
  Evelin doesn't help.
- Traffic-pattern leakage to a passive observer. A nation-state
  observer can correlate request timings with side-channel
  signals (latency, byte counts) to fingerprint applications
  inside the tunnel. We do not pad records or add cover
  traffic.
- Denial of service. A peer can send junk on the wire to fill the AEAD's
  verify path. The 4.5.0 development source enforces `[limits] max_connections`
  and a per-connection `max_concurrent_channels` quota (both default 64).
  Pending, established and orderly-draining mux channels retain admission
  slots. A separate budget with the same configured count is shared by inbound
  server handlers and accepted reverse jobs, including pending channel opens.
  These bounds do not prove a total memory bound for arbitrary caller-retained
  buffers or a bounded teardown deadline for active blocked I/O. Rate and
  concurrency limits do not prevent listener or host saturation.

## 3. Active defenses, by attack

### 3.1 Traffic analysis (size/timing fingerprinting)

**Defense:** none. Records reveal their plaintext length
(modulo 16-byte AEAD tag overhead) and their wire timing.
**Mitigation:** run inside a covert-channel-resistant
overlay (Tor onion service, mixnet) if your threat model
includes traffic analysis.

### 3.2 Path traversal in filecopy

**Defense:** `policy.check()` canonicalizes the requested
path and asserts it lives under one of the configured
`allow_roots`. Strings like `/srv/uploads/../../etc/passwd`
canonicalize to `/etc/passwd`, which doesn't start with any
allow-root → rejected.

**Test:** `crates/evelin-session/src/filecopy.rs::tests::policy_blocks_path_traversal`.

### 3.3 TOCTOU directory-component swap (filecopy)

An attacker who controls the filesystem under `allow_roots`
swaps an intermediate directory for a symlink between
`policy.check()` (which canonicalizes) and the actual write.

**Defense (Linux ≥ 5.6):** `dispatch_filecopy` probes the
destination via `openat2(2)` with
`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`
*before* accepting the channel. Any symlink anywhere in the
path triggers kernel `ELOOP`; the channel is rejected at
`OpenFailure` time, before any byte flows.

**Test:** `crates/evelin-session/tests/filecopy_openat2_adversarial.rs`
constructs a real symlink at an intermediate component and
asserts the upload is refused **and** the
attacker-controlled out-of-root directory is not written to.

**Caveat:** on older kernels and non-Linux, the defense
falls back to v0.1's `canonicalize + O_NOFOLLOW`, which
covers the *final* component but not intermediate symlinks.

### 3.4 Server-process filesystem escape

**Defense (Linux ≥ 5.13):** Landlock filesystem sandbox
installed at server startup. Allow-list:

| Path | Mode |
|---|---|
| identity-key file | RO |
| `authorized_keys` file | RO |
| `[filecopy] roots` | RW |
| `/tmp` | RW |
| `/dev/null` | RW |
| `/dev/urandom` | RO |
| `/etc/resolv.conf`, `/etc/hosts` | RO |
| everything else | denied |

**Test:** `crates/evelin-server/tests/sandbox_blocks_etc_passwd.rs`
spawns `evelin-sandbox-probe`, which installs Landlock and
attempts `read_to_string("/etc/passwd")`. Asserts the read
fails (exit 42 sentinel). On kernels without Landlock LSM,
the test takes a documented skip path (exit 3).

**Caveat:** Landlock is filesystem-only. A seccomp syscall
filter is appropriate v0.3 work; deferred to keep v0.2 ship
in a known-good state.

### 3.5 Forward secrecy across long-lived sessions

If an attacker compromises the AEAD keys mid-session, can
they decrypt earlier traffic from the same session?

**Defense:** HKDF one-way key ratcheting. The record layer
auto-triggers `Aead::ratchet()` when the bytes-since-last-ratchet
counter crosses 1 GiB per direction. Ratchet derives a fresh
ChaCha20-Poly1305 key from the current key bytes via
HKDF-SHA256 with `salt = b"evelin-ratchet-v1"` and
`info = direction_byte || counter_be`. After HKDF extraction the
session clears its raw key field and writes the next key directly
into that field. The record counter resets to zero.

Both ends ratchet at the same logical record boundary —
they each count bytes the same way. If they don't (one side
is buggy), decryption fails loudly with `CryptoVerify`;
silent desync is impossible.

**Test:** `crates/evelin-crypto/src/aead.rs` tests
`ratchet_keeps_both_ends_in_sync`,
`ratchet_breaks_decrypt_if_only_one_side_ratchets`,
`second_ratchet_uses_first_ratchets_key`,
`ratchet_rejects_old_key_for_new_records`, and
`ratchet_matches_directional_wire_vectors`. Plus
`crates/evelin-record/src/lib.rs::tests::auto_ratchet_at_byte_threshold_round_trips`
crosses 8 ratchet boundaries with 32 records, all round-trip.

The symmetric ratchet introduces no fresh secret. Its intended protection
concerns traffic from an earlier epoch after that epoch's key was erased.
Recovery after exposure of a live traffic key requires a new authenticated
session on recovered endpoints with trusted identities. In 4.5.1 development,
Tamarin 1.10.0 (Maude 3.2) verified `v02_ratchet_forward_secrecy` under the
model's pre-handshake identity-compromise boundary while permitting post-ratchet
key and post-handshake identity disclosure. The unit tests exercise key changes
and record authentication. Physical erasure is outside their scope.
[Formal verification results](../verification/VERIFICATION_STATUS.md).

### 3.6 Replay / out-of-order injection

**Defense:** every AEAD record carries a per-direction
sequence-counter nonce. An attacker who replays a captured
record sees the receiver's counter has already advanced past
the captured one; decryption fails. An attacker who reorders
records sees the same failure for the same reason.

**Test:** `crates/evelin-crypto/src/aead.rs::tests::out_of_order_fails_open`.

### 3.7 Long-tail vulnerability classes

**Setuid/setgid/sticky bit on filecopy upload:** masked off by
`SAFE_MODE_MASK = 0o0777`. Tested by
`crates/evelin-session/tests/filecopy_adversarial.rs`.

**Symlink at filecopy destination:** refused with policy error.
Tested by the same suite.

**Disk-quota DoS via filecopy:** undefended; operators must
put `allow_roots` on a quota-ed filesystem.

**Zip-bomb-style DoS in record decompression:** N/A, we don't
do compression.

**Memory exhaustion via huge channel windows:** mux's
per-channel send-window cap and per-frame size cap (16 KiB
on the wire) bound this.

## 4. Cryptographic primitives at a glance

| Primitive | Library | NIST level | Standard |
|---|---|---|---|
| ML-KEM-1024 | `ml-kem` 0.3 (zeroize ON) | 5 | FIPS 203 |
| ML-DSA-87 | `ml-dsa` 0.1 | 5 | FIPS 204 |
| ChaCha20-Poly1305 | `chacha20poly1305` 0.10 | — | RFC 8439 |
| HKDF-SHA512 (handshake) | `hkdf` + `sha2` | — | RFC 5869 |
| HKDF-SHA256 (ratchet) | `hkdf` + `sha2` | — | RFC 5869 |
| SHA-256 (filecopy integrity) | `sha2` | — | FIPS 180-4 |
| Argon2id (passphrase wrap) | `argon2` 0.5 | — | RFC 9106 |

All cryptographic operations happen in zero-`unsafe` Rust;
syscall wrappers go through `rustix` or `landlock`.

## 5. What an external auditor should examine

In rough order of value:

1. The handshake transcript binding in
   `crates/evelin-handshake/`. Specifically: which bytes are
   covered by each side's ML-DSA signature, and whether the
   binding is proper Krawczyk-style (sign-then-AEAD) or
   exposed to the cross-protocol attacks of older designs.
2. The mux protocol in `crates/evelin-channel/src/wire.rs`.
   Specifically: whether the channel-Open / OpenOk / Close
   state machine handles every interleaving safely.
3. The filecopy `dispatch_filecopy` flow including the
   `openat2(BENEATH)` probe ordering. Specifically:
   whether the probe is racy with the actual `safe_create_options().open()`.
4. The HKDF ratchet's `info` parameter, in
   `crates/evelin-crypto/src/aead.rs::Aead::ratchet`.
   Specifically: whether direction + counter is a sufficient
   domain separator (we believe yes; the alternative would
   be transcript-hash-of-rekey, which requires a rekey
   message exchange).
5. The Landlock sandbox allow-list in
   `crates/evelin-server/src/sandbox.rs`. Specifically:
   whether `/dev/urandom` (RO) is too permissive — should it
   be `getrandom(2)` only?
6. The agent-forwarding socket path
   `/tmp/evelin-agent-fwd-<pid>-<chan>.sock` is mode-0600 +
   per-PID. Specifically: whether a UID-collision attacker
   on a multi-tenant box can race the socket creation.

## 6. Confidence ratings

Ratings are 1-5; 5 = independently audited and accepted.

| Subsystem | Confidence | Notes |
|---|---|---|
| ML-KEM-1024 + ML-DSA-87 handshake | 5 | Standard NIST primitives; protocol composition modeled in Tamarin |
| ChaCha20-Poly1305 record + HKDF ratchet | 5 | Unit-tested adversarially; primitives are standard |
| Channel mux | 4 | Tested by integration; no formal model of state machine |
| Agent forwarding (`-A`) | 5 | e2e tested on real handshake |
| PTY raw mode + SIGWINCH | 4 | Code correct; manual interactive test needed |
| Filecopy openat2(BENEATH) | 5 | Adversarial test passes |
| Filecopy resume | 4 | e2e tested; mid-stream interruption simulated |
| Landlock filesystem sandbox | 4 | Skip path documented for kernels without Landlock LSM |
| ProxyJump (`-J`) | 4 | Channel-stream adapter tested |
| Tamarin/ProVerif models | 3 | Not refreshed for v0.2's new channel types |
| Fuzz coverage | 3 | Six targets pass; new surface (resume, ratchet) needs targets |
| Independent third-party audit | 0 | Not yet performed |

## 7. Reporting findings

If you find a flaw, write to `security@securityops.co` with
the steps to reproduce. If the flaw is critical (RCE, key
disclosure, signature bypass) please use PGP-encrypted email.
A fingerprint will be published on the project website.

We will respond within 72 hours, coordinate disclosure
timing, and credit the reporter in the changelog. Findings
that lead to a CVE will be assigned and tracked publicly.
