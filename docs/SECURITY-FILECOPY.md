<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Filecopy security model

This document is the threat model for `evelin-session::filecopy`,
the SCP-style file-transfer subsystem. It exists so that
operators, reviewers, and future auditors have an explicit list
of what the code does and does not protect against.

## 1. Trust boundaries

```
   ┌────────────┐        encrypted (AEAD)         ┌────────────┐
   │  client    │────────────────────────────────▶│  server    │
   │  process   │      ChaCha20-Poly1305 over     │  process   │
   └────────────┘   ML-KEM/ML-DSA-authenticated   └────────────┘
        │                  Evelin tunnel                 │
        ▼                                                ▼
   client local fs                              server local fs
                                                (subject to filecopy
                                                 policy)
```

The transport is already authenticated and confidential. Both
sides know each other's identities through ML-DSA-87 fingerprint
pinning. **The file-transfer subsystem does *not* need to
re-authenticate or re-encrypt** — those properties are inherited
from the underlying handshake + record layer.

What filecopy itself adds:

1. End-to-end **integrity** beyond the AEAD (which only covers
   bytes-on-the-wire). The AEAD will catch a tampering attacker
   in transit but not a corruption introduced by the disk
   between sender's fread() and receiver's write(). Filecopy
   adds a SHA-256 hash computed on each side over the bytes that
   crossed the application boundary and refuses to commit on
   mismatch.
2. **Operator-controlled authorization** of *which* paths a
   peer can read or write. The handshake says "this is Alice";
   the policy says "Alice can read /srv/data and write to
   /srv/uploads". These are different questions.

## 2. Threat actors

We assume the following capabilities for the threat actor:

| Actor | Network | Filesystem (server) | Filesystem (client) | Auth |
|-------|---------|---------------------|---------------------|------|
| **Network attacker** | active MITM | none | none | — |
| **Authenticated peer** | full duplex | only via filecopy ops | full | has a key on `authorized_keys` |
| **Privileged attacker on server** | n/a | full read/write *outside* server's evelin user | n/a | n/a |

The relevant adversary for filecopy is the **authenticated peer**
— a legitimate Evelin client that's been added to
`authorized_keys` but is now misbehaving (compromised key, rogue
employee, supply-chain compromise of a tool that holds an
identity key).

## 3. Concrete defenses, by attack class

### 3.1 Path traversal (`../../../etc/passwd`)

Defense: `policy.check()` canonicalises the requested path
*before* any open. For uploads the parent is canonicalised; for
downloads the file itself is canonicalised. The result must
have a `Path::starts_with` relationship to one of the configured
`allow_roots`.

A request like `/srv/uploads/../../etc/passwd` canonicalises to
`/etc/passwd`, fails the prefix check, and is rejected with
`OpenFailure(reason_code=1, "filecopy denied: …")`. The channel
is rejected at open time — the rest of the protocol never runs.

Test: `upload_path_traversal_is_rejected` in
`crates/evelin-session/tests/filecopy_adversarial.rs`.

### 3.2 Symlink swap at destination (TOCTOU)

Defense: two layers.

- **Layer 1:** `policy.check()` for both upload and download
  refuses if `symlink_metadata` reports the path is a symlink.
  This catches the "operator pre-installed a symlink" case
  cleanly, with an `OpenFailure` before any data flows.
- **Layer 2:** The server's actual `open()` for the upload's
  scratch file uses `O_NOFOLLOW`. Even if the symlink test
  raced with a swap immediately afterward, the kernel would
  refuse to follow the symlink — `open(2)` fails with `ELOOP`.

Tests: `upload_refuses_when_destination_is_a_symlink`,
`policy_blocks_path_traversal`.

### 3.3 Concurrent filesystem race (TOCTOU on directory components)

Defense (v0.2): on Linux ≥ 5.6, the filecopy dispatcher probes
the destination via `openat2(2)` with the `RESOLVE_BENEATH |
RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` flag set, *before*
accepting the channel. The kernel refuses to follow any symlink
anywhere on the path, and refuses any path component that
escapes the starting directory fd. A symlink that an attacker
swaps in for an intermediate directory between
`policy.check`'s canonicalize step and the actual open is
rejected with `ELOOP` and the channel dies at OpenFailure
before any byte flows. We use `rustix::fs::openat2` so the
syscall is invoked without `unsafe` in our code.

On older kernels and non-Linux, the dispatcher logs once and
falls back to the v0.1 defense (canonicalize + `O_NOFOLLOW` on
the destination's `.tmp` file). The fallback is still strong
against the most common case (final-component symlink swap)
but doesn't cover the directory-component swap.

Test: `crates/evelin-session/tests/filecopy_openat2_adversarial.rs`
constructs a real symlink at an intermediate component and
asserts the upload is refused, with the attacker-controlled
out-of-root directory unmodified.

### 3.4 Setuid / setgid / sticky bit escalation

Defense: `SAFE_MODE_MASK = 0o0777`. Any client-supplied mode is
ANDed with this mask before being applied — setuid (04000),
setgid (02000), and sticky (01000) bits are silently stripped.

Test: `upload_with_setuid_bit_strips_it` (asks for 04755,
asserts 0755 on disk).

### 3.5 Partial-write corruption on crash

Defense: writes happen to a `.tmp` file in the destination
directory. After all bytes are received and the digest verified,
the tmp file is `fsync`'d, then atomically `rename()`'d to the
final name, then the parent directory is `fsync`'d. Any of these
steps failing leaves the destination path either:

- untouched (if rename hasn't run yet), or
- pointing at a complete, fsync'd file (after rename returns).

The destination never observably contains a half-written file.

Test: `corrupted_upload_leaves_destination_path_untouched`
asserts that no `.evelin.*.tmp` files remain after a successful
upload (proves cleanup), and the file content matches.

### 3.6 Digest-mismatch poisoning

Defense: the receiver's `Success` reply to the trailing `sha256`
request is sent **only after** the rename has completed. If the
client's reported digest doesn't match what the server actually
hashed during streaming, the server replies `Failure`, deletes
the .tmp, and the destination is never created.

The client treats `Failure` as a hard error and returns
`PeerRejected`; on the client side, the partial copy is the
local source file, untouched.

### 3.7 Resource exhaustion

Defenses:

- `MAX_FILE_SIZE = 16 GiB` hard cap on declared upload size,
  enforced server-side before any bytes are accepted. Larger
  declared sizes return `PolicyDenied`.
- 30-second idle timeout on inbound data: if the peer goes silent
  mid-upload, the server frees the .tmp and aborts.
- Per-channel mpsc backpressure: the mux's per-channel queue is
  bounded at 32 chunks of ≤14 KiB each, so a single rogue channel
  cannot consume more than ~448 KiB of server memory at once.
- Connection-level concurrency cap via the server's
  `[limits] max_connections` semaphore.

### 3.8 Constant-time digest comparison

Defense: `constant_time_eq_32` compares the 32 byte digest with a
loop that XORs every byte and only branches on the cumulative
result. This avoids timing channels for the digest comparison.
(SHA-256 is not a MAC — the AEAD already provides the
authenticated-channel guarantee — but the constant-time
comparison is the right practice regardless.)

## 4. What is NOT protected

Listed honestly so a real auditor doesn't have to discover them:

- **TOCTOU on directory components on non-Linux or pre-5.6 Linux.**
  The `openat2(RESOLVE_BENEATH)` defense (§3.3) covers this on
  Linux ≥ 5.6 only. On older kernels, FreeBSD, macOS, etc., the
  fallback path doesn't catch directory-component swap.
  Mitigation on those platforms: don't put writable
  subdirectories inside an `allow_root` for untrusted peers.
- **Disk-quota DoS.** A peer who is allowed to upload can fill
  the destination filesystem. Operators should put `allow_roots`
  on a dedicated filesystem with a quota.
- **Cryptographic file integrity at rest.** Once written, the
  file is just bytes on disk; if an OS-level attacker modifies
  it, filecopy doesn't notice.
- **Audit logging.** The current code logs at `tracing::warn!`
  for refusals and `tracing::info!` for successes; that's not a
  full forensic-grade audit log.

## 5. Validated against (test list)

All in `crates/evelin-session/tests/filecopy_adversarial.rs`:

| Test | Asserts |
|------|---------|
| `upload_refuses_when_destination_is_a_symlink` | symlink at destination → `Err`; symlink target file unchanged |
| `upload_with_setuid_bit_strips_it` | client-requested mode 04755 → on-disk 0755; setuid bit cleared |
| `corrupted_upload_leaves_destination_path_untouched` | clean upload leaves no `.evelin.*.tmp` files |
| `upload_outside_allowed_root_is_rejected` | path outside `allow_roots` → `Err`, file not created |
| `upload_path_traversal_is_rejected` | `../escape` traversal → `Err`, escape file not created |

Plus the round-trip test in `tests/filecopy_e2e.rs`:

| Test | Asserts |
|------|---------|
| `filecopy_upload_then_download_roundtrip_over_real_tcp` | full handshake → mux → upload → download with byte-for-byte and SHA-256 verification |

## 6. Re-running the audit

```
bash scripts/audit.sh
```

Output is captured to `verification/runs/audit.log`. The script
captures the full transitive dep tree always, and additionally
runs `cargo-audit` and `cargo-deny check` if those tools are
installed. A clean run for v0.1.0 will say:

```
cargo-audit: OK (no advisories)
cargo-deny advisories: OK
```

For each new release, the audit log goes into
`verification/runs/` and is referenced from
`verification/VERIFICATION_STATUS.md`.
