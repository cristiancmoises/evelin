# Frequently asked questions

These answers describe **4.5.0 development (UNRELEASED)** as of 2026-09-06.
The published stable download remains **4.4.0**. See the current
[security policy](../../SECURITY.md) for assurance limits.

## General

### What is Evelin?

An authenticated remote-access tunnel written in Rust. The transport uses
ML-KEM-1024 key encapsulation, ML-DSA-87 signatures, ChaCha20-Poly1305 records
and HKDF-SHA-512 key derivation. The workspace has 21 crates, including the
Linux diagnostic command. See [architecture](architecture.md).

### Is it compatible with SSH, and should I replace OpenSSH?

Evelin uses its own wire protocol and identities. SSH clients, SSH keys and
SFTP are not interchangeable with Evelin. Similar command names do not imply
interoperability or equal operational maturity. Evaluate the features and
assurance your deployment needs and retain an independent recovery path.
The project has no matched current measurement establishing that Evelin is
faster than OpenSSH. See [comparison](../../COMPARISON.md).

### Why post-quantum authentication?

ML-DSA authenticates the peers with a post-quantum signature scheme as well as
using ML-KEM for key establishment. Evelin uses pure ML-KEM, without a classical
hybrid backstop. A break in that key-establishment scheme is therefore a
material risk; algorithm selection does not prove the implementation secure.
See the [threat model](../THREAT-MODEL.md).

## Protocol and trust

### What are protocol v1 and v2?

The default is v1. Set `max_protocol_version = 2` on both peers to opt into
transcript-bound capability negotiation. v2 negotiates frame size between
16 KiB and 1 MiB; the shipped v1 build default is 1 MiB. `max_frame_kib` tunes
the v2 offer and must be a power of two in that range. Upgrade the server first:
a v2-capable server accepts v1 clients, while a v2 client requires a v2 server.
`REKEY` is reserved; negotiating its bit does not execute an asymmetric rekey.
See [extensions](extensions.md).

### What do ratcheting and resumption provide?

The record layer derives and replaces direction keys with a one-way HKDF
ratchet after its byte threshold. This does not add fresh ML-KEM entropy or
provide recovery after compromise of a current direction key. Ticket-sealing
and resumption primitives also exist in the tree; their existence does not
establish a complete production reconnect path. The shipping connection flow
still performs its authenticated handshake. Application 0-RTT is not enabled.
See [architecture](architecture.md) and the
[0-RTT assessment](../THREAT_MODEL_0RTT.md).

### Is there automatic trust on first use?

No. Verify the server fingerprint independently and pin it in the client
configuration or known-hosts store before connecting. `evelin-keyscan` only
reports the identity observed on the network; it does not authenticate that
observation. The server authorizes client fingerprints through `authorized_keys`.
Fingerprints are SHA-256 of the encoded ML-DSA-87 public key, rendered as 64
hexadecimal characters. See [getting started](getting-started.md).

### Does exec interpret quoted arguments, and is stderr separate?

The server uses whitespace splitting and matches the resulting `argv[0]`
against an exact executable allowlist. It does not parse shell quoting, escape
sequences, pipelines or substitutions. Remote command stdout and stderr share
the channel and are emitted on client stdout. The client's own logs use stderr.
For example, quotes inside a remote command string do not preserve an argument
containing spaces. See `crates/evelin-session/src/exec.rs`.

### What changes when a session is canceled?

In the 4.5.0 source, canceling record send/flush makes that sender unusable;
further sends and flushes fail, and the transport must be discarded. The guard
does not itself close the socket or resume a partially written record. Remote
shell closure stops async input forwarding and restores the terminal; the
standalone CLI can exit even if its dedicated stdin reader remains blocked.
Mux teardown closes pending channels.
Linux server PTY cleanup targets members of that PTY session through pidfds,
including jobs in separate process groups. It does not claim to kill arbitrary
descendants that deliberately create a new session. Agent-forwarding cleanup
also revokes established forwarded connections.

## Security posture

### Has a third party audited or certified the complete implementation?

No completed independent audit or certification of the complete current
implementation is established by the checked repository evidence. Internal
reviews, tests, primitive standards and diagnostic output are separate forms
of evidence with narrower scope. Consult [SECURITY.md](../../SECURITY.md).

### Is Evelin formally verified?

The repository includes formal models and status documents. A model assertion
is not a proof about all production code, and historical claims require the
matching tool versions, model inputs and verification receipts. Do not infer
current machine-checked results from a lemma count or an old release note.
See [verification status](../../verification/VERIFICATION_STATUS.md).

### What does Evelin not protect against?

Compromised endpoints can expose plaintext and signing keys. The protocol does
not hide traffic lengths or timing with padding or cover traffic. Rate limits
do not eliminate denial of service. Memory safety and cryptographic library
choices do not establish whole-program side-channel resistance. Platform and
service configuration affect sandbox enforcement. See the
[threat model](../THREAT-MODEL.md) and [Linux integration](linux-integration.md).

### How do I report a vulnerability?

Follow [SECURITY.md](../../SECURITY.md); the project contact is
`sac@securityops.co`. Do not rely on old documentation for response deadlines,
bounty promises, disclosure windows or a signing-key fingerprint.

## Platforms and installation

### Which platforms have release artifacts?

Stable 4.4.0 provides Linux, Android, FreeBSD, macOS and Windows artifacts with
different command sets and validation limits. A cross-compiled binary is not
proof of runtime testing or equivalent sandbox support. Linux fixed exports
are platform-specific. See the [platform matrix](../PLATFORM_BUILDS.md) for
exact availability and the status of 4.5.0 development builds.

### Is Evelin already accepted into distribution repositories?

The project-owned native source recipes are local development work. Building a
package, publishing a project channel, or pushing a fork does not establish
official distribution acceptance. Follow the status and human review gates in
the [packaging documentation](../../packaging/README.md). The Guix `evelin-bin`
recipe installs a prebuilt stable archive; the new [source recipe and Shepherd
service](../../packaging/guix/README.md) are separate.

### Does the Guix source package support every fixed-export operation?

No. Strict producer executable pinning rejects writable path ancestors, which
includes a typical mode-1775 `/gnu/store`. This optional operation fails closed
on that layout; do not chmod the store or weaken the check. Ordinary client,
server and optional Shepherd service behavior is separate from this limitation.
See [GNU Guix packaging](../../packaging/guix/README.md).

### Does evelin-linux enable kernel acceleration?

No. It probes loopback TCP, TCP_NODELAY and AsyncWrite vectored capabilities
and reports implementation status. It does not probe Landlock/seccomp
enforcement or kernel offload availability.
It does not install modules, modify global settings, or make AF_ALG, kTLS,
XDP or io_uring part of the transport merely because the kernel exposes them.
No throughput improvement follows from a capability check alone. See
[Linux integration](linux-integration.md).

### Can I receive a fixed backup export without remote exec?

Yes. Stable 4.4.0 introduced Linux-only `fixed-export`, disabled by default and
served by a dedicated instance. It supports PostgreSQL custom dumps and a
restricted Forgejo pax archive. Both ends require enforced pre-runtime
Landlock; the receiver verifies and commits a private staging file before
publication. A Forgejo data archive alone is not a complete backup. See
[fixed exports](fixed-export.md) for policy, descriptors, time limits and recovery.

## Keys, SDKs and contributions

### Can I keep identities in an agent or hardware device?

The agent can load passphrase-wrapped identities and provide client signatures
over a Unix socket. The current `evelin-hsm` interface does not provide
ML-DSA transport signing; release-signing capabilities are a separate interface.
Its Ed25519 key template explicitly requests private, sensitive,
non-extractable token objects and its SoftHSM test checks anonymous lookup
denial after logout. Do not infer transport HSM support or hardware validation
from that release-signing test.

### Which SDKs exist?

The `sdk/` tree contains Rust and C interfaces and multiple language bindings.
Their maturity and versioning differ from the CLI release. Consult the relevant
component README and tests. The Rust hello example requires an independently
verified server fingerprint and fails closed if it is absent or invalid; see
[the Rust SDK](../../sdk/rust/README.md). A binding manifest or successful
cross-compilation alone does not establish a working application integration.

### What license and contribution rules apply?

Read [LICENSE-AGPL-3.0](../../LICENSE-AGPL-3.0), [NOTICE](../../NOTICE) and
[CONTRIBUTING.md](../../CONTRIBUTING.md) for the actual terms and DCO requirement.
Dependency and imported packaging files can carry additional notices. The
responsible contributor must provide any required human review and attestation;
automation cannot sign their DCO or invent their approval. Distribution policies
can impose additional restrictions on automated contributions.
