# Security policy

[Português brasileiro](docs/pt-br/SECURITY.md)

## Reporting

Send vulnerability reports to `sac@securityops.co` with the subject prefix
`[SECURITY]`. Include the affected version or commit, the configuration needed
to reproduce the issue, expected and observed behavior, and a minimal reproducer.
Remove private keys, tokens, private fingerprints, customer data and unrelated
infrastructure details. Request an authenticated encryption key before sending
sensitive exploit material. Do not disclose an unfixed vulnerability in a public
issue or pull request.

The canonical source is <https://git.securityops.co/cristiancmoises/evelin>.
The known public GitHub mirror is
<https://github.com/cristiancmoises/evelin>. A mirror is a distribution
copy; the canonical project controls releases and security coordination.

## Disclosure and identifiers

The project uses a 90-day coordinated disclosure window starting when a report
is acknowledged. Extensions for upstream fixes or coordinated operator upgrades
should be agreed and recorded with the reporter. Public advisories belong in
`docs/advisories/` and the changelog, with reporter credit when authorized.

For issues warranting a CVE, coordinate with an appropriate CNA. This policy does
not establish a CNA registration, promise an assignment deadline, or claim an
independent assessment. No monetary bounty is promised.

## Implementation and trust boundary

Evelin implements ML-KEM-1024 key exchange, ML-DSA-87 identity authentication and
ChaCha20-Poly1305 records in userspace. An authorized identity receives the
operations allowed by the server configuration. A root management configuration
therefore grants substantial authority to every identity allowed to use it.

Clients must authenticate the intended server with existing trusted fingerprints.
There is no plaintext fallback or automatic first-connection trust. Preserve
identity keys, authorized keys and trust pins across upgrades. Obtain new pins
through an independently trusted channel before adding them.

Protocol v1 remains the default. Protocol v2 capability negotiation is opt-in and
transcript-bound; record-size limits must be negotiated and enforced. Fixed
exports are a separate application channel, disabled by default, requiring a
dedicated Linux instance and enforced Landlock ABI v3. See the
[fixed-export guide](docs/en/fixed-export.md) for the producer pinning, resource
limits, validation and durability requirements.

Cryptography, policy, passphrase handling and identities remain in userspace.
The optional `evelin-linux` tool measures stock Linux socket interfaces; it is
not a kernel module. No experimental kernel component is installed by ordinary
packages. A compiled non-Linux server does not establish equivalent sandbox
coverage or production validation on that platform.

## Findings in scope

- Authentication bypass, transcript alteration, downgrade, replay, nonce or
  sequence misuse, ratchet/rekey errors, and unauthenticated data delivery.
- Exposure of identities, passphrases, session keys, plaintext or ticket secrets.
- Policy bypasses in commands, shells, file copy, forwarding, agents, fixed
  exports, path handling, backend pinning and resource limits.
- Malformed-input crashes, memory amplification, deadlocks, cancellation errors,
  descriptor/process leaks and failures to terminate disconnected sessions.
- Memory safety at the C ABI and explicit Linux process, descriptor and helper
  boundaries. Protocol modules forbid unsafe Rust; the whole workspace does not.
- Release verification, artifact substitution, dependency/provenance errors,
  package ownership problems and loss of trust state during upgrade or rollback.

Physical attacks and deliberately authorized operator actions are outside the
transport's protection boundary. Configuration defects and unclear guidance are
still useful reports; they should not be dismissed by calling all failures
operator error.

## Validation and limitations

Consult the exact release's validation, provenance, SBOM and benchmark artifacts.
They identify the source, toolchains, commands, exit codes and configurations
actually tested. Cross compilation and version output are not end-to-end
platform validation. Benchmarks apply only to their recorded conditions.

Development review, dependency scanning, tests and model checking have distinct
scopes. The project does not claim an independent cryptographic audit, FIPS
certification, or a formal proof of the deployed implementation. Historical
models and reports retain their original scope; their presence does not certify
a newer commit.

In 4.5.1 development, Tamarin 1.10.0 (Maude 3.2,
`scripts/run-formal-models.sh tamarin` exit 0) verified all 15 primary lemmas
and all 6 v2 lemmas after correcting the omitted pre-handshake
identity-compromise and pre-verification active-key-disclosure hypotheses in
`v02_ratchet_forward_secrecy` and `v02_filecopy_content_integrity` (without
changing any protocol rule; counterexample review confirmed no Rust
implementation defect). ProVerif 2.05 verified all 10 primary queries and all 4
v2 queries. These symbolic results do not prove the Rust binaries or physical
key erasure.
[Model, results and assumptions](verification/VERIFICATION_STATUS.md).

The signer registry currently contains explicitly marked placeholder identities.
Those entries cannot authenticate releases. Do not treat a checksum, a dry-run
signature, or an unverified key as publisher authentication. Release metadata
must state whether an established trusted identity actually signed its assets.
The Ed25519 SBOM helper is separate from the ML-DSA-87 multisignature mechanism.
The multisignature wrapper requires the cryptographic verifier and fails when
it is unavailable.

## Maintainer commitments

Apply the same documented review and validation gates to security fixes as to
other changes. Preserve attribution, report failed or unexecuted checks, and do
not invent reviewer approval, legal sign-offs, audits or certifications. Do not
pursue legal action against good-faith reporters following this policy or require
an NDA as a condition of receiving a report. Contribution and licensing rules
are in [CONTRIBUTING.md](CONTRIBUTING.md) and [NOTICE](NOTICE).
