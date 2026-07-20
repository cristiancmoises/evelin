# Governance

This document describes how Evelin is run and how decisions get made. It is
deliberately short because the model is simple.

## Project model: single maintainer (BDFL)

Evelin is founded and maintained by **Cristian Cezar Moisés / SecurityOps**
(`sac@securityops.co`), who is the sole maintainer and has final say on all
project decisions: code, protocol, releases, licensing, and this document.

The primary source repository lives on a private Forgejo instance
(`git.securityops.co`) accessible only to the maintainer. A read-only public
mirror is published at `https://github.com/cristiancmoises/evelin` for review.
There is no public issue tracker — all contact goes through
`sac@securityops.co`.

## How decisions are made

- The maintainer reviews every proposed change and decides what merges.
- Security-sensitive and protocol-affecting changes get the strictest review.
  The v2 protocol work is the reference for the bar: changes to the wire
  format must keep negotiated material inside the signed handshake transcript,
  and behaviour changes are test-locked before release.
- Security fixes go through the same code review and CI process as every
  other change — there is no hotfix bypass (see `SECURITY.md`).
- When a shipped release turns out to contain an incorrect claim or a defect,
  the correction is published, not buried — see `docs/V4_0_0_ERRATA.md` and
  the correction history in `CHANGELOG.md`.

## Reporting bugs

Email `sac@securityops.co`. There is no public issue tracker, so email is the
route for bug reports and general questions alike. Include the version you
run, your platform, and what you observed versus what you expected.

## Reporting vulnerabilities

Never report security issues in any public channel. Follow `SECURITY.md`:

- Email `sac@securityops.co` with the subject prefix `[SECURITY]`.
- Plaintext is acceptable for initial contact; a PGP key fingerprint is
  published at `https://securityops.co/.well-known/pgp/security.asc`.
- The project follows a 90-day disclosure window measured from
  acknowledgment, credits reporters unless they request anonymity, requires
  no NDA, and will not pursue legal action against good-faith reporters.

## Proposing features

Describe the problem before writing code. Email `sac@securityops.co` with
what you are trying to do and why the current release cannot do it. The
maintainer will tell you whether the direction fits the project before you
invest in a patch — protocol-affecting proposals in particular may be
declined regardless of implementation quality.

If you do contribute code, the terms in `NOTICE` apply: your contribution is
licensed under the same dual-license terms as the rest of the project, and
significant contributions may be acknowledged in the `CHANGELOG` and the
contributors list.

## Release discipline

- Every release tarball ships with a `SHA256SUMS` file; verify with
  `sha256sum -c SHA256SUMS`.
- Release signing (PGP by a project release key) is planned but **not yet
  implemented** in the CI release process
  (`.forgejo/workflows/release.yml`); releases are currently verified by
  their `SHA256SUMS` checksums only.
- Per-release audit reports ship, checksummed, with each release's artifacts;
  the current report lives in `docs/` (for v4.1, `docs/V4_1_AUDIT_REPORT.md`).
- The full per-version history is in `CHANGELOG.md`.

Evelin is self-released: there has been no paid third-party cryptographic
audit, and release notes state limitations rather than omit them. That
honesty policy is a governance rule, not a style preference — claims about
the software must be verifiable against the shipped source and its audit
record.

## Path to additional maintainers

There is no formal process. Sustained, high-quality contributions — code,
review, security findings — are how trust accumulates. Granting any level of
maintainer access is at the sole discretion of the current maintainer, and
the single-maintainer model stands until that explicitly changes.

## Changes to this document

The maintainer may change this document at any time. The version in the
repository is authoritative.
