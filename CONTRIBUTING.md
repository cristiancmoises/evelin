# Contributing to Evelin

Evelin is a post-quantum secure tunnel (ML-KEM-1024 + ML-DSA-87 +
ChaCha20-Poly1305) written in Rust. Contributions are welcome, with two
caveats up front: the project has a strict claims policy (see below), and
every change must satisfy the same validation gates — there is no fast path, not
even for the maintainer (see `SECURITY.md`).

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development environment

Use Rust 1.93.0. The repository pins the toolchain in
`rust-toolchain.toml` (channel `1.93.0`, components `rustfmt` and `clippy`,
minimal profile), so a stock `rustup` picks the right thing automatically
when you build inside the repo. The workspace declares a minimum Rust version of 1.87
(`rust-version` in the workspace `Cargo.toml`).

For the full local gate run you also need:

```sh
rustup target add x86_64-unknown-linux-musl
sudo apt-get install musl-tools          # or your distro's equivalent
cargo install cargo-audit --locked --version 0.22.2
cargo install cargo-deny  --locked       # optional but recommended
```

The blocking audit uses Python 3 to read the scanner report. Maintenance notices
appear on stderr. A finding exits with status 1. A failed scan or unreadable
report exits with status 2.

The tracked `Cargo.lock` fixes dependency resolution for releases. Use
`--locked` for validation and update the lockfile deliberately with dependency
changes.

## Building and testing

```sh
cargo build --locked --workspace --features evelin-server/pty-shell,evelin-session/pty-shell
cargo test --locked --workspace --release --features evelin-server/pty-shell,evelin-session/pty-shell
```

The CI definition tests the release profile with PTY support. Use the same
profile and features locally. `docs/AUDIT-CHECKLIST.md` maps security properties to
specific tests if you want to run a focused subset.

## Gates your change must pass

The workflow in `.forgejo/workflows/ci.yml` defines push and pull-request
checks. Execution requires Actions to be enabled, available runners, and the
documented tool and runtime-notice inputs. The workflow file alone does not
establish that hosted checks ran. Run these gates locally before submitting;
the commands below also reject compiler warnings:

```sh
# 1. Formatting — no diffs allowed
cargo fmt --all -- --check

# 2. Clippy — warnings are errors
RUSTFLAGS="-D warnings" cargo clippy --locked --workspace --all-targets \
  --features evelin-server/pty-shell,evelin-session/pty-shell -- -D warnings

# 3. Tests — release mode, whole workspace
RUSTFLAGS="-D warnings" cargo test --locked --workspace --release \
  --features evelin-server/pty-shell,evelin-session/pty-shell

# 4. Release build on the musl target (produces the shipped binaries)
RUSTFLAGS="-D warnings" cargo build --locked --release --bins \
  -p evelin-server -p evelin-client -p evelin-agent -p evelin-linux \
  --target x86_64-unknown-linux-musl \
  --features evelin-server/pty-shell,evelin-session/pty-shell
RUSTFLAGS="-D warnings" cargo rustc --locked --release -p evelin-capi --lib \
  --crate-type staticlib --target x86_64-unknown-linux-musl \
  --features evelin-session/pty-shell,evelin-handshake/io

# 5. Dependency advisories — fails on any unresolved RUSTSEC advisory
scripts/cargo-audit-blocking.sh
```

A PR that fails any of these will not be merged. Because `RUSTFLAGS` makes
all rustc warnings hard errors in these local commands, an "ordinary" warning that slips past
fmt and clippy still fails the build.

## The claims policy

Every factual statement in this repository — docs, comments, commit
messages, benchmark numbers — is held to a claims policy (see `CHANGELOG.md`
and `COMPARISON.md`): numbers must be measured or derived from constants,
comparative performance claims require a same-host benchmark, and known
weaknesses are stated plainly rather than omitted. Concretely, for your
contributions:

- Do not write "faster", "hardened", "secure against X", or any number you
  did not measure or derive yourself. If you measured it, say how (host,
  build flags, run count).
- Commit messages describe what the change does, verified against the code
  in the commit — not what you hope it does.
- If your change has a security-relevant property, add or reference the
  test that demonstrates it in `docs/AUDIT-CHECKLIST.md`. If there is no
  test, list it there as a gap rather than claiming it.

## Code standards

- **Keep `unsafe` at explicit system boundaries.** Protocol/codec modules
  use `#![forbid(unsafe_code)]`. The C ABI and specific Linux process,
  descriptor and backend-helper operations require audited unsafe blocks.
  Keep each block narrow, document its safety invariants, and use safe
  wrappers where available; do not claim the whole workspace is unsafe-free.
- **Zeroize secrets.** Private keys, shared secrets, session keys, and
  ticket secrets must be wiped when dropped. Follow the existing `zeroize`
  patterns in `crates/evelin-crypto`, `crates/evelin-keys`, and
  `crates/evelin-ticket`.
- **Constant time.** Comparisons involving secret material or digests must
  not branch on secret data. See `crates/evelin-keys/src/ct_match.rs` and
  `constant_time_eq_32` in `crates/evelin-session/src/filecopy.rs` for the
  house style; `docs/AUDIT-CHECKLIST.md` (section E) records what is
  enforced and what is delegated to the RustCrypto upstreams.
- **New dependencies need justification.** The dependency policy is
  `deny.toml`: licenses must be on the allow-list (MIT, Apache-2.0, BSD,
  ISC, MPL-2.0, and similar permissive licenses), crates must come from
  crates.io (unknown registries and git sources are denied), and `md-5`,
  `sha1`, `rust-crypto`, `openssl`, and `openssl-sys` are banned outright.
  Run `cargo deny check` before proposing a dependency change, and say in
  the PR what the dependency buys that the existing tree does not.
  Advisory ignores in `deny.toml` and `scripts/cargo-audit-blocking.sh`
  require a written justification.
- **SPDX headers.** New source files start with
  `// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial`
  (comment syntax as appropriate for the file type).

## How to send changes

The primary repository lives on a private Forgejo instance
(`git.securityops.co`); a public mirror is at
`https://github.com/cristiancmoises/evelin`. There is no public issue
tracker (see `SECURITY.md`).

1. **Talk first for anything non-trivial.** Email `sac@securityops.co`
   with a short description before writing a feature. This avoids wasted
   work on changes that conflict with the protocol design or the scope of
   the project. Typo fixes and small, obviously-correct patches can skip
   this step.
2. **Send the change** as a pull request against the GitHub mirror, or as
   a patch (`git format-patch`) by email to the same address.
3. **In the PR or mail, state**: what the change does, how you tested it
   (which of the gates above you ran), and — for behavior changes — which
   docs you updated.

Keep changes focused: one logical change per PR. Refactoring and behavior
changes go in separate commits.

## Developer Certificate of Origin

Every commit must be signed off:

```sh
git commit -s
```

The `Signed-off-by: Your Name <you@example.com>` trailer certifies that
you wrote the change or otherwise have the right to submit it under the
project's license, per the Developer Certificate of Origin 1.1
(<https://developercertificate.org>). Use a real name and a reachable
email address. Unsigned commits will be asked to be redone.

## Licensing of contributions

Evelin is dual-licensed: AGPL-3.0-or-later by default, with a commercial
license available from the copyright holder. Read `NOTICE` before
contributing — it is the authoritative statement.

The DCO sign-off establishes that you have the right to submit the change under
the project's indicated open-source license. It does not transfer your
copyright and does not, by itself, give Security Ops the right to offer your
contribution under a proprietary commercial agreement. Until the project and
contributor execute a separate contribution agreement containing an adequate
commercial-relicensing grant, the contribution must be treated as AGPL-only
for commercial-option accounting. Maintainers must track that boundary and
must not represent ungranted third-party rights as commercially licensed.

If you want a contribution considered for both license options, contact
`sac@securityops.co` before submission to arrange explicit written terms. If
you do not want to provide such a grant, an otherwise acceptable AGPL
contribution may still be considered, but it cannot be included in a
commercially licensed build without resolving the rights separately.

## Reporting security issues

Do not open a public PR for a vulnerability. Email `sac@securityops.co`
with the subject prefix `[SECURITY]` and follow `SECURITY.md` — it defines
the disclosure window, what is in and out of scope, and the CVE process.
