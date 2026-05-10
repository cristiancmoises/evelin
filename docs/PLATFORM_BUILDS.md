# Evelin v1.8.0 — Platform Build Status

> Honest accounting of which platforms have shipped binaries for
> v1.8.0, which platforms are blocked by source-portability gaps,
> and what the path forward looks like.
>
> **Audience:** operators evaluating Evelin for deployment on a
> non-Linux host, downstream packagers (Homebrew, FreeBSD ports,
> Guix), and the maintainer planning v1.9+ scope.

## Summary

| Platform | v1.8.0 status | Blocker |
|---|---|---|
| Linux x86_64 glibc | **Shipped** (`.tar.gz`) | — |
| Linux x86_64 musl (static) | Recipe shipped, build deferred | none material; CI workflow path |
| Debian / Ubuntu (`.deb`) | **Shipped** (3 packages) | — |
| Fedora / RHEL / Rocky / Alma (`.rpm`) | **Shipped** (3 packages) | — |
| Arch Linux (`PKGBUILD`) | Recipe shipped | none material |
| GNU Guix (`.scm`) | Package definition shipped | works on `x86_64-linux` Guix; non-Linux Guix inherits source portability blockers |
| macOS (Intel + Apple Silicon) | **Not supported in v1.8** | Linux-only primitives in source (Landlock, seccomp, Unix-socket-only IPC, openat2 path-beneath) |
| Windows x86_64 | **Not supported in v1.8** | Same source portability blockers (compilation fails with `tokio::net::UnixStream` / `open_beneath_read` errors); no platform-conditional code path exists |
| FreeBSD | **Not supported in v1.8** | Same source blockers; FreeBSD has Capsicum (a comparable sandbox), but no code path uses it |
| OpenBSD | **Not supported in v1.8** | Same source blockers; OpenBSD has pledge/unveil, no code path uses them |
| NetBSD | **Not supported in v1.8** | Same source blockers |

**The single root cause** for every "not supported" entry is that
the v1.8 codebase makes Linux-specific syscalls (Landlock,
seccomp-bpf, openat2 with `RESOLVE_BENEATH`, Unix domain sockets
in the agent IPC) without `#[cfg(target_os = "linux")]` gating
and without alternative implementations for other OSes. This is
a v1.9+ porting question, not a v1.8 build-system question.

## What we shipped for v1.8.0

### Linux x86_64 glibc — primary

`evelin-v1.8.0-linux-x86_64-glibc.tar.gz` (12.4 MB, 48 files).

FHS-compliant binary release: 6 binaries, libevelin v1 ABI,
man pages, license, audit reports, examples. Installs anywhere
glibc ≥ 2.39 is available (Ubuntu 24.04+, Debian 12+, RHEL 9+,
Fedora 38+).

```bash
URL=https://github.com/cristiancmoises/evelin/releases/download/v1.8.0/evelin-v1.8.0-linux-x86_64-glibc.tar.gz
curl -fsSL "$URL" -o /tmp/evelin.tar.gz
sha256sum -c <(grep linux-x86_64-glibc SHA256SUMS-v1.8.0) < /tmp/evelin.tar.gz
sudo tar -xzf /tmp/evelin.tar.gz -C /opt/
```

### Debian / Ubuntu — `.deb` packages

Three packages, built with `cargo-deb 2.12.1`:

| Package | Size | Depends |
|---|---|---|
| `evelin-server_1.8.0-1_amd64.deb` | 1.2 MB | libc6 (≥ 2.34, ≥ 2.39) |
| `evelin-client_1.8.0-1_amd64.deb` | 905 KB | libc6 (≥ 2.39) |
| `evelin-agent_1.8.0-1_amd64.deb`  | 586 KB | libc6 (≥ 2.34) |

Install:

```bash
sudo dpkg -i evelin-server_1.8.0-1_amd64.deb \
             evelin-client_1.8.0-1_amd64.deb \
             evelin-agent_1.8.0-1_amd64.deb
sudo apt-get install -f   # in case of missing transitive deps
```

`dpkg-deb --contents` confirms each package ships:
- The respective binary in `/usr/bin/`
- Man pages in `/usr/share/man/`
- Doc bundle (CHANGELOG, OPERATOR_RUNBOOK for the server, copyright)
- Systemd unit files (system unit for evelin-server, user unit for evelin-agent)

### Fedora / RHEL / Rocky / Alma — `.rpm` packages

Three packages, built with `cargo-generate-rpm 0.16.1`:

| Package | Size |
|---|---|
| `evelin-server-1.8.0-1.x86_64.rpm` | 1.2 MB |
| `evelin-client-1.8.0-1.x86_64.rpm` | 957 KB |
| `evelin-agent-1.8.0-1.x86_64.rpm`  | 628 KB |

RPM v3.0 binary format. Install on Fedora 38+, RHEL 9+, Rocky 9,
Alma 9:

```bash
sudo rpm -i evelin-server-1.8.0-1.x86_64.rpm \
            evelin-client-1.8.0-1.x86_64.rpm \
            evelin-agent-1.8.0-1.x86_64.rpm

# or via dnf for dependency resolution:
sudo dnf install ./evelin-server-1.8.0-1.x86_64.rpm \
                 ./evelin-client-1.8.0-1.x86_64.rpm \
                 ./evelin-agent-1.8.0-1.x86_64.rpm
```

### GNU Guix — package definition

`packaging/guix/evelin.scm` ships in the source tarball. Builds
from source on `x86_64-linux` Guix. Non-Linux Guix systems
(e.g. Guix-on-Hurd, theoretical) inherit the source portability
blockers documented above.

```bash
# From a Guix system with the file in scope:
guix install -f packaging/guix/evelin.scm
```

### Arch Linux — PKGBUILD recipe

`packaging/arch/PKGBUILD` ships in the source tarball. Maintainer
of the AUR package consumes this; we don't push to AUR ourselves.

## What's blocked: the source-portability story

### The actual errors

When attempting `cargo build --target x86_64-pc-windows-gnu -p evelin-client`:

```
error[E0432]: unresolved import `tokio::net::UnixStream`
   --> crates/evelin-session/src/agent.rs:29:5

error[E0433]: cannot find `UnixListener` in `net`
   --> crates/evelin-session/src/agent.rs:94:32

error[E0425]: cannot find function `open_beneath_read` in module `crate::safe_open`
    --> crates/evelin-session/src/filecopy.rs:1176:43
```

Three categories of blocker:

1. **Unix domain sockets** in agent IPC. Windows has named pipes
   (`\\.\pipe\foo`) which serve the same role; Tokio supports
   them via `tokio::net::windows::named_pipe::*`. The fix is a
   `#[cfg(unix)]` / `#[cfg(windows)]` split with a tiny shim.

2. **`open_beneath_read`** uses Linux `openat2` with
   `RESOLVE_BENEATH` for path-traversal-safe filecopy. macOS and
   the BSDs have no direct equivalent; the closest is FreeBSD's
   Capsicum. The fix is a portable fallback (canonicalise +
   prefix-check) gated to non-Linux platforms, with the
   trade-off that path-traversal protection is application-level
   rather than kernel-enforced.

3. **Sandboxing**: Landlock + seccomp-bpf in `evelin-server`. No
   non-Linux platform has these. macOS has the App Sandbox
   (`sandbox(7)`), FreeBSD has Capsicum, OpenBSD has
   `pledge(2)` + `unveil(2)`. Each requires its own integration.

### What v1.9+ would need

To support Windows + macOS + BSD as first-class platforms:

- New crate `evelin-platform` with `#[cfg]`-gated traits:
  `Sandbox`, `IpcSocket`, `OpenBeneath`. Per-OS implementations.
- Porting `evelin-session::agent` from Unix-socket-specific to
  the trait-based IPC. ~150 LOC.
- Porting `evelin-session::filecopy` to the `OpenBeneath` trait.
  ~80 LOC.
- Porting `evelin-server::sandbox` to the `Sandbox` trait. ~200
  LOC plus per-OS sandbox profiles.
- Per-OS CI workflow (matrix: linux x86_64/aarch64, darwin
  x86_64/aarch64, freebsd x86_64, windows x86_64).
- New `tests/platform_*.rs` per platform exercising the
  sandboxing under hostile inputs.

Total estimate: 2-3 weeks of focused work plus per-OS audit
review. Reasonable scope for v1.9.

### Why we didn't do it in v1.5–v1.8

Linux-only is honest about the design: the threat model bakes in
Landlock + seccomp + audit-log integration, all Linux-specific.
Cross-platform binaries that DON'T have those defenses would be
a different (weaker) product wearing the same name. Better to
defer until the threat model has named-platform variants than to
ship under-defended binaries.

## What an operator on a non-Linux platform can do today

### macOS — run the client over SSH or a Linux VM

The `evelin-client` binary is the only one a typical user needs.
On macOS:

- **Option A**: run a small Linux VM (UTM / Lima / OrbStack) and
  use `evelin-client` from inside it.
- **Option B**: SSH from macOS to a Linux jump host, then run
  `evelin-client` on the jump host.
- **Option C**: wait for v1.9. If your team has volunteers
  willing to do the macOS porting work, the scope is documented
  above.

### Windows — same options as macOS

Plus: WSL2 with a Debian / Ubuntu / Fedora distro runs the .deb
or .rpm directly with no quirks. This is the recommended path
today.

### FreeBSD — port available via FreeBSD Ports tree (when v1.9 lands)

The maintainers of the `security/evelin` port (when created) will
maintain the FreeBSD-specific patches. Until then, FreeBSD users
should not use Evelin v1.x.

### OpenBSD — same as FreeBSD

When the Capsicum / pledge / unveil integration lands in v1.9+,
the OpenBSD ports tree gains a port. v1.x: do not use.

## Reproducing the v1.8 builds

The shipped Linux binaries are produced by the
`.forgejo/workflows/release.yml` workflow (mirrored to GitHub
Actions). Recipe summary:

1. **Linux x86_64 glibc**: `cargo build --release --workspace`
   on Ubuntu 22.04 (matches our minimum glibc target). Strip
   binaries with `strip --strip-unneeded`. FHS-stage as in
   `scripts/release/stage-binary-tarball.sh`. Reproducible
   because `Cargo.lock` is committed and the toolchain is
   pinned via `rust-toolchain.toml`.

2. **Debian packages**: `cargo deb -p evelin-{server,client,agent}`
   from the same Cargo workspace, using the `[package.metadata.deb]`
   sections in each crate.

3. **Fedora packages**: `cargo generate-rpm -p crates/evelin-{server,client,agent}`
   from the same workspace, using `[package.metadata.generate-rpm]`.

4. **Linux x86_64 musl static**: `cargo build --release --target
   x86_64-unknown-linux-musl --workspace` after `rustup target
   add x86_64-unknown-linux-musl`. Produces fully-static binaries
   that run on any Linux distro without glibc compatibility
   concerns. Recipe is in CI; a v1.8 musl tarball was not
   produced as part of this release because the .deb / .rpm
   path covers the major distros and the glibc tarball covers
   the rest.

## Verification

Every shipped artifact has a SHA-256 in `SHA256SUMS-v1.8.0`. Verify
before installing:

```bash
# Fetch checksums:
curl -fsSL https://github.com/cristiancmoises/evelin/releases/download/v1.8.0/SHA256SUMS-v1.8.0 \
  -o /tmp/SHA256SUMS-v1.8.0

# Verify a downloaded artifact:
cd /path/to/downloads
sha256sum -c /tmp/SHA256SUMS-v1.8.0 --ignore-missing
```

The `evelin-multisig-verify` binary (in the binary tarball /
.deb / .rpm) verifies the multisig release signatures over
`SHA256SUMS-v1.8.0`.

## Reporting platform-portability issues

The maintainer's primary repository is on a private Forgejo
instance (`git.securityops.co`). The public read-only mirror is
at `https://github.com/cristiancmoises/evelin`.

Email all issues — including platform-portability requests — to
**`sac@securityops.co`**. There is no public issue tracker;
prefix the subject line `[PORT-WINDOWS]`, `[PORT-MACOS]`, etc.
for portability-specific reports so they triage cleanly.

— SecurityOps, May 2026
