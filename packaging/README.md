# Evelin 4.4.0 packaging

[Português brasileiro](README.pt-BR.md) · [Platform builds](../docs/PLATFORM_BUILDS.md)

Release artifacts are published with SHA-256 manifests at the
[canonical Forgejo release](https://git.securityops.co/cristiancmoises/evelin/releases/tag/v4.4.0)
and [GitHub mirror](https://github.com/cristiancmoises/evelin-mirror/releases/tag/v4.4.0).
The asset list is authoritative for available package formats and architectures.

## Linux archives

`evelin-v4.4.0-linux-x86_64-musl.tar.gz` provides static Linux executables,
C API build outputs, headers, man pages, bilingual guides and `BUILD-INFO.json`.
The 11 operational binaries and target limitations are listed in
[platform builds](../docs/PLATFORM_BUILDS.md). `bin/ev` links to `evelin-client`.

After checking the published checksum, unpack and install into the prefix your
service or user profile uses. A per-user installation can use `~/.local/bin`;
a system installation can use `/usr/local/bin`. Update service paths to match.
Archives do not create accounts, identities, authorized clients or services.

## GNU Guix

The Guix definition installs the prebuilt static archive into a profile with
package name `evelin-bin`, including binaries, libraries, headers and docs:

```sh
guix package -f packaging/guix/evelin.scm
```

For an archive already downloaded and verified against the release manifest:

```sh
EVELIN_RELEASE_ARCHIVE=/absolute/path/evelin-v4.4.0-linux-x86_64-musl.tar.gz \
  guix package -f packaging/guix/evelin.scm
```

The local override uses your supplied archive; verify it yourself first. The
package supports `x86_64-linux` and does not configure or start a server. Guix
profile generations provide normal rollback; use `guix package --roll-back`
to restore the previous profile generation if needed.

## Debian and RPM

The workspace defines `evelin-server`, `evelin-client` and `evelin-agent`
packages. Package metadata lives in each crate's `Cargo.toml`; Debian service
scripts live in `packaging/debian/`. Install the version/architecture actually
published by your release, for example:

```sh
sudo apt install ./evelin-server_4.4.0-1_amd64.deb \
  ./evelin-client_4.4.0-1_amd64.deb ./evelin-agent_4.4.0-1_amd64.deb
```

To build native packages with installed `cargo-deb` / `cargo-generate-rpm`:

```sh
cargo build --locked --release --workspace
cargo deb -p evelin-server --no-build
cargo deb -p evelin-client --no-build
cargo deb -p evelin-agent --no-build
cargo generate-rpm -p crates/evelin-server
cargo generate-rpm -p crates/evelin-client
cargo generate-rpm -p crates/evelin-agent
```

Package ABI dependencies follow the binaries used to build them; native glibc
outputs should not be treated as interchangeable with the musl release build.
Inspect package metadata and contents before deployment.

## Services

The systemd server template is
[`systemd/evelin-server.service`](systemd/evelin-server.service); the agent has a
[user-service template](systemd/evelin-agent.service). Alpine/OpenRC integration
is in [`openrc/evelin-server.initd`](openrc/evelin-server.initd).

Provision the service account and restrict identity keys to its UID. The unit's
executable path, configuration path and writable roots must match the install.
Validate under the actual account with `evelin-server --config … --check`
before restarting. Interactive shell support is compiled by default on the
normal Linux server build but still requires `[shell] enable = true`.

Fixed export is disabled by default and requires its own dedicated daemon and
backend services. The generic server unit does not provision exporters or
backend sockets. Follow the [fixed-export guide](../docs/en/fixed-export.md).

## Other platforms and release assembly

The [platform guide](../docs/PLATFORM_BUILDS.md) describes macOS, Windows,
Android and FreeBSD build sets and their runtime limitations. The Homebrew
formula under `packaging/homebrew/` is a historical template, not a verified
4.4.0 installation path.

`scripts/package-release.py` assembles completed binaries into curated archives
with bilingual user docs, checksums and provenance. It excludes workspace
scratch files and prompts. Source releases use the tracked source tree,
including the locked dependency graph; build/test logs and private credentials
must remain outside that source tree.
