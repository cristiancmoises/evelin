<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Evelin packaging

How to build distribution packages for Debian/Ubuntu, RHEL/Fedora,
Alpine, and FreeBSD from a clean source tree.

## .deb (Debian, Ubuntu)

```bash
cargo install cargo-deb
cargo build --release --workspace --features evelin-server/pty-shell
cargo deb -p evelin-server --no-build
ls -la target/debian/
# evelin-server_0.2.0-1_amd64.deb
```

The `cargo-deb` metadata in `crates/evelin-server/Cargo.toml`
under `[package.metadata.deb]` controls the output: assets
list, depends, maintainer scripts (`packaging/debian/{postinst,prerm,postrm}`),
and conf-files.

Smoke test:

```bash
sudo apt install ./target/debian/evelin-server_0.2.0-1_amd64.deb
sudo evelin-keygen --out /etc/evelin/identity.key
sudo chown evelin:evelin /etc/evelin/identity.key
sudo cp /etc/evelin/server.example.toml /etc/evelin/server.toml
# add at least one fingerprint to /etc/evelin/authorized_keys
sudo systemctl enable --now evelin-server
sudo systemctl status evelin-server
```

## .rpm (RHEL, Fedora, Alma, Rocky)

```bash
cargo install cargo-generate-rpm
cargo build --release --workspace --features evelin-server/pty-shell
cargo generate-rpm -p crates/evelin-server
ls -la target/generate-rpm/
# evelin-server-0.2.0-1.x86_64.rpm
```

The `[package.metadata.generate-rpm]` block in the same
Cargo.toml controls the output. The systemd unit ships at
`/usr/lib/systemd/system/evelin-server.service`.

## FreeBSD pkg

The `pkg` ports tree integration is not in v0.2.0. Operators
on FreeBSD should build from source for now:

```sh
fetch https://releases.securityops.co/evelin/v0.2.0/evelin-v0.2.0-source.tar.gz
sha256 evelin-v0.2.0-source.tar.gz   # compare to the published SHA
tar xzf evelin-v0.2.0-source.tar.gz
cd evelin
cargo build --release --workspace
sudo install -m 0755 target/release/evelin-server /usr/local/sbin/
sudo install -m 0755 target/release/evelin-{client,keygen,keyscan,agent} /usr/local/bin/
sudo mkdir -p /usr/local/etc/evelin
sudo cp packaging/server.example.toml /usr/local/etc/evelin/
```

A native pkg is appropriate v0.3 work — needs the FreeBSD
ports tree to ship a Makefile + manifest.

## Alpine (apk)

OpenRC service file is at `packaging/openrc/evelin-server.initd`.
For now Alpine users should build from source:

```sh
apk add --no-cache rust cargo
cargo build --release --workspace --features evelin-server/pty-shell
install -Dm755 target/release/evelin-server /usr/sbin/evelin-server
install -Dm755 packaging/openrc/evelin-server.initd /etc/init.d/evelin-server
rc-update add evelin-server default
rc-service evelin-server start
```

A real APKBUILD is appropriate v0.3 work.

## Homebrew (macOS)

A formula at `homebrew-evelin/Formula/evelin.rb` is appropriate
v0.3 work. For now:

```sh
brew install rust
git clone https://github.com/cristiancmoises/evelin
cd evelin
cargo build --release
sudo install -m 0755 target/release/evelin-{server,client,keygen,keyscan,agent} /usr/local/bin/
```

## What's NOT here

- A signed APT repository (`apt-get install evelin-server` from
  `apt.securityops.co`). This is a v0.3+ piece — needs a GPG
  key, a hosted apt repo, and CI to push to it.
- A signed RPM repository.
- A Homebrew tap.
- A pkg.freebsd.org port.

For all of these, the right approach is to ship the v0.2.0
source tarball + binary builds attached to a signed Forgejo
release, and let downstream packagers wrap them.
