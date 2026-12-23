# Evelin

**Post-quantum remote access for commands, shells, file transfer and tunnels.**

Evelin is a Rust implementation of a secure remote-access tool with its own wire
protocol. It authenticates both endpoints with ML-DSA-87, establishes keys with
ML-KEM-1024 and encrypts records with ChaCha20-Poly1305. It is not an SSH
implementation and does not interoperate with SSH servers or clients.

| | |
|---|---|
| **Current version** | 4.5.2 — [release notes](CHANGELOG.md) |
| **License** | AGPL-3.0-or-later or commercial agreement ([NOTICE](NOTICE)) |
| **Website** | <https://evelin.securityops.co> |
| **Source** | [git.securityops.com.br](https://git.securityops.com.br/cristiancmoises/evelin) (primary) · [Codeberg](https://codeberg.org/berkeley/evelin) · [GitHub](https://github.com/cristiancmoises/evelin-mirror) |
| **Language** | English · [Português](README.pt-BR.md) |

[Getting started](docs/en/getting-started.md) ·
[Examples](docs/en/examples.md) ·
[Architecture](docs/en/architecture.md) ·
[Fixed exports](docs/en/fixed-export.md) ·
[Linux integration](docs/en/linux-integration.md) ·
[FAQ](docs/en/faq.md) ·
[All documentation](docs/README.md)

## Features

- **Remote execution and shells** — run one command with its exit status
  propagated, or open an interactive PTY shell.
- **File copy** — `scp`-style transfers with progress reporting.
- **Tunnels** — local and reverse TCP forwarding, a SOCKS5 proxy, jump hosts and
  `ProxyCommand`-style piping.
- **Fixed exports** — on Linux, the server can offer predefined exports
  (PostgreSQL dumps, Forgejo archives) that a client receives into a new local
  file without gaining a shell.
- **Explicit trust** — no trust on first use. Server fingerprints are pinned
  through an independent channel; clients are authorized by fingerprint.
- **Least privilege by default** — commands, shells and copy roots must be
  permitted explicitly in the server configuration; management operations are
  denied until configured.
- **Bounded resources** — per-IP rate limiting, handshake deadlines, channel
  admission limits and bounded queues.
- **Bindings** — a C ABI with SDKs for Rust, Go, Python, Node, Java, .NET,
  Ruby, Swift, OCaml, Elixir and Guile (see [`sdk/`](sdk)).

## What's new in 4.5

4.5.2 is the current 4.5 release. It fixes the packaged systemd unit and the
Debian configuration directory mode, and adds `evelin-keyscan --identity`; see
the [changelog](CHANGELOG.md). The `v4.5.0` tag has no release assets; 4.5.1
and 4.5.2 contain every 4.5.0 change.

- Tamarin 1.10.0 verifies all 15 primary and all 6 v2 lemmas after the 4.5.0
  falsifications were traced to missing compromise bounds. These are symbolic
  models, not a proof of the Rust binaries.
- Protocol v2 keeps the advertised frame limit when a peer omits its frame
  capability; oversized records fail closed.
- Record reception survives async cancellation; a failed or cancelled write
  poisons its sender instead of reusing cryptographic state.
- Mux channel admission is capped (64 by default, `[limits].max_concurrent_channels`),
  and reverse-forward requests are charged to the forwarding rate limit.
- Identity files are opened once, size-bounded and rejected if they are
  symlinks or multiply linked.
- New optional `evelin-linux` executable for socket capability diagnostics and
  bounded local record benchmarks. It runs in user space on stock kernels.
- Dependency fixes for RUSTSEC-2026-0385, -0386, -0486, -0286, -0620, -0649,
  -0650 and -0659. Minimum supported Rust is now **1.87**.
- Release archives move to the `.zupt` format; native packages are unchanged.

The full list, including limitations, is in the [changelog](CHANGELOG.md).

## Installation

### Release archives

Download the archive for your platform from the
[releases page](https://git.securityops.com.br/cristiancmoises/evelin/releases).
The Linux musl builds have no glibc dependency and also work on GNU Guix.
From 4.5.0 on, archives are `.zupt` containers holding a single `.tar`;
check the checksum, then extract in two steps:

```sh
sha256sum -c evelin-v4.5.2-linux-x86_64-musl.zupt.sha256
zupt test evelin-v4.5.2-linux-x86_64-musl.zupt
dir=$(mktemp -d)
zupt extract --output "$dir" evelin-v4.5.2-linux-x86_64-musl.zupt
tar --no-same-owner -xf "$dir/evelin-v4.5.2-linux-x86_64-musl.tar" -C "$dir"
```

A checksum detects corruption; it does not authenticate the publisher. Obtain
checksums over a verified HTTPS connection. Archive and package details are in
[packaging/README.md](packaging/README.md).

### GNU Guix

```sh
guix package -f packaging/guix/evelin.scm
```

This installs `evelin-bin` (binaries, C API and documentation) into your
profile with normal generations and rollback. It does not configure or start a
server.

### From source

Requires Rust 1.87 or newer; `rust-toolchain.toml` pins the tested 1.93.0.

```sh
git clone https://git.securityops.com.br/cristiancmoises/evelin.git
cd evelin
git checkout v4.5.2
cargo build --locked --release --workspace
cargo test  --locked --release --workspace
```

Interactive shell support (`pty-shell`) is enabled by default in
`evelin-server`; build with `--no-default-features` to omit it. Fixed exports
are Linux-only.

## Quick start

Create a client identity and configuration:

```sh
mkdir -p "$HOME/.evelin" && chmod 700 "$HOME/.evelin"
evelin-keygen --out "$HOME/.evelin/identity.key"
cat > "$HOME/.evelin/client.toml" <<TOML
server_addr  = "server.example.com:7222"
identity_key = "$HOME/.evelin/identity.key"
TOML
chmod 600 "$HOME/.evelin/client.toml"
evelin-client --config "$HOME/.evelin/client.toml" print-auth-line
```

On the server, add the printed line to `authorized_keys` below its required
header `# evelin-authorized-keys v1`. Obtain the server fingerprint through a
trusted channel, pin it, and connect:

```sh
evelin-client --config "$HOME/.evelin/client.toml" trust \
  --addr server.example.com:7222 --fingerprint <64-hex-digit-fingerprint>

evelin-client --config "$HOME/.evelin/client.toml" exec uname -a
evelin-client --config "$HOME/.evelin/client.toml" shell
evelin-client --config "$HOME/.evelin/client.toml" cp ./report.pdf remote:/srv/uploads/report.pdf
```

Paths in TOML files must be absolute; `~` and `$HOME` are not expanded inside
TOML values. The client is quiet by default: use `-v`/`-vv`/`-vvv` for more
detail, `-q` for errors only, or `RUST_LOG` to override filtering. Server setup
is covered in [getting started](docs/en/getting-started.md).

## Components

| Binary | Purpose |
|---|---|
| `evelin-server` | Server daemon |
| `evelin-client` | Exec, shell, copy, fixed export, forwarding, SOCKS, jump and proxy-command |
| `evelin-keygen` | Generate identity keys |
| `evelin-agent` | Hold unlocked keys in memory |
| `evelin-keyscan` | Read the fingerprint of a local server identity |
| `evelin-multisig-verify` | Verify release signatures |
| `evelin-sandbox-probe`, `evelin-seccomp-probe` | Inspect host sandbox support |
| `evelin-fixed-export-pg-dump` | PostgreSQL export backend (Linux) |
| `evelin-fixed-export-forgejo-tar` | Forgejo archive export backend (Linux) |
| `evelin-fixed-export-forgejo-tar-validator` | Validate a Forgejo archive from stdin without extracting it |
| `evelin-linux` | Socket diagnostics and bounded record benchmarks (Linux, optional) |

## Cryptography

| Layer | Algorithm |
|---|---|
| Key encapsulation | ML-KEM-1024 |
| Mutual authentication | ML-DSA-87 |
| Record encryption | ChaCha20-Poly1305 |
| Key derivation | HKDF-SHA-512 |
| Passphrase wrapping | Argon2id (64 MiB, 3 iterations, 1 lane) |
| Identity fingerprint | SHA-256 of the encoded ML-DSA-87 public key |

Protocol v2 capability negotiation is opt-in with `max_protocol_version = 2`
on both endpoints; see [extensions](docs/en/extensions.md).

## Security status

Evelin is self-released and has **not** undergone a completed third-party
cryptographic audit. Formal-model results cover the specific lemmas and
versions listed in [verification status](verification/VERIFICATION_STATUS.md),
not the whole implementation. Performance figures and their limits are in
[benchmarks](docs/BENCHMARKS.md).

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md),
which also documents the threat model.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md),
[GOVERNANCE.md](GOVERNANCE.md) and the [code of conduct](CODE_OF_CONDUCT.md);
planned work is tracked in the [roadmap](ROADMAP.md).

## License

Evelin is available under the [GNU AGPL-3.0-or-later](LICENSE-AGPL-3.0) or,
for eligible first-party code, a separate commercial agreement.
[LICENSE-COMMERCIAL](LICENSE-COMMERCIAL) describes the scope of such inquiries;
it is not itself a commercial license grant and does not relicense
dependencies. See [NOTICE](NOTICE) or contact `sac@securityops.co`.

© Cristian Cezar Moisés / SecurityOps
