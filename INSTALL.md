# Installing and upgrading Evelin

[Português brasileiro](INSTALL.pt-BR.md)

This guide describes Evelin **4.5.1**. Package builds and test results described
here do not establish acceptance into a distribution.

## Install the stable release

Choose an archive for your platform from the
[v4.5.1 release](https://git.securityops.com.br/cristiancmoises/evelin/releases/tag/v4.5.1).
Read the [platform matrix](docs/PLATFORM_BUILDS.md) for component availability
and the difference between cross-compilation and runtime validation.
From 4.5.0 on, release archives are `.zupt` containers holding a single `.tar`.
For Linux x86-64, download the musl archive and the checksum manifest:

```sh
base=https://git.securityops.com.br/cristiancmoises/evelin/releases/download/v4.5.1
curl -fLO "$base/evelin-v4.5.1-linux-x86_64-musl.zupt"
curl -fLO "$base/SHA256SUMS-v4.5.1"
sha256sum --check --ignore-missing SHA256SUMS-v4.5.1
```

Continue only if the downloaded archive is reported `OK`. A checksum detects
byte changes against the downloaded manifest; it does not independently
authenticate the publisher. Verify any release signature against an
independently trusted signing key when that release supplies one. Do not
assume a historical release has signatures or attestations it does not list.
For a release that supplies a multisignature bundle, verify the entire download
directory against its signed manifest. [Signed release verification](packaging/README.md#verify-the-signed-release-files).

Test and extract the archive into a new directory, then inspect `bin/`:

```sh
zupt test evelin-v4.5.1-linux-x86_64-musl.zupt
dir=$(mktemp -d)
zupt extract --output "$dir" evelin-v4.5.1-linux-x86_64-musl.zupt
tar --no-same-owner -xf "$dir/evelin-v4.5.1-linux-x86_64-musl.tar" -C "$dir"
find "$dir" -maxdepth 3 -type f
```

Install the commands you need in a directory on your `PATH`, such as
`~/.local/bin`; install manual pages and documentation from the same archive
when desired. Run `evelin-client --version` and `evelin-server --version` from
the chosen installation path. A user-level installation does not create a
system service. Avoid overwriting files owned by your package manager.

GNU Guix users can install the 4.5.1 binary package from this checkout. The
recipe needs a channel that provides the `zupt` package. To use an already
downloaded and verified archive instead of a download:

```sh
EVELIN_RELEASE_ARCHIVE=/absolute/path/evelin-v4.5.1-linux-x86_64-musl.zupt \
  guix package -f packaging/guix/evelin.scm
```

The `evelin-bin` recipe checks the archive against the same pinned SHA-256
and runs `zupt test` before extracting either a local file or a download. See the development
[source package and Shepherd service](packaging/guix/README.md).

## Build the development source

Use a reviewed source revision and the Rust toolchain pinned in
`rust-toolchain.toml` (1.93.0). A C compiler/linker and the platform's build
prerequisites are also required. From the source root:

```sh
cargo build --locked --release --workspace
cargo test --locked --workspace
```

Commands are produced in `target/release/`. Cargo may download the locked
crate sources during an ordinary developer build. Distribution builds must
resolve their declared source inputs first and compile offline; see the
[native packaging overview](packaging/README.md),
[GNU Guix](packaging/guix/README.md), and [Arch Linux](packaging/arch/README.md).
These local recipes do not imply official repository acceptance.

The Linux diagnostic command, `evelin-linux`, probes stock TCP/AsyncWrite
capabilities and reports implementation status. It does not probe sandbox
enforcement or kernel offload availability.
Its output does not load modules, enable kernel features, alter global
configuration, or prove that a feature is used by Evelin's transport. See
[Linux integration](docs/en/linux-integration.md).

## Provision an identity and service

Follow [getting started](docs/en/getting-started.md) for the configuration
format, authorized client fingerprints and independently verified server pin.
Each server and client needs its own identity. Never put private identities
into a package, container image, source archive, or the world-readable Guix
store. Generate a missing identity once with `evelin-keygen`; preserve it
across upgrades. Restrict private key permissions to `0600` or stricter.

Native packages provide examples and optional service definitions. Installation
does not enable a service or pre-generate its identity. Create the active
configuration, authorized-keys file and private state with ownership suitable
for the service account; inspect the packaged service before starting it.

```sh
evelin-server --config /etc/evelin/server.toml --check
```

`--check` validates configuration without binding a listener or creating a key.
The normal server's explicit `--init` creates a key only when it is absent.
The optional Guix Shepherd service performs that first-use initialization when
an operator starts it, unless `initialize-identity?` is disabled. Fixed-export
instances reject `--init` and require separately provisioned identities.

Start only the service you have configured, using the service manager for your
system. The supplied unprivileged service is not a root-shell configuration.
Any change to its user, shell policy or sandbox settings needs operator review.
No installation step should automatically install kernel modules, DKMS,
global network settings, or a privilege-relaxing systemd override.

For fixed PostgreSQL/Forgejo exports, use the dedicated
[fixed-export guide](docs/en/fixed-export.md). The strict helper executable
path check rejects a writable ancestor such as a typical mode-1775
`/gnu/store`; that optional operation fails closed on such Guix layouts.
Do not change store permissions or weaken the check to enable it.

## Optional structured audit log

Since 4.5.0, the server changes audit-path validation for Linux instances
with shell disabled. If `[audit_log].path` is configured, its parent must already
be a dedicated root/service-owned directory with no group/other write access;
mode `0700` is recommended. Only the active log and its positive-number rotations
may be present. Keep configuration, identity, authorized-keys and console-log
files outside it. Logs must be regular, singly linked files with suitable
ownership and permissions; symlinks and hardlinks are rejected.

Before upgrading such an audited server, move its logs from any shared directory
to a dedicated location, update `audit_log.path`, and run `--check` as the actual
service account. For an existing service account named `evelin`, an administrator
can prepare the new directory with:

```sh
install -d -m 0700 -o evelin -g evelin /var/log/evelin
```

Set `path = "/var/log/evelin/audit.log"` under `[audit_log]`. The supplied systemd
unit has `ProtectSystem=strict`; a reviewed local drop-in must also permit this
path with `ReadWritePaths=/var/log/evelin`. Shepherd's console `log-file` is
separate and must remain outside this directory. See the [getting-started
guide](docs/en/getting-started.md#optional-structured-audit-log) and
`evelin.conf(5)` for ancestor and protected-path requirements.

An unsafe audit path now prevents startup and fails `--check` before `--init`
creates an identity. Fixed-export instances reject a nonempty audit path and
must use tracing output. Shell-enabled and non-Linux audit behavior is unchanged.

## Upgrade and rollback

1. Read the target release notes and confirm that every required platform
   artifact is published and verified. Development snapshots are not stable
   upgrades.
2. Record the installed version, package generation or exact executable paths.
   Back up the current configuration and previous binaries/package artifacts.
   Keep any private key backup protected and outside public artifact directories.
3. Install through the same package manager, or stage a manual installation
   in a separate versioned directory. Preserve the server identity, client
   identities, authorized keys and pinned host fingerprints.
4. Validate the intended configuration with the new server's `--check`.
   Restart only the intended service, retain an independent recovery session,
   and test authentication plus the features that deployment actually uses.
5. If validation fails, restore the previous package/generation or executable
   paths and compatible configuration, then restart that service. Verify the
   original fingerprint and connectivity. A rollback is not a key rotation.

**Upgrading the upstream Debian amd64 server package from 4.4.0-1.** On
systemd hosts, the installed package's `prerm` calls `systemctl stop
evelin-server.service` before dpkg unpacks the replacement. Inspect the
installed script with `dpkg-query --control-show evelin-server prerm`.
If Evelin carries your management session, schedule an interruption. Before
the upgrade, test and arm a host-local rollback timer that can restore the old
package, configuration and service. Run the upgrade and explicit service start
from an independent console or host-local job. Cancel the timer only after a
fresh pinned connection passes the checks above. Downgrade in place because
purging 4.4.0-1 can delete the service account while its files retain their
numeric owner. Record the numeric UID and GID in the private backup.

**Upstream x86_64 RPMs on Fedora 44.** Back up
`/etc/evelin/server.example.toml` if you have edited it. When upgrading from
4.4.0-1 to the 4.5.0-1 development packages, RPM kept the edited example in
place and wrote the new example alongside it as `.rpmnew`. When downgrading
to 4.4.0-1, RPM restored the packaged example and saved the edits as
`.rpmsave`. Compare both files with your backup before restarting. If the
service uses this example directly, restore the intended contents, owner,
group and permissions, then run the previous server's `--check` on that file.
The package test used a Fedora container without a running systemd instance.

Since 4.5.0, the server adds `[limits].max_concurrent_channels` (default
64) and rejects zero or out-of-range connection/channel limits. Previous
servers reject the new key as unknown. If it is added during an upgrade,
restore the saved compatible configuration along with the old binary on
rollback, and run the old binary's `--check` before restarting. Increasing this
server-side quota does not negotiate a larger client quota. See the
[configuration examples](docs/en/examples.md#limits-450-development).

### Handshake and record compatibility

An offline test built the 4.4.0 and 4.5.0 development handshake and record
libraries using each version’s own `Cargo.lock`. All four client/server pairings
passed with protocol v1 and with v2. Each peer verified the expected identity
and received four authenticated records from the other peer across key
ratchets. The peers communicated through anonymous pipes. Check the PTY
results below when planning a client or server upgrade.

### PTY compatibility evidence for 4.5.0 development

A bounded, isolated check exercised one fixed PTY program that verified all three
terminal file descriptors, read one positive input line and returned an
acknowledgment. The 4.5.0 development client with a 4.4.0 server passed and the
client exited successfully. With a 4.4.0 client and 4.5.0 server, the terminal
started and acknowledged the input, but the client did not exit within the
22-second bound while its input remained open. The 4.4.0 client/server control
using the same probe also reached the terminal and acknowledged input, but its
client did not exit within that bound. Both pairs therefore failed this tested
PTY lifecycle condition. A 4.5.0 development client/server pair passed.

These isolated results do not establish the cause of either older-client outcome
or general compatibility. The tested 4.4.0 ELF files matched members of the
archived Debian packages, and the complete package digests matched the historical
release checksum table. The release signatures were not verified. Preserve a
separately verified, known-good client for rollback access and test the exact
client/server versions and PTY behavior in preproduction before a production
upgrade.

The Linux CLI test in the source tree (`scripts/tests/cli-compatibility.py`)
also ran an interactive shell on x86-64 with both protocol v1 and v2. After the shell
received `exit`, the 4.5.0 development client exited with either server while
local terminal input stayed open. The 4.4.0 client displayed the expected
output and remained running at the 20-second deadline with either server.
For this upgrade, stage the new management client alongside the recovery
client first. Use it to open and exit a fresh shell against the existing
server before testing the new server on a canary.

Removing binaries does not require deleting operator identities, allowlists or
backups. Retain them unless the operator separately requests their destruction.

## Release workflow

The repository's Forgejo `release-artifacts` workflow is manually dispatched
with a source ref. It builds artifacts for review; pushing a tag does not
implicitly publish a release or a Docker image. Hosted runner images are not
fully pinned, and workflow output alone is not the immutable release gate.

A release requires a reviewed immutable source candidate, the intended tag,
all platform assets, checksums, source and dependency/license evidence, and
applicable verification/signing receipts. Publish only the verified asset set,
then update download links and deployments. Follow the repository's
[contribution requirements](CONTRIBUTING.md) and each distribution's current
submission rules. Required human review, account ownership and DCO attestations
must be supplied by the responsible human; a local package or fork push is
not a submitted or accepted distribution package.
