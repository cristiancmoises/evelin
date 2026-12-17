# Evelin packaging — 4.5.0 development

[Português brasileiro](README.pt-BR.md) · [Platform builds](../docs/PLATFORM_BUILDS.md)

4.5.0 is being prepared and has no published release yet. The last published
version is [4.4.0](https://git.securityops.co/cristiancmoises/evelin/releases/tag/v4.4.0).
Use the release API asset list and its checksums for that version. A checksum
checks bytes; it does not authenticate the publisher. No established trusted
release signer was discovered for this candidate, and historical 4.4.0 assets
are unsigned. Do not use the placeholder signer registry as a trust anchor.

When a reviewed multisignature policy is provisioned, the signed `MANIFEST`
must start with `# Evelin <tag> release manifest (SHA256SUMS format)`. The
verification wrapper requires that identity to equal `--tag` and counts only
canonical positive-integer slots. An alternate spelling such as `01.sig` is
rejected. Each counted active signer's fingerprint must contain exactly 64
ASCII hexadecimal characters; malformed values are rejected. Fingerprints
are normalized to lowercase before duplicate detection, so changing letter
case cannot give one public key another vote.

The development wrapper, `scripts/multisig-verify.sh`, requires Bash 4 or newer,
GNU coreutils and awk, with the real `evelin-multisig-verify` on `PATH`. It
captures `MANIFEST` once in a mode-0600 file inside a mode-0700 temporary
directory. The capture reads at most 1 MiB plus one byte and rejects a manifest
larger than 1 MiB (1,048,576 bytes). Header validation and every signer's
cryptographic verification use that same copy. Changes to the original bundle
after capture cannot change the message being verified. The byte cap does not
provide a filesystem-I/O deadline. Use a trusted local temporary directory and
a reviewed signer policy; temporary files are removed on normal exit. These
checks do not establish a release signing identity or production validation.

### Verify the signed release files

Once the project has provisioned a trusted signer policy and published a
signed release, run the wrapper from the trusted checkout for that version.
Use the independently trusted policy and its public keys. Keep the signature
bundle and the directory of downloaded release assets separate.

```sh
bash scripts/multisig-verify.sh --tag v4.5.0 \
  --signers "$TRUSTED_POLICY" --keys "$PUBLIC_KEYS" \
  --signatures "$SIGNATURE_BUNDLE" --artifacts-dir "$RELEASE_ASSETS"
```

With `--artifacts-dir`, the wrapper requires Python 3.11 or newer. After
checking the signature threshold and jurisdiction count, it compares its
captured `MANIFEST` byte for byte with both `SHA256SUMS` and the versioned
checksum list. It then checks the listed assets and their detached checksums.
Use the exit status of the complete command before installing any file.
Without this option the wrapper verifies the signature bundle alone.

## Release archives

The expected 4.5.0 release uses genuine, unencrypted `.zupt` archives for every
binary, source, vendor and notice archive. Each contains exactly one
uncompressed `.tar` named after the archive. Tar preserves executable modes
and the Unix `ev` aliases. Ordinary `.zip` extractors cannot open this format.
Native `.deb`, `.rpm` and `.pkg` packages keep their own formats. Published
4.4.0 downloads keep their original names and extraction commands.

Builds require the provisioned Zupt 5.2.10 or 5.2.11 tool. The shared
`scripts/release_archive.py` uses its portable LZHP codec and one thread,
checks the original integrity trailer and runs `zupt test` before normalizing
the container's creation time to zero and its informational identifier to the
first 16 bytes of the tar's SHA256. It then recalculates the format checksum,
runs `zupt test` again, extracts the sole tar into private scratch and compares
its exact size and SHA256 with the original. Normalization rejects encrypted
archives, other format versions, nonzero flags, unknown header fields and
invalid trailers; it leaves blocks, the index and footer unchanged. Failed
checks leave no final archive or checksum. This verifies archive bytes, not
publisher identity, platform execution or release readiness. The helper's
format comments identify the reviewed upstream source revision; its original
fixed-size XXH64 implementation follows the published algorithm and provides
no cryptographic authentication.

After a release is available, authenticate its metadata through the documented
release trust path and check the matching checksum before unpacking. These are
the two extraction stages for the expected Linux archive:

```sh
sha256sum -c evelin-v4.5.0-linux-x86_64-musl.zupt.sha256
zupt test evelin-v4.5.0-linux-x86_64-musl.zupt
unpack_dir=$(mktemp -d)
zupt extract --output "$unpack_dir" evelin-v4.5.0-linux-x86_64-musl.zupt
tar -tf "$unpack_dir/evelin-v4.5.0-linux-x86_64-musl.tar"
tar --no-same-owner -xf "$unpack_dir/evelin-v4.5.0-linux-x86_64-musl.tar" -C "$unpack_dir"
```

Inspect the contents before copying files to their intended installation paths.
Neither extraction stage runs an installer or any bundled executable. Zupt
extracts the tar as a regular file; the second stage restores its payload's
modes and aliases. Use compatible Zupt and tar tools on Windows as well.
The candidate is still unpublished; these commands do not establish that its
assets exist.

For an already assembled uncompressed source or vendor tar, use
`python3 scripts/release_archive.py --payload INPUT.tar --out OUTPUT.zupt`.
For the 4.5.0 source archive, set `REVIEWED_COMMIT` to the full Git commit
ID you reviewed, then run this as a shell script from that checkout. Guix
enters the first directory it unpacks. The prefix keeps the workspace
`Cargo.toml` at the root of that directory.

```sh
set -eu
commit=$(git rev-parse --verify --end-of-options "${REVIEWED_COMMIT:?}^{commit}")
stage=$(mktemp -d)
name=evelin-v4.5.0-source
git archive --format=tar --prefix="$name/" --output="$stage/$name.tar" "$commit"
python3 scripts/release_archive.py --payload "$stage/$name.tar" --out "$stage/$name.zupt"
```

The tracked export exclusions omit operational instructions and private
execution records without deleting their history or required project docs.
Native distribution source-package inputs follow the target's native format;
Debian archive submission requires suitable source packaging, separately from
these upstream downloads.

The separate `evelin-linux` source download uses the same reviewed commit.
It includes the workspace manifests, Rust sources and original lockfile so Cargo
can resolve inherited dependencies. The file list also includes the component
manual, both integration guides, benchmark inputs and fixtures for the core
verification-status tests. Create it from the reviewed checkout.

```sh
set -eu
commit=$(git rev-parse --verify --end-of-options "${REVIEWED_COMMIT:?}^{commit}")
stage=$(mktemp -d)
name=evelin-linux-v4.5.0-source
git show "$commit:packaging/linux-source.paths" > "$stage/paths"
set --
while IFS= read -r path; do
  set -- "$@" "$path"
done < "$stage/paths"
test "$#" -gt 0
git archive --format=tar --prefix="$name/" --output="$stage/$name.tar" "$commit" -- "$@"
python3 scripts/release_archive.py --payload "$stage/$name.tar" --out "$stage/$name.zupt"
```

From the extracted directory, run `cargo test --locked -p evelin-linux` and
`cargo build --locked --release -p evelin-linux`. For an offline build, first
configure the verified Cargo vendor input for this release. The full source
download contains the distribution recipes and the other project tools.

## Package families

| Recipe | Source/build model | Current scope |
|---|---|---|
| [GNU Guix](guix/README.md) | Source package, explicit locked Cargo origins, optional Shepherd service | Project-owned definition; distinct from the SecurityOps channel and official Guix |
| [Arch](arch/README.md) | Native source PKGBUILD, offline vendor archive, four split packages | Project-owned development packaging; AUR submission and official inclusion are separate |
| `debian-source/debian/` | Native source package and offline Cargo build, four splits | Local vendored profile; archive dependency packaging, full DEP5 review and sponsorship remain required |
| `fedora/evelin.spec` | Native source RPM, Cargo RPM macros, vendor manifest and license breakdown | Local review candidate; mock/SELinux/review and accountable maintainer gates apply |
| Crate Cargo package metadata | `cargo-deb` and `cargo-generate-rpm` wrap upstream release builds | Upstream binary distribution, not proof of Debian/Fedora source-package acceptance |

Debian and Ubuntu split-source recipes stop at the first failure in component
staging, removal of packaged upstream installation notes, or installation of
operator documentation. Later components or recipe lines cannot mask that
failure. This does not establish a successful native package build, install or
service test.

The four components are `evelin-client`, `evelin-server`, `evelin-agent` and
`evelin-linux`. Ordinary client/server operation does not depend on the Linux
diagnostic package or any kernel module. The server package contains identity
and fixed-export helpers; the client contains the archive validator. The
shared staging installer is `scripts/install-native.py`; it requires a
staging destination other than `/` and a verified vendor source directory for
third-party notices. It does not install into the live host, create identities
or start services.

For the server component, `--sbindir` sets both the installed binary path and
the staged systemd `ExecStartPre`/`ExecStart` paths. Control characters, quotes,
backslashes, `$`, `*`, `?` and `[` are rejected before staging; spaces and
literal `%` are supported.

For the agent component, `--prefix` sets both the installed
`bin/evelin-agent` path and the staged user unit's executable path. The same
path restrictions apply before staging. Its `%h` identity path, arguments and
hardening settings are preserved. Both service templates reject unexpected
or duplicate executable directives before creating the staging tree.

All three notice consumers use `scripts/release_support.py` to check the main
`Cargo.lock` registry closure and the exact copied manifest/license bytes
against Cargo vendor checksums, including declared `license-file` paths. Source
symlinks and escaping paths fail closed. This assumes an authenticated, immutable
source/vendor input; a checksum file alone does not authenticate its own origin.
The staging directory must be private to the build: existing path symlinks are
rejected, and regular outputs are atomically replaced so hardlink aliases are
not modified. Concurrent mutation by the build UID or root is outside this
boundary. On Linux, directory traversal requires search permission, not listing
permission, without bypassing normal filesystem or no-symlink checks; systems
without `O_PATH` retain the existing `O_RDONLY` fallback. Native recipes must
retain the shared helper beside the installer.

Binary archives copy public docs, examples and manuals only from the reviewed
`packaging/archive-payload.json` list. Additions require updating that list;
scratch files are not discovered recursively. Non-Windows archives include the
`ev.1` alias. The Forgejo workflow remains an unpinned development preflight;
its candidate-to-candidate CLI checks do not replace the separate historical
client/server compatibility matrix or the guarded native Apple workflow.

The Debian source profile preserves vendored Cargo metadata during `dh_clean`;
Cargo checksum verification stays enabled. Fedora's macros emit the actual
normal-dependency license breakdown and vendor list for review. Shipping a
vendor archive is not evidence that every distribution accepts that model.
All free package paths use AGPL-3.0-or-later without commercial acceptance.
Copied GNU Guix template material retains its GPL-3.0-or-later attribution.

## GNU Guix installation

For the new source package, follow the [source and Shepherd guide](guix/README.md).
`guix build` and `guix lint` results must refer to the exact candidate source.
The older `guix/evelin.scm` definition installs the verified 4.4.0 static archive
as `evelin-bin`; it is not the new source package and does not update an official
Guix package or the SecurityOps channel automatically.

Keep the previous profile generation and a known-good client outside the
profile switch. `guix package --roll-back` restores the previous generation.
Never write manually into `/gnu/store`, change its permissions to satisfy
fixed-export pinning, or discard existing client identities and trust pins.
See [fixed-export limitations](../docs/en/fixed-export.md) and the Guix guide.

## Services and installation ownership

The stock [systemd server unit](systemd/evelin-server.service) uses a dedicated
service account. Its configuration and identity conditions keep an
unconfigured service from starting. Native recipes stage a loopback example;
they never generate a shared build-time identity. Provision a unique identity
and explicitly authorize the intended client's public key at first use.
Validate configuration under the actual service account before activation.

The [agent unit](systemd/evelin-agent.service) is a user-service template.
[OpenRC](openrc/evelin-server.initd) integration exists, but its presence alone
is not an Alpine package or runtime test. Shepherd integration is optional in
the source Guix recipe. Normal packages do not install DKMS, load modules or
change kernel configuration.

The generic OpenRC template creates `/etc/evelin` as `root:evelin` mode `0750`
and `/srv/uploads` as `evelin:evelin` mode `0755` only when absent. It preserves
existing directory ownership and modes, refuses symlink or non-directory leaf
paths, and stops on `checkpath` failure. Prepare suitable access on existing
directories yourself. Alpine uses a [separate init script](alpine/evelin-server.initd).

Preserve operator configuration, keys, ownership, trust state and service
overrides on upgrade/removal. Accounts remain while private state remains to
avoid UID reassignment. Do not overwrite package-managed executables manually
or shadow them with a different release in PATH. Inspect native package
contents, dependency metadata and service paths before installation; Fedora
and Arch may place the server in `/usr/bin`. The source unit defaults to
`/usr/sbin`; the staged server unit follows `--sbindir`.
Existing explicit root-management overrides need individual review
and preservation; the fresh-install example does not grant that mode.

When Evelin is the management path, back up the native packages and state,
test an independent host-local rollback timer, stage an authenticated test
listener, and verify a fresh connection after cutover before canceling rollback.
A surviving old session does not prove a successful upgrade. See
[installation and rollback](../INSTALL.md).

## Releases and distribution submissions

[release-manifest.json](release-manifest.json) is the expected artifact contract,
created before builds. It retains every prior platform and adds the Linux
component, source closure, notices, SBOM and evidence. Missing targets remain
release blockers. Final archives must be built from the immutable candidate
commit and record the actual toolchain, environment, features and validation
level. Do not label a successful cross-build as an end-to-end platform test.

Use [platform build instructions](../docs/PLATFORM_BUILDS.md) for the curated
packager. Keep credentials, private inventories, backups, internal planning material and task
ledgers outside source archives. Public evidence must be sanitized separately.

The Debian, Gentoo and Guix policies were rechecked on 2026-11-18. Debian
expects contributors to understand, review and test their work and to account
for its licensing. New packages also need a maintainer and an authorized
upload. [Debian resolution, choice 5](https://www.debian.org/vote/2026/vote_002#texte).

The official Guix and Gentoo policies exclude these recipes. The project can
maintain its own Guix channel. [Guix packaging guide](guix/README.md).

Fedora requires a package review and disclosure when a significant part of a
contribution comes unchanged from a coding assistant. [Fedora contribution policy](https://docs.fedoraproject.org/en-US/council/policy/ai-contribution-policy/).

Ubuntu archive inclusion follows Ubuntu's upload process. AUR packages are
user maintained. Void's rules exclude this work. Nixpkgs requires human review
and disclosure of substantial automation. These recipes have no recorded
distribution submission or acceptance.

## Dependency and runtime notices

Upstream archives and all four binary packages require two separate inventories:
the unchanged notices for the 269 registry crates in the main `Cargo.lock`, and
the supplemental Rust standard-library/compiler-runtime/startup notices. Native
source recipes select their own compiler and runtime profile; do not substitute
an upstream static profile for a distro's dynamic or patched toolchain.

Each upstream `.deb` carries `THIRD-PARTY-NOTICES.txt` and a
`third-party-runtime/` directory under `/usr/share/doc/<package>/`. Some
minimal Debian images configure `dpkg` to exclude documentation. If these
files are missing after installation, use `dpkg-deb --contents "$package"`
on the verified package and check the path rules in `/etc/dpkg/dpkg.cfg.d/`.
To read the notices without changing those rules, extract the package into
an empty directory with `dpkg-deb --extract "$package" "$directory"`.

Reviewed input manifests live in `runtime-profiles/`; raw notice files are
external build inputs, like the vendor source archive. Provision the exact
`PLATFORM/files/` tree and set `EVELIN_RUNTIME_INPUT_ROOT` to its parent. There is
no hosted download endpoint or automatically provisioned runner input declared
for these development bundles. The workflow fails before release compilation
if its required input is absent or the profile remains `NOT_BUILT`, as both
macOS profiles currently do. A changed compiler, sysroot or runtime requires
new provenance and review, even if the target triple stays the same.

The manual native macOS workflow defaults to `mode: collect-runtime`. After
the exact commit has real human review and sign-off, that mode checks the native
architecture, Xcode 16.4/16F6, SDK 15.5 and Rust 1.93.0 identity, then records
bounded notice/runtime file paths, sizes and hashes. It does not require a
`COLLECTED` profile, vendor dependencies, compile, or export SDK/compiler files.
Its report remains `NOT_BUILT` and requires source/license review. Use the
recorded native source versions to prepare the scoped external notice bundle
and a reviewed profile; only then select `mode: build`. The equivalent future
runner command is `EVELIN_MACOS_MODE=collect-runtime python3
scripts/macos-development.py` with the workflow's reviewed commit, native target,
deployment and `RUNNER_TEMP` environment. No macOS collection or build has run
yet. The unpinned Forgejo Windows job also fails if its installed MinGW CRT/GCC
versions differ from the collected profile; moving hosted images cannot
silently inherit the pinned cross-build's provenance.

For the collected upstream Linux musl profile:

```sh
python3 scripts/generate-release-notices.py --vendor-dir vendor \
  --output packaging/release-notices/THIRD-PARTY-NOTICES.txt
python3 scripts/runtime-notices.py \
  --runtime-manifest packaging/runtime-profiles/upstream-linux-x86_64-musl.json \
  --runtime-dir "$EVELIN_RUNTIME_INPUT_ROOT/linux-x86_64-musl/files" \
  --target x86_64-unknown-linux-musl --rust-version 1.93.0 \
  --rust-commit 254b59607d4417e9dffbc307138ae5c86280fe4c \
  --output packaging/release-notices/runtime
```

The second command creates deterministic `RUNTIME-NOTICES.txt` and
`RUNTIME-NOTICES.json` without overwriting existing outputs. Direct Cargo
packaging requires that exact pair under `packaging/release-notices/runtime/`.
These generated files must not be committed. The archive packager and native
installer accept `--runtime-manifest`, `--runtime-dir`, `--target` (installer),
`--rust-version` and `--rust-commit`, verify the input and stage the pair in
`third-party-runtime/`. The runtime-only command supports Guix's independently
unpacked sources without requiring a Cargo vendor layout.

Schema 1 binds a `COLLECTED` profile to the target, exact Rust version/commit,
libc linkage category, source provenance records and each notice's SHA256.
`source.sha256` identifies the artifact named and scoped by that source record;
it can identify a source archive, signed-package source record or exact notice
file, and is not implicitly a hash of the whole compiler. The verifier rejects
missing required roles, modified/extra/empty files, unknown source references,
symlinks and escaping paths. Input provenance and role declarations still need
review: self-declared hashes do not authenticate their publisher or prove that
a build used those inputs.

The supplement conservatively includes the pinned standard-library workspace's
registry sources, including other targets/tests, and selected runtime notices.
The musl profile retains source-specific attribution as well as `COPYRIGHT`;
MinGW/ARM profiles retain the standard license texts referenced by their package
copyright files. This is a source attribution inventory, not a legal audit or a
precise map of objects linked into each binary. System dynamic dependencies
remain distinct from bundled static/CRT code. The existing 269-crate notice
output is not altered or treated as sufficient for these extra inputs.

From the repository root, generate the source SBOM in a private working
directory using the complete Cargo metadata for that checkout.

```sh
release_work=$(mktemp -d)
cargo metadata --locked --offline --all-features --format-version 1 > "$release_work/cargo-metadata.json" &&
  python3 scripts/generate-sbom.py --metadata-json "$release_work/cargo-metadata.json" > "$release_work/evelin.sbom.cdx.json"
```

The generator reads Evelin's license expression from the manifest and checks
that supplied metadata covers every locked package. It writes Cargo's legacy
`/` license separator as SPDX `OR`. Keep the intermediate Cargo metadata local
because it includes absolute build paths. Add one `--runtime-input MANIFEST RAWDIR`
pair per collected runtime profile to bind its target, compiler and verified
notice hashes in the SBOM.

`scripts/package-notices.py --vendor-dir VENDOR --sbom SBOM --source-commit
COMMIT --out OUTPUT` assembles the release notice archive. Supply
`--runtime-input PLATFORM RAWDIR` for all seven manifest platforms and, when
needed, `--native-runtime-input NATIVE_PROFILE_BASENAME RAWDIR` for additional
native profiles. It reads the canonical profiles, verifies raw and rendered
notices, and requires the SBOM to bind exactly those same inputs. Before writing
the archive, it checks that every Cargo package in `Cargo.lock` occurs once in
the SBOM with its package URL, source and locked SHA-256 where present. The
release archive still needs the two outstanding macOS profiles.

`scripts/verify-release-assets.py --artifacts-dir STAGING` checks the exact
42-asset set and its digests without changing files. `SHA256SUMS` and
`SHA256SUMS-v4.5.0` must each list every other asset, including detached `.sha256`
files; both aggregate files are excluded to avoid cycles. For a signing
ceremony, set `RELEASE_ASSETS` to the directory containing all 40 other files.
Set `RELEASE_WORK` to a private scratch directory outside it.

```sh
manifest=$(mktemp "${RELEASE_WORK:?}/MANIFEST.XXXXXXXX") || exit 1
python3 scripts/verify-release-assets.py --artifacts-dir "$RELEASE_ASSETS" \
  --emit-manifest > "$manifest" || exit 1
```

The output starts with `# Evelin v4.5.0 release manifest (SHA256SUMS format)`
and LF, followed by checksum lines sorted by filename. Store those exact bytes
as both aggregate files and as the signature bundle's `MANIFEST`. An existing
aggregate must already match byte for byte. The command checks detached hashes,
rechecks the staged files before emitting output and leaves staging untouched.
Signers sign the complete file including its header. Existing
headerless inventories remain valid for digest verification. Detached
`.sha256` files contain one checksum line. Missing or additional
files (including private extra files), symlinks and checksum mismatches fail
the check. It does not inspect expected assets for private content. Save the
JSON report outside `STAGING`. This verifies byte completeness only; platform
validation, provenance, signing, security and human review remain separate
release gates.

Fedora's local source profile uses `Source3` named
`native-runtime-native-fedora44-x86_64.tar.gz`, SHA256
`dc80b0cbaa4715c053559c0e74f37fd482447653a8735b0b51e982572a1e9c3f`,
and profile `native-fedora44-x86_64`. It is bound to Fedora 44 Rust/Cargo
`1.98.0-1.fc44`, GCC `16.2.1-2.fc44` and glibc-devel `2.43-8.fc44`.
Each of the four split packages owns the runtime pair as `%license` data.
Different compiler versions or targets require their own collected profile.

To reconstruct the x86_64 build environment, use the Fedora 44 release,
updates and `updates-archive` repositories in a disposable builder. On
2026-11-24, the updates archive contained the pinned Rust, Cargo and GCC
RPMs. The dependency solver also needed two RPMs from the same Koji build,
`glibc-devel-2.43-8.fc44` and `glibc-common-2.43-8.fc44`. Verify each
RPM with `rpmkeys --verbose --checksig` against the Fedora 44 signing key
and check its name, version, release and architecture before adding it to
the builder. [Fedora archive configuration](https://packages.fedoraproject.org/pkgs/fedora-repos/fedora-repos-archive/) · [Fedora glibc build](https://koji.fedoraproject.org/koji/buildinfo?buildID=3073599)

The candidate SRPM built with `rpmbuild -bs`. On the Fedora 44 Toolbox
image used for validation, DNF selected 70 installations and 14 upgrades.
All 84 signatures and payload digests passed verification. An offline
`rpm -U --test` passed against a copy of the image's package database.
A clean binary build from the SRPM and a Fedora `rpmlint` run are pending.
