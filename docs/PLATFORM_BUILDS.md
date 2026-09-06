# Evelin 4.4.0 platform builds

[Português brasileiro](pt-br/PLATFORM_BUILDS.md) · [Release assets](https://github.com/cristiancmoises/evelin-mirror/releases/tag/v4.4.0)

Build availability, runtime validation and sandbox support are separate facts.
The release manifest and `BUILD-INFO.json` identify the exact distributed
artifacts and toolchain. Cross compilation alone does not validate execution on
the destination OS. Consult the release notes for completed runtime checks.

## Platform matrix

| Target | Archive / package family | Included executable set | Runtime and feature scope |
|---|---|---|---|
| Linux x86_64 musl | `linux-x86_64-musl.tar.gz`; Debian/RPM packages | 11 Linux tools | Primary deployment target; no glibc dependency. Fixed exports require fully enforced Landlock ABI v3 and dedicated policy. |
| Android aarch64 | `android-aarch64.tar.gz` | 6 Unix tools | Android NDK r26d/API 24 cross-build target; runtime verification is separate. Linux fixed-export mode is unavailable. |
| FreeBSD 14 amd64 | `freebsd14-amd64.tar.gz`; `.pkg` | 6 Unix tools | FreeBSD 14.3 sysroot cross-build target; not runtime-verified on FreeBSD. Linux sandbox parity is absent. |
| macOS x86_64 | `macos-x86_64.tar.gz` | 4 core tools | MacOS 13.3 SDK cross-build target; unsigned and unnotarized; not runtime-verified on macOS. |
| macOS aarch64 | `macos-aarch64.tar.gz` | 4 core tools | Same macOS limitations, for Apple Silicon. |
| Windows x86_64 | `windows-x86_64.zip` | 4 core tools | MinGW cross-build target; not runtime-verified on Windows. No Linux sandbox parity; do not expose the server as if it had Linux confinement. |

Archive names are prefixed with `evelin-v4.4.0-`.

The **4 core tools** are `evelin-server`, `evelin-client`, `evelin-keygen` and
`evelin-multisig-verify`. The **6 Unix tools** add `evelin-agent` and
`evelin-keyscan`. The **11 Linux tools** also include `evelin-sandbox-probe`,
`evelin-seccomp-probe`, `evelin-fixed-export-pg-dump`,
`evelin-fixed-export-forgejo-tar` and
`evelin-fixed-export-forgejo-tar-validator`. A compiled binary does not imply
that every command or platform backend is implemented on that OS.

Archives include man pages, English/pt-BR user guides, licenses and build
metadata. C API libraries are included where built, with `include/evelin.h`;
inspect the manifest for the actual static/shared outputs. Non-Windows archives
provide `bin/ev` as a symlink to `evelin-client`.

## Build commands

The source tree pins Rust 1.93.0 and tracks `Cargo.lock`. Build with locked
dependency resolution. Native Linux development:

```sh
cargo build --locked --release --workspace
cargo test --locked --release --workspace
```

Linux x86_64 musl requires the target and a musl compiler/linker:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --workspace --target x86_64-unknown-linux-musl
```

To cross-build the core executable set, install the Rust target and its actual
OS SDK/linker first, then set Cargo's target-specific linker configuration.
Example for a configured MinGW environment:

```sh
rustup target add x86_64-pc-windows-gnu
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo build --locked --release --target x86_64-pc-windows-gnu \
  -p evelin-client -p evelin-server --no-default-features \
  --bin evelin-client --bin evelin-server \
  --bin evelin-keygen --bin evelin-multisig-verify
```

The other cross targets are `aarch64-linux-android`,
`x86_64-unknown-freebsd`, `x86_64-apple-darwin` and `aarch64-apple-darwin`.
Android needs its NDK clang driver/API level; FreeBSD needs a matching sysroot;
macOS needs an Apple SDK and suitable linker. `rustup target add` alone does not
provide those dependencies. Disable default server features where the target
cannot build PTY shell support, and select only its supported binaries.

Package completed outputs with the repository's curated packager:

```sh
python3 scripts/package-release.py \
  --bin-dir target/x86_64-unknown-linux-musl/release \
  --platform linux-x86_64-musl --out dist --toolchain rustc-1.93.0
```

Pass the toolchain actually used; the musl release container may carry the
1.93.1 patch toolchain and records that separately. The packager selects
operational binaries and bilingual docs, writes build provenance and an archive
checksum, and excludes workspace scratch reports and prompts.

## GNU Guix and server upgrades

GNU Guix can run the Linux musl archive directly. Install under a user-owned
prefix such as `~/.local/bin` or use the packaged Guix definition as documented
in [packaging](../packaging/README.md). Never place manual files in `/gnu/store`.
Resolve executable paths to their canonical store targets when configuring a
fixed-export PostgreSQL validator.

For an upgrade, retain the previous binary and configuration, validate the new
server under its real service account with `--check`, restart the intended
service, and verify a fresh authenticated command and file transfer. An existing
connection is not evidence that the new listener works. Service-manager paths
and allowed filesystem roots must match the actual installation.

## Fixed-export deployment constraints

Fixed exports are compiled for Linux only, not Android. They require an isolated
server instance with ordinary exec/shell/filecopy/forwarding channels disabled
and pre-runtime Landlock enforcement on both ends. Ordinary shell instances
skip Landlock; legacy post-runtime seccomp does not filter every existing async
worker. Do not infer process-wide confinement from a successful ordinary-server
startup or the presence of a probe binary.

The PostgreSQL helper expects an ELF producer at its compiled `/usr/bin/pg_dump`
path. Debian's wrapper script is rejected; a deployment using versioned
PostgreSQL executables must select and compile the actual path, then regenerate
the definition hash. See the complete [fixed-export guide](en/fixed-export.md).
