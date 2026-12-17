# Evelin platform builds — 4.5.0 development

[Português brasileiro](pt-br/PLATFORM_BUILDS.md) · [Published 4.4.0 assets](https://github.com/cristiancmoises/evelin/releases/tag/v4.4.0)

4.5.0 is not published yet. [The expected manifest](../packaging/release-manifest.json)
preserves the prior matrix and defines 42 required assets before builds. It is
an expectation, not a list of completed or downloadable artifacts. Build
availability, actual runtime tests and sandbox support are separate facts.
Final `BUILD-INFO.json` and release evidence must identify the exact source
commit, lockfile, compiler, build environment, features and validation level.

## Required matrix

| Target | Archive/package family | Executables | Minimum release gate and limitations |
|---|---|---|---|
| Linux x86_64 musl | Static `.zupt` archive; four split `.deb`/`.rpm` packages | 12 Linux tools | `END_TO_END_TESTED`, including genuine authenticated PTY, exec and file copy; no glibc dependency |
| Linux aarch64 GNU client | `evelin-client_4.5.0-1_arm64.deb` | Client and archive validator | `SMOKE_TESTED`; correct Debian `arm64` metadata, glibc >= 2.36; QEMU smoke is not target-host end-to-end validation |
| Android aarch64 | `android-aarch64.zupt` | 6 Unix tools | `BUILD_ONLY`, NDK/API 24 baseline; Android execution remains unvalidated |
| FreeBSD 14 amd64 | Native `.pkg`, assembled from a private `.zupt` input | 6 Unix tools | Six executables and both C libraries: `SMOKE_TESTED` on FreeBSD 14.4. Native `.pkg` install, reinstall and removal passed |
| macOS x86_64 | `macos-x86_64.zupt` | 4 core tools | Required native Apple runner build pending; deployment target 10.14 |
| macOS aarch64 | `macos-aarch64.zupt` | 4 core tools | Same unexecuted native runner gate; deployment target 11 |
| Windows x86_64 | `windows-x86_64.zupt` | 4 core `.exe` tools | `BUILD_ONLY`, MinGW; server confinement and platform runtime remain unvalidated |

Archive names use prefix `evelin-v4.5.0-`. A compiled non-Linux server is not
validated for public exposure. Preserve the documented sandbox limitations.
Signing/notarization and native runtime tests are separate macOS/Windows gates;
no such signing or certification is claimed.

Every expected archive is a genuine unencrypted Zupt container holding a
single uncompressed tar. Extract with Zupt and then tar; the inner tar retains
executable modes and Unix aliases. The release builder requires the reviewed
Zupt 5.2.10 or 5.2.11 tool and rejects failed integrity or exact extraction comparisons.
See the [two-stage extraction instructions](../packaging/README.md#release-archives).
Native packages retain their own formats; `.zip` extractors do not handle the
new archives. The FreeBSD intermediate archive is a packaging input, not an
additional promised download.

The core tools are `evelin-server`, `evelin-client`, `evelin-keygen` and
`evelin-multisig-verify`. Unix sets add `evelin-agent` and `evelin-keyscan`.
Linux adds `evelin-sandbox-probe`, `evelin-seccomp-probe`,
`evelin-fixed-export-pg-dump`, `evelin-fixed-export-forgejo-tar`,
`evelin-fixed-export-forgejo-tar-validator` and `evelin-linux`. The last tool
performs stock TCP capability checks and bounded userspace benchmarks; it is
not a kernel module. A probe's presence does not prove whole-process sandboxing.

Archives include English/pt-BR guides, man pages, project license notices and
build metadata. Third-party license/source artifacts accompany the release.
C API outputs are included where actually built, with their header; Windows
has no assumed C API library. Non-Windows archives provide `bin/ev` pointing
to `evelin-client`, preserving a separately configured fish wrapper.

## Build and validation

The development toolchain is Rust 1.93.0 with a tracked lockfile. Native distro
builds use and record their supported Rust toolchain independently. The declared
minimum compiler is 1.87, as required by the patched ctutils dependency.
On x86_64 GNU/Linux, Rust 1.87.0 passed the offline, locked workspace check
in the release profile with PTY support enabled. The Debian 13 source profile
pins Rust 1.96.1 from trixie-backports and matching runtime notices. Package
installation, upgrade, and removal still need validation with this profile.
For the Linux development build, select PTY support explicitly:

```sh
cargo build --locked --release --workspace --features evelin-server/pty-shell
cargo test --locked --workspace --features evelin-server/pty-shell
cargo test --locked --release --workspace --features evelin-server/pty-shell
python3 scripts/tests/cli-compatibility.py --new-bin-dir target/release \
  --report /absolute/private/path/cli-validation.json
```

Use `--old-bin-dir` to test an independently retained deployed release. The
harness creates isolated identities and loopback servers. It records the
known 4.4.0 client PTY shutdown limitation separately; the 4.5 client must exit
cleanly against both server versions. Protocol v1 and opt-in v2 are tested.
This does not replace package, host or other-platform tests.

Cross builds require the actual target compiler/linker and authorized SDK,
not only `rustup target add`. Android uses the NDK's API-specific clang driver;
FreeBSD needs a matching sysroot; ARM GNU needs its libc baseline; Windows
needs MinGW. Disable unsupported default server features and build only each
target's declared executable set. Linux deployment builds must retain PTY.

The ARM64 Linux development build used Rust 1.93.0 and Debian 12's
AArch64 GCC 12 cross compiler. With the Debian 12 glibc 2.36 sysroot,
QEMU ran both client-package executables. `evelin-client --version` printed
`evelin-client 4.5.0` and the Forgejo tar validator accepted the project's
three-member fixture. In a disposable Debian 12 ARM64 filesystem, amd64
`dpkg --root` upgraded the published 4.4.0-1 client package to the 4.5.0-1
development build, restored 4.4.0-1, and removed the package. QEMU ran both
installed executables after each install. Test configuration files retained
their contents, ownership and permissions throughout. Authenticated sessions
on native ARM64 hardware still require validation.

Package the ARM64 client with the `bookworm-arm64` variant. It keeps the
package name `evelin-client` and declares the minimum supported glibc and
GCC runtime versions. After building both executables from the lockfile
and generating their license notices, run the following in a Debian
environment with the ARM64 libraries and their symbol files installed.

```sh
cargo deb -p evelin-client --variant bookworm-arm64 --no-build --no-strip \
  --locked --offline --target aarch64-unknown-linux-gnu --output evelin-client_4.5.0-1_arm64.deb
python3 scripts/tests/check_arm64_client_deb.py evelin-client_4.5.0-1_arm64.deb
```

The Windows x86-64 development build linked with Rust 1.93.0, its
`x86_64-pc-windows-gnu` standard library and Debian's
`x86_64-w64-mingw32-gcc-win32`. The tested toolchain used GCC
`12.2.0-14+deb12u1+25.2+b1`, `mingw-w64-common` and
`mingw-w64-x86-64-dev` at `10.0.0-3`, and binutils `2.40-2+10.4`. This
command requires those inputs and the locked Cargo sources available offline.

```sh
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc-win32 \
  cargo build --release --locked --offline --target x86_64-pc-windows-gnu \
    --features evelin-server/pty-shell,evelin-session/pty-shell \
    --bins -p evelin-server -p evelin-client
```

The client, server, key generator and signature verifier produced AMD64 PE32+
console executables. Windows packaging uses GNU objdump with PE support to
inspect each staged executable. The packager records its direct DLL imports
in `BUILD-INFO.json` and checks them against the reviewed Windows imports in
`packaging/release-manifest.json`. A new dependency or delay import needs
review before packaging. This check covers the import table. Native
execution, DLLs loaded dynamically, compatibility with a particular Windows
version, and server confinement still require runtime validation.
Rust 1.93.0 lists Windows 10 and Windows Server 2016 as the minimum OS
versions for this target. [Rust target baseline](https://github.com/rust-lang/rust/blob/1.93.0/src/doc/rustc/src/platform-support.md).

For a C program linking the musl `libevelin.a`, use a matching musl toolchain
and unwind library. The Rust 1.93.0 development smoke linked the target's
`libunwind.a` immediately after `libevelin.a`, before the compiler's implicit
libraries: `musl-gcc -static -I/path/to/header program.c /path/to/libevelin.a
/path/to/rustlib/x86_64-unknown-linux-musl/lib/self-contained/libunwind.a
-ldl -lpthread -lm -o program`. Debian's musl GCC wrapper otherwise selected
GNU `libgcc_eh`, which failed with an unresolved glibc `_dl_find_object` symbol.
The explicit musl unwind link passed C header/ABI/version and runtime
initialization/shutdown checks. The distributed static CLI executables need
no additional runtime library; this prerequisite concerns linking a C consumer.

For Android ARM64, the development build linked the six command-line tools,
`libevelin.a` and `libevelin.so` with Rust 1.93.0. It used Debian Clang 14,
Rust's LLD, API 24 system library stubs and Bionic startup objects compiled
from the AOSP sources tagged `ndk-r26d`. The executables specify
`/system/bin/linker64`. The executables and shared library carry an API 24
ELF note and use 16 KiB load segment alignment.

To link a C program with the static library, configure `CC` for
`aarch64-linux-android24` with the target's `libunwind.a` on its library
search path. The following link order resolved the Rust standard library's
unwinding symbols in a program that called `evln_version_string()`.

```sh
"$CC" -Iinclude program.c lib/libevelin.a -lunwind -ldl -lm -llog \
  -Wl,-z,max-page-size=16384,-z,common-page-size=16384 -o program
```

These checks cover compilation and linking. Execution on Android devices
and the server sandbox on Android still need validation.

The current FreeBSD amd64 development build used Rust 1.93.0, Clang 14
and startup objects and libraries from FreeBSD 14.3-RELEASE. It produced
six executables, `libevelin.a` and `libevelin.so`. All six executables
declare the FreeBSD loader `/libexec/ld-elf.so.1`. In a disposable FreeBSD
14.4-RELEASE amd64 VM with no network interface, all eight SHA-256 digests
matched the build outputs and all six executables reported version `4.5.0`.
A C program compiled against the shipped header and ran with each library,
checking the ABI number and version string. This establishes `SMOKE_TESTED`
for those binaries and libraries. On the same FreeBSD release, `pkg` 2.5.1 created, installed and reinstalled
the development package. Both installations passed `pkg check -s`. Removal
cleared all 860 registered paths, preserved the operator configuration fixture
and its permissions, and left the account database unchanged. An independent
comparison matched the package contents to the staging input. Upgrading an
existing 4.4.0 installation and end-to-end operation with these bytes remain
unverified.

An earlier FreeBSD development package reached `END_TO_END_TESTED` in a disposable
FreeBSD 14.4 amd64 VM using verified official installation media, with no
network interface and authenticated tests over loopback. Native `pkg create`,
installation and integrity checks, all six tool versions, shared/static C API
consumers, authenticated exec/PTY/file copy, unauthorized-client rejection and
protocol v1 compatibility passed. Reinstall/removal preserved operator
configuration, account state, extended attributes and an independently running
process. These results cover the tested development binaries and packaging;
they do not validate FreeBSD 14.0/14.3 as a minimum runtime, Linux sandbox
parity, production Capsicum confinement or acceptance into FreeBSD Ports.

[The FreeBSD package builder](../scripts/package-freebsd.py) derives its payload
from the curated release archive and uses native `pkg create` on FreeBSD. It
preserves `evelin-4.5.0-freebsd14-amd64.pkg`, the FreeBSD 14 amd64 ABI metadata,
all six tools, both C API libraries and the notices. It installs no identities,
accounts, active configuration or service scriptlets. On other hosts,
`--stage-only` produces private input for native assembly, not a release asset.
Publication requires the final reviewed source commit and the matching compiler,
notice profile, build environment and actual validation arguments.

The authentic published 4.4.0 `.pkg` failed installation with native `pkg` 2.5.1
because its archive paths did not match its manifest. An upgrade simulation
using a separately normalized native 4.4.0 package retained the exact historical
file payload and passed; that does not make the issued 4.4.0 package valid or
prove an upgrade from it. Preserve the installed files and operator state, and
test the actual existing installation and rollback before upgrading.

The inherited Linux-hosted macOS SDK does not establish a permitted build
route. Apple's current [Xcode and SDK agreement](https://www.apple.com/legal/sla/docs/xcode.pdf)
restricts SDK use to its authorized Apple environment. GitHub
[Actions terms](https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features#actions)
provide an authorized route for the Apple software on its hosted runners. The
public mirror has Actions enabled. Its manual native build workflow still
requires a real reviewed candidate commit; no hosted Mac build is completed
yet. Record the actual runner image, Xcode/SDK version and license provenance. Do not remove those targets, distribute SDKs,
or relabel an old binary to complete the matrix.

The Forgejo [development artifact workflow](../.forgejo/workflows/release.yml)
intentionally excludes duplicate Mac jobs. Both Mac targets use the
[guarded native workflow](../.github/workflows/macos-development.yml), which
selects Xcode 16.4/build 16F6 and SDK 15.5 through `macos-development.py`, checks
the reviewed commit and native architecture, and records the actual clang/SDK
identities. A `COLLECTED` notice profile alone does not establish that a moving
Mac runner matches its recorded Apple toolchain. Both Mac archives and checksums remain mandatory in
the complete release manifest; their native collection, review and build are
still pending.

The native coordinator captures each regular output into a private file before
inspection, hashing or CLI smoke. It opens source directories and files without
following symlinks, copies through the opened descriptor with a 512 MiB per-file
bound, and rejects identity, size, permission or timestamp changes during capture.
Existing destinations are not overwritten. Ordinary permission bits and exact
file bytes are preserved; privilege bits are removed. Cargo's hardlinked regular
outputs remain supported through an independent snapshot.

The prepared sandbox profile grants read access to these snapshots and the
protected C API probe source, while writes remain confined to the build output.
The probe links against the retained header/libraries and runs its captured
executable. This handoff does not isolate unsandboxed processes with the same
UID or impose a hard filesystem-I/O deadline. Local filesystem fixtures do not
validate Apple sandbox enforcement, Mach-O execution, code signatures or the
minimum macOS runtime; those native gates remain pending.

After a real reviewed candidate commit and immutable local tag exist, assemble
its completed outputs with the curated packager. Substitute actual values:

```sh
python3 scripts/package-release.py \
  --vendor-dir vendor \
  --runtime-manifest packaging/runtime-profiles/upstream-linux-x86_64-musl.json \
  --runtime-dir "$EVELIN_RUNTIME_INPUT_ROOT/linux-x86_64-musl/files" \
  --rust-version 1.93.0 \
  --rust-commit 254b59607d4417e9dffbc307138ae5c86280fe4c \
  --bin-dir target/x86_64-unknown-linux-musl/release \
  --platform linux-x86_64-musl --out dist --toolchain rustc-1.93.0 \
  --source-commit "$CANDIDATE_COMMIT" \
  --build-environment "$PINNED_BUILD_ENVIRONMENT" \
  --validation END_TO_END_TESTED
```

The vendor directory must match the registry packages in the main `Cargo.lock`.
The archive includes their license and notice files, including development and
foreign-target dependencies. This inventory is broader than a binary linkage map.
Historical C API payloads are required: a static library on musl Linux, static
and shared libraries on Android, FreeBSD and both Mac architectures. Windows
archives contain the header without a C API library. Existing output files are
never overwritten; use a fresh staging directory for a reviewed rebuild.

The validation flag records evidence already obtained; it does not run tests
or certify the supplied binaries. Never label uncommitted development outputs
as an immutable release candidate. Verify all required assets and fresh
published downloads before changing website download links. A checksum alone
does not authenticate a release, and placeholder signer identities are invalid.

## Runtime and upgrades

Normal Evelin runs on stock kernels. See [Linux integration](en/linux-integration.md)
for measured behavior and the explicit no-go decision on kernel code. It needs
no per-container module, host boot change or special kernel privilege.

Use native installation ownership and preserve the previous client, identity,
pins, server configuration and service overrides. Guix generations support
profile rollback; never edit `/gnu/store` manually. When the service is the
access path, first verify an independent host-local rollback timer and a
restricted authenticated staging endpoint. After cutover, verify a fresh
connection and application health before canceling rollback. See
[installation](../INSTALL.md) and [packaging](../packaging/README.md).

Fixed exports are Linux-only, excluding Android, and require their dedicated
pre-runtime Landlock policy with ordinary session capabilities disabled.
Ordinary shell instances skip Landlock; post-runtime seccomp does not constrain
every previously created async worker. Guix store ancestor permissions may fail
strict executable pinning; do not weaken that check or store permissions.
The PostgreSQL producer must be an ELF executable at the compiled path, not
Debian's wrapper script. See the complete [fixed-export guide](en/fixed-export.md).
