# Alpine Linux source packages

[Português (Brasil)](README.pt-BR.md)

This local recipe builds **4.5.0 development source**. A human maintainer has
not accepted ownership or completed review. It is not an Alpine
aport, an accepted package, or a published stable release. The current stable
release remains 4.4.0. No upstream submission or DCO signature is provided here.

The APKBUILD uses the checksummed `source-development-4.5.0-r6.tar.gz` snapshot
(SHA-256 `7f55a75b28ed14a77100aede9a8312e9d5a9050000cd337893b6d669ff37bfb2`)
and `arch-vendor-development-4.5.0.tar.gz` dependency-source archive
(SHA-256 `dfe25348cd265fe18e5d41439351361ff5c38ba7a5066f2f191f89bd844151b5`).
Both are local development inputs, not public release URLs. The source snapshot
contains selected uncommitted changes from the reviewed development worktree;
it is not a signed release candidate. The vendor archive contains all 269 locked
registry sources. Its historical filename does not affect Alpine's build.

## Package contents

| Package | Contents |
| --- | --- |
| `evelin` | Meta package depending on the four components |
| `evelin-client` | Client, `ev` link, fixed-export validator and completions |
| `evelin-server` | Server, key tools, sandbox probes, export producers, example config and private state directory |
| `evelin-agent` | Client identity agent; no systemd unit is installed |
| `evelin-linux` | Stock Linux capability diagnostics |
| `evelin-doc` | Manuals and paired operator documentation |
| `evelin-server-openrc` | Optional OpenRC service and its configuration defaults |

The shared native installer stages files under package roots. This profile
removes its systemd units and supplies OpenRC integration. It does not package
private identities or an active server configuration. The server pre-install
script creates only the dedicated account/group when absent; removal does not
delete that account or operator identities. Installation does not enable or start
the service. Every component retains its own LICENSE/NOTICE files and dependency notices in
`/usr/share/licenses/evelin-COMPONENT`, even without `evelin-doc`. Those notices
describe the entire locked source closure, not a
precise binary linkage map or completed legal review.

## Build and validate

Place both exact source archives beside `APKBUILD` and use a disposable Alpine
edge build environment with `alpine-sdk`, `cargo`, `cargo-auditable`, `python3`
and `atools`. Use an unprivileged builder and a separate development APK signing
key; never use a server identity, user token or production release key in a
build environment. An APK integrity signature is not a DCO or human review.

```sh
apkbuild-lint APKBUILD
initd-lint evelin-server.initd
abuild validate
abuild -r
```

`prepare()` preserves upstream stack settings and configures Cargo to use only
the checksummed vendor directory. Build and test use `--frozen`; preparation
uses `--locked --offline`. All workspace tests remain enabled, with explicit `evelin-server/pty-shell`
feature selection in both build and check. Build-time network
is unnecessary after the declared toolchain/source inputs are available.
`cargo auditable` embeds dependency information in release executables. The
current recipe declares only x86_64; other architectures need their own checks.

The local validation uses a pinned disposable Alpine edge container and an
unprivileged builder with network disconnected. This is distinct from a successful
`abuild rootbld` run or Alpine's official CI. Exact compiler, image, test and
artifact results are external development evidence; do not infer acceptance from
successful local compilation. The missing Maintainer warning is intentional until
a real person accepts responsibility. Official submission still needs current
aports rules, review of Rust dependency sourcing and licenses, an immutable
published source, human provenance/account review and a GitLab merge request.

## First service start

Install the desired components and `evelin-doc` from a reviewed local package
repository whose APK public key you have verified independently. Add
`evelin-server-openrc` only if using OpenRC. Do not trust a disposable test key
in a production system.

With `evelin-doc` installed, read
`/usr/share/doc/evelin-server/getting-started.en.md`
(source checkout: `docs/en/getting-started.md`) to create a
unique identity, configure authorized client fingerprints, choose the management
bind address and independently pin the server fingerprint. Copy the packaged
`/etc/evelin/server.example.toml` to an operator-owned active configuration;
make configuration and authorization readable by the `evelin` account and keep
the private identity mode `0600` with appropriate service ownership.

The service validates configuration as its unprivileged account before starting.
It does not pass `--init`, generate keys or provide root shells. Its working
directory is `/var/lib/evelin`; optional settings belong in
`/etc/conf.d/evelin-server`. Console output defaults to
`/var/log/evelin-console.log`. A configured structured audit path needs its own
existing dedicated directory with the restrictions in that guide's
"Optional structured audit log" section;
keep console output, configuration and identities outside that directory.

After provisioning, an operator can run `rc-service evelin-server start`, inspect
`rc-service evelin-server status`, and verify authenticated client operations.
Only an explicit `rc-update add evelin-server default` enables boot startup.
Neither command is run by package installation.

Before upgrade or removal, stop only the intended service and preserve its
identity, active configuration, allowlist and independently recorded fingerprint.
Use the package manager's protected configuration handling and inspect any
`.apk-new` files. Rollback restores the previous package/configuration without
rotating or deleting private identities. Fixed-export instances reject a nonempty
structured audit path and `--init`; their producer/validator path requirements
still need independent operator validation.

The r6 development archive needs the included `test-multicall-validators.patch`, which contains approved test fixture corrections only. Multicall `true` cannot act as the receiver’s pinned `--list` validator; these test hosts require root-owned native Cargo on `PATH` (a rustup shim is unsuitable). The fixture retains production executable pinning and all timeout and rejection assertions.

## Native runtime notices

This local profile requires `native-runtime-native-alpine-edge-x86_64.tar.gz`
(SHA-256 `db15f5552b5a5dad6c19502517f9c9458db2706ea30638e1812db5371843e658`). It expands to
`runtime-notices/manifest.json` and `runtime-notices/files/`; the manifest is
identical to `packaging/runtime-profiles/native-alpine-edge-x86_64.json`
in the source checkout.
Place it beside the recipe with the other declared source files. Copy the exact
reviewed `scripts/install-native.py`, `scripts/release_support.py` and
`packaging/runtime-notice-targets.json` from this checkout beside the recipe too.
Their hashes are explicit recipe inputs: this Python-only overlay equips the
frozen r6 development source with the current notice verifier and installer.
It changes no Rust source or compiled binary. A final source candidate must
include these reviewed files and have its own fresh source-build validation.

The recipe pins the native compiler and CRT provider package versions and checks
Rust `1.97.0`, target `x86_64-alpine-linux-musl` and the exact compiler commit. A toolchain
change requires collecting and reviewing a matching runtime profile first.
Every binary component owns `third-party-runtime/RUNTIME-NOTICES.txt` and
`RUNTIME-NOTICES.json` under `/usr/share/licenses/evelin-COMPONENT`; optional
documentation or compiler packages are not needed to retain these notices.

The separate inventory preserves exact Rust Project, in-tree exceptions,
standard-library registry, compiler-builtins and native startup/runtime notices.
Its standard-library scope conservatively includes the whole locked workspace,
including build, test and foreign-target dependencies. It supplements the
unchanged Evelin 269-crate source inventory; it is neither a precise link map
nor a legal certification. Native libc is dynamically resolved, while startup
objects can still contribute statically copied bytes. No compiler or SDK
binaries are included in the notice source bundle.
