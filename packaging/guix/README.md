# GNU Guix packaging

[Português brasileiro](README.pt-BR.md)

This local packaging work requires responsible human maintainer review and
attestations, which remain pending.

`source.scm` prepares the native Evelin 4.5.0 source package. The separate
`evelin.scm` installs the published `evelin-bin` 4.5.1 prebuilt release. Neither
recipe represents acceptance into official GNU Guix. The source recipe is a
local candidate pending a frozen source, native build results and human review.

Build the candidate without changing a profile:

```sh
EVELIN_GUIX_RUNTIME_DIR=/absolute/path/to/runtime-notices \
EVELIN_GUIX_SOURCE=/absolute/path/to/frozen-source.tar \
  guix build -L packaging/guix -f packaging/guix/source.scm
guix lint -L packaging/guix --no-network \
  -e '(@ (evelin packages) evelin)'
```

Once the 4.5.0 source release is available, verify its signed metadata and
checksum, then test and extract the Zupt archive using the
[release archive instructions](../README.md#release-archives). Set
`EVELIN_GUIX_SOURCE` to the resulting `evelin-v4.5.0-source.tar`. Guix can
unpack that tar directly.

`EVELIN_GUIX_SOURCE` can also name an explicit source directory. When omitted,
the recipe selects tracked files from this checkout; untracked changes are
excluded. A release candidate must use the frozen source explicitly. There is
no placeholder source hash or binary download in this recipe. An official
submission still needs a stable upstream source origin with a verified hash.

The package uses `cargo-build-system`, Rust 1.93 and crate source origins
imported from the workspace lockfile. The recipe selects the release profile
for workspace builds and tests, offline with `--locked`. These settings do not
establish a successful native build or test run. Refresh the dependency list
when the lockfile changes:

```sh
guix import -i packaging/guix/evelin/cargo-inputs.scm \
  crate -f Cargo.lock evelin
```

The importer template retains its GNU Guix copyright and GPL-3.0-or-later
notice; [COPYING](COPYING) supplies that license text. The package and service
modules use AGPL-3.0-or-later as stated in their headers.

The recipe preserves the original `Cargo.lock` byte for byte around Guix's
standard configure phase and installs it in `share/doc/evelin/Cargo.lock`.
After Guix adapts vendor checksums, a source-bound helper maps each actual crate
manifest name/version to its original locked registry archive checksum. It
rejects unsupported sources, missing/extra/duplicate identities and conflicting
package checksums before changing any vendor metadata. The existing `files`
map is preserved; an empty map does not provide per-file integrity. These
package checksums identify original registry archives, not transformed source
directories; declared Guix origin hashes and snippets record source provenance
and transformations separately. `share/doc/evelin/third-party`
contains license notices and crate manifests for the entire source closure,
including development and foreign-target dependencies. It is not a precise
map of code linked into each command.

Origin snippets remove unused Windows import libraries/DLL fixtures and WASI
objects identified in the dependency archives for this Linux-only package.
The imported origins still require source and bundled-library review before an
official submission. Native builds, complete lint, runtime tests and repeated
builds for reproducibility must pass; fetching dependencies or evaluating the
Scheme module alone does not establish these results. If the shell exports
conflicting Guile search paths, run Guix with `env -u GUILE_LOAD_PATH -u
GUILE_LOAD_COMPILED_PATH` for this invocation.

The source build installs the command suite, C library/header, manual pages,
bilingual documentation and Bash/Fish completions. Guix store paths replace
the implementation's `/bin/sh` references. No user profile, operating-system
configuration, kernel module or service is changed by `guix build`.

## Optional Shepherd service

Add `packaging/guix` to the module search path used to evaluate your Guix system
configuration, then explicitly include:

```scheme
(use-modules (evelin services))

(service evelin-service-type
         (evelin-configuration
          (config-file "/etc/evelin/server.toml")))
```

Provision the operator-managed configuration and authorized public keys before
starting the service. A minimal loopback-only configuration is:

```toml
bind = "127.0.0.1:2200"
identity_key = "/var/lib/evelin/identity.key"
authorized_keys = "/etc/evelin/authorized_keys"
log_format = "json"
log_level = "info"

[exec]
allow = []

[forward]
allow = []

[shell]
enable = false

[filecopy]
roots = []
allow_upload = false
allow_download = false
```

The configuration and authorized-keys file must be readable by the `evelin`
service account. Private identities must remain outside the store. Activation
creates only the dedicated account and mode-0700 state directory; it neither
writes configuration nor generates a key. Automatic service startup defaults
to false. After provisioning, `herd start evelin` starts the unprivileged server
with `--init`, creating a fresh identity only if the configured key is absent.
Existing identities are preserved. A system image must not contain a shared
pre-generated key. Inspect and pin each server fingerprint independently.

Set `(auto-start? #t)` only when you intend the service to start at boot.
Set `(initialize-identity? #f)` when identity provisioning is managed separately.
The default account cannot provide root shell sessions; changing privilege
requirements calls for a separate reviewed service design.

## Optional audit directory

Shepherd's `log-file` captures console output; it is separate from the optional
TOML `[audit_log].path`. For a Linux non-shell server, the latter requires an
existing dedicated root/service-owned directory with no group/other write
access, preferably mode `0700`. Prepare `/var/log/evelin` for the `evelin` account
and set `path = "/var/log/evelin/audit.log"` only after reviewing the
[complete requirements](../../docs/en/getting-started.md#optional-structured-audit-log).
Do not place Shepherd's console log, configuration, identities or authorized
keys there. Activation does not prepare this optional audit directory.

Move existing audit files out of shared state/configuration directories before
upgrading an audited Linux non-shell server. Run `--check` as the service account;
unsafe paths now fail before `--init` can create an identity. Fixed-export rejects
nonempty `audit_log.path`; use tracing output. Shell-enabled and non-Linux audit
behavior is unchanged.

## Fixed-export limitation

The fixed-export helpers retain strict executable ownership and ancestor
permission checks. A typical `/gnu/store` is group-writable (`1775`), so a
helper or validator located there can be rejected. The PostgreSQL helper also
needs a reviewed compile-time canonical `pg_dump` path and matching producer
definition digest. This candidate does not weaken the checks or change store
permissions, and does not claim fixed-export runtime support from those paths.
A dedicated fixed-export service requires independently provisioned identities
and `(initialize-identity? #f)`; the server rejects `--init` for that mode.

The SecurityOps channel is maintained by the project. The official Guix policy
excludes contributions written by or based on code from a coding assistant.
This recipe is therefore ineligible for submission. An official package would
need an independent implementation that complies with the policy. Guix
reviews eligible contributions through Codeberg pull requests.
[Guix contribution manual, Coding Assistants Policy](https://codeberg.org/guix/guix/raw/commit/37366ab7ec328626199665ff3794b3bd4d7060b4/doc/contributing.texi).

## Native runtime attribution input

The source package additionally requires `EVELIN_GUIX_RUNTIME_DIR` to name the
reviewed extracted `runtime-notices/` directory from
`native-runtime-native-guix193-x86_64.tar.gz` (SHA-256
`01e38fcd81daa101865259da2670814a26e60bd1531250af44c4235e214f329e`). Export this variable for both build and lint.
The profile is [`native-guix193-x86_64.json`](../runtime-profiles/native-guix193-x86_64.json).
Before compiling, the recipe compares the manifest with that profile, verifies
every notice hash and checks the actual Rust 1.93.0 compiler commit and x86_64
GNU target. Other native compilers/architectures require a separately collected
profile; this local source profile currently declares only `x86_64-linux`.

The renderer, shared verifier, target policy and compiler profile come from the
same unpacked source as the application. With `EVELIN_GUIX_SOURCE`, changes in
the live checkout cannot replace those frozen verification inputs. No notice or
tool is fetched during the build. The package owns the two flat
files `share/doc/evelin/third-party-runtime/RUNTIME-NOTICES.{txt,json}`. These
supplement its existing Cargo notices with exact Rust Project/Unicode, the
whole locked standard-library registry workspace, compiler-builtins and native
GCC/glibc/LLVM runtime attribution. Conservative build/test/foreign-target
entries are retained; this is not an exact link map or legal certification.

Guix replaces the installed std lock checksums with empty-hash placeholders.
Those values do not authenticate archives. The collected input verifies the
identical package/dependency graph against the original Rust source lock and
its genuine registry checksums; all 83 present registry license files match
the exact Guix Rust source origin. Missing published licenses carry explicit
pinned-source supplements. This source recipe remains separate from the
standalone stable `evelin-bin` recipe, the SecurityOps channel and official Guix
acceptance. A new final candidate needs its own clean build and review.
