# Ubuntu 26.04 source packaging — development

[Português brasileiro](README.pt-BR.md) · [Packaging scope](../README.md)

This project-owned amd64 profile builds source with Ubuntu 26.04's native Rust
1.93.1 toolchain. It produces four separate packages and reuses the reviewed
Debian lifecycle scripts, operator notes and package tests. Ubuntu-specific
control, rules and changelog files are maintained here; preparing the Ubuntu
tree does not modify the Debian recipe.

The September 2026 development build (r13) produced four native packages from
offline sources. For that build, payload checks, binary lintian and a disposable Ubuntu 26.04.1 systemd
lifecycle passed, including authenticated exec/copy/PTY operations and state
preservation through reinstall, removal and upgrade from historical 4.4 packages.
Later source and lockfile changes still need a fresh native build and lifecycle test.
No Ubuntu archive acceptance, signed source upload or public release is claimed.
The upstream version is 4.5.2; the local package revision is
`4.5.2-0ubuntu1~development1` and remains `UNRELEASED`. The r13 results above
predate 4.5.1. Hardware-backed PKCS#11
coverage and the broader release review remain separate validation gates.

Use a disposable Ubuntu 26.04 amd64 builder with these native inputs:

- `rustc` and `cargo`: `1.93.1ubuntu1`; versioned `rustc-1.93`, `cargo-1.93`
  and `libstd-rust-1.93-dev`: `1.93.1+dfsg-0ubuntu6`.
- Rust compiler commit: `01f6ddf7588f42ae2d7eb0a2f21d44e8e96674cf`.
- GCC and libgcc development files: `15.2.0-16ubuntu1`; glibc development
  files: `2.43-2ubuntu2.3`.
- The exact locked Cargo vendor sources and a reviewed
  `native-ubuntu2604-x86_64` runtime-notice bundle, extracted to
  `runtime-notices/`. Its manifest must match the canonical profile.

The collected development input is
`native-runtime-native-ubuntu2604-x86_64.tar.gz`, SHA256
`64f2b79c1414cf93d2da2b289d131e170e4162595fc4c0403ace4431c422bf8b`.
It contains the conservative 40-entry upstream standard-library inventory,
the installed 19-entry Ubuntu subset and native source/startup attribution.
This external build input is not yet a published download. The prepared tool
image starts from official `ubuntu@sha256:2260313b31c8c011cd2eebe728008efac1b3982be73eb71348ea2648d2c0e09b`;
APT verifies the native package and source indexes using its archive keyring.

Different compilers or runtime inputs require a new reviewed notice profile.
The Ubuntu Rust recipe disables optimized compiler builtins; attribution must
reflect its actual native inputs. The shared runtime verifier checks all notice
bytes before compilation. Source package DEP-5 and distribution dependency
review remain separate from this supplemental inventory.

From the extracted source root, with no existing `debian/` directory:

```sh
python3 packaging/ubuntu-source/prepare.py --source-root .
# Supply vendor/ and runtime-notices/ from their reviewed external source inputs.
dpkg-buildpackage -us -uc -b
```

The prepare command copies a maintained set of packaging files and prints their
source hashes. It publishes the complete directory with Linux `renameat2` and
preserves any existing destination. After an interruption, retry if `debian/`
is absent. An abrupt stop can leave a private `.evelin-ubuntu-*` staging
directory. Exclude it from source archives.
The rules build and test the complete workspace with server PTY enabled,
`--offline --locked`, the native compiler and two Cargo jobs. No prebuilt
upstream binaries are inputs. The four packages each retain the Cargo notices
and separate runtime TXT/JSON pair. Package installation does not generate
identities or enable the server; provision unique state and test an authenticated
connection before explicit activation. Keep package/state backups for rollback.

For source-package review, retain the upstream, vendor and runtime source
components. Build against a clean target suite, inspect `.deb` contents and
run lintian, installed-package tests and real service lifecycle checks. A
container package test is not a booted systemd service test. This local vendored
profile still needs distro-registry dependency packaging and complete DEP-5
review before an archive submission.

Ubuntu's [new package guide](https://ubuntu.com/project/docs/contributors/new-package/create-a-new-package/)
generally recommends the Debian route first. Otherwise, a real maintainer needs
the appropriate [sponsor](https://ubuntu.com/project/docs/contributors/uploading/find-a-sponsor/),
Launchpad/Ubuntu account and registered signing key, followed by archive review.
A PPA is a separate distribution route. Human review, contribution-policy checks
and any required account agreements/signatures are not supplied by automation;
this profile performs no upload, account registration or submission.
