# Arch Linux source packages

[Português brasileiro](README.pt-BR.md)

This local packaging work requires responsible human maintainer review and
attestations, which remain pending.

This local development recipe builds four packages from source: `evelin-client`,
`evelin-server`, `evelin-agent`, and `evelin-linux`. It has not been submitted to
the AUR or accepted into an official Arch repository. No human maintainer has
accepted ownership; the corresponding namcap warning is intentional.

The PKGBUILD pins the development source snapshot and the complete Cargo vendor
archive by SHA-256. These local files are not published release artifacts. Place
the exact files named in `source=()` beside the PKGBUILD before running:

```sh
makepkg --verifysource
makepkg --printsrcinfo > .SRCINFO
namcap PKGBUILD
makepkg --cleanbuild
namcap ./*.pkg.tar.zst
```

Run makepkg as an unprivileged user. The vendor archive contains `vendor/` at its
root, generated with `cargo vendor --locked --offline --versioned-dirs vendor`
from the matching workspace lockfile. `prepare()` checks the vendored dependency
closure offline; build and workspace tests use `--frozen`. The default server
features include PTY support. Optional io_uring support is not enabled.

The development build uses a fresh Arch container with only declared build
requirements and its network disconnected after setup. A container build does
not replace the official devtools clean-chroot check. Native build, package
lint, installation, upgrade/removal and runtime results must be recorded before
marking a candidate tested. Use `extra-x86_64-build` or `makechrootpkg` for the
separate clean-chroot check on an appropriate Arch build host.

The shared native installer stages each component separately. Commands use
`/usr/bin`, including the server; packages contain their own documentation,
manuals and source-closure license notices. The server owns key generation,
key scanning, multisignature verification and producer helpers. The client owns
the Forgejo validator and `ev` link. The agent and Linux diagnostic command have
their own packages. Package coinstallation must not duplicate regular files.

Preparation preserves the upstream service template's executable directives.
The installer renders them for `/usr/bin` through `--sbindir`, retaining the
remaining service settings.

The server package supplies a sysusers definition and a mode-0700 state directory
through tmpfiles. It ships only `server.example.toml`, marked as a backup file;
it creates no identity, active configuration or authorized-key list and does not
enable or start the service. Provision those deliberately before startup. Each
machine needs its own private identity, independently checked server fingerprint
and authorized public keys. Preserve identities and state across upgrades and
removal; never put a shared private key into an image.

For official publication, replace the development inputs with stable verified
upstream source and vendor URLs, repeat duplicate/package-owner lookup, and
complete human review. Follow the current [Rust packaging guidance](https://manual.archlinux.page/package-guidelines/rust/)
and [AUR submission rules](https://wiki.archlinux.org/title/AUR_submission_guidelines).
AUR publication requires a responsible authenticated human maintainer and is
separate from official repository acceptance. Required provenance disclosures,
human review, DCO sign-off and account consent must be supplied by that maintainer.

The tmpfiles rule assigns mode `0700` and the `evelin` owner/group only when creating a new state directory. Existing operator-selected directory mode and ownership remain unchanged during package hooks.

## Native runtime notices

This local profile requires `native-runtime-native-arch-x86_64.tar.gz`
(SHA-256 `6f28f75ea68d7165525e075239b527f1bdfbd49aa1677e032d4eb660bf2b96a4`). It expands to
`runtime-notices/manifest.json` and `runtime-notices/files/`; the manifest is
identical to [`native-arch-x86_64.json`](../runtime-profiles/native-arch-x86_64.json).
Place the archive beside the recipe. The pinned d61 source snapshot includes the
installer, verifier and notice rules. The other inputs are the Cargo vendor
archive, the sysusers definition and the tmpfiles rule.

The recipe pins the native compiler and CRT provider package versions and checks
Rust `1.98.1`, target `x86_64-unknown-linux-gnu` and the exact compiler commit. A toolchain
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
