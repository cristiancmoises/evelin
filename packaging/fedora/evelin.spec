# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
# Local source packaging; no human review or Fedora acceptance claimed.
Name:           evelin
Version:        4.5.0
Release:        1%{?dist}
Summary:        Authenticated userspace tunnel and Linux transport diagnostics
SourceLicense:  AGPL-3.0-or-later
# Conservative conjunction from the Linux normal-dependency source tree.
# The build emits cargo_license_summary and LICENSE.dependencies for review.
License:        AGPL-3.0-or-later AND Apache-2.0 AND BSD-3-Clause AND ISC AND MIT AND Unicode-3.0 AND (Apache-2.0 WITH LLVM-exception)
URL:            https://evelin.securityops.co/
# Local development archives; use verified release URLs only once they exist.
Source0:        evelin-4.5.0.tar.gz
Source1:        evelin-v4.5.0-vendor.tar.gz
Source2:        evelin.sysusers
# Collected native runtime attribution is an independent, checksum-bound source.
Source3:        native-runtime-native-fedora44-x86_64.tar.gz
%global runtime_sha256 dc80b0cbaa4715c053559c0e74f37fd482447653a8735b0b51e982572a1e9c3f
%global runtime_profile native-fedora44-x86_64
# Other targets/toolchains need their own reviewed attribution profile first.
ExclusiveArch:  x86_64
BuildRequires:  cargo-rpm-macros >= 25
BuildRequires:  rust = 1.98.0-1.fc44
BuildRequires:  cargo = 1.98.0-1.fc44
BuildRequires:  gcc = 16.2.1-2.fc44
BuildRequires:  glibc-devel = 2.43-8.fc44
BuildRequires:  python3
BuildRequires:  systemd-rpm-macros

%description
Evelin implements authenticated commands, interactive sessions, file transfer
and forwarding in user space. The server requires explicit trust and policy
configuration. No kernel module is included or required.

%package client
Summary:        Evelin tunnel client
%description client
Client and fixed-export archive validator. No service or identity is created.

%package server
Summary:        Evelin tunnel server and identity tools
%{?sysusers_requires_compat}
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%description server
Server with Linux PTY support and key-management tools. Installation creates
neither private identities nor an active network service.

%package agent
Summary:        Evelin per-user identity agent
%description agent
Optional local Unix-socket signing agent with a disabled user-service template.

%package linux
Summary:        Evelin stock Linux transport diagnostics
%description linux
Bounded local record benchmarks and capability diagnostics. Backends are
selected explicitly. No module, privileged offload or kernel configuration.

%prep
printf '%s  %s\n' '%{runtime_sha256}' '%{SOURCE3}' | sha256sum --check --strict
%autosetup -n evelin-%{version} -a1
%setup -q -T -D -n evelin-%{version} -a3
cmp runtime-notices/manifest.json packaging/runtime-profiles/%{runtime_profile}.json
%cargo_prep -v vendor

%build
test "$(rustc -vV | sed -n 's/^release: //p')" = '1.98.0'
test "$(rustc -vV | sed -n 's/^host: //p')" = 'x86_64-unknown-linux-gnu'
test "$(rustc -vV | sed -n 's/^commit-hash: //p')" = '88d9e12ae178fab0fb5cc050a94da85685d449ea'
export RUST_MIN_STACK=16777216
%cargo_build -f evelin-server/pty-shell -- --workspace --locked --offline
%cargo_license_summary -f evelin-server/pty-shell
%{cargo_license -f evelin-server/pty-shell} > LICENSE.dependencies
%cargo_vendor_manifest

%install
for component in client server agent linux; do
    python3 scripts/install-native.py --destdir %{buildroot} --bin-dir target/rpm --vendor-dir vendor --component "$component" --sbindir %{_sbindir} \
        --runtime-manifest runtime-notices/manifest.json --runtime-dir runtime-notices/files \
        --target "$(rustc -vV | sed -n 's/^host: //p')" \
        --rust-version "$(rustc -vV | sed -n 's/^release: //p')" \
        --rust-commit "$(rustc -vV | sed -n 's/^commit-hash: //p')"
    # cargo_vendor.attr scans the license directory to generate bundled(crate)
    # Provides. Marking a file under the documentation directory as %%license
    # does not move it into that generator's path.
    install -d -m 0755 %{buildroot}%{_defaultlicensedir}/evelin-$component
    mv %{buildroot}%{_docdir}/evelin-$component/LICENSE-* \
       %{buildroot}%{_docdir}/evelin-$component/NOTICE \
       %{buildroot}%{_docdir}/evelin-$component/third-party \
       %{buildroot}%{_docdir}/evelin-$component/third-party-runtime \
       %{buildroot}%{_defaultlicensedir}/evelin-$component/
    install -m 0644 cargo-vendor.txt LICENSE.dependencies %{buildroot}%{_defaultlicensedir}/evelin-$component/
done
if [ ! -e %{buildroot}%{_mandir}/man1/ev.1 ] && [ ! -L %{buildroot}%{_mandir}/man1/ev.1 ]; then
    ln -s evelin-client.1 %{buildroot}%{_mandir}/man1/ev.1
fi
sed -i 's|/usr/sbin/evelin-server|%{_sbindir}/evelin-server|g' %{buildroot}%{_unitdir}/evelin-server.service
install -Dpm 0644 %{SOURCE2} %{buildroot}%{_sysusersdir}/evelin.conf
install -Dpm 0644 packaging/fedora/evelin.tmpfiles %{buildroot}%{_tmpfilesdir}/evelin.conf

%check
export RUST_MIN_STACK=16777216
%cargo_test -f evelin-server/pty-shell -- --workspace --locked --offline -- --test-threads=2

%pre server
%sysusers_create_compat %{SOURCE2}

%post server
%systemd_post evelin-server.service
%tmpfiles_create %{_tmpfilesdir}/evelin.conf

%preun server
%systemd_preun evelin-server.service

%postun server
%systemd_postun evelin-server.service

%files client
%{_bindir}/evelin-client
%{_bindir}/evelin-fixed-export-forgejo-tar-validator
%{_bindir}/ev
%{_mandir}/man1/evelin-client.1*
%{_mandir}/man1/ev.1*
%{_mandir}/man1/evelin-fixed-export-forgejo-tar-validator.1*
%{_datadir}/fish/vendor_completions.d/evelin-client.fish
%{_datadir}/fish/vendor_completions.d/ev.fish
%{_datadir}/bash-completion/completions/evelin-client
%doc %{_docdir}/evelin-client/
%license %{_defaultlicensedir}/evelin-client/

%files server
%{_sbindir}/evelin-server
%{_bindir}/evelin-keygen
%{_bindir}/evelin-keyscan
%{_bindir}/evelin-multisig-verify
%{_bindir}/evelin-sandbox-probe
%{_bindir}/evelin-seccomp-probe
%{_bindir}/evelin-fixed-export-pg-dump
%{_bindir}/evelin-fixed-export-forgejo-tar
%{_mandir}/man1/evelin-keygen.1*
%{_mandir}/man1/evelin-keyscan.1*
%{_mandir}/man1/evelin-multisig-verify.1*
%{_mandir}/man1/evelin-fixed-export-pg-dump.1*
%{_mandir}/man1/evelin-fixed-export-forgejo-tar.1*
%{_mandir}/man1/evelin-sandbox-probe.1*
%{_mandir}/man1/evelin-seccomp-probe.1*
%{_mandir}/man8/evelin-server.8*
%{_mandir}/man5/evelin.conf.5*
%{_unitdir}/evelin-server.service
%{_sysusersdir}/evelin.conf
%{_tmpfilesdir}/evelin.conf
%ghost %dir %attr(0750,evelin,evelin) %{_sharedstatedir}/evelin
%ghost %dir %{_sysconfdir}/evelin
%config(noreplace) %{_sysconfdir}/evelin/server.example.toml
%{_datadir}/fish/vendor_completions.d/evelin-server.fish
%doc %{_docdir}/evelin-server/
%license %{_defaultlicensedir}/evelin-server/

%files agent
%{_bindir}/evelin-agent
%{_mandir}/man1/evelin-agent.1*
%{_userunitdir}/evelin-agent.service
%doc %{_docdir}/evelin-agent/
%license %{_defaultlicensedir}/evelin-agent/

%files linux
%{_bindir}/evelin-linux
%{_mandir}/man1/evelin-linux.1*
%doc %{_docdir}/evelin-linux/
%license %{_defaultlicensedir}/evelin-linux/

%changelog
* Sun Sep 06 2026 SecurityOps <sac@securityops.co> - 4.5.0-1
- Prepare local native source packaging with four components and offline builds.
