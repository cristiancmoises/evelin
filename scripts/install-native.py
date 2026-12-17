#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Stage a native source build into a package root, without host side effects."""

import argparse
import json
import os
import secrets
import stat
from pathlib import Path

from release_support import source_bytes, verified_notices, verified_runtime


def systemd_executable_token(path: Path, component: str) -> bytes:
    """Encode the supported installation paths as one systemd command token."""
    executable = str(path)
    # systemd rejects controls, quotes, backslashes and opening glob characters.
    # Dollar-bearing executable paths are outside this installer's supported set.
    if any(
        ord(character) < 32 or ord(character) == 127 for character in executable
    ) or any(character in executable for character in "\"'\\*?[$"):
        raise ValueError(
            f"{component} installation path is not supported by the systemd unit"
        )
    token = executable.replace("%", "%%")
    if " " in token:
        token = f'"{token}"'
    return token.encode()


def render_server_service(template: bytes, sbindir: str) -> bytes:
    """Set the executable path without changing arguments or confinement."""
    token = systemd_executable_token(Path(sbindir) / "evelin-server", "server")
    lines = template.splitlines(keepends=True)
    commands = {
        b"ExecStartPre": b" --config /etc/evelin/server.toml --check\n",
        b"ExecStart": b" --config /etc/evelin/server.toml\n",
    }
    active = [line for line in lines if line.partition(b"=")[0].strip() in commands]
    expected = {
        key + b"=/usr/sbin/evelin-server" + arguments: key + b"=" + token + arguments
        for key, arguments in commands.items()
    }
    if len(active) != 2 or any(active.count(line) != 1 for line in expected):
        raise ValueError("server service template has unexpected executable directives")
    return b"".join(expected.get(line, line) for line in lines)


def render_agent_service(template: bytes, prefix: str) -> bytes:
    """Match the staged agent path and retain the identity argument unchanged."""
    token = systemd_executable_token(Path(prefix) / "bin/evelin-agent", "agent")
    lines = template.splitlines(keepends=True)
    active = [line for line in lines if line.partition(b"=")[0].strip() == b"ExecStart"]
    arguments = b" --identity %h/.config/evelin/id\n"
    expected = b"ExecStart=/usr/bin/evelin-agent" + arguments
    if len(active) != 1 or active[0] != expected:
        raise ValueError("agent service template has unexpected executable directives")
    return b"".join(
        b"ExecStart=" + token + arguments if line == expected else line
        for line in lines
    )


class StagingRoot:
    """No-follow directory traversal and atomic writes in a private package root.

    The caller owns the staging tree and must exclude concurrent mutation by
    other processes with the same UID or root. Existing hardlinks are replaced,
    never truncated or chmodded through an alias outside the staging tree.
    """

    # Linux O_PATH permits traversal without requiring directory-listing access.
    # Every operation below still checks its own permissions, with no symlinks.
    directory_flags = (
        getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    def __init__(self, path):
        path = Path(os.path.abspath(path))
        if path == Path("/"):
            raise ValueError("DESTDIR must be a package staging directory, not /")
        self.fd = os.open("/", self.directory_flags)
        try:
            next_fd = self.directory(path.parts[1:])
        except BaseException:
            os.close(self.fd)
            raise
        os.close(self.fd)
        self.fd = next_fd

    def directory(self, parts):
        fd = os.dup(self.fd)
        try:
            for part in parts:
                if part in ("", ".", ".."):
                    raise ValueError("unsafe staging path component")
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, self.directory_flags, dir_fd=fd)
                os.close(fd)
                fd = child
            return fd
        except BaseException:
            os.close(fd)
            raise

    def parent(self, target):
        path = Path(target)
        if not path.is_absolute() or ".." in path.parts or len(path.parts) < 2:
            raise ValueError("staged target must be an absolute file path without ..")
        return self.directory(path.parts[1:-1]), path.name

    def write(self, content, target, mode=0o644):
        fd, name = self.parent(target)
        temporary = ".evelin-install-" + secrets.token_hex(16)
        created = False
        try:
            try:
                existing = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                existing = None
            if existing and not stat.S_ISREG(existing.st_mode):
                raise ValueError(
                    "staged output must be regular, not a symlink or special file"
                )
            out = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=fd,
            )
            created = True
            with os.fdopen(out, "wb") as output:
                output.write(content)
                os.fchmod(output.fileno(), mode)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
            created = False
        finally:
            if created:
                os.unlink(temporary, dir_fd=fd)
            os.close(fd)

    def symlink(self, target, value):
        fd, name = self.parent(target)
        try:
            try:
                os.symlink(value, name, dir_fd=fd)
            except FileExistsError:
                if os.readlink(name, dir_fd=fd) != value:
                    raise ValueError("existing staged symlink has an unexpected target")
        finally:
            os.close(fd)

    def close(self):
        os.close(self.fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destdir", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument(
        "--vendor-dir",
        type=Path,
        required=True,
        help="Cargo vendor source closure, for third-party notices",
    )
    parser.add_argument("--runtime-manifest", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--rust-version", required=True)
    parser.add_argument("--rust-commit")
    parser.add_argument(
        "--component", choices=["client", "server", "agent", "linux"], required=True
    )
    parser.add_argument("--prefix", default="/usr")
    parser.add_argument("--sbindir", default="/usr/sbin")
    parser.add_argument("--systemd-dir", default="/usr/lib/systemd")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    for value in (args.prefix, args.sbindir, args.systemd_dir):
        if not value.startswith("/") or ".." in Path(value).parts:
            parser.error("installation paths must be absolute without ..")

    try:
        server_service = None
        agent_service = None
        if args.component == "server":
            server_service = render_server_service(
                source_bytes(repo / "packaging/systemd", "evelin-server.service"),
                args.sbindir,
            )
        elif args.component == "agent":
            agent_service = render_agent_service(
                source_bytes(repo / "packaging/systemd", "evelin-agent.service"),
                args.prefix,
            )
        crates = verified_notices(args.vendor_dir, (repo / "Cargo.lock").read_bytes())
        runtime = verified_runtime(
            args.runtime_manifest,
            args.runtime_dir,
            repo / "packaging/runtime-notice-targets.json",
            target=args.target,
            version=args.rust_version,
            commit=args.rust_commit,
        )
        stage = StagingRoot(args.destdir)
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))

    def install(source, target, mode=0o644):
        stage.write(source_bytes(source.parent, source.name), target, mode)

    try:
        prefix = args.prefix.rstrip("/")
        doc = f"{prefix}/share/doc/evelin-{args.component}"
        binaries = {
            "client": ["evelin-client", "evelin-fixed-export-forgejo-tar-validator"],
            "server": [
                "evelin-server",
                "evelin-keygen",
                "evelin-keyscan",
                "evelin-multisig-verify",
                "evelin-sandbox-probe",
                "evelin-seccomp-probe",
                "evelin-fixed-export-pg-dump",
                "evelin-fixed-export-forgejo-tar",
            ],
            "agent": ["evelin-agent"],
            "linux": ["evelin-linux"],
        }[args.component]
        for binary in binaries:
            directory = args.sbindir if binary == "evelin-server" else f"{prefix}/bin"
            install(args.bin_dir / binary, f"{directory}/{binary}", 0o755)
            for section in ("1", "8"):
                page = repo / "man" / f"{binary}.{section}"
                if page.exists():
                    install(page, f"{prefix}/share/man/man{section}/{page.name}")
        for filename in (
            "LICENSE-AGPL-3.0",
            "LICENSE-COMMERCIAL",
            "NOTICE",
            "SECURITY.md",
            "INSTALL.md",
            "INSTALL.pt-BR.md",
        ):
            install(repo / filename, f"{doc}/{filename}")
        install(repo / "docs/pt-br/SECURITY.md", f"{doc}/SECURITY.pt-BR.md")
        notices = []
        for crate in crates:
            base = f"{doc}/third-party/{crate.directory}"
            for relative, content in crate.notices.items():
                stage.write(content, f"{base}/{relative}")
            stage.write(crate.manifest, f"{base}/Cargo.toml")
            entry = crate.index()
            notices.append(
                {
                    key: entry[key]
                    for key in (
                        "name",
                        "version",
                        "license",
                        "license_file",
                        "authors",
                        "notice_files",
                    )
                }
            )
        stage.write(
            (
                json.dumps(
                    {
                        "scope": "Entire locked source closure, including development and foreign-target dependencies; not a legal audit or precise linkage map",
                        "crates": notices,
                    },
                    indent=2,
                )
                + "\n"
            ).encode(),
            f"{doc}/third-party/index.json",
        )
        for filename, contents in runtime.rendered().items():
            stage.write(contents, f"{doc}/third-party-runtime/{filename}")
        if args.component in ("client", "server"):
            for language in ("en", "pt-br"):
                install(
                    repo / f"docs/{language}/getting-started.md",
                    f"{doc}/getting-started.{language}.md",
                )
                install(
                    repo / f"docs/{language}/fixed-export.md",
                    f"{doc}/fixed-export.{language}.md",
                )
            name = f"evelin-{args.component}"
            install(
                repo / f"packaging/completions/{name}.fish",
                f"{prefix}/share/fish/vendor_completions.d/{name}.fish",
            )
        if args.component == "client":
            install(
                repo / "packaging/completions/evelin.bash",
                f"{prefix}/share/bash-completion/completions/evelin-client",
            )
            install(
                repo / "packaging/completions/ev.fish",
                f"{prefix}/share/fish/vendor_completions.d/ev.fish",
            )
            stage.symlink(f"{prefix}/bin/ev", "evelin-client")
            stage.symlink(f"{prefix}/share/man/man1/ev.1", "evelin-client.1")
        elif args.component == "server":
            if server_service is None:
                raise ValueError("server service template was not validated")
            stage.write(
                server_service, f"{args.systemd_dir}/system/evelin-server.service"
            )
            install(
                repo / "packaging/server.example.toml",
                "/etc/evelin/server.example.toml",
            )
            install(
                repo / "man/evelin.conf.5", f"{prefix}/share/man/man5/evelin.conf.5"
            )
        elif args.component == "agent":
            if agent_service is None:
                raise ValueError("agent service template was not validated")
            stage.write(agent_service, f"{args.systemd_dir}/user/evelin-agent.service")
        elif args.component == "linux":
            for name in ("README.md", "README.pt-BR.md"):
                install(repo / f"crates/evelin-linux/{name}", f"{doc}/{name}")
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))
    finally:
        stage.close()


if __name__ == "__main__":
    main()
