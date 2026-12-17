#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Create an upstream FreeBSD pkg using the reviewed release archive payload.

On other systems --stage-only emits private build input for native pkg create.
The stage archive is not a release asset. It contains no installation scriptlets.
"""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from release_support import source_bytes
from release_archive import verified_tar_payload


def stage_archive(archive, destination, expected_base):
    """Relocate a freshly generated archive without tar extraction side effects."""
    root = destination / "root"
    prefix = root / "usr/local"
    seen = set()
    regular = []
    with verified_tar_payload(archive) as payload, tarfile.open(payload, "r:") as source:
        members = source.getmembers()
        if len(members) > 10000 or sum(m.size for m in members) > 1024 ** 3:
            raise ValueError("release archive exceeds staging bounds")
        for member in members:
            if any(ord(character) < 32 or ord(character) == 127 for character in member.name):
                raise ValueError("archive member contains a control character unsafe for a native plist")
            path = PurePosixPath(member.name)
            if (path.is_absolute() or ".." in path.parts or not path.parts
                    or path.parts[0] != expected_base or str(path) != member.name
                    or member.name in seen):
                raise ValueError("invalid or duplicate release archive member")
            seen.add(member.name)
            relative = path.relative_to(expected_base)
            if relative == PurePosixPath("."):
                if not member.isdir():
                    raise ValueError("archive root must be a directory")
                continue
            if relative == PurePosixPath("BUILD-INFO.json"):
                relative = PurePosixPath("share/doc/evelin/BUILD-INFO.json")
            elif relative.parts[0] == "examples":
                relative = PurePosixPath("share/examples/evelin").joinpath(*relative.parts[1:])
            elif relative.parts[0] not in ("bin", "lib", "include", "share"):
                raise ValueError("unexpected release archive root payload")
            if (len(relative.parts) >= 5
                    and relative.parts[:4] == ("share", "doc", "evelin", "packaging")
                    and relative.parts[4] in ("systemd", "openrc", "alpine")):
                continue
            output = prefix / str(relative)
            if member.isdir():
                output.mkdir(mode=0o755, parents=True, exist_ok=True)
            elif member.issym():
                allowed = {"bin/ev": "evelin-client", "share/man/man1/ev.1": "evelin-client.1"}
                if allowed.get(str(relative)) != member.linkname:
                    raise ValueError("unexpected release archive symlink")
                output.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                output.symlink_to(member.linkname)
                regular.append(relative)
            elif member.isfile():
                output.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                with source.extractfile(member) as input_file, output.open("xb") as target:
                    shutil.copyfileobj(input_file, target)
                output.chmod(0o755 if relative.parts[0] == "bin" else 0o644)
                regular.append(relative)
            else:
                raise ValueError("release archive contains a special file or hardlink")
    for directory in root.rglob("*"):
        if directory.is_dir() and not directory.is_symlink():
            directory.chmod(0o755)
    root.chmod(0o755)
    return root, sorted(regular)


def native_create(stage, output, version, epoch, pkg):
    if platform.system() != "FreeBSD":
        raise ValueError("native pkg creation requires FreeBSD; use --stage-only elsewhere")
    subprocess.run([pkg, "create", "-n", "-f", "tzst", "-T", "1", "-t", str(epoch),
                    "-r", str(stage / "root"), "-m", str(stage / "metadata"),
                    "-p", str(stage / "plist"), "-o", str(output)], check=True)
    result = output / f"evelin-{version}_1.pkg"
    if not result.is_file() or result.is_symlink():
        raise ValueError("native pkg did not create the expected package")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bin-dir", "vendor-dir", "runtime-manifest", "runtime-dir", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("toolchain", "rust-version", "rust-commit", "source-commit", "build-environment"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--validation", choices=["BUILD_ONLY", "SMOKE_TESTED", "END_TO_END_TESTED"], required=True)
    parser.add_argument("--epoch", type=int, default=0)
    parser.add_argument("--stage-only", action="store_true")
    parser.add_argument("--pkg", default="pkg")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    version = tomllib.loads(source_bytes(repo, "Cargo.toml").decode())["workspace"]["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or args.epoch < 0:
        parser.error("explicit release version and nonnegative epoch required")
    if not args.stage_only and platform.system() != "FreeBSD":
        parser.error("native pkg creation requires FreeBSD; use --stage-only elsewhere")
    metadata = json.loads(source_bytes(repo, "packaging/freebsd/package.json"))
    if metadata.pop("schema_version") != 1 or metadata["name"] != "evelin" or metadata["prefix"] != "/usr/local":
        parser.error("unexpected FreeBSD package metadata")
    args.out = Path(os.path.abspath(args.out))
    if any(path.is_symlink() for path in (args.out, *args.out.parents)):
        parser.error("output directory and its ancestors must not be symlinks")
    args.out.mkdir(parents=True, exist_ok=True)
    filename = (f"evelin-v{version}-freebsd14-amd64-stage.tar.gz" if args.stage_only
                else f"evelin-{version}-freebsd14-amd64.pkg")
    final = args.out / filename
    checksum = args.out / (filename + ".sha256")
    if os.path.lexists(final) or os.path.lexists(checksum):
        parser.error("refusing to overwrite an existing package, stage or checksum")
    try:
        with tempfile.TemporaryDirectory(prefix=".evelin-freebsd-", dir=args.out) as temporary:
            temporary = Path(temporary)
            archive_output = temporary / "archive"
            command = [sys.executable, str(repo / "scripts/package-release.py"), "--platform", "freebsd14-amd64", "--out", str(archive_output)]
            for name in ("bin_dir", "vendor_dir", "runtime_manifest", "runtime_dir", "toolchain", "rust_version", "rust_commit", "source_commit", "build_environment", "validation"):
                command.extend(["--" + name.replace("_", "-"), str(getattr(args, name))])
            subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True)
            archive = archive_output / f"evelin-v{version}-freebsd14-amd64.zupt"
            stage = temporary / "stage"
            stage.mkdir(mode=0o700)
            root, paths = stage_archive(archive, stage, f"evelin-v{version}-freebsd14-amd64")
            metadata.update(version=version + "_1", flatsize=sum(p.stat().st_size for p in root.rglob("*") if p.is_file() and not p.is_symlink()))
            (stage / "metadata").mkdir()
            (stage / "metadata/+MANIFEST").write_text(json.dumps(metadata, sort_keys=True, indent=2) + "\n")
            (stage / "plist").write_text("@owner root\n@group wheel\n" + "\n".join(map(str, paths)) + "\n")
            (stage / "ASSEMBLY.json").write_text(json.dumps({"schema_version": 1, "kind": "PRIVATE_NATIVE_PACKAGE_BUILD_INPUT", "version": version, "release_filename": f"evelin-{version}-freebsd14-amd64.pkg", "epoch": args.epoch, "source_commit": args.source_commit, "validated_release_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "native_command": ["pkg", "create", "-n", "-f", "tzst", "-T", "1", "-t", str(args.epoch), "-r", "root", "-m", "metadata", "-p", "plist", "-o", "output"], "installation_scriptlets": False}, sort_keys=True, indent=2) + "\n")
            (stage / "metadata").chmod(0o755)
            for path in [stage / "metadata/+MANIFEST", stage / "plist", stage / "ASSEMBLY.json"]:
                path.chmod(0o644)
            if args.stage_only:
                result = temporary / filename
                def normalize(info):
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    info.mtime = args.epoch
                    return info
                with result.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=args.epoch) as compressed, tarfile.open(fileobj=compressed, mode="w") as output:
                    for child in sorted(stage.iterdir()):
                        output.add(child, arcname=child.name, filter=normalize)
            else:
                output = temporary / "native-output"
                output.mkdir()
                result = native_create(stage, output, version, args.epoch, args.pkg)
            digest = hashlib.sha256(result.read_bytes()).hexdigest()
            staged_sum = temporary / "checksum"
            staged_sum.write_text(f"{digest}  {filename}\n")
            os.link(result, final)
            os.link(staged_sum, checksum)
            print(final)
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError, tarfile.TarError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
