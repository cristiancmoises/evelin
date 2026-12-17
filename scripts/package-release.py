#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Package built release files without including workspace scratch artifacts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

from release_archive import create_zupt_archive
from release_support import source_bytes, verified_notices, verified_runtime


def windows_imports(path: Path, system_dlls: list[str]) -> list[str]:
    """Inspect staged MinGW output without executing the program."""
    with path.open("rb") as executable:
        if executable.read(2) != b"MZ":
            raise ValueError(f"{path.name}: expected a Windows executable")
    objdump = shutil.which("x86_64-w64-mingw32-objdump") or shutil.which("objdump")
    if not objdump:
        raise ValueError(
            "Windows executable inspection requires GNU objdump with PE support"
        )
    result = subprocess.run(
        [objdump, "-p", str(path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="ascii",
        errors="replace",
        env={"LC_ALL": "C", "PATH": os.defpath},
        timeout=30,
        check=False,
    )
    if result.returncode or result.stderr:
        raise ValueError(
            f"{path.name}: objdump could not inspect the Windows executable"
        )
    headers = result.stdout
    flags = re.search(r"^Characteristics[ \t]+0x([a-fA-F0-9]+)$", headers, re.MULTILINE)
    if not flags:
        raise ValueError(f"{path.name}: missing PE characteristics")
    characteristics = int(flags[1], 16)
    if not (
        re.search(r"^.*: +file format pei-x86-64$", headers, re.MULTILINE)
        and re.search(r"^Magic[ \t]+020b[ \t]", headers, re.MULTILINE)
        and re.search(r"^Subsystem[ \t]+00000003[ \t]", headers, re.MULTILINE)
        and re.search(
            r"^AddressOfEntryPoint[ \t]+0*[1-9a-fA-F][0-9a-fA-F]*$",
            headers,
            re.MULTILINE,
        )
        and characteristics & 0x0002
        and not characteristics & 0x2000
    ):
        raise ValueError(f"{path.name}: expected an AMD64 PE32+ console executable")
    if not re.search(
        r"^Entry d +0+ +0+ Delay Import Directory$", headers, re.MULTILINE
    ):
        raise ValueError(
            f"{path.name}: delay imports require separate dependency review"
        )
    dll_names = re.findall(r"^[ \t]*DLL Name:([^\n]*)$", headers, re.MULTILINE)
    imports = sorted({dll.strip().lower() for dll in dll_names})
    if not imports or not set(imports).issubset(system_dlls):
        raise ValueError(f"{path.name}: missing or unreviewed Windows import libraries")
    return imports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--vendor-dir", type=Path, required=True, help="Locked Cargo vendor closure, for redistribution notices")
    parser.add_argument("--runtime-manifest", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--rust-version", help="Exact compiler version; otherwise inferred from --toolchain")
    parser.add_argument("--rust-commit")
    parser.add_argument("--platform", required=True, choices=[
        "linux-x86_64-musl", "macos-x86_64", "macos-aarch64",
        "windows-x86_64", "android-aarch64", "freebsd14-amd64",
    ])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--source-commit", required=True, help="Exact immutable candidate commit")
    parser.add_argument("--build-environment", required=True, help="Pinned image digest or environment identity")
    parser.add_argument("--validation", required=True, choices=["BUILD_ONLY", "SMOKE_TESTED", "END_TO_END_TESTED"])
    args = parser.parse_args()
    args.out = Path(os.path.abspath(args.out))
    if any(directory.is_symlink() for directory in (args.out, *args.out.parents)):
        parser.error("release archive output must not traverse a symlink")
    if len(args.source_commit) != 40 or any(c not in "0123456789abcdef" for c in args.source_commit):
        parser.error("source commit must be a full lowercase SHA-1 object ID")
    repo = Path(__file__).resolve().parents[1]
    version = tomllib.loads((repo / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    manifest = json.loads((repo / "packaging/release-manifest.json").read_text())
    if manifest["version"] != version:
        parser.error("release manifest and Cargo version differ")
    platform = manifest["platforms"][args.platform]
    base = f"evelin-v{version}-{args.platform}"
    windows = args.platform.startswith("windows")
    names = platform["binaries"]
    libraries = platform["libraries"]
    for name in names + libraries:
        if not (args.bin_dir / name).is_file():
            parser.error(f"required platform payload missing: {name}")
    args.out.mkdir(parents=True, exist_ok=True)
    archive = args.out / (base + ".zupt")
    checksum = archive.with_name(archive.name + ".sha256")
    if os.path.lexists(archive) or os.path.lexists(checksum):
        parser.error("refusing to overwrite an existing archive or checksum")
    try:
        crates = verified_notices(args.vendor_dir, (repo / "Cargo.lock").read_bytes())
        versions = re.findall(r"(?<![0-9])([0-9]+\.[0-9]+\.[0-9]+)(?![0-9])", args.toolchain)
        compiler_version = args.rust_version or (versions[0] if len(versions) == 1 else None)
        if compiler_version is None:
            raise ValueError("specify the exact --rust-version for runtime notice verification")
        linkage = "static" if args.platform == "linux-x86_64-musl" else "system" if windows or args.platform.startswith("macos-") else "dynamic"
        runtime = verified_runtime(args.runtime_manifest, args.runtime_dir,
                                   repo / "packaging/runtime-notice-targets.json",
                                   target=platform["target"], version=compiler_version,
                                   commit=args.rust_commit, libc=linkage)
        payload = json.loads(source_bytes(repo, "packaging/archive-payload.json"))
        if payload["schema_version"] != 1:
            raise ValueError("unsupported archive payload schema")
        public_files = {}
        for category in ("examples", "documentation", "manuals"):
            paths = payload[category]
            if len(paths) != len(set(paths)):
                raise ValueError("duplicate archive payload path")
            public_files[category] = {name: source_bytes(repo, name) for name in paths}
        if any(not name.startswith("examples/") for name in public_files["examples"]):
            raise ValueError("example payload must be below examples/")
        if any(not name.startswith("man/") or Path(name).suffix not in (".1", ".5", ".8")
               for name in public_files["manuals"]):
            raise ValueError("manual payload must contain section 1, 5 or 8 pages")
        if "man/evelin-client.1" not in public_files["manuals"]:
            raise ValueError("client manual required for ev alias")
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))
    with tempfile.TemporaryDirectory(prefix=".evelin-package-", dir=args.out) as tmp:
        root = Path(tmp) / base
        bindir = root / "bin"
        bindir.mkdir(parents=True)
        for name in names:
            filename = name
            shutil.copy2(args.bin_dir / filename, bindir / filename)
            (bindir / filename).chmod(0o755)
        windows_metadata = {}
        if windows:
            try:
                windows_metadata["direct_dll_imports"] = {
                    name: windows_imports(bindir / name, platform["system_dlls"])
                    for name in names
                }
            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                parser.error(str(error))
        else:
            (bindir / "ev").symlink_to("evelin-client")
        def copy_public(category, destination):
            for name, content in public_files[category].items():
                output = destination(name)
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_bytes(content)
        copy_public("examples", lambda name: root / name)
        doc = root / "share/doc/evelin"
        doc.mkdir(parents=True)
        copy_public("documentation", lambda name: doc / name)
        notices = []
        for crate in crates:
            destination = doc / "third-party" / crate.directory
            destination.mkdir(parents=True)
            (destination / "Cargo.toml").write_bytes(crate.manifest)
            for relative, content in crate.notices.items():
                output = destination / relative
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_bytes(content)
            notices.append(crate.index())
        (doc / "third-party/index.json").write_text(json.dumps({"scope": "Main Cargo.lock source closure including development and foreign-target dependencies; not a precise linkage map or legal audit", "crates": notices}, indent=2) + "\n")
        (doc / "third-party-runtime").mkdir()
        for filename, contents in runtime.rendered().items():
            (doc / "third-party-runtime" / filename).write_bytes(contents)
        copy_public("manuals", lambda name: root / "share/man" / ("man" + Path(name).suffix[1:]) / Path(name).name)
        if not windows:
            (root / "share/man/man1/ev.1").symlink_to("evelin-client.1")
        if not windows:
            for name in ["evelin-client.fish", "evelin-server.fish", "ev.fish"]:
                dest = root / "share/fish/vendor_completions.d"
                dest.mkdir(parents=True, exist_ok=True)
                shutil.copy2(repo / "packaging/completions" / name, dest / name)
        for filename in libraries:
            (root / "lib").mkdir(exist_ok=True)
            shutil.copy2(args.bin_dir / filename, root / "lib" / filename)
        (root / "include").mkdir()
        shutil.copy2(repo / "crates/evelin-capi/include/evelin.h", root / "include/evelin.h")
        sources = [repo / "Cargo.toml", repo / "Cargo.lock", repo / "rust-toolchain.toml", repo / ".cargo/config.toml"]
        sources += list((repo / "crates").rglob("*.rs")) + list((repo / "crates").rglob("Cargo.toml"))
        digest = hashlib.sha256()
        for source in sorted(sources):
            digest.update(str(source.relative_to(repo)).encode() + b"\0" + source.read_bytes() + b"\0")
        (root / "BUILD-INFO.json").write_text(json.dumps({
            "version": version, "platform": args.platform, "toolchain": args.toolchain,
            "source_sha256": digest.hexdigest(), "binaries": names,
            "libraries": libraries,
            "source_commit": args.source_commit,
            "build_environment": args.build_environment,
            "validation": args.validation,
            "security_scope": "Compilation and smoke tests do not validate peer authentication, sandboxing or service suitability.",
            "cargo_lock_sha256": hashlib.sha256((repo / "Cargo.lock").read_bytes()).hexdigest(),
            **windows_metadata,
            "runtime_notice_profile": runtime.metadata["profile"],
            "runtime_notice_manifest_sha256": hashlib.sha256(runtime.manifest).hexdigest(),
            "runtime_notice_scope": "Collected source attribution; not a legal audit or precise final linkage map",
        }, indent=2) + "\n")
        staged_archive = Path(tmp) / archive.name
        def normalize(info):
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = 0
            if info.isdir():
                info.mode = 0o755
            elif info.isfile():
                info.mode = 0o755 if info.name.startswith(base + "/bin/") else 0o644
            return info
        payload = Path(tmp) / (base + ".tar")
        with tarfile.open(payload, "w", format=tarfile.PAX_FORMAT) as out:
            out.add(root, arcname=base, filter=normalize)
        try:
            create_zupt_archive(payload, staged_archive)
        except (ValueError, OSError, tarfile.TarError, subprocess.SubprocessError) as error:
            parser.error(str(error))
        sha = hashlib.sha256(staged_archive.read_bytes()).hexdigest()
        staged_checksum = Path(tmp) / checksum.name
        staged_checksum.write_text(f"{sha}  {archive.name}\n")
        os.link(staged_archive, archive)
        os.link(staged_checksum, checksum)
        print(archive)


if __name__ == "__main__":
    main()
