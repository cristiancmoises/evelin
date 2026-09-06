#!/usr/bin/env python3
"""Package built release files without including workspace scratch artifacts."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import tomllib
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--platform", required=True, choices=[
        "linux-x86_64-musl", "macos-x86_64", "macos-aarch64",
        "windows-x86_64", "android-aarch64", "freebsd14-amd64",
    ])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--toolchain", required=True)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    version = tomllib.loads((repo / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    base = f"evelin-v{version}-{args.platform}"
    windows = args.platform.startswith("windows")
    names = ["evelin-server", "evelin-client", "evelin-keygen", "evelin-multisig-verify"]
    if args.platform.startswith(("linux", "android", "freebsd")):
        names += ["evelin-agent", "evelin-keyscan"]
    if args.platform.startswith("linux"):
        names += ["evelin-sandbox-probe", "evelin-seccomp-probe",
                  "evelin-fixed-export-pg-dump", "evelin-fixed-export-forgejo-tar",
                  "evelin-fixed-export-forgejo-tar-validator"]
    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="evelin-package-") as tmp:
        root = Path(tmp) / base
        bindir = root / "bin"
        bindir.mkdir(parents=True)
        for name in names:
            filename = name + (".exe" if windows else "")
            shutil.copy2(args.bin_dir / filename, bindir / filename)
            (bindir / filename).chmod(0o755)
        if not windows:
            (bindir / "ev").symlink_to("evelin-client")
        shutil.copytree(repo / "examples", root / "examples",
                        ignore=shutil.ignore_patterns("*.key"))
        doc = root / "share/doc/evelin"
        doc.mkdir(parents=True)
        for filename in ["README.md", "README.pt-BR.md", "CHANGELOG.md", "INSTALL.md",
                         "SECURITY.md", "LICENSE-AGPL-3.0", "LICENSE-COMMERCIAL", "NOTICE"]:
            shutil.copy2(repo / filename, doc / filename)
        for language in ["en", "pt-br"]:
            shutil.copytree(repo / "docs" / language, doc / "docs" / language)
        for page in (repo / "man").iterdir():
            if page.suffix not in (".1", ".5", ".8"):
                continue
            dest = root / "share/man" / ("man" + page.suffix[1:])
            dest.mkdir(parents=True, exist_ok=True)
            shutil.copy2(page, dest / page.name)
        for filename in ["libevelin.a", "libevelin.so", "libevelin.dylib", "evelin.dll", "libevelin.dll.a"]:
            if (args.bin_dir / filename).is_file():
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
            "cargo_lock_sha256": hashlib.sha256((repo / "Cargo.lock").read_bytes()).hexdigest(),
        }, indent=2) + "\n")
        archive = args.out / (base + (".zip" if windows else ".tar.gz"))
        if windows:
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as out:
                for source in sorted(root.rglob("*")):
                    if source.is_file():
                        out.write(source, source.relative_to(root.parent))
        else:
            def normalize(info):
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                info.mtime = 0
                return info
            with archive.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w") as out:
                    out.add(root, arcname=base, filter=normalize)
        sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive.with_name(archive.name + ".sha256").write_text(f"{sha}  {archive.name}\n")
        print(archive)


if __name__ == "__main__":
    main()
