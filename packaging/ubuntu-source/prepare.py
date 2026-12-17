#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Prepare a fresh Ubuntu debian/ tree from reviewed project packaging inputs."""

import argparse
import ctypes
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

import tomllib

COMMON = ["copyright", "README.Debian", "README.Debian.pt-BR",
          "evelin-server.postinst", "tests/configuration", "tests/control",
          "tests/installed-tools", "source/format", "source/options"]
OVERRIDES = ["control", "rules", "changelog", "README.source"]
EXECUTABLE = {"rules", "evelin-server.postinst", "tests/configuration", "tests/installed-tools"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    root = args.source_root.absolute()
    if root != root.resolve() or not root.is_dir():
        raise ValueError("source root must be a real directory without symlink components")
    sys.path.insert(0, str(root / "scripts"))
    from release_support import source_bytes
    version = tomllib.loads(source_bytes(root, "Cargo.toml").decode())["workspace"]["package"]["version"]
    payload, records = {}, []
    for folder, names in [("debian-source", COMMON), ("ubuntu-source", OVERRIDES)]:
        for name in names:
            source = Path("packaging") / folder / "debian" / name
            content = source_bytes(root, source)
            payload[name] = content
            records.append({"source": str(source), "destination": "debian/" + name,
                            "sha256": hashlib.sha256(content).hexdigest()})
    if not payload["changelog"].startswith(f"evelin ({version}-".encode()):
        raise ValueError("Ubuntu changelog differs from the source workspace version")
    destination = root / "debian"
    # Ubuntu's renameat2 can publish a complete directory while preserving even
    # an empty destination created between preparation and the final rename.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise OSError("Ubuntu package preparation requires Linux renameat2")
    with tempfile.TemporaryDirectory(prefix=".evelin-ubuntu-", dir=root) as temporary:
        stage = Path(temporary) / "debian"
        stage.mkdir(mode=0o755)
        for name, content in payload.items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                output.write(content)
            path.chmod(0o755 if name in EXECUTABLE else 0o644)
        at_fdcwd, rename_noreplace = -100, 1
        if rename(at_fdcwd, os.fsencode(stage), at_fdcwd,
                  os.fsencode(destination), rename_noreplace) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), destination)
    print(json.dumps({"scope": "Local Ubuntu source packaging preparation; not a build or submission",
                      "workspace_version": version, "files": records}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f"Ubuntu packaging preparation failed: {error}", file=sys.stderr)
        raise SystemExit(2)
