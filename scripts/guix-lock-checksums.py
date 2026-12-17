#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Bind private Guix vendor metadata to the unchanged source Cargo.lock.

Inputs are the builder's immutable source and private writable vendor tree,
with no concurrent writer. Package checksums identify original registry
archives, not patched directories. Preserve Guix's files map; an empty map
does not provide per-file integrity. Guix origins and snippets record source
provenance and transformations separately.
"""

import argparse
import json
from pathlib import Path
import re
import tomllib

from release_support import source_bytes


REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def bind_checksums(lockfile, vendor):
    lockfile, vendor = Path(lockfile), Path(vendor)
    locked = tomllib.loads(source_bytes(lockfile.parent, lockfile.name).decode())
    expected = {}
    for package in locked["package"]:
        if "source" not in package:
            continue
        if package["source"] != REGISTRY:
            raise ValueError("unsupported non-crates.io lock source")
        identity = (package["name"], package["version"])
        checksum = package["checksum"]
        if (not all(isinstance(value, str) and value for value in identity)
                or identity in expected or not isinstance(checksum, str)
                or not re.fullmatch(r"[0-9a-f]{64}", checksum)):
            raise ValueError("invalid or duplicate locked registry identity")
        expected[identity] = checksum

    if vendor.is_symlink() or not vendor.is_dir():
        raise ValueError("vendor root must be a real directory")
    seen, updates = set(), []
    for crate in sorted(vendor.iterdir()):
        if crate.is_symlink() or not crate.is_dir():
            raise ValueError("unexpected vendor entry")
        package = tomllib.loads(source_bytes(crate, "Cargo.toml").decode())["package"]
        identity = (package["name"], package["version"])
        if (not all(isinstance(value, str) and value for value in identity)
                or identity in seen or identity not in expected):
            raise ValueError("extra or duplicate vendor identity")
        metadata = json.loads(source_bytes(crate, ".cargo-checksum.json"))
        if not isinstance(metadata, dict) or not isinstance(metadata.get("files"), dict):
            raise ValueError("missing Guix file-checksum map")
        if metadata.get("package") not in (None, expected[identity]):
            raise ValueError("existing vendor package checksum differs from source lock")
        metadata["package"] = expected[identity]
        seen.add(identity)
        updates.append((crate / ".cargo-checksum.json", metadata))
    if seen != set(expected):
        raise ValueError("vendor closure differs from source lock")

    # Reject the complete closure before publishing any changed metadata.
    # Only the private build tree is writable; Cargo.lock is never changed.
    for path, metadata in updates:
        path.write_text(json.dumps(metadata, sort_keys=True) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vendor-dir", type=Path, required=True)
    parser.add_argument("--lockfile", type=Path, required=True)
    args = parser.parse_args()
    try:
        bind_checksums(args.lockfile, args.vendor_dir)
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
