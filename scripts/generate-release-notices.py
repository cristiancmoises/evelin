#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Collect exact locked dependency license texts for upstream binary packages."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
from release_support import verified_notices, verified_runtime, write_runtime


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vendor-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--lockfile", type=Path, default=root / "Cargo.lock")
    parser.add_argument("--runtime-manifest", type=Path)
    parser.add_argument("--runtime-dir", type=Path)
    parser.add_argument("--runtime-output", type=Path, help="Separate directory for RUNTIME-NOTICES.txt and .json")
    parser.add_argument("--target")
    parser.add_argument("--rust-version")
    parser.add_argument("--rust-commit")
    args = parser.parse_args()
    lock = args.lockfile.read_bytes()
    if os.path.lexists(args.output):
        parser.error("refusing to overwrite an existing notice inventory")
    runtime = None
    runtime_args = (args.runtime_manifest, args.runtime_dir, args.runtime_output, args.target, args.rust_version)
    if any(runtime_args) or args.rust_commit:
        if not all(runtime_args):
            parser.error("runtime supplement requires manifest, directory, output, target and Rust version")
        try:
            runtime = verified_runtime(args.runtime_manifest, args.runtime_dir,
                                       root / "packaging/runtime-notice-targets.json",
                                       target=args.target, version=args.rust_version, commit=args.rust_commit)
            if any(os.path.lexists(args.runtime_output / name) for name in runtime.rendered()):
                raise ValueError("refusing to overwrite existing runtime notice output")
        except (ValueError, OSError, KeyError, TypeError) as error:
            parser.error(str(error))
    chunks = [b"Evelin third-party source notices\n\n",
              b"Scope: every registry dependency in the main Cargo.lock, including build,\ndevelopment and foreign-target dependencies. This is not a precise binary\nlinkage map, license choice for every dependency, or independent legal audit.\n\n",
              ("Cargo.lock SHA256: " + hashlib.sha256(lock).hexdigest() + "\n").encode()]
    try:
        crates = verified_notices(args.vendor_dir, lock)
    except (ValueError, OSError, KeyError) as error:
        parser.error(str(error))
    for crate in crates:
        entry = {k: crate.metadata.get(k) for k in ["name", "version", "authors", "license", "license-file", "repository"]}
        chunks.append(("\n" + "=" * 72 + "\n" + json.dumps(entry, ensure_ascii=True, indent=2) + "\n").encode())
        for relative, content in crate.notices.items():
            chunks.extend([("\n--- " + relative + " (exact source bytes) ---\n").encode(), content, b"\n"])
        if not crate.notices:
            chunks.append(b"No separately named license text was found in this source archive; consult the declared license and corresponding source.\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".notices-", dir=args.output.parent)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            for chunk in chunks:
                destination.write(chunk)
            destination.flush()
            os.fsync(destination.fileno())
        os.chmod(temporary, 0o644)
        os.link(temporary, args.output)
    finally:
        os.unlink(temporary)
    if runtime is not None:
        try:
            write_runtime(runtime, args.runtime_output)
        except (ValueError, OSError) as error:
            parser.error(str(error))
    print(json.dumps({"crates": len(crates), "bytes": args.output.stat().st_size,
                      "sha256": hashlib.sha256(args.output.read_bytes()).hexdigest()}))


if __name__ == "__main__":
    main()
