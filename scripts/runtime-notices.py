#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Verify and render supplemental runtime notices independently of Cargo vendor."""

import argparse
from pathlib import Path

from release_support import verified_runtime, write_runtime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-manifest", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--rust-version", required=True)
    parser.add_argument("--rust-commit")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        runtime = verified_runtime(args.runtime_manifest, args.runtime_dir,
                                   root / "packaging/runtime-notice-targets.json",
                                   target=args.target, version=args.rust_version, commit=args.rust_commit)
        write_runtime(runtime, args.output)
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
