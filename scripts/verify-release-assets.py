#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Read-only completeness and digest gate for the expected release asset set.

This does not authenticate a publisher or approve tests, provenance, signatures,
licensing, a source commit, platform support or deployment. Those remain separate
release gates. The default JSON report and optional signing manifest go to stdout.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

from release_support import source_bytes

MAX_CHECKSUM_BYTES = 1024 * 1024


def read_asset(directory, name, *, checksum=False, expected_size=None):
    """Hash regular files and retain the exact bytes needed to parse a checksum list."""
    descriptor = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size == 0:
            raise ValueError("asset must be a nonempty regular file: " + name)
        if expected_size is not None and before.st_size != expected_size:
            raise ValueError("asset changed during verification: " + name)
        data = None
        if checksum:
            if before.st_size > MAX_CHECKSUM_BYTES:
                raise ValueError("checksum inventory is too large: " + name)
            data = source.read(before.st_size + 1)
            if len(data) != before.st_size:
                raise ValueError("asset changed during verification: " + name)
            digest = hashlib.sha256(data)
        else:
            digest = hashlib.file_digest(source, "sha256")
        after = os.fstat(source.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("asset changed during hashing: " + name)
    return {"sha256": digest.hexdigest(), "bytes": before.st_size}, data


def parse_checksums(raw, name, manifest_header=None):
    if manifest_header is not None:
        raw = raw.removeprefix(manifest_header)
    # GNU checksum lists delimit records with LF and also accept CRLF.
    text = raw.decode("ascii").replace("\r\n", "\n")
    result = {}
    for line in text.removesuffix("\n").split("\n"):
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)", line)
        if not match or match[2] in result:
            raise ValueError("invalid or duplicate checksum entry in " + name)
        result[match[2]] = match[1]
    return result


def main():
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--reference-manifest",
        type=Path,
        help="require both aggregate lists to match the exact bytes of this file",
    )
    mode.add_argument(
        "--emit-manifest",
        action="store_true",
        help="write the canonical signing manifest to stdout after checking all payloads",
    )
    args = parser.parse_args()
    try:
        raw_contract = source_bytes(repo, "packaging/release-manifest.json")
        contract = json.loads(raw_contract)
        if contract["schema_version"] != 1:
            raise ValueError("unsupported expected-artifact contract")
        entries = contract["artifacts"]
        names = [entry["name"] for entry in entries]
        if (
            not names
            or len(names) != len(set(names))
            or any(
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name) for name in names
            )
        ):
            raise ValueError("expected artifact names must be unique safe basenames")
        required = {entry["name"] for entry in entries if entry["required"]}
        aggregates = {"SHA256SUMS", "SHA256SUMS-v" + contract["version"]}
        if not aggregates <= required:
            raise ValueError("both aggregate checksum inventories must be required")
        if args.artifacts_dir.is_symlink() or not args.artifacts_dir.is_dir():
            raise ValueError("artifact directory must be an actual directory")
        actual = {entry.name for entry in args.artifacts_dir.iterdir()}
        needed = required - aggregates if args.emit_manifest else required
        missing, unexpected = needed - actual, actual - set(names)
        if missing or unexpected:
            raise ValueError(
                "incomplete or unexpected artifact set; missing="
                + ",".join(sorted(missing))
                + "; unexpected="
                + ",".join(sorted(unexpected))
            )
        header = f"# Evelin v{contract['version']} release manifest (SHA256SUMS format)\n".encode(
            "ascii"
        )
        reference = None
        if args.reference_manifest is not None:
            path = args.reference_manifest
            _, reference = read_asset(path.parent, path.name, checksum=True)
        inventory = {}
        listings = {}
        existing_aggregates = {}
        manifest = None
        for name in sorted(actual):
            info, data = read_asset(
                args.artifacts_dir,
                name,
                checksum=name in aggregates or name.endswith(".sha256"),
            )
            if name in aggregates and reference is not None and data != reference:
                raise ValueError(name + " differs from reference manifest")
            inventory[name] = info
            if name in aggregates and args.emit_manifest:
                existing_aggregates[name] = data
            elif data is not None:
                listings[name] = parse_checksums(
                    data, name, header if name in aggregates else None
                )
        expected_hashes = {
            name: item["sha256"]
            for name, item in inventory.items()
            if name not in aggregates
        }
        if args.emit_manifest:
            manifest = header + b"".join(
                f"{expected_hashes[name]}  {name}\n".encode("ascii")
                for name in sorted(expected_hashes)
            )
            if len(manifest) > MAX_CHECKSUM_BYTES:
                raise ValueError(
                    "generated checksum inventory exceeds the verifier size limit"
                )
            for name, existing in existing_aggregates.items():
                if existing != manifest:
                    raise ValueError(
                        name + " differs from the generated signing manifest"
                    )
        else:
            for name in aggregates:
                if listings[name] != expected_hashes:
                    raise ValueError(
                        "aggregate checksum inventory must cover every other asset exactly: "
                        + name
                    )
        for name in actual:
            if name.endswith(".sha256"):
                target = name.removesuffix(".sha256")
                if target not in inventory or listings[name] != {
                    target: inventory[target]["sha256"]
                }:
                    raise ValueError(
                        "detached checksum does not match its exact asset: " + name
                    )
        # Detect ordinary file replacement or mutation while checksum files were read.
        if actual != {
            entry.name for entry in args.artifacts_dir.iterdir()
        } or inventory != {
            name: read_asset(
                args.artifacts_dir, name, expected_size=inventory[name]["bytes"]
            )[0]
            for name in sorted(actual)
        }:
            raise ValueError("artifact directory changed during verification")
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))
    if manifest is not None:
        sys.stdout.buffer.write(manifest)
        return
    report = {
        "schema_version": 1,
        "status": "ASSET_SET_AND_DIGESTS_VERIFIED",
        "scope": "Local completeness and byte consistency only; no publisher authentication or other release gate approval",
        "version": contract["version"],
        "expected_contract_sha256": hashlib.sha256(raw_contract).hexdigest(),
        "required_assets": len(required),
        "assets": inventory,
    }
    if reference is not None:
        report["reference_manifest_sha256"] = inventory["SHA256SUMS"]["sha256"]
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
