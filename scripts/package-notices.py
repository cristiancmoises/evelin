#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Assemble the complete release's verified attribution inputs and rendered notices.

This packages reviewed inputs, not compiler sources, build evidence or signatures.
The supplied SBOM must bind exactly the same runtime profiles and Cargo lock.
Missing platforms remain errors; there is no partial-release mode.
"""

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import tomllib
from collections import Counter
from pathlib import Path

from release_archive import create_zupt_archive
from release_support import source_bytes, verified_notices, verified_runtime


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def verify_cargo_components(sbom, lock):
    """Match each Cargo component's identity, origin and checksum against the lock."""
    expected = Counter(
        (p["name"], p["version"], p.get("source"), p.get("checksum"))
        for p in tomllib.loads(lock.decode())["package"]
    )
    actual = Counter()
    error = "SBOM Cargo component inventory differs from Cargo.lock"
    inventory = sbom.get("components", [])
    assembly = sbom["metadata"]["component"].get("components", [])
    if not isinstance(inventory, list) or not isinstance(assembly, list):
        raise TypeError(error)
    pending = inventory + assembly
    while pending:
        component = pending.pop()
        if not isinstance(component, dict):
            raise TypeError(error)
        children = component.get("components", [])
        if not isinstance(children, list):
            raise TypeError(error)
        pending.extend(children)
        purl = component.get("purl", "")
        if not isinstance(purl, str):
            raise TypeError(error)
        if not purl.lower().startswith("pkg:cargo/"):
            continue
        name, version = component["name"], component["version"]
        if purl != f"pkg:cargo/{name}@{version}":
            raise ValueError(error)
        origins = [
            (item["name"], item["value"])
            for item in component.get("properties", [])
            if item["name"] in {"cargo:source", "cargo:registry", "cargo:repo"}
        ]
        match sorted(origins):
            case [("cargo:source", "workspace")]:
                source = None
            case [("cargo:registry", url), ("cargo:source", "registry")]:
                source = "registry+" + url
            case [("cargo:repo", url), ("cargo:source", "git")]:
                source = "git+" + url
            case _:
                raise ValueError(error)
        hashes = [
            str.lower(item["content"])
            for item in component.get("hashes", [])
            if item["alg"] == "SHA-256"
        ]
        if len(hashes) > 1:
            raise ValueError(error)
        actual[name, version, source, hashes[0] if hashes else None] += 1
    if actual != expected:
        raise ValueError(error)


def main():
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vendor-dir", type=Path, required=True)
    parser.add_argument(
        "--runtime-input",
        nargs=2,
        action="append",
        default=[],
        metavar=("PLATFORM", "DIRECTORY"),
        help="Repeat for every expected upstream platform",
    )
    parser.add_argument(
        "--native-runtime-input",
        nargs=2,
        action="append",
        default=[],
        metavar=("PROFILE", "DIRECTORY"),
        help="Optional native profile basename from packaging/runtime-profiles",
    )
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out = Path(os.path.abspath(args.out))
    try:
        if not re.fullmatch(r"[0-9a-f]{40}", args.source_commit):
            raise ValueError("source commit must be a full lowercase SHA-1 object ID")
        contract_bytes = source_bytes(repo, "packaging/release-manifest.json")
        contract = json.loads(contract_bytes)
        version = tomllib.loads(source_bytes(repo, "Cargo.toml").decode())["workspace"][
            "package"
        ]["version"]
        if (
            contract["schema_version"] != 1
            or contract["version"] != version
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
        ):
            raise ValueError("release contract and source version must match")
        declared = contract["runtime_attribution"]["upstream_profiles"]
        expected = set(contract["platforms"])
        if not expected or set(declared) != expected:
            raise ValueError("runtime profile contract must cover every platform")
        supplied = dict(args.runtime_input)
        if len(supplied) != len(args.runtime_input) or set(supplied) != expected:
            raise ValueError(
                "provide each expected upstream platform exactly once; missing="
                + ",".join(sorted(expected - set(supplied)))
                + "; unexpected="
                + ",".join(sorted(set(supplied) - expected))
            )
        name = f"evelin-v{version}-third-party-licenses.zupt"
        if contract["runtime_attribution"]["raw_input_asset"] != name:
            raise ValueError("unexpected raw attribution asset name")
        artifact_names = [
            item["name"] for item in contract["artifacts"] if item["required"]
        ]
        if (
            artifact_names.count(name) != 1
            or artifact_names.count(name + ".sha256") != 1
        ):
            raise ValueError(
                "notice archive and checksum must be required release assets"
            )
        lock = source_bytes(repo, "Cargo.lock")
        crates = verified_notices(args.vendor_dir, lock)
        files = {"Cargo.lock": lock, "release-contract.json": contract_bytes}
        crate_index = []
        for crate in crates:
            prefix = "cargo/" + crate.directory + "/"
            files[prefix + "Cargo.toml"] = crate.manifest
            for relative, data in crate.notices.items():
                files[prefix + relative] = data
            crate_index.append(crate.index())
        files["cargo/index.json"] = encoded(
            {
                "scope": "Locked registry source closure, including development and foreign-target dependencies; not a precise binary linkage map",
                "crates": crate_index,
            }
        )
        inputs = [
            (
                platform,
                declared[platform],
                Path(directory),
                contract["platforms"][platform]["target"],
            )
            for platform, directory in sorted(supplied.items())
        ]
        for profile, directory in args.native_runtime_input:
            if not re.fullmatch(r"native-[a-z0-9_-]+", profile):
                raise ValueError("invalid native runtime profile basename")
            inputs.append(
                (
                    profile,
                    f"packaging/runtime-profiles/{profile}.json",
                    Path(directory),
                    None,
                )
            )
        profiles, bindings = set(), []
        for label, path, directory, target in inputs:
            declaration_bytes = source_bytes(repo, path)
            declaration = json.loads(declaration_bytes)
            linkage = (
                None
                if target is None
                else (
                    "static"
                    if label == "linux-x86_64-musl"
                    else "system"
                    if label.startswith(("windows-", "macos-"))
                    else "dynamic"
                )
            )
            runtime = verified_runtime(
                repo / path,
                directory,
                repo / "packaging/runtime-notice-targets.json",
                target=target or declaration["target"],
                version=declaration["compiler"]["version"],
                commit=declaration["compiler"]["commit"],
                libc=linkage,
            )
            profile = runtime.metadata["profile"]
            if profile in profiles or not re.fullmatch(r"[a-zA-Z0-9_.-]+", profile):
                raise ValueError("duplicate or invalid runtime profile")
            profiles.add(profile)
            prefix = "runtime/" + profile + "/"
            files[prefix + "manifest.json"] = runtime.manifest
            for relative, data in runtime.files.items():
                files[prefix + "files/" + relative] = data
            for filename, data in runtime.rendered().items():
                files[prefix + "rendered/" + filename] = data
            bindings.append(
                {
                    "profile": profile,
                    "target": runtime.metadata["target"],
                    "compiler": {
                        key: runtime.metadata["compiler"][key]
                        for key in ("version", "commit")
                    },
                    "linkage": {"libc": runtime.metadata["linkage"]["libc"]},
                    "manifest_sha256": digest(runtime.manifest),
                    "notice_file_count": len(runtime.files),
                    "source_declaration_count": len(runtime.metadata["sources"]),
                }
            )
        bindings.sort(key=lambda item: item["profile"])
        sbom_bytes = source_bytes(args.sbom.parent, args.sbom.name)
        sbom = json.loads(sbom_bytes)
        properties_list = sbom["metadata"]["properties"]
        properties = {item["name"]: item["value"] for item in properties_list}
        if len(properties) != len(properties_list):
            raise ValueError("duplicate SBOM metadata property")
        if (
            sbom["bomFormat"] != "CycloneDX"
            or sbom["specVersion"] != "1.5"
            or sbom["metadata"]["component"]["version"] != version
            or properties["evelin:cargo-lock-sha256"] != digest(lock)
            or json.loads(properties["evelin:runtime-inventories"]) != bindings
        ):
            raise ValueError(
                "SBOM must bind exactly this source version, Cargo lock and runtime inventory set"
            )
        verify_cargo_components(sbom, lock)
        files["sbom.cdx.json"] = sbom_bytes
        index = {
            "schema_version": 1,
            "version": version,
            "source_commit": args.source_commit,
            "scope": "Reviewed source attribution inputs and exact rendered notice bytes; not authentication, a legal audit, an exact linked-object inventory or proof of a compiler run",
            "cargo_lock_sha256": digest(lock),
            "release_contract_sha256": digest(contract_bytes),
            "sbom_sha256": digest(sbom_bytes),
            "runtime_inventories": bindings,
            "files": [
                {"path": path, "bytes": len(data), "sha256": digest(data)}
                for path, data in sorted(files.items())
            ],
        }
        files["INDEX.json"] = encoded(index)
        archive, checksum = args.out / name, args.out / (name + ".sha256")
        for directory in (args.out, *args.out.parents):
            if directory.is_symlink():
                raise ValueError("notice archive output must not traverse a symlink")
        if os.path.lexists(archive) or os.path.lexists(checksum):
            raise ValueError("refusing to overwrite an existing archive or checksum")
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))
    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".evelin-notice-archive-", dir=args.out
    ) as temporary:
        staged = Path(temporary) / name
        payload = Path(temporary) / (Path(name).stem + ".tar")
        with tarfile.open(payload, "w", format=tarfile.PAX_FORMAT) as archive_file:
            for path, data in sorted(files.items()):
                info = tarfile.TarInfo(
                    f"evelin-v{version}-third-party-licenses/" + path
                )
                info.size, info.mode, info.mtime = len(data), 0o644, 0
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                archive_file.addfile(info, io.BytesIO(data))
        try:
            create_zupt_archive(payload, staged)
        except (
            ValueError,
            OSError,
            tarfile.TarError,
            subprocess.SubprocessError,
        ) as error:
            parser.error(str(error))
        archive_digest = digest(staged.read_bytes())
        staged_checksum = Path(temporary) / checksum.name
        staged_checksum.write_text(f"{archive_digest}  {name}\n")
        os.link(staged, archive)
        os.link(staged_checksum, checksum)
    print(
        json.dumps(
            {
                "archive": str(archive),
                "sha256": archive_digest,
                "cargo_crates": len(crates),
                "runtime_profiles": len(bindings),
                "files": len(files),
            }
        )
    )


if __name__ == "__main__":
    main()
