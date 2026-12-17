#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""
Generate a deterministic CycloneDX 1.5 source dependency inventory from
Cargo.toml and Cargo.lock. Requires Python 3.11+, with no external dependencies.
The inventory includes target-specific and development dependencies; it does
not claim every listed crate is linked into every released binary. Rust's
standard library and platform runtimes are outside the Cargo component graph.
Optional --runtime-input MANIFEST DIRECTORY arguments bind separately collected,
hash-verified attribution inventories in the BOM metadata. These inventories
are conservative source attribution, not precise linked-object inventories.

Usage:
  cargo metadata --locked --offline --all-features --format-version 1 > /staging/cargo-metadata.json
  python3 scripts/generate-sbom.py --metadata-json /staging/cargo-metadata.json \
    > /staging/evelin.sbom.cdx.json

The output is a CycloneDX 1.5 BOM containing:
  - bomFormat = CycloneDX
  - specVersion = 1.5
  - serialNumber derived from the application, lockfile, components, and runtime inputs
  - components[] with one entry per locked crate, each having:
      - type = library
      - bom-ref = pkg:cargo/<name>@<version>
      - name, version
      - purl = pkg:cargo/<name>@<version>
      - source (registry / git / path)
      - registry archive checksum when recorded in Cargo.lock
"""

import argparse
import hashlib
import json
import re
import sys
import tomllib
import uuid
from pathlib import Path

from release_support import source_bytes, verified_runtime


def spdx_expression(cargo_license: str) -> str:
    """Cargo's legacy slash separator expresses a choice between licenses."""
    return re.sub(r"\s*/\s*", " OR ", cargo_license)


def parse_lockfile(text: str):
    """Yield dicts with name, version, source, checksum."""
    yield from tomllib.loads(text)["package"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-path", type=Path, default=Path("Cargo.toml"))
    parser.add_argument("--lockfile", type=Path, default=Path("Cargo.lock"))
    parser.add_argument(
        "--metadata-json",
        type=Path,
        help="cargo metadata --locked --offline --all-features --format-version 1 output",
    )
    parser.add_argument(
        "--runtime-input",
        type=Path,
        nargs=2,
        action="append",
        default=[],
        metavar=("MANIFEST", "DIRECTORY"),
        help="Bind a verified supplemental runtime attribution inventory; repeat per profile",
    )
    args = parser.parse_args()
    manifest = tomllib.loads(args.manifest_path.read_text())
    workspace_package = manifest.get("workspace", {}).get("package", {})
    package = manifest.get("package", workspace_package)
    version = package["version"]
    if not isinstance(version, str):
        parser.error("manifest version must be an explicit string")
    application = {
        "type": "application",
        "name": package.get("name", "evelin"),
        "version": version,
        "description": "Authenticated remote shell, file transfer and forwarding tools",
    }
    if "license" in package:
        license_expression = package["license"]
        if license_expression == {"workspace": True}:
            license_expression = workspace_package.get("license")
        if not isinstance(license_expression, str) or not license_expression.strip():
            parser.error(
                "manifest license must declare or inherit a license expression"
            )
        application["licenses"] = [{"expression": spdx_expression(license_expression)}]
    licenses = {}
    if args.metadata_json:
        metadata = json.loads(args.metadata_json.read_text())
        for item in metadata["packages"]:
            licenses[(item["name"], item["version"], item.get("source"))] = item.get(
                "license"
            )
    lock_bytes = args.lockfile.read_bytes()
    text = lock_bytes.decode("utf-8")
    packages = list(parse_lockfile(text))
    runtime_inputs = []
    profiles = set()
    policy = (
        Path(__file__).resolve().parents[1] / "packaging/runtime-notice-targets.json"
    )
    try:
        for runtime_manifest, runtime_directory in args.runtime_input:
            declaration = json.loads(
                source_bytes(runtime_manifest.parent, runtime_manifest.name)
            )
            runtime = verified_runtime(
                runtime_manifest,
                runtime_directory,
                policy,
                target=declaration["target"],
                version=declaration["compiler"]["version"],
                commit=declaration["compiler"]["commit"],
            )
            if runtime.metadata["profile"] in profiles:
                raise ValueError("duplicate runtime attribution profile")
            profiles.add(runtime.metadata["profile"])
            runtime_inputs.append(
                {
                    "profile": runtime.metadata["profile"],
                    "target": runtime.metadata["target"],
                    "compiler": {
                        key: runtime.metadata["compiler"][key]
                        for key in ("version", "commit")
                    },
                    "linkage": {"libc": runtime.metadata["linkage"]["libc"]},
                    "manifest_sha256": hashlib.sha256(runtime.manifest).hexdigest(),
                    "notice_file_count": len(runtime.files),
                    "source_declaration_count": len(runtime.metadata["sources"]),
                }
            )
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.error(str(error))
    runtime_inputs.sort(key=lambda item: item["profile"])

    lock_digest = hashlib.sha256(lock_bytes).hexdigest()

    components = []
    for p in sorted(
        packages,
        key=lambda item: (item["name"], item["version"], item.get("source", "")),
    ):
        name = p.get("name")
        version = p.get("version")
        if not name or not version:
            continue
        purl = f"pkg:cargo/{name}@{version}"
        comp = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "purl": purl,
        }
        if "source" in p:
            # Distinguish registry vs git vs path source.
            src = p["source"]
            if src.startswith("registry+"):
                comp["properties"] = [
                    {"name": "cargo:source", "value": "registry"},
                    {"name": "cargo:registry", "value": src[len("registry+") :]},
                ]
            elif src.startswith("git+"):
                comp["properties"] = [
                    {"name": "cargo:source", "value": "git"},
                    {"name": "cargo:repo", "value": src[len("git+") :]},
                ]
        else:
            # Workspace-local crate (no [source] line).
            comp["properties"] = [{"name": "cargo:source", "value": "workspace"}]
        if "checksum" in p:
            comp["hashes"] = [{"alg": "SHA-256", "content": p["checksum"]}]
        key = (name, version, p.get("source"))
        if args.metadata_json and key not in licenses:
            parser.error(f"metadata missing locked package {name} {version}")
        if declared_license := licenses.get(key):
            comp["licenses"] = [{"expression": spdx_expression(declared_license)}]
        components.append(comp)

    identity = json.dumps(
        [application, lock_digest, components, runtime_inputs], sort_keys=True
    ).encode()
    bom_uuid = str(uuid.UUID(bytes=hashlib.sha256(identity).digest()[:16], version=4))

    # CycloneDX 1.5 BOM
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{bom_uuid}",
        "version": 1,
        "metadata": {
            "component": application,
            "tools": [
                {
                    "vendor": "evelin",
                    "name": "scripts/generate-sbom.py",
                    "version": "4",
                }
            ],
            "properties": [
                {
                    "name": "evelin:inventory-scope",
                    "value": "Cargo components describe the locked source graph, including target-specific and development dependencies; Rust standard-library and platform runtime attribution is separate",
                },
                {"name": "evelin:cargo-lock-sha256", "value": lock_digest},
                {
                    "name": "evelin:license-source",
                    "value": "Cargo package declarations"
                    if args.metadata_json
                    else "dependency license metadata not supplied",
                },
                {
                    "name": "evelin:runtime-inventory-scope",
                    "value": "Verified attribution inputs; not a precise linked-object inventory, legal review, or proof of a compiler run"
                    if runtime_inputs
                    else "No supplemental runtime attribution inputs supplied",
                },
                {
                    "name": "evelin:runtime-inventories",
                    "value": json.dumps(
                        runtime_inputs, sort_keys=True, separators=(",", ":")
                    ),
                },
            ],
        },
        "components": components,
    }

    json.dump(bom, sys.stdout, indent=2, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
