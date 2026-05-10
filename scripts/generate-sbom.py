#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""
Generate a minimal CycloneDX-compatible JSON SBOM from
Cargo.lock. No external dependencies — uses only Python stdlib.

Usage:
  ./scripts/generate-sbom.py > verification/sbom-v0.3.0.json

The output is a CycloneDX 1.5 BOM containing:
  - bomFormat = CycloneDX
  - specVersion = 1.5
  - serialNumber = urn:uuid:<deterministic from lockfile content>
  - components[] with one entry per locked crate, each having:
      - type = library
      - bom-ref = pkg:cargo/<name>@<version>
      - name, version
      - purl = pkg:cargo/<name>@<version>
      - source (registry / git / path)
      - source-hash (sha256 of "name@version" — stable, reproducible)
"""

import hashlib
import json
import re
import sys
import uuid
from pathlib import Path

LOCK = Path("Cargo.lock")


def parse_lockfile(text: str):
    """Yield dicts with name, version, source, checksum."""
    cur = None
    for line in text.splitlines():
        s = line.strip()
        if s == "[[package]]":
            if cur:
                yield cur
            cur = {}
        elif "=" in s and cur is not None:
            key, _, val = s.partition("=")
            key = key.strip()
            val = val.strip().strip('"')
            if key in ("name", "version", "source", "checksum"):
                cur[key] = val
    if cur:
        yield cur


def main():
    if not LOCK.exists():
        print(f"error: {LOCK} not found", file=sys.stderr)
        sys.exit(1)

    text = LOCK.read_text()
    packages = list(parse_lockfile(text))

    # Deterministic UUID derived from the entire lockfile.
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    bom_uuid = str(uuid.UUID(bytes=digest[:16], version=4))

    components = []
    for p in packages:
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
                    {"name": "cargo:registry", "value": src[len("registry+"):]},
                ]
            elif src.startswith("git+"):
                comp["properties"] = [
                    {"name": "cargo:source", "value": "git"},
                    {"name": "cargo:repo", "value": src[len("git+"):]},
                ]
        else:
            # Workspace-local crate (no [source] line).
            comp["properties"] = [
                {"name": "cargo:source", "value": "workspace"}
            ]
        if "checksum" in p:
            comp["hashes"] = [
                {"alg": "SHA-256", "content": p["checksum"]}
            ]
        components.append(comp)

    # CycloneDX 1.5 BOM
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{bom_uuid}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "evelin",
                "version": "0.3.0",
                "description": "Post-quantum SSH replacement (NIST level 5)",
                "licenses": [
                    {"license": {"id": "AGPL-3.0-or-later"}}
                ],
            },
            "tools": [
                {
                    "vendor": "evelin",
                    "name": "scripts/generate-sbom.py",
                    "version": "1.0",
                }
            ],
        },
        "components": components,
    }

    json.dump(bom, sys.stdout, indent=2, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
