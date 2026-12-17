#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Check every declared musl executable's ELF headers before runtime tests.

The ELF entry point must be in a file-backed executable load segment. This
also checks for an interpreter and dynamic library dependencies. Functional
tests and libc provenance checks run separately.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path


def has_executable_entry(content, headers):
    elf_type = int.from_bytes(content[16:18], "little")
    entry = int.from_bytes(content[24:32], "little")
    if elf_type not in (2, 3) or entry == 0:  # ET_EXEC or ET_DYN (static PIE).
        return False
    for line in headers.splitlines():
        fields = line.split()
        # GNU readelf --wide lists Offset, VirtAddr, PhysAddr, FileSiz,
        # MemSiz, Flags and Align. A flag group can span multiple fields.
        if fields[:1] != ["LOAD"] or "E" not in "".join(fields[6:-1]):
            continue
        offset, address, size = (int(fields[i], 16) for i in (1, 2, 4))
        if offset + size <= len(content) and address <= entry < address + size:
            return True
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    manifest = json.loads((repo / "packaging/release-manifest.json").read_text())
    binaries = manifest["platforms"]["linux-x86_64-musl"]["binaries"]
    records = []
    for name in binaries:
        path = args.bin_dir / name
        content = path.read_bytes()
        if content[:7] != b"\x7fELF\x02\x01\x01" or len(content) < 64 or int.from_bytes(content[18:20], "little") != 62:
            parser.error(f"{name}: expected x86-64 little-endian ELF64")
        headers = subprocess.check_output(["readelf", "--program-headers", "--wide", str(path)],
                                          env=dict(os.environ, LC_ALL="C"), text=True, timeout=30)
        dynamic = subprocess.check_output(["readelf", "--dynamic", "--wide", str(path)],
                                          env=dict(os.environ, LC_ALL="C"), text=True, timeout=30)
        if not has_executable_entry(content, headers):
            parser.error(f"{name}: expected a program entry point in a file-backed executable LOAD segment")
        if re.search(r"^\s+INTERP\s", headers, re.MULTILINE) or "(NEEDED)" in dynamic:
            parser.error(f"{name}: static executable must have no PT_INTERP or DT_NEEDED")
        records.append({"name": name, "sha256": hashlib.sha256(content).hexdigest(),
                        "program_headers": headers, "dynamic_section": dynamic})
    with args.report.open("x") as output:
        json.dump({"scope": "Static ELF header check only; not a runtime or libc provenance test",
                   "platform": "linux-x86_64-musl", "binaries": records}, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
