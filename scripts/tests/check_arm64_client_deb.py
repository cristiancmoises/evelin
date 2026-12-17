# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Check a locally built ARM64 client package on Debian with arm64 symbols installed."""

import argparse
import os
import re
import subprocess
import tempfile
from pathlib import Path


def dependencies(field):
    result = {}
    for item in field.split(","):
        match = re.fullmatch(r"([a-z0-9+.-]+) \(>= ([^ ()]+)\)", item.strip())
        if not match or match[1] in result:
            raise ValueError(f"unexpected or duplicate dependency {item!r}")
        result[match[1]] = match[2]
    return result


def check(package):
    def field(name):
        return subprocess.check_output(
            ["dpkg-deb", "-f", package, name], text=True
        ).strip()

    if field("Package") != "evelin-client" or field("Architecture") != "arm64":
        raise ValueError("expected the ARM64 evelin-client package")
    declared = dependencies(field("Depends"))
    with tempfile.TemporaryDirectory(prefix="evelin-arm64-deb-") as directory:
        work = Path(directory)
        root = work / "debian/evelin-client"
        root.parent.mkdir()
        subprocess.run(["dpkg-deb", "-R", package, root], check=True)
        (root.parent / "control").touch()
        binaries = []
        for entry in sorted((root / "usr/bin").iterdir()):
            if not entry.is_file() or entry.is_symlink():
                continue
            with entry.open("rb") as stream:
                header = stream.read(20)
            if header.startswith(b"\x7fELF"):
                if (
                    header[4:6] != b"\x02\x01"
                    or int.from_bytes(header[18:20], "little") != 183
                ):
                    raise ValueError(
                        f"{entry.name} is not a little-endian AArch64 ELF64"
                    )
                binaries.append(entry.relative_to(work))
        required = {"evelin-client", "evelin-fixed-export-forgejo-tar-validator"}
        if {path.name for path in binaries} != required:
            raise ValueError("unexpected ARM64 client ELF set")
        output = subprocess.check_output(
            ["dpkg-shlibdeps", "-O", *binaries],
            cwd=work,
            text=True,
            env={**os.environ, "LC_ALL": "C", "DEB_HOST_ARCH": "arm64"},
        ).strip()
    prefix = "shlibs:Depends="
    if not output.startswith(prefix):
        raise ValueError("dpkg-shlibdeps did not return the dependencies")
    resolved = dependencies(output[len(prefix) :])
    if resolved.keys() != declared.keys():
        raise ValueError(
            f"ELF dependencies {sorted(resolved)} differ from control {sorted(declared)}"
        )
    # Debian 12 is the oldest supported glibc runtime for this package.
    for name, floor in [("libc6", "2.36"), *resolved.items()]:
        if name not in declared:
            raise ValueError(f"missing runtime dependency {name}")
        result = subprocess.run(
            ["dpkg", "--compare-versions", declared[name], "ge", floor], check=False
        )
        if result.returncode:
            raise ValueError(f"{name} minimum {declared[name]} is below {floor}")
    print("ARM64 package dependencies match its ELF symbols and supported runtime")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    try:
        check(parser.parse_args().package.resolve(strict=True))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
