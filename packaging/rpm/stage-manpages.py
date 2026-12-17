#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Prepare deterministic compressed manuals for upstream binary RPM assets."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path


def main():
    repo = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=repo / "packaging/rpm/generated-man")
    output = parser.parse_args().output
    if output.is_symlink() or output.resolve() == Path("/"):
        parser.error("output must be a package staging directory")
    output.mkdir(parents=True, exist_ok=True)
    pages = ["evelin-client.1", "evelin-agent.1", "evelin-linux.1", "evelin-server.8",
             "evelin.conf.5", "evelin-keygen.1", "evelin-keyscan.1", "evelin-multisig-verify.1",
             "evelin-fixed-export-pg-dump.1", "evelin-fixed-export-forgejo-tar.1",
             "evelin-fixed-export-forgejo-tar-validator.1", "evelin-sandbox-probe.1",
             "evelin-seccomp-probe.1"]
    sources = {name: name for name in pages}
    # The ev wrapper executes evelin-client with unchanged arguments and streams.
    sources["ev.1"] = "evelin-client.1"
    receipt = []
    for name, source in sorted(sources.items()):
        raw = (repo / "man" / source).read_bytes()
        buffer = io.BytesIO()
        with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0, compresslevel=9) as stream:
            stream.write(raw)
        packed = buffer.getvalue()
        if gzip.decompress(packed) != raw:
            raise ValueError(f"manual compression verification failed: {name}")
        target = output / (name + ".gz")
        if target.is_symlink():
            raise ValueError(f"refusing a symlink in package staging: {target}")
        target.write_bytes(packed)
        target.chmod(0o644)
        receipt.append({"source": "man/" + source, "output": target.name,
                        "source_sha256": hashlib.sha256(raw).hexdigest(),
                        "gzip_sha256": hashlib.sha256(packed).hexdigest()})
    (output / "manifest.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"Staged {len(receipt)} compressed RPM manuals with source checksums.")


if __name__ == "__main__":
    main()
