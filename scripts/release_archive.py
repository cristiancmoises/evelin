#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Create genuine, unencrypted .zupt releases containing one uncompressed tar.

The tar retains executable modes and symlinks which Zupt does not preserve.
Nothing from either extraction stage is executed. These checks verify bytes,
not the source commit, build validation or publisher identity.
"""

import argparse
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile


def file_digest(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def regular_file(path):
    metadata = Path(path).lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError("archive inputs and outputs must be regular files with one link")


def output_path(path):
    path = Path(os.path.abspath(path))
    if path.suffix != ".zupt":
        raise ValueError("release archive must have the .zupt extension")
    if any(parent.is_symlink() for parent in path.parents):
        raise ValueError("release archive output must not traverse a symlink")
    if os.path.lexists(path):
        raise ValueError("refusing to overwrite an existing release archive")
    return path


def run_zupt(arguments, directory):
    result = subprocess.run(["zupt", *arguments], cwd=directory,
                            capture_output=True, text=True, timeout=1200)
    if result.returncode:
        diagnostic = (result.stderr or result.stdout).strip()[:2048]
        raise ValueError(f"zupt {arguments[0]} failed with exit code {result.returncode}: {diagnostic}")
    return result.stdout


def plain_ait_checksum(message):
    """Original XXH64 implementation for the fixed 88-byte, seed-zero input.

    Algorithm: Yann Collet's xxHash specification, version 0.2.0 (2023-06-29),
    https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md .
    This is a format checksum, not cryptographic authentication. No upstream
    implementation code is copied, and no general-purpose hash API is offered.
    """
    if len(message) != 88:
        raise ValueError("plain Zupt integrity input must contain exactly 88 bytes")
    mask = (1 << 64) - 1
    prime1, prime2 = 0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F
    prime3, prime4 = 0x165667B19E3779F9, 0x85EBCA77C2B2AE63

    def rotate(value, bits):
        return ((value << bits) | (value >> (64 - bits))) & mask

    def round_lane(accumulator, lane):
        return (rotate((accumulator + lane * prime2) & mask, 31) * prime1) & mask

    lanes = struct.unpack("<11Q", message)
    accumulators = [(prime1 + prime2) & mask, prime2, 0, (-prime1) & mask]
    for offset in (0, 4):
        for index in range(4):
            accumulators[index] = round_lane(accumulators[index], lanes[offset + index])
    checksum = sum(rotate(value, bits) for value, bits in
                   zip(accumulators, (1, 7, 12, 18))) & mask
    for value in accumulators:
        checksum = ((checksum ^ round_lane(0, value)) * prime1 + prime4) & mask
    checksum = (checksum + len(message)) & mask
    for lane in lanes[8:]:
        checksum ^= round_lane(0, lane)
        checksum = (rotate(checksum, 27) * prime1 + prime4) & mask
    checksum ^= checksum >> 33
    checksum = (checksum * prime2) & mask
    checksum ^= checksum >> 29
    checksum = (checksum * prime3) & mask
    checksum ^= checksum >> 32
    return checksum.to_bytes(8, "little") + bytes(24)


def normalize_plain_archive(archive, payload_digest):
    """Normalize only a verified, ordinary unencrypted Zupt 1.6 container.

    Reviewed format: cristiancmoises/zupt src/zupt_format.c at
    8b5e92215dcd2b20c856d4ea84d48477d2716e6f (not an installed-tool attestation).
    Header[12:20] is the creation time; [20:36] is the informational archive ID.
    EOF-64 holds the 32-byte footer; the final 32 bytes are the archive integrity
    trailer (AIT), XXH64(header[0:64] + footer[0:24], seed=0) then 24 zero bytes.
    Encrypted archives use a different keyed trailer and are always rejected.
    Block data, the index, footer and their existing checksums remain unchanged.
    """
    regular_file(archive)
    size = archive.stat().st_size
    if size < 128:
        raise ValueError("truncated Zupt release archive")
    with archive.open("rb") as source:
        header = source.read(64)
        source.seek(-64, os.SEEK_END)
        footer, trailer = source.read(32), source.read(32)
    if header[:8] != b"ZUPT\x1a\x00\x01\x06":
        raise ValueError("unsupported Zupt release header or format version")
    if header[8:12] != bytes(4) or header[36:64] != bytes(28):
        raise ValueError("only ordinary unencrypted Zupt release headers may be normalized")
    index_offset, block_count, footer_offset = struct.unpack("<3Q", footer[:24])
    if (footer[24:] != b"ZEND\x01\x00\x00\x00" or footer_offset != size - 64 or
            not 64 <= index_offset < footer_offset or block_count == 0):
        raise ValueError("unsupported Zupt release footer")
    if trailer != plain_ait_checksum(header + footer[:24]):
        raise ValueError("original Zupt archive integrity trailer differs")
    run_zupt(["test", archive.name], archive.parent)
    normalized = header[:12] + bytes(8) + bytes.fromhex(payload_digest)[:16] + header[36:]
    with archive.open("r+b") as destination:
        destination.write(normalized)
        destination.seek(-32, os.SEEK_END)
        destination.write(plain_ait_checksum(normalized + footer[:24]))
        destination.flush()
        os.fsync(destination.fileno())


@contextmanager
def verified_tar_payload(archive):
    """Check a .zupt archive and yield its sole tar without extracting tar entries."""
    archive = Path(os.path.abspath(archive))
    regular_file(archive)
    if archive.suffix != ".zupt":
        raise ValueError("expected a genuine .zupt release archive")
    run_zupt(["test", archive.name], archive.parent)
    with tempfile.TemporaryDirectory(prefix=".evelin-unpack-", dir=archive.parent) as temporary:
        directory = Path(temporary)
        run_zupt(["extract", "--threads", "1", "--output", directory.name, archive.name], archive.parent)
        payload = directory / (archive.stem + ".tar")
        if list(directory.iterdir()) != [payload]:
            raise ValueError("release archive must contain exactly its named tar payload")
        regular_file(payload)
        yield payload


def create_zupt_archive(payload, archive):
    """Publish only after real Zupt integrity and exact extraction checks succeed."""
    payload = Path(os.path.abspath(payload))
    regular_file(payload)
    with tarfile.open(payload, "r:") as source:
        source.getmembers()
    archive = output_path(archive)
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".evelin-zupt-", dir=archive.parent) as temporary:
        directory = Path(temporary)
        staged_payload = directory / (archive.stem + ".tar")
        shutil.copyfile(payload, staged_payload)
        staged_payload.chmod(0o644)
        os.utime(staged_payload, (0, 0))
        version = run_zupt(["version"], directory)
        if not version.startswith(("zupt 5.2.10 (ZUPT)\n", "zupt 5.2.11 (Rust)\n")):
            raise ValueError("release builds require the reviewed Zupt 5.2.10 or 5.2.11 tool")
        staged_archive = directory / archive.name
        run_zupt(["compress", "--lzhp", "--threads", "1", staged_archive.name, staged_payload.name], directory)
        normalize_plain_archive(staged_archive, file_digest(staged_payload))
        with verified_tar_payload(staged_archive) as restored:
            if (restored.stat().st_size != staged_payload.stat().st_size or
                    file_digest(restored) != file_digest(staged_payload)):
                raise ValueError("Zupt extraction differs from the original tar payload")
        staged_archive.chmod(0o644)
        os.link(staged_archive, archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, required=True, help="An already assembled uncompressed tar")
    parser.add_argument("--out", type=Path, required=True, help="New .zupt archive filename")
    args = parser.parse_args()
    try:
        archive = output_path(args.out)
        checksum = archive.with_name(archive.name + ".sha256")
        if os.path.lexists(checksum):
            raise ValueError("refusing to overwrite an existing checksum")
        archive.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".evelin-archive-", dir=archive.parent) as temporary:
            staged = Path(temporary) / archive.name
            create_zupt_archive(args.payload, staged)
            staged_checksum = Path(temporary) / checksum.name
            staged_checksum.write_text(f"{file_digest(staged)}  {archive.name}\n")
            os.link(staged, archive)
            os.link(staged_checksum, checksum)
        print(archive)
    except (ValueError, OSError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
