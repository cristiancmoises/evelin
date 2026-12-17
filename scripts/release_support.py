# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Shared source-notice verification for trusted, immutable Cargo vendor trees.

Checks the locked registry closure and Cargo's per-file checksums for the exact
manifest/notice bytes returned to callers. This is not registry authentication,
a full source audit, or protection against concurrent mutation by the build UID.
"""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import tomllib


def source_bytes(root, relative):
    """Read a regular file below root, rejecting symlinks and path traversal."""
    relative = Path(relative)
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise ValueError("source path must remain below its declared root")
    path = Path(root)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("source root must be a real directory, not a symlink")
    for part in relative.parts[:-1]:
        path /= part
        if path.is_symlink() or not path.is_dir():
            raise ValueError("source directory is missing or a symlink")
    path /= relative.name
    if path.is_symlink():
        raise ValueError("source file must not be a symlink")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("source file must be regular")
        return source.read()


@dataclass
class VerifiedCrate:
    directory: str
    metadata: dict
    manifest: bytes
    notices: dict

    def index(self):
        return {"name": self.metadata["name"], "version": self.metadata["version"],
                "license": self.metadata.get("license"),
                "authors": self.metadata.get("authors", []),
                "license_file": self.metadata.get("license-file"),
                "notice_files": list(self.notices)}


def verified_notices(vendor, lock):
    """Return verified byte snapshots; do not reopen mutable sources to copy."""
    vendor = Path(vendor)
    if vendor.is_symlink() or not vendor.is_dir():
        raise ValueError("vendor source root must be a real directory")
    expected = {(p["name"], p["version"]): p["checksum"]
                for p in tomllib.loads(lock.decode())["package"]
                if p.get("source", "").startswith("registry+")}
    found, result = set(), []
    for crate in sorted(vendor.iterdir()):
        if crate.is_symlink():
            raise ValueError("vendor sources must not contain symlinks")
        if not crate.is_dir():
            continue
        manifest = source_bytes(crate, "Cargo.toml")
        metadata = tomllib.loads(manifest.decode())["package"]
        ident = (metadata["name"], metadata["version"])
        checksums = json.loads(source_bytes(crate, ".cargo-checksum.json"))
        if ident in found or ident not in expected or expected[ident] != checksums.get("package"):
            raise ValueError("vendor identity/checksum differs from Cargo.lock")
        found.add(ident)
        texts = set()
        for path in crate.rglob("*"):
            if path.is_symlink():
                raise ValueError("vendor sources must not contain symlinks")
            if path.is_file() and path.name.lower().startswith(("license", "licence", "copying", "copyright", "notice", "unlicense")):
                texts.add(path.relative_to(crate))
        if metadata.get("license-file"):
            extra = Path(metadata["license-file"])
            if extra.is_absolute() or ".." in extra.parts or not extra.parts:
                raise ValueError("declared dependency license-file is outside its source or missing")
            texts.add(extra)
        files = {"Cargo.toml": manifest}
        for relative in sorted(texts):
            files[str(relative)] = source_bytes(crate, relative)
        for relative, content in files.items():
            if hashlib.sha256(content).hexdigest() != checksums["files"].get(relative):
                raise ValueError("dependency notice/manifest differs from Cargo vendor file checksum")
        result.append(VerifiedCrate(crate.name, metadata, manifest,
                                    {str(p): files[str(p)] for p in sorted(texts)}))
    if found != set(expected):
        raise ValueError("vendor closure differs from Cargo.lock")
    return result


@dataclass
class VerifiedRuntime:
    manifest: bytes
    metadata: dict
    files: dict

    def rendered(self):
        header = ("Evelin supplemental toolchain/runtime notices\n\n"
                  "Scope: conservative collected source attribution, not a precise linkage map,\n"
                  "legal audit, or authentication of a publisher. Cargo dependency notices\n"
                  "are distributed separately. Original notice bytes follow unchanged.\n\n"
                  f"Profile: {self.metadata['profile']}\nTarget: {self.metadata['target']}\n"
                  f"Rust compiler: {self.metadata['compiler']['version']} ({self.metadata['compiler']['commit']})\n"
                  f"Manifest SHA256: {hashlib.sha256(self.manifest).hexdigest()}\n").encode()
        chunks = [header]
        for path, content in sorted(self.files.items()):
            chunks.extend([("\n" + "=" * 72 + "\n" + json.dumps(path) + " (exact source bytes)\n").encode(), content, b"\n"])
        return {"RUNTIME-NOTICES.txt": b"".join(chunks), "RUNTIME-NOTICES.json": self.manifest}


def write_runtime(runtime, output):
    """Create both flat payloads without replacing existing files."""
    output = Path(os.path.abspath(output))
    for directory in [*reversed(output.parents), output]:
        if directory.is_symlink():
            raise ValueError("runtime notice output must not traverse a symlink")
    output.mkdir(parents=True, exist_ok=True)
    payload = runtime.rendered()
    if any(os.path.lexists(output / name) for name in payload):
        raise ValueError("refusing to overwrite existing runtime notice output")
    for name, contents in payload.items():
        descriptor, temporary = tempfile.mkstemp(prefix=".runtime-notices-", dir=output)
        try:
            with os.fdopen(descriptor, "wb") as destination:
                destination.write(contents)
                destination.flush()
                os.fchmod(destination.fileno(), 0o644)
                os.fsync(destination.fileno())
            os.link(temporary, output / name)
        finally:
            os.unlink(temporary)


def verified_runtime(manifest_path, directory, policy_path, *, target, version, commit=None, libc=None):
    """Verify a reviewed runtime declaration against its exact notice payload.

    The manifest/source declarations are trusted inputs, like Cargo.lock and
    the authenticated source archive. Their hashes do not self-authenticate a
    publisher or prove that a legal review or a compiler run took place.
    """
    manifest_path, directory, policy_path = map(Path, (manifest_path, directory, policy_path))
    encoded = source_bytes(manifest_path.parent, manifest_path.name)
    data = json.loads(encoded)
    policy = json.loads(source_bytes(policy_path.parent, policy_path.name))
    if data.get("schema_version") != 1 or policy.get("schema_version") != 1:
        raise ValueError("unsupported runtime notice schema")
    if data.get("status") != "COLLECTED":
        raise ValueError("runtime notice input is incomplete or not collected")
    if not isinstance(data.get("profile"), str) or not data["profile"].strip():
        raise ValueError("runtime notice profile is missing")
    if data.get("target") != target or target not in policy["targets"]:
        raise ValueError("runtime notice target differs from expected build target")
    compiler = data["compiler"]
    if compiler.get("version") != version or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("runtime notice compiler version differs from expected build")
    if not re.fullmatch(r"[0-9a-f]{40}", compiler.get("commit", "")):
        raise ValueError("runtime notice compiler commit must be explicit")
    if commit is not None and compiler["commit"] != commit:
        raise ValueError("runtime notice compiler commit differs from expected build")
    linkage = data["linkage"]["libc"]
    if linkage not in ("static", "dynamic", "system") or (libc is not None and linkage != libc):
        raise ValueError("runtime notice libc linkage differs from expected build")
    required = set(policy["common_roles"]) | set(policy["targets"][target])
    if linkage == "static":
        required.add(policy["static_libc_role"])
    sources = {}
    for source in data["sources"]:
        name = source["id"]
        if not isinstance(name, str) or not name or name in sources:
            raise ValueError("runtime notice source identity is missing or duplicated")
        for field in ("origin", "version", "scope"):
            if not isinstance(source.get(field), str) or not source[field].strip():
                raise ValueError("runtime notice source provenance is incomplete")
        if not re.fullmatch(r"[0-9a-f]{64}", source.get("sha256", "")):
            raise ValueError("runtime source artifact SHA256 is missing")
        sources[name] = source
    if not sources:
        raise ValueError("runtime notice source provenance is empty")
    files, roles, used_sources = {}, set(), set()
    for entry in data["files"]:
        name = entry["path"]
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts or not relative.parts or str(relative) != name or name == "manifest.json":
            raise ValueError("runtime notice path must be a normalized relative file path")
        if name in files or entry["source_id"] not in sources:
            raise ValueError("runtime notice file is duplicated or has an unknown source")
        entry_roles = entry["roles"]
        if not isinstance(entry_roles, list) or not entry_roles or any(not isinstance(r, str) or not r for r in entry_roles):
            raise ValueError("runtime notice file roles are missing")
        content = source_bytes(directory, name)
        if not content.strip() or hashlib.sha256(content).hexdigest() != entry["sha256"]:
            raise ValueError("runtime notice file is empty or differs from its declared SHA256")
        files[name] = content
        roles.update(entry_roles)
        used_sources.add(entry["source_id"])
    if not required.issubset(roles):
        raise ValueError("runtime notice coverage roles missing: " + ", ".join(sorted(required - roles)))
    if used_sources != set(sources):
        raise ValueError("runtime notice source has no corresponding files")
    found = set()
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError("runtime notice source must not contain symlinks")
        if path.is_file():
            found.add(str(path.relative_to(directory)))
        elif not path.is_dir():
            raise ValueError("runtime notice source contains a special file")
    if found != set(files):
        raise ValueError("runtime notice directory differs from declared file set")
    return VerifiedRuntime(encoded, data, files)
