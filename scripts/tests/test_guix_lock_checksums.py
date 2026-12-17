# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Guix vendor checksum binding tests; no downloads or build scripts."""

from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


class GuixLockChecksumTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="evelin-guix-lock-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.vendor = self.root / "vendor"
        self.vendor.mkdir()
        self.lock = self.root / "Cargo.lock"
        self.write_lock([("example", "1.2.3", "1" * 64)])
        self.first = self.crate("a-first", "example", "1.2.3")

    def write_lock(self, packages, source=REGISTRY):
        sections = ['# Preserve these original bytes.\nversion = 4\n']
        for name, version, checksum in packages:
            sections.append(
                f'\n[[package]]\nname = {json.dumps(name)}\n'
                f'version = {json.dumps(version)}\n'
                f'source = {json.dumps(source)}\nchecksum = {json.dumps(checksum)}\n'
            )
        sections.append('\n[[package]]\nname = "local-workspace"\nversion = "4.5.0"\n')
        self.lock.write_text("".join(sections), encoding="utf-8")

    def crate(self, directory, name, version, metadata=None):
        root = self.vendor / directory
        root.mkdir()
        (root / "Cargo.toml").write_text(
            f'[package]\nname = {json.dumps(name)}\nversion = {json.dumps(version)}\n',
            encoding="utf-8",
        )
        checksum = root / ".cargo-checksum.json"
        checksum.write_text(json.dumps({"files": {}} if metadata is None else metadata),
                            encoding="utf-8")
        return checksum

    def invoke(self, vendor=None):
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts/guix-lock-checksums.py"),
             "--lockfile", str(self.lock), "--vendor-dir", str(vendor or self.vendor)],
            cwd=self.root,
            env={"PATH": os.defpath, "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1",
                 "TMPDIR": str(self.root)},
            capture_output=True, text=True, timeout=10,
        )

    def assert_rejected_without_writes(self, message):
        before = {path: path.read_bytes()
                  for path in self.vendor.rglob(".cargo-checksum.json")}
        lock = self.lock.read_bytes()
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual(self.lock.read_bytes(), lock)
        self.assertEqual({path: path.read_bytes() for path in before}, before)

    def test_maps_manifest_identities_and_preserves_lock_and_files(self):
        self.write_lock([("example", "1.2.3", "1" * 64),
                         ("example", "2.0.0", "2" * 64)])
        files = {"src/lib.rs": "a" * 64, "LICENSE": "b" * 64}
        self.first.write_text(json.dumps({"files": files, "extra": "preserved"}),
                              encoding="utf-8")
        second = self.crate("unrelated-directory-name", "example", "2.0.0")
        lock = self.lock.read_bytes()
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(self.lock.read_bytes(), lock)
        self.assertEqual(json.loads(self.first.read_text()),
                         {"files": files, "package": "1" * 64, "extra": "preserved"})
        self.assertEqual(json.loads(second.read_text()),
                         {"files": {}, "package": "2" * 64})

    def test_matching_package_checksum_is_idempotent(self):
        self.first.write_text(json.dumps({"files": {}, "package": "1" * 64}),
                              encoding="utf-8")
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        before = self.first.read_bytes()
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.first.read_bytes(), before)

    def test_missing_vendor_identity_rejects_before_any_write(self):
        self.write_lock([("example", "1.2.3", "1" * 64),
                         ("missing", "2.0.0", "2" * 64)])
        self.assert_rejected_without_writes("vendor closure differs from source lock")

    def test_extra_vendor_identity_rejects_before_any_write(self):
        self.crate("z-last", "extra", "2.0.0")
        self.assert_rejected_without_writes("extra or duplicate vendor identity")

    def test_duplicate_vendor_identity_rejects_before_any_write(self):
        self.crate("z-last", "example", "1.2.3")
        self.assert_rejected_without_writes("extra or duplicate vendor identity")

    def test_conflicting_package_checksum_rejects_before_any_write(self):
        self.write_lock([("example", "1.2.3", "1" * 64),
                         ("second", "2.0.0", "2" * 64)])
        self.crate("z-last", "second", "2.0.0", {"files": {}, "package": "3" * 64})
        self.assert_rejected_without_writes("package checksum differs from source lock")

    def test_unsupported_lock_source_rejects_before_any_write(self):
        for source in ["registry+https://example.invalid/index", "git+https://example.invalid/repo"]:
            with self.subTest(source=source):
                self.write_lock([("example", "1.2.3", "1" * 64)], source=source)
                self.assert_rejected_without_writes("unsupported non-crates.io lock source")

    def test_duplicate_locked_identity_rejects_before_any_write(self):
        self.write_lock([("example", "1.2.3", "1" * 64),
                         ("example", "1.2.3", "1" * 64)])
        self.assert_rejected_without_writes("invalid or duplicate locked registry identity")

    def test_invalid_locked_checksum_rejects_before_any_write(self):
        self.write_lock([("example", "1.2.3", "not-a-sha256")])
        self.assert_rejected_without_writes("invalid or duplicate locked registry identity")

    def test_missing_file_checksum_map_rejects_before_any_write(self):
        self.first.write_text(json.dumps({"files": []}), encoding="utf-8")
        self.assert_rejected_without_writes("missing Guix file-checksum map")

    def test_symlinked_vendor_metadata_is_not_modified(self):
        outside = self.root / "outside.json"
        outside.write_text('{"files":{}}\n', encoding="utf-8")
        self.first.unlink()
        self.first.symlink_to(outside)
        before = outside.read_bytes()
        self.assert_rejected_without_writes("source file must not be a symlink")
        self.assertEqual(outside.read_bytes(), before)

    def test_symlinked_vendor_directory_rejects_before_any_write(self):
        (self.vendor / "z-link").symlink_to(self.first.parent, target_is_directory=True)
        self.assert_rejected_without_writes("unexpected vendor entry")

    def test_symlinked_vendor_root_is_not_accepted(self):
        alias = self.root / "vendor-link"
        alias.symlink_to(self.vendor, target_is_directory=True)
        before = self.first.read_bytes()
        result = self.invoke(vendor=alias)
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("vendor root must be a real directory", result.stderr)
        self.assertEqual(self.first.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
