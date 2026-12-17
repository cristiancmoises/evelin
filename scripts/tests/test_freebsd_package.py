#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""FreeBSD staging tests use synthetic data and never execute target binaries."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import unittest

import test_release_staging as fixtures


class FreeBSDPackageTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ReleaseStagingTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.repo = self.fixture.repo
        root = Path(__file__).resolve().parents[2]
        shutil.copyfile(root / "scripts/package-freebsd.py", self.repo / "scripts/package-freebsd.py")
        (self.repo / "packaging/freebsd").mkdir()
        shutil.copyfile(root / "packaging/freebsd/package.json", self.repo / "packaging/freebsd/package.json")
        self.fixture.runtime["target"] = "x86_64-unknown-freebsd"
        self.fixture.runtime["linkage"]["libc"] = "dynamic"
        self.fixture.runtime["files"][0]["roles"].append("freebsd-runtime")
        self.fixture.save_runtime()

    def invoke(self, output):
        return subprocess.run([sys.executable, str(self.repo / "scripts/package-freebsd.py"),
                               "--stage-only", "--bin-dir", str(self.repo / "bin"),
                               "--vendor-dir", str(self.repo / "vendor"),
                               "--runtime-manifest", str(self.repo / "runtime.json"),
                               "--runtime-dir", str(self.repo / "runtime"), "--out", str(output),
                               "--toolchain", "1.93.0 synthetic", "--rust-version", "1.93.0",
                               "--rust-commit", "0" * 40, "--source-commit", "0" * 40,
                               "--build-environment", "synthetic fixture only", "--validation", "BUILD_ONLY"],
                              capture_output=True, timeout=20)

    def test_staged_native_input_preserves_payload_notices_and_historical_identity(self):
        outputs = [self.fixture.work / "one", self.fixture.work / "two"]
        for output in outputs:
            result = self.invoke(output)
            self.assertEqual(result.returncode, 0, result.stderr)
        first, second = (next(path.glob("*.tar.gz")) for path in outputs)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with tarfile.open(first) as archive:
            members = {m.name: m for m in archive}
            def read(name):
                return archive.extractfile(name).read()
            prefix = "root/usr/local/"
            metadata = json.loads(read("metadata/+MANIFEST"))
            self.assertEqual((metadata["name"], metadata["abi"], metadata["prefix"]),
                             ("evelin", "FreeBSD:14:amd64", "/usr/local"))
            self.assertNotIn("scripts", metadata)
            self.assertEqual(metadata["version"], self.fixture.manifest["version"] + "_1")
            for name in self.fixture.manifest["platforms"]["freebsd14-amd64"]["binaries"]:
                self.assertEqual(read(prefix + "bin/" + name), (self.repo / "bin" / name).read_bytes())
                self.assertEqual(members[prefix + "bin/" + name].mode, 0o755)
            self.assertEqual(members[prefix + "bin/ev"].linkname, "evelin-client")
            self.assertEqual(members[prefix + "share/man/man1/ev.1"].linkname, "evelin-client.1")
            self.assertEqual(read(prefix + "share/doc/evelin/third-party-runtime/RUNTIME-NOTICES.json"),
                             (self.repo / "runtime.json").read_bytes())
            self.assertIn(self.fixture.license, read(prefix + "share/doc/evelin/third-party/example-1.2.3/terms/legal.txt"))
            self.assertIn(prefix + "share/examples/evelin/server.toml", members)
            self.assertFalse(any("systemd" in name or "/etc/" in name for name in members))
            self.assertIn(b"@group wheel\n", read("plist"))
            self.assertNotIn(b"@exec", read("plist"))
            expected = hashlib.sha256(first.read_bytes()).hexdigest()
            self.assertEqual(first.with_name(first.name + ".sha256").read_text(), f"{expected}  {first.name}\n")
        result = self.invoke(outputs[0])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_incomplete_or_modified_runtime_notices_cannot_produce_stage(self):
        output = self.fixture.work / "invalid"
        self.fixture.runtime["status"] = "NOT_BUILT"
        self.fixture.save_runtime()
        result = self.invoke(output)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(output.glob("*.tar.gz")))
        self.fixture.runtime["status"] = "COLLECTED"
        self.fixture.save_runtime()
        (self.repo / "runtime/NOTICE").write_bytes(b"tampered")
        result = self.invoke(output)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(output.glob("*.tar.gz")))

    def test_missing_required_library_cannot_produce_stage(self):
        (self.repo / "bin/libevelin.so").unlink()
        output = self.fixture.work / "missing-library"
        result = self.invoke(output)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(output.glob("*.tar.gz")))

    def test_output_symlink_and_ancestor_cannot_write_outside(self):
        outside = self.fixture.work / "outside"
        outside.mkdir()
        sentinel = outside / "sentinel"
        sentinel.write_bytes(b"unchanged outside staging")
        link = self.fixture.work / "output-link"
        link.symlink_to(outside, target_is_directory=True)
        for output in (link, link / "nested"):
            with self.subTest(output=output):
                result = self.invoke(output)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(b"must not be symlinks", result.stderr)
                self.assertEqual(sentinel.read_bytes(), b"unchanged outside staging")
                self.assertEqual(list(outside.iterdir()), [sentinel])

    def test_verified_notice_name_cannot_inject_native_plist_directive(self):
        for index, control in enumerate(("\n", "\r", "\t", "\x7f")):
            with self.subTest(control=repr(control)):
                notice = self.fixture.crate / ("NOTICE" + control + "@exec true")
                notice.write_bytes(b"Checksummed synthetic notice; never executable.\n")
                self.fixture.checksum()
                output = self.fixture.work / ("plist-injection-" + str(index))
                result = self.invoke(output)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(b"control character unsafe for a native plist", result.stderr)
                self.assertFalse(list(output.iterdir()))
                notice.unlink()
                self.fixture.checksum()


if __name__ == "__main__":
    unittest.main()
