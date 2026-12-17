# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Bounded collection/promotion fixtures; these do not simulate a native Mac build."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "macos_development", Path(__file__).resolve().parents[1] / "macos-development.py")
DRIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DRIVER)


class RuntimeCollectionTests(unittest.TestCase):
    def fixture(self, root):
        developer = root / "Xcode.app/Contents/Developer"
        sdk, toolchain, resource = (root / name for name in ("sdk", "rust", "clang"))
        for directory in (developer, sdk, toolchain, resource):
            directory.mkdir(parents=True)
        return developer, sdk, toolchain, resource

    def test_scoped_metadata_does_not_export_notice_or_runtime_bytes(self):
        with tempfile.TemporaryDirectory(prefix="evelin-mac-collection-") as tmp:
            root = Path(tmp)
            developer, sdk, toolchain, resource = self.fixture(root)
            notice = toolchain / "share/doc/rust/LICENSE-MIT"
            notice.parent.mkdir(parents=True)
            marker = b"synthetic license body that must not be exported"
            notice.write_bytes(marker)
            sdk_secret = sdk / "unrelated-sdk-file"
            sdk_secret.write_bytes(b"not an allowed collection candidate")
            archive = resource / "lib/darwin/libclang_rt.osx.a"
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"synthetic runtime bytes, never executed")
            before = {str(p): p.read_bytes() for p in root.rglob("*") if p.is_file()}
            result = DRIVER.collect_runtime_metadata(developer, sdk, toolchain, resource,
                                                     "x86_64-apple-darwin")
            self.assertEqual(result["validation_level"], "NOT_BUILT")
            self.assertEqual(result["status"], "NEEDS_SOURCE_AND_LICENSE_REVIEW")
            encoded = json.dumps(result).encode()
            self.assertNotIn(marker, encoded)
            self.assertNotIn(b"unrelated-sdk-file", encoded)
            indexed = {entry["path"]: entry for entry in result["files"]}
            self.assertEqual(indexed["lib/darwin/libclang_rt.osx.a"]["sha256"], DRIVER.digest(archive))
            self.assertEqual(indexed["License.rtf"]["status"], "ABSENT_CANDIDATE")
            self.assertEqual(before, {str(p): p.read_bytes() for p in root.rglob("*") if p.is_file()})

    def test_symlink_candidate_is_not_followed(self):
        with tempfile.TemporaryDirectory(prefix="evelin-mac-collection-") as tmp:
            root = Path(tmp)
            developer, sdk, toolchain, resource = self.fixture(root)
            outside = root / "synthetic-private-file"
            outside.write_bytes(b"must not be read")
            (sdk / "License.rtf").symlink_to(outside)
            result = DRIVER.collect_runtime_metadata(developer, sdk, toolchain, resource,
                                                     "aarch64-apple-darwin")
            entry = next(x for x in result["files"] if x["root"] == "sdk" and x["path"] == "License.rtf")
            self.assertEqual(entry["status"], "SYMLINK_NOT_FOLLOWED")
            self.assertNotIn("sha256", entry)

    def test_oversized_runtime_is_rejected_before_hashing(self):
        with tempfile.TemporaryDirectory(prefix="evelin-mac-collection-") as tmp:
            root = Path(tmp)
            developer, sdk, toolchain, resource = self.fixture(root)
            archive = resource / "lib/darwin/libclang_rt.osx.a"
            archive.parent.mkdir(parents=True)
            with archive.open("wb") as destination:
                destination.truncate(512 * 1024 * 1024 + 1)
            with self.assertRaisesRegex(RuntimeError, "byte bound exceeded"):
                DRIVER.collect_runtime_metadata(developer, sdk, toolchain, resource,
                                                "x86_64-apple-darwin")


class NativeArtifactPromotionTests(unittest.TestCase):
    """Real filesystem handoff, dummy bytes, no native tools or binary execution."""

    def fixture(self, root):
        producer = root / "producer/target/release"
        protected = root / "coordinator-stage"
        producer.mkdir(parents=True, mode=0o700)
        protected.mkdir(mode=0o700)
        for directory in (root, root / "producer", producer.parent, producer, protected):
            directory.chmod(0o700)
        binary = producer / "evelin-client"
        binary.write_bytes(b"A" * 64)
        binary.chmod(0o750)
        return binary, protected / binary.name

    def metadata(self, path):
        contents = path.read_bytes()
        return {"name": path.name, "sha256": hashlib.sha256(contents).hexdigest(),
                "bytes": len(contents)}

    def test_original_replacement_after_inspection_cannot_change_retained_bytes(self):
        with tempfile.TemporaryDirectory(prefix="evelin-native-promotion-") as tmp:
            binary, destination = self.fixture(Path(tmp).resolve())
            inspected = []

            def inspect(path):
                inspected.append(path)
                item = self.metadata(path)
                binary.write_bytes(b"B" * 64)
                return item

            item = DRIVER.inspect_and_retain(binary, destination, inspect)
            self.assertEqual(binary.read_bytes(), b"B" * 64)
            self.assertEqual(destination.read_bytes(), b"A" * 64)
            self.assertEqual(item["sha256"], hashlib.sha256(b"A" * 64).hexdigest())
            self.assertTrue(inspected)
            self.assertTrue(all(path.is_relative_to(destination.parent) for path in inspected))

    def test_directory_replacement_after_inspection_cannot_redirect_retention(self):
        with tempfile.TemporaryDirectory(prefix="evelin-native-promotion-") as tmp:
            root = Path(tmp).resolve()
            binary, destination = self.fixture(root)
            private = root / "synthetic-private"
            private.mkdir(mode=0o700)
            (private / binary.name).write_bytes(b"S" * 64)
            (private / binary.name).chmod(0o600)

            def inspect(path):
                item = self.metadata(path)
                binary.parent.rename(binary.parent.with_name("old-release"))
                binary.parent.symlink_to(private, target_is_directory=True)
                return item

            item = DRIVER.inspect_and_retain(binary, destination, inspect)
            self.assertEqual(binary.read_bytes(), b"S" * 64)
            self.assertEqual(destination.read_bytes(), b"A" * 64)
            self.assertEqual(item["sha256"], hashlib.sha256(b"A" * 64).hexdigest())

    def test_source_symlink_is_rejected_without_inspecting_private_fixture(self):
        with tempfile.TemporaryDirectory(prefix="evelin-native-promotion-") as tmp:
            root = Path(tmp).resolve()
            binary, destination = self.fixture(root)
            private = root / "synthetic-private-file"
            private.write_bytes(b"S" * 64)
            private.chmod(0o600)
            binary.unlink()
            binary.symlink_to(private)
            inspected = []

            def inspect(path):
                inspected.append(path)
                return self.metadata(path)

            with self.assertRaises((OSError, ValueError)):
                DRIVER.inspect_and_retain(binary, destination, inspect)
            self.assertEqual(inspected, [])
            self.assertFalse(destination.exists())

    def test_intermediate_source_symlink_is_rejected_before_inspection(self):
        with tempfile.TemporaryDirectory(prefix="evelin-native-promotion-") as tmp:
            root = Path(tmp).resolve()
            binary, destination = self.fixture(root)
            binary.parent.rename(binary.parent.with_name("old-release"))
            private = root / "synthetic-private"
            private.mkdir(mode=0o700)
            (private / binary.name).write_bytes(b"S" * 64)
            (private / binary.name).chmod(0o600)
            binary.parent.symlink_to(private, target_is_directory=True)
            inspected = []

            def inspect(path):
                inspected.append(path)
                return self.metadata(path)

            with self.assertRaises((OSError, ValueError)):
                DRIVER.inspect_and_retain(binary, destination, inspect)
            self.assertEqual(inspected, [])
            self.assertFalse(destination.exists())

    def test_oversized_native_output_is_rejected_before_inspection(self):
        with tempfile.TemporaryDirectory(prefix="evelin-native-promotion-") as tmp:
            binary, destination = self.fixture(Path(tmp).resolve())
            inspected = []

            def inspect(path):
                inspected.append(path)
                return self.metadata(path)

            # Exercise the real bound with a small file instead of allocating a
            # release-size payload. The old handoff ignores this private limit.
            with mock.patch.object(DRIVER, "NATIVE_ARTIFACT_MAX_BYTES", 63, create=True):
                with self.assertRaisesRegex(ValueError, "bound|large|limit|size"):
                    DRIVER.inspect_and_retain(binary, destination, inspect)
            self.assertEqual(inspected, [])
            self.assertFalse(destination.exists())

    def test_existing_retained_destination_is_not_overwritten(self):
        with tempfile.TemporaryDirectory(prefix="evelin-native-promotion-") as tmp:
            binary, destination = self.fixture(Path(tmp).resolve())
            destination.write_bytes(b"R" * 64)
            destination.chmod(0o600)
            with self.assertRaises((OSError, ValueError)):
                DRIVER.inspect_and_retain(binary, destination, self.metadata)
            self.assertEqual(destination.read_bytes(), b"R" * 64)

    def test_regular_output_preserves_exact_bytes_digest_and_mode(self):
        with tempfile.TemporaryDirectory(prefix="evelin-native-promotion-") as tmp:
            binary, destination = self.fixture(Path(tmp).resolve())
            item = DRIVER.inspect_and_retain(binary, destination, self.metadata)
            self.assertEqual(destination.read_bytes(), b"A" * 64)
            self.assertEqual(item["sha256"], hashlib.sha256(b"A" * 64).hexdigest())
            self.assertEqual(item["bytes"], 64)
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o750)
            self.assertTrue(stat.S_ISREG(destination.stat().st_mode))
            self.assertEqual(destination.stat().st_nlink, 1)

    def test_hardlinked_regular_source_can_be_snapshotted(self):
        with tempfile.TemporaryDirectory(prefix="evelin-native-promotion-") as tmp:
            binary, destination = self.fixture(Path(tmp).resolve())
            os.link(binary, binary.with_name("cargo-output-alias"))
            self.assertEqual(binary.stat().st_nlink, 2)
            item = DRIVER.inspect_and_retain(binary, destination, self.metadata)
            self.assertEqual(destination.read_bytes(), b"A" * 64)
            self.assertEqual(item["sha256"], hashlib.sha256(b"A" * 64).hexdigest())
            self.assertEqual(destination.stat().st_nlink, 1)


if __name__ == "__main__":
    unittest.main()
