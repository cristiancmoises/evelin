# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Complete-matrix notice archive checks with explicitly synthetic source inputs."""

import copy
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

import test_release_staging as fixtures
from archive_fixtures import open_zupt_tar


class NoticeArchiveTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.ReleaseStagingTests(methodName="runTest")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture, self.repo, self.work = fixture, fixture.repo, fixture.work
        for name in ("package-notices.py", "generate-sbom.py"):
            shutil.copyfile(
                fixtures.ROOT / "scripts" / name, self.repo / "scripts" / name
            )
        self.inputs, self.profiles = [], {}
        policy = json.loads(
            (self.repo / "packaging/runtime-notice-targets.json").read_text()
        )
        for platform, settings in fixture.manifest["platforms"].items():
            profile = copy.deepcopy(fixture.runtime)
            profile["profile"] = "synthetic-" + platform
            profile["target"] = settings["target"]
            profile["linkage"]["libc"] = (
                "static"
                if platform == "linux-x86_64-musl"
                else "system"
                if platform.startswith(("windows-", "macos-"))
                else "dynamic"
            )
            profile["files"][0]["roles"] = (
                policy["common_roles"]
                + policy["targets"][settings["target"]]
                + ["libc-static"]
            )
            path = (
                self.repo
                / fixture.manifest["runtime_attribution"]["upstream_profiles"][platform]
            )
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(profile, indent=2) + "\n")
            self.inputs += ["--runtime-input", platform, str(self.repo / "runtime")]
            self.profiles[platform] = path
        self.sbom = self.work / "sbom.json"
        self.generate_sbom()

    def generate_sbom(self):
        args = [sys.executable, str(self.repo / "scripts/generate-sbom.py")]
        for profile in self.profiles.values():
            args += ["--runtime-input", str(profile), str(self.repo / "runtime")]
        result = subprocess.run(
            args, cwd=self.repo, capture_output=True, check=False, timeout=20
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.sbom.write_bytes(result.stdout)

    def invoke(self, output="out", inputs=None):
        command = [
            sys.executable,
            str(self.repo / "scripts/package-notices.py"),
            "--vendor-dir",
            str(self.repo / "vendor"),
            "--sbom",
            str(self.sbom),
            "--source-commit",
            "0" * 40,
            "--out",
            str(self.work / output),
        ]
        return subprocess.run(
            command + (self.inputs if inputs is None else inputs),
            capture_output=True,
            check=False,
            text=True,
            timeout=20,
        )

    def rejected(self, inputs=None):
        result = self.invoke(inputs=inputs)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse((self.work / "out").exists())
        return result

    def test_complete_archive_is_deterministic_and_retains_exact_raw_and_rendered_bytes(
        self,
    ):
        first, second = self.invoke("first"), self.invoke("second")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        one, two = json.loads(first.stdout), json.loads(second.stdout)
        self.assertEqual(one["runtime_profiles"], 7)
        self.assertEqual(one["cargo_crates"], 1)
        data = Path(one["archive"]).read_bytes()
        self.assertEqual(data, Path(two["archive"]).read_bytes())
        with open_zupt_tar(one["archive"]) as archive:
            members = archive.getmembers()
            self.assertEqual(len(members), len({member.name for member in members}))
            self.assertTrue(
                all(
                    m.isfile() and m.mode == 0o644 and m.uid == m.gid == m.mtime == 0
                    for m in members
                )
            )
            prefix = members[0].name.split("/")[0] + "/"
            contents = {}
            for member in members:
                source = archive.extractfile(member)
                assert source is not None
                with source:
                    contents[member.name.removeprefix(prefix)] = source.read()
        index = json.loads(contents["INDEX.json"])
        for entry in index["files"]:
            self.assertEqual(
                hashlib.sha256(contents[entry["path"]]).hexdigest(), entry["sha256"]
            )
            self.assertEqual(len(contents[entry["path"]]), entry["bytes"])
        self.assertEqual(
            set(contents), {p["path"] for p in index["files"]} | {"INDEX.json"}
        )
        self.assertEqual(
            contents["cargo/example-1.2.3/terms/legal.txt"], self.fixture.license
        )
        for platform, path in self.profiles.items():
            start = "runtime/synthetic-" + platform + "/"
            self.assertEqual(contents[start + "manifest.json"], path.read_bytes())
            self.assertEqual(
                contents[start + "rendered/RUNTIME-NOTICES.json"], path.read_bytes()
            )
            self.assertEqual(
                contents[start + "files/NOTICE"],
                (self.repo / "runtime/NOTICE").read_bytes(),
            )
        self.assertEqual(
            Path(one["archive"] + ".sha256").read_text(),
            hashlib.sha256(data).hexdigest() + "  " + Path(one["archive"]).name + "\n",
        )

    def test_missing_duplicate_or_unexpected_platform_rejected_before_output(self):
        self.rejected(self.inputs[:-3])
        self.rejected(self.inputs + self.inputs[:3])
        self.rejected(
            self.inputs + ["--runtime-input", "invented", str(self.repo / "runtime")]
        )

    def test_not_built_mac_profile_cannot_be_packaged(self):
        path = self.profiles["macos-aarch64"]
        profile = json.loads(path.read_text())
        profile["status"] = "NOT_BUILT"
        path.write_text(json.dumps(profile))
        result = self.rejected()
        self.assertIn("not collected", result.stderr)

    def test_runtime_tampering_or_extra_file_rejected(self):
        path = self.repo / "runtime/NOTICE"
        original = path.read_bytes()
        path.write_bytes(original + b"changed")
        self.rejected()
        path.write_bytes(original)
        (self.repo / "runtime/unreviewed").write_bytes(b"not in manifest")
        self.rejected()

    def test_vendor_notice_tampering_rejected(self):
        (self.fixture.crate / "terms/legal.txt").write_bytes(b"tampered")
        self.rejected()

    def test_sbom_cargo_inventory_must_match_lock(self):
        original = json.loads(self.sbom.read_bytes())
        (crate,) = original["components"]
        wrong_hash = copy.deepcopy(crate)
        wrong_hash["hashes"][0]["content"] = "2" * 64
        wrong_registry = copy.deepcopy(crate)
        for prop in wrong_registry["properties"]:
            if prop["name"] == "cargo:registry":
                prop["value"] = "https://example.invalid/registry"
        for case, components in (
            ("missing", []),
            ("duplicate", [crate, crate]),
            ("nested-duplicate", [dict(crate, components=[crate])]),
            ("checksum", [wrong_hash]),
            ("registry", [wrong_registry]),
            ("identity", [dict(crate, version="1.2.4")]),
        ):
            with self.subTest(case=case):
                self.sbom.write_text(json.dumps(dict(original, components=components)))
                result = self.invoke(output=case)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("SBOM Cargo component inventory", result.stderr)
                self.assertFalse((self.work / case).exists())

    def test_nested_cargo_component_is_included(self):
        original = json.loads(self.sbom.read_bytes())
        for case in ("assembly", "application"):
            with self.subTest(case=case):
                bom = copy.deepcopy(original)
                if case == "assembly":
                    bom["components"] = [
                        {
                            "type": "application",
                            "name": "fixture",
                            "components": bom["components"],
                        }
                    ]
                else:
                    bom["metadata"]["component"]["components"] = bom.pop("components")
                self.sbom.write_text(json.dumps(bom))
                result = self.invoke(output=case)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_optional_native_profile_requires_matching_sbom_and_is_not_substituted_for_upstream(
        self,
    ):
        profile = json.loads(self.profiles["linux-aarch64-gnu-client"].read_text())
        profile["profile"] = "native-synthetic-test"
        path = self.repo / "packaging/runtime-profiles/native-synthetic-test.json"
        path.write_text(json.dumps(profile) + "\n")
        self.profiles["native-synthetic-test"] = path
        self.generate_sbom()
        self.rejected()
        extra = [
            "--native-runtime-input",
            "native-synthetic-test",
            str(self.repo / "runtime"),
        ]
        result = self.invoke(inputs=self.inputs + extra)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["runtime_profiles"], 8)

    def test_static_platform_cannot_use_dynamic_runtime_profile(self):
        path = self.profiles["linux-x86_64-musl"]
        profile = json.loads(path.read_text())
        profile["linkage"]["libc"] = "dynamic"
        path.write_text(json.dumps(profile))
        self.generate_sbom()
        self.rejected()

    def test_crlf_lock_is_bound_as_exact_source_bytes(self):
        path = self.repo / "Cargo.lock"
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        self.generate_sbom()
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        with open_zupt_tar(json.loads(result.stdout)["archive"]) as archive:
            member = next(
                m for m in archive.getmembers() if m.name.endswith("/Cargo.lock")
            )
            source = archive.extractfile(member)
            assert source is not None
            with source:
                self.assertEqual(source.read(), path.read_bytes())

    def test_output_directory_or_ancestor_symlink_cannot_write_outside(self):
        outside = self.work / "outside"
        outside.mkdir()
        for suffix in ("", "/nested"):
            link = self.work / "linked-output"
            link.symlink_to(outside, target_is_directory=True)
            result = self.invoke("linked-output" + suffix)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(list(outside.iterdir()), [])
            link.unlink()

    def test_stale_sbom_binding_or_lock_rejected(self):
        original = self.sbom.read_bytes()
        bom = json.loads(original)
        for name, value in (
            ("evelin:runtime-inventories", "[]"),
            ("evelin:cargo-lock-sha256", "1" * 64),
        ):
            changed = copy.deepcopy(bom)
            next(p for p in changed["metadata"]["properties"] if p["name"] == name)[
                "value"
            ] = value
            self.sbom.write_text(json.dumps(changed))
            self.rejected()

    def test_existing_archive_or_checksum_is_not_replaced(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        path = Path(json.loads(result.stdout)["archive"])
        before = path.read_bytes()
        repeated = self.invoke()
        self.assertEqual(repeated.returncode, 2, repeated.stderr)
        self.assertEqual(path.read_bytes(), before)
        path.unlink()
        repeated = self.invoke()
        self.assertEqual(repeated.returncode, 2, repeated.stderr)
        self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
