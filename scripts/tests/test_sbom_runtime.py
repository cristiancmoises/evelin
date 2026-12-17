# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Black-box tests of SBOM runtime attribution binding with synthetic notices."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class RuntimeSbomTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="evelin-sbom-test-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.cargo = self.base / "Cargo.toml"
        self.cargo.write_text('[package]\nname = "fixture"\nversion = "1.0.0"\n')
        self.lock = self.base / "Cargo.lock"
        self.lock.write_text(
            'version = 3\n[[package]]\nname = "fixture"\nversion = "1.0.0"\n'
        )
        self.raw = self.base / "notices"
        self.raw.mkdir()
        self.notice = self.raw / "fixture.txt"
        self.notice.write_bytes(b"Synthetic test notice; not production attribution.\n")
        self.manifest = self.base / "runtime.json"
        data = {
            "schema_version": 1,
            "status": "COLLECTED",
            "profile": "synthetic-test-only",
            "target": "x86_64-unknown-linux-gnu",
            "compiler": {"version": "1.93.0", "commit": "1" * 40},
            "linkage": {"libc": "dynamic"},
            "sources": [
                {
                    "id": "fixture",
                    "origin": "synthetic-test-input",
                    "version": "1",
                    "scope": "test fixture only",
                    "sha256": "2" * 64,
                }
            ],
            "files": [
                {
                    "path": self.notice.name,
                    "source_id": "fixture",
                    "sha256": hashlib.sha256(self.notice.read_bytes()).hexdigest(),
                    "roles": [
                        "rust-project",
                        "rust-std-registry",
                        "compiler-builtins",
                        "crt",
                    ],
                }
            ],
        }
        self.manifest.write_text(json.dumps(data) + "\n")

    def run_generator(self, *args):
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/generate-sbom.py"),
                "--manifest-path",
                str(self.cargo),
                "--lockfile",
                str(self.lock),
                *map(str, args),
            ],
            capture_output=True,
            timeout=10,
            check=False,
        )

    def test_absent_runtime_input_is_explicit(self):
        result = self.run_generator()
        self.assertEqual(result.returncode, 0, result.stderr)
        bom = json.loads(result.stdout)
        properties = {
            item["name"]: item["value"] for item in bom["metadata"]["properties"]
        }
        self.assertEqual(json.loads(properties["evelin:runtime-inventories"]), [])
        self.assertIn("No supplemental", properties["evelin:runtime-inventory-scope"])

    def test_application_license_tracks_manifest_declaration(self):
        expression = "AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial"
        root = '[package]\nname = "fixture"\nversion = "1.0.0"\n'
        workspace = (
            f'[workspace.package]\nversion = "1.0.0"\nlicense = "{expression}"\n'
        )
        for manifest, expected in (
            (workspace, expression),
            (root + "license.workspace = true\n" + workspace, expression),
            (root + 'license = "MIT"\n' + workspace, "MIT"),
            (root + 'license = "MIT/Apache-2.0"\n', "MIT OR Apache-2.0"),
            (root + workspace, None),
            (root + 'license-file = "COPYING"\n', None),
        ):
            with self.subTest(manifest=manifest):
                self.cargo.write_text(manifest)
                result = self.run_generator()
                self.assertEqual(result.returncode, 0, result.stderr)
                application = json.loads(result.stdout)["metadata"]["component"]
                if expected is None:
                    self.assertNotIn("licenses", application)
                else:
                    self.assertEqual(
                        application["licenses"], [{"expression": expected}]
                    )

    def test_application_license_change_changes_serial(self):
        root = self.cargo.read_text()
        serials = []
        for license_id in ("MIT", "ISC"):
            self.cargo.write_text(root + f'license = "{license_id}"\n')
            result = self.run_generator()
            self.assertEqual(result.returncode, 0, result.stderr)
            serials.append(json.loads(result.stdout)["serialNumber"])
        self.assertNotEqual(*serials)

    def test_cargo_dependency_license_uses_spdx_or(self):
        metadata = self.base / "metadata.json"
        metadata.write_text(
            json.dumps(
                {
                    "packages": [
                        {
                            "name": "fixture",
                            "version": "1.0.0",
                            "license": "Apache-2.0 / MIT",
                        }
                    ]
                }
            )
        )
        result = self.run_generator("--metadata-json", metadata)
        self.assertEqual(result.returncode, 0, result.stderr)
        (component,) = json.loads(result.stdout)["components"]
        self.assertEqual(component["licenses"], [{"expression": "Apache-2.0 OR MIT"}])

    def test_partial_metadata_cannot_attest_complete_lockfile_coverage(self):
        metadata = self.base / "metadata.json"
        metadata.write_text(json.dumps({"packages": []}))
        result = self.run_generator("--metadata-json", metadata)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"missing locked package", result.stderr)

    def test_exact_runtime_manifest_binding_and_determinism(self):
        args = ("--runtime-input", self.manifest, self.raw)
        first, second = self.run_generator(*args), self.run_generator(*args)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        bom = json.loads(first.stdout)
        properties = {
            item["name"]: item["value"] for item in bom["metadata"]["properties"]
        }
        (inventory,) = json.loads(properties["evelin:runtime-inventories"])
        self.assertEqual(
            inventory["manifest_sha256"],
            hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
        )
        self.assertEqual(inventory["target"], "x86_64-unknown-linux-gnu")
        self.assertEqual(inventory["compiler"]["version"], "1.93.0")
        self.assertEqual(len(bom["components"]), 1)
        without = json.loads(self.run_generator().stdout)
        self.assertEqual(bom["components"], without["components"])
        self.assertNotEqual(bom["serialNumber"], without["serialNumber"])

    def test_changed_notice_refuses_bom(self):
        self.notice.write_bytes(b"Changed bytes\n")
        result = self.run_generator("--runtime-input", self.manifest, self.raw)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"SHA256", result.stderr)

    def test_duplicate_profile_refuses_ambiguous_inventory(self):
        result = self.run_generator(
            "--runtime-input",
            self.manifest,
            self.raw,
            "--runtime-input",
            self.manifest,
            self.raw,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"duplicate runtime", result.stderr)


if __name__ == "__main__":
    unittest.main()
