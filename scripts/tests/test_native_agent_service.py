# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Native agent unit staging; no agent, identity, socket or service is used."""

import subprocess
import sys
import unittest
from pathlib import Path

import test_release_staging as staging_fixtures

ROOT = Path(__file__).resolve().parents[2]


class NativeAgentServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = staging_fixtures.ReleaseStagingTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.unit = (ROOT / "packaging/systemd/evelin-agent.service").read_bytes()
        self.unit_path = self.fixture.repo / "packaging/systemd/evelin-agent.service"
        self.unit_path.write_bytes(self.unit)

    def stage_agent(
        self, prefix: str, output: str = "output"
    ) -> subprocess.CompletedProcess[str]:
        repo = self.fixture.repo
        return subprocess.run(
            [
                sys.executable,
                str(repo / "scripts/install-native.py"),
                "--destdir",
                str(self.fixture.work / output),
                "--bin-dir",
                str(repo / "bin"),
                "--vendor-dir",
                str(repo / "vendor"),
                "--runtime-manifest",
                str(repo / "runtime.json"),
                "--runtime-dir",
                str(repo / "runtime"),
                "--target",
                "x86_64-unknown-linux-musl",
                "--rust-version",
                "1.93.0",
                "--rust-commit",
                "0" * 40,
                "--component",
                "agent",
                "--prefix",
                prefix,
            ],
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )

    def staged_unit(self, output: str = "output") -> bytes:
        return (
            self.fixture.work / output / "usr/lib/systemd/user/evelin-agent.service"
        ).read_bytes()

    def test_default_prefix_preserves_entire_unit(self) -> None:
        result = self.stage_agent("/usr")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.staged_unit(), self.unit)

    def test_custom_prefix_matches_installed_binary(self) -> None:
        for index, prefix in enumerate(("/opt/evelin", "/opt/evelin/")):
            output = "custom-" + str(index)
            with self.subTest(prefix=prefix):
                result = self.stage_agent(prefix, output)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(
                    (
                        self.fixture.work / output / "opt/evelin/bin/evelin-agent"
                    ).read_bytes(),
                    (self.fixture.repo / "bin/evelin-agent").read_bytes(),
                )
                self.assertEqual(
                    self.staged_unit(output),
                    self.unit.replace(
                        b"ExecStart=/usr/bin/evelin-agent ",
                        b"ExecStart=/opt/evelin/bin/evelin-agent ",
                    ),
                )

    def test_spaces_and_percent_preserve_identity_specifier(self) -> None:
        prefix = "/opt/Evelin builds/%n"
        result = self.stage_agent(prefix)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            self.staged_unit(),
            self.unit.replace(
                b"ExecStart=/usr/bin/evelin-agent ",
                b'ExecStart="/opt/Evelin builds/%%n/bin/evelin-agent" ',
            ),
        )
        self.assertTrue(
            (
                self.fixture.work / "output" / prefix.lstrip("/") / "bin/evelin-agent"
            ).is_file()
        )

    def test_unsupported_unit_paths_rejected_before_staging(self) -> None:
        for index, character in enumerate(
            ("\n", "\r", "\t", "\x01", "\x7f", '"', "'", "\\", "*", "?", "[", "$")
        ):
            output = "invalid-" + str(index)
            with self.subTest(character=repr(character)):
                result = self.stage_agent("/opt/invalid" + character + "path", output)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertFalse((self.fixture.work / output).exists())

    def test_unit_template_drift_rejected_before_staging(self) -> None:
        for index, changed in enumerate(
            (
                self.unit.replace(b"ExecStart=/usr/bin/", b"ExecStart=/unexpected/"),
                self.unit.replace(b"[Service]\n", b"[Service]\nExecStart =\n"),
                self.unit.replace(b"[Service]\n", b"[Service]\nExecStart=\n"),
            )
        ):
            output = "template-" + str(index)
            with self.subTest(template=index):
                self.unit_path.write_bytes(changed)
                result = self.stage_agent("/opt/evelin", output)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("template", result.stderr)
                self.assertFalse((self.fixture.work / output).exists())


if __name__ == "__main__":
    unittest.main()
