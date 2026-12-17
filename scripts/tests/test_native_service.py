# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Native server staging regressions; no binary or service is executed."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

import test_release_staging as staging_fixtures

ROOT = Path(__file__).resolve().parents[2]


class NativeServerServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = staging_fixtures.ReleaseStagingTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.unit = (ROOT / "packaging/systemd/evelin-server.service").read_bytes()
        unit_path = self.fixture.repo / "packaging/systemd/evelin-server.service"
        unit_path.parent.mkdir(parents=True, exist_ok=True)
        unit_path.write_bytes(self.unit)
        (self.fixture.repo / "packaging/server.example.toml").write_bytes(
            b"# Synthetic staging fixture; never used as server configuration.\n"
        )

    def stage_server(self, sbindir: str) -> subprocess.CompletedProcess[str]:
        repo = self.fixture.repo
        return subprocess.run(
            [
                sys.executable,
                str(repo / "scripts/install-native.py"),
                "--destdir",
                str(self.fixture.work / "output"),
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
                "server",
                "--sbindir",
                sbindir,
            ],
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )

    def staged_unit(self) -> bytes:
        return (
            self.fixture.work / "output/usr/lib/systemd/system/evelin-server.service"
        ).read_bytes()

    def test_default_server_path_preserves_entire_unit(self) -> None:
        result = self.stage_server("/usr/sbin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.staged_unit(), self.unit)

    @unittest.skipUnless(
        sys.platform.startswith("linux"), "Linux directory-fd regression"
    )
    def test_search_only_ancestor_allows_owned_staging(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root can bypass the directory permission being tested")
        parent = self.fixture.work / "search-only"
        parent.mkdir()
        child = parent / "owned-staging"
        child.mkdir(mode=0o700)
        self.addCleanup(parent.chmod, 0o700)
        parent.chmod(0o111)
        self.assertFalse(os.access(parent, os.R_OK))
        self.assertTrue(os.access(parent, os.X_OK))
        self.fixture.work = child
        result = self.stage_server("/usr/sbin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.staged_unit(), self.unit)
        self.assertTrue((child / "output/usr/sbin/evelin-server").is_file())

    def test_custom_server_path_matches_both_service_commands(self) -> None:
        result = self.stage_server("/usr/bin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            (self.fixture.work / "output/usr/bin/evelin-server").read_bytes(),
            (self.fixture.repo / "bin/evelin-server").read_bytes(),
        )
        self.assertEqual(
            self.staged_unit(),
            self.unit.replace(
                b"=/usr/sbin/evelin-server ", b"=/usr/bin/evelin-server "
            ),
        )

    def test_trailing_separator_does_not_change_default_unit(self) -> None:
        result = self.stage_server("/usr/sbin/")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.staged_unit(), self.unit)

    def test_spaces_and_percent_are_literal_in_service_path(self) -> None:
        result = self.stage_server("/opt/Evelin builds/%n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(
            (self.fixture.work / "output/opt/Evelin builds/%n/evelin-server").is_file()
        )
        self.assertEqual(
            self.staged_unit(),
            self.unit.replace(
                b"=/usr/sbin/evelin-server ",
                b'="/opt/Evelin builds/%%n/evelin-server" ',
            ),
        )

    def test_lone_closing_bracket_is_literal_in_service_path(self) -> None:
        result = self.stage_server("/opt/Evelin]")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            self.staged_unit(),
            self.unit.replace(
                b"=/usr/sbin/evelin-server ", b"=/opt/Evelin]/evelin-server "
            ),
        )

    def test_unsupported_service_paths_rejected_before_staging(self) -> None:
        for character in ('"', "'", "\\", "*", "?", "[", "$"):
            with self.subTest(character=character):
                result = self.stage_server("/opt/invalid" + character + "path")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertFalse((self.fixture.work / "output").exists())

    def test_unit_template_drift_rejected_before_staging(self) -> None:
        unit_path = self.fixture.repo / "packaging/systemd/evelin-server.service"
        for index, changed in enumerate(
            (
                self.unit.replace(
                    b"ExecStartPre=/usr/sbin/", b"ExecStartPre=/unexpected/"
                ),
                self.unit.replace(b"[Service]\n", b"[Service]\nExecStart =\n"),
                self.unit.replace(b"[Service]\n", b"[Service]\nExecStartPre=\n"),
            )
        ):
            with self.subTest(template=index):
                unit_path.write_bytes(changed)
                result = self.stage_server("/usr/bin")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("template", result.stderr)
                self.assertFalse((self.fixture.work / "output").exists())

    def test_control_characters_rejected_before_staging(self) -> None:
        for character in ("\n", "\r", "\t", "\x01", "\x7f"):
            with self.subTest(character=repr(character)):
                result = self.stage_server("/opt/invalid" + character + "path")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertFalse((self.fixture.work / "output").exists())


if __name__ == "__main__":
    unittest.main()
