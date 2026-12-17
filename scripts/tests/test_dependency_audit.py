# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Exercise the dependency audit entry point without network or registry I/O."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from itertools import pairwise
from pathlib import Path


class DependencyAuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        scripts = self.root / "scripts"
        scripts.mkdir()
        self.audit = scripts / "audit.sh"
        shutil.copyfile(
            Path(__file__).resolve().parents[1] / self.audit.name, self.audit
        )
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for command in ("bash", "date", "dirname", "mkdir", "tee"):
            path = shutil.which(command)
            assert path is not None, command
            (self.bin / command).symlink_to(path)
        cargo = self.bin / "cargo"
        cargo.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$*" >> "$CALLS"\n'
            'case "$1" in\n'
            '  deny) [[ "$2 $3" == "--color never" && "$4" == check ]] || exit 2; name=$5 ;;\n'
            "  *) name=$1 ;;\n"
            "esac\n"
            '[[ "$name" != "$FAIL_CHECK" ]]\n'
        )
        cargo.chmod(0o755)
        for name in ("rustc", "cargo-audit", "cargo-deny"):
            (self.bin / name).symlink_to(cargo)

    def invoke(self, failure=""):
        calls = self.root / "calls"
        calls.write_text("")
        result = subprocess.run(
            ["bash", str(self.audit)],
            cwd=self.root,
            env={
                "HOME": str(self.root),
                "PATH": str(self.bin),
                "CALLS": str(calls),
                "FAIL_CHECK": failure,
            },
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )
        return result, calls.read_text().splitlines()

    def test_locked_graph_and_all_installed_checks(self):
        result, calls = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        graph = next(c for c in calls if c.startswith("tree ")).split()
        self.assertIn("--locked", graph)
        self.assertIn("--all-features", graph)
        self.assertNotIn("--depth", graph)
        self.assertIn("audit --color never", calls)
        checks = {
            call.split()[4]: call.split()[5:]
            for call in calls
            if call.startswith("deny --color never check ")
        }
        self.assertEqual(set(checks), {"advisories", "bans", "licenses", "sources"})
        for check, code in (
            ("advisories", "index-failure"),
            ("bans", "unresolved-workspace-dependency"),
        ):
            self.assertIn(("--deny", code), list(pairwise(checks[check])))

    def test_failure_is_reported_and_remaining_checks_run(self):
        for check in ("tree", "audit", "advisories", "bans", "licenses", "sources"):
            with self.subTest(check=check):
                result, calls = self.invoke(check)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(
                    any(c.startswith("deny --color never check sources") for c in calls)
                )
                log = (self.root / "verification/runs/audit.log").read_text()
                self.assertIn("FAIL", log)

    def test_optional_tools_are_identified_when_absent(self):
        (self.bin / "cargo-audit").unlink()
        (self.bin / "cargo-deny").unlink()
        result, calls = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("cargo-audit: not installed", result.stdout)
        self.assertIn("cargo-deny: not installed", result.stdout)
        self.assertFalse(any(c.startswith(("audit ", "deny ")) for c in calls))


class BlockingAuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        scripts = self.root / "scripts"
        scripts.mkdir()
        self.script = scripts / "cargo-audit-blocking.sh"
        shutil.copyfile(
            Path(__file__).resolve().parents[1] / self.script.name, self.script
        )
        (self.root / "Cargo.lock").touch()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        cargo = self.bin / "cargo"
        cargo.write_text(
            "#!/usr/bin/env bash\n"
            '[[ "$*" == "audit --json" ]] || exit 42\n'
            'printf "%s" "$REPORT"\n'
            'printf "%s" "$DIAGNOSTIC" >&2\n'
            'exit "$STATUS"\n'
        )
        cargo.chmod(0o755)
        (self.bin / "cargo-audit").symlink_to(cargo)

    def invoke(self, report, status=0, diagnostic=""):
        return subprocess.run(
            ["bash", str(self.script)],
            cwd=self.root,
            env={
                "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
                "HOME": str(self.root),
                "TMPDIR": str(self.root),
                "REPORT": report,
                "STATUS": str(status),
                "DIAGNOSTIC": diagnostic,
            },
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )

    @staticmethod
    def report(findings=(), warnings=None):
        return json.dumps(
            {
                "database": {"advisory-count": 1},
                "lockfile": {"dependency-count": 1},
                "vulnerabilities": {
                    "found": bool(findings),
                    "count": len(findings),
                    "list": list(findings),
                },
                "warnings": warnings or {},
            }
        )

    def test_success_keeps_maintenance_notice_visible(self):
        notice = {
            "advisory": {"id": "RUSTSEC-2025-0119"},
            "package": {"name": "number_prefix", "version": "0.4.0"},
        }
        result = self.invoke(self.report(warnings={"unmaintained": [notice]}))
        self.assertEqual(result.returncode, 0)
        for text in ("unmaintained", "RUSTSEC-2025-0119", "number_prefix"):
            self.assertIn(text, result.stderr)
        self.assertIn("PASS", result.stdout)

    def test_finding_returns_one(self):
        finding = {
            "advisory": {"id": "RUSTSEC-2099-0001"},
            "package": {"name": "fixture", "version": "1.0.0"},
        }
        result = self.invoke(self.report([finding]), status=1)
        self.assertEqual(result.returncode, 1)
        self.assertIn("RUSTSEC-2099-0001", result.stderr)

    def test_scanner_failure_is_distinct_from_a_finding(self):
        for report in ("", self.report()):
            with self.subTest(report=report):
                result = self.invoke(
                    report,
                    status=1,
                    diagnostic="could not load vulnerabilities database",
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("could not load vulnerabilities database", result.stderr)
                self.assertNotIn("PASS", result.stdout)

    def test_success_requires_consistent_report(self):
        for output in (
            "",
            "{}",
            '{"vulnerabilities":{"found":false,"count":1,"list":[]},"warnings":{}}',
        ):
            with self.subTest(output=output):
                result = self.invoke(output)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("PASS", result.stdout)

    def test_empty_database_or_dependency_graph_cannot_pass(self):
        for section, field in (
            ("database", "advisory-count"),
            ("lockfile", "dependency-count"),
        ):
            with self.subTest(section=section):
                report = json.loads(self.report())
                report[section][field] = 0
                result = self.invoke(json.dumps(report))
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("PASS", result.stdout)
