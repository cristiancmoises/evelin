# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Check the release verifier against ordinary linker outputs without executing them."""

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(
    sys.platform == "linux"
    and platform.machine() == "x86_64"
    and all(shutil.which(tool) for tool in ("cc", "ld", "readelf")),
    "requires Linux x86-64 with a C compiler and ELF linker tools",
)
class StaticExecutableTests(unittest.TestCase):
    def verify(self, linker_options):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            src = work / "probe.c"
            src.write_text("int probe(void) { return 17; }\n")
            obj = work / "probe.o"
            subprocess.run(["cc", "-fPIC", "-c", src, "-o", obj], check=True, timeout=15)
            payload = work / "probe"
            subprocess.run(["ld", *linker_options, "-o", payload, obj], check=True, timeout=15)
            manifest = json.loads((ROOT / "packaging/release-manifest.json").read_bytes())
            for name in manifest["platforms"]["linux-x86_64-musl"]["binaries"]:
                os.link(payload, work / name)
            report = work / "report.json"
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/verify-linux-static.py"),
                 "--bin-dir", str(work), "--report", str(report)],
                capture_output=True, text=True, timeout=15, check=False,
            )
            return result, report.exists()

    def test_rejects_shared_library_without_program_entry(self):
        result, reported = self.verify(["-shared"])
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("entry point", result.stderr)
        self.assertFalse(reported)

    def test_accepts_static_executable_and_static_pie(self):
        for flags in (["-static"], ["-pie", "--no-dynamic-linker"]):
            with self.subTest(flags=flags):
                result, reported = self.verify([*flags, "-e", "probe"])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(reported)
