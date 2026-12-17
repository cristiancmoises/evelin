# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Local Ubuntu metadata preparation checks; no build or archive acceptance claim."""

import importlib.util
import json
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "packaging/ubuntu-source/prepare.py"
SPEC = importlib.util.spec_from_file_location("ubuntu_prepare", SCRIPT)
PREPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PREPARE)


class UbuntuPreparationTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name).resolve()
        self.repo = self.work / "source"
        self.repo.mkdir()
        (self.repo / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts/release_support.py", self.repo / "scripts/release_support.py")
        shutil.copyfile(ROOT / "Cargo.toml", self.repo / "Cargo.toml")
        for folder, names in [("debian-source", PREPARE.COMMON), ("ubuntu-source", PREPARE.OVERRIDES)]:
            for name in names:
                relative = Path("packaging") / folder / "debian" / name
                destination = self.repo / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / relative, destination)

    def invoke(self, root=None):
        return subprocess.run([sys.executable, str(SCRIPT), "--source-root", str(root or self.repo)],
                              capture_output=True, text=True, timeout=10, check=False)

    def test_fresh_tree_has_exact_reviewed_inputs_and_modes_then_refuses_overwrite(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        records = json.loads(result.stdout)["files"]
        self.assertEqual(len(records), 13)
        before = {}
        for record in records:
            path = self.repo / record["destination"]
            self.assertEqual(path.read_bytes(), (self.repo / record["source"]).read_bytes())
            mode = 0o755 if str(path.relative_to(self.repo / "debian")) in PREPARE.EXECUTABLE else 0o644
            self.assertEqual(path.stat().st_mode & 0o777, mode)
            before[str(path)] = path.read_bytes()
        second = self.invoke()
        self.assertEqual(second.returncode, 2, second.stdout + second.stderr)
        self.assertTrue(all(Path(path).read_bytes() == data for path, data in before.items()))

    def test_version_mismatch_rejected_before_destination_created(self):
        (self.repo / "Cargo.toml").write_text('[workspace.package]\nversion = "0.0.0"\n')
        result = self.invoke()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("workspace version", result.stderr)
        self.assertFalse((self.repo / "debian").exists())

    def test_interrupted_preparation_can_be_retried(self):
        # Stop the actual preparer after it has written the first file.
        interrupt = """
import os, runpy, signal, sys
from pathlib import Path
original_chmod = Path.chmod
def interrupt_first_file(path, *args, **kwargs):
    original_chmod(path, *args, **kwargs)
    if path.name == 'copyright':
        os.kill(os.getpid(), signal.SIGTERM)
Path.chmod = interrupt_first_file
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", interrupt, str(SCRIPT), "--source-root", str(self.repo)],
            capture_output=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, -signal.SIGTERM, result.stderr)
        self.assertFalse((self.repo / "debian").exists())
        retry = self.invoke()
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(len(json.loads(retry.stdout)["files"]), 13)

    def test_existing_empty_destination_is_preserved(self):
        destination = self.repo / "debian"
        destination.mkdir()
        inode = destination.stat().st_ino
        result = self.invoke()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(destination.stat().st_ino, inode)
        self.assertEqual(list(destination.iterdir()), [])

    def test_concurrent_preparations_publish_once(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(self.invoke, [self.repo, self.repo]))
        self.assertEqual(sorted(result.returncode for result in results), [0, 2])
        winner = next(result for result in results if result.returncode == 0)
        for record in json.loads(winner.stdout)["files"]:
            self.assertEqual((self.repo / record["destination"]).read_bytes(),
                             (self.repo / record["source"]).read_bytes())
        self.assertEqual(list(self.repo.glob(".evelin-ubuntu-*")), [])

    def test_symlink_source_and_existing_destination_leave_external_files_unchanged(self):
        alias = self.work / "alias"
        alias.symlink_to(self.repo, target_is_directory=True)
        self.assertEqual(self.invoke(alias).returncode, 2)
        external = self.work / "external"
        external.mkdir()
        (external / "control").write_bytes(b"untouched")
        (self.repo / "debian").symlink_to(external, target_is_directory=True)
        result = self.invoke()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual((external / "control").read_bytes(), b"untouched")
        self.assertEqual(list(external.iterdir()), [external / "control"])


if __name__ == "__main__":
    unittest.main()
