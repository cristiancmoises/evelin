# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Exercise the OpenRC preflight with private paths and a checkpath double.

No daemon, OpenRC manager, real chown, or host configuration is executed.
The double applies modes to owned fixture directories and records requested
ownership; changing the real owner would require privileges outside this test.
"""

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVICE = ROOT / "packaging/openrc/evelin-server.initd"
CHECKPATH = """import json, os, pathlib, sys
args = sys.argv[1:]
root = pathlib.Path(os.environ['TEST_ROOT'])
paths = {str(root / 'config'): 'config', str(root / 'uploads'): 'uploads'}
if len(args) != 6 or [args[0], args[1], args[3]] != ['--directory', '--owner', '--mode']:
    sys.exit('invalid checkpath fixture arguments')
owner, mode, raw_path = args[2], args[4], args[5]
if raw_path not in paths or owner not in ('root:evelin', 'evelin:evelin') or mode not in ('0750', '0755'):
    sys.exit('checkpath fixture escaped its fixed contract')
label = paths[raw_path]
with (root / 'calls.jsonl').open('a') as output:
    output.write(json.dumps({'path': label, 'owner': owner, 'mode': mode}) + '\\n')
if label == os.environ.get('TEST_FAIL_PATH'):
    print('checkpath fixture: configured failure', file=sys.stderr)
    sys.exit(int(os.environ['TEST_FAIL_CODE']))
path = pathlib.Path(raw_path)
if path.is_symlink() or (path.exists() and not path.is_dir()):
    sys.exit('checkpath fixture: wrong path type')
path.mkdir(exist_ok=True)
path.chmod(int(mode, 8))
"""
SHELL = """checkpath() { "$TEST_PYTHON" "$TEST_CHECKPATH" "$@"; }
eerror() { printf '%s\\n' "$*" >&2; }
. "$1"
start_pre
"""


@unittest.skipUnless(os.name == "posix", "OpenRC preflight requires a POSIX shell")
class OpenRCServiceTests(unittest.TestCase):
    def setUp(self):
        shell = shutil.which("sh")
        self.assertIsNotNone(shell, "a POSIX shell is a fixture prerequisite")
        self.shell = str(Path(shell or "").resolve())
        temporary = tempfile.TemporaryDirectory(prefix="evelin-openrc-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.config = self.work / "config"
        self.uploads = self.work / "uploads"
        self.stub = self.work / "checkpath.py"
        self.stub.write_text(CHECKPATH)
        self.stub.chmod(0o600)
        source = SERVICE.read_text()
        source = source.replace("/etc/evelin", shlex.quote(str(self.config)))
        source = source.replace("/srv/uploads", shlex.quote(str(self.uploads)))
        self.service = self.work / "service.sh"
        self.service.write_text(source)
        self.service.chmod(0o600)

    def invoke(self, failure="", code=7):
        result = subprocess.run(
            [self.shell, "-c", SHELL, "openrc-fixture", str(self.service)],
            env={
                "PATH": str(Path(self.shell).parent),
                "HOME": str(self.work),
                "LC_ALL": "C",
                "TEST_ROOT": str(self.work),
                "TEST_PYTHON": sys.executable,
                "TEST_CHECKPATH": str(self.stub),
                "TEST_FAIL_PATH": failure,
                "TEST_FAIL_CODE": str(code),
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        self.assertLess(len(result.stdout) + len(result.stderr), 8192)
        return result

    def calls(self):
        log = self.work / "calls.jsonl"
        return (
            [json.loads(line) for line in log.read_text().splitlines()]
            if log.exists()
            else []
        )

    def test_new_config_directory_requests_root_owned_restrictive_defaults(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.config.is_dir())
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o750)
        self.assertEqual(
            self.calls()[0], {"path": "config", "owner": "root:evelin", "mode": "0750"}
        )

    def test_new_upload_directory_requests_daemon_owned_defaults(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.uploads.is_dir())
        self.assertEqual(stat.S_IMODE(self.uploads.stat().st_mode), 0o755)
        self.assertEqual(
            self.calls()[-1],
            {"path": "uploads", "owner": "evelin:evelin", "mode": "0755"},
        )

    def test_existing_directory_metadata_and_contents_are_preserved(self):
        for path in (self.config, self.uploads):
            path.mkdir(mode=0o700)
            (path / "operator-data").write_bytes(b"operator sentinel")
        before = [path.stat() for path in (self.config, self.uploads)]
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        for path, original in zip((self.config, self.uploads), before):
            actual = path.stat()
            self.assertEqual(
                (actual.st_mode, actual.st_uid, actual.st_gid, actual.st_ino),
                (original.st_mode, original.st_uid, original.st_gid, original.st_ino),
            )
            self.assertEqual(
                (path / "operator-data").read_bytes(), b"operator sentinel"
            )
        self.assertEqual(self.calls(), [])

    def test_first_checkpath_failure_stops_startup_before_upload_creation(self):
        result = self.invoke("config", 7)
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn("checkpath fixture: configured failure", result.stderr)
        self.assertFalse(self.config.exists())
        self.assertFalse(self.uploads.exists())
        self.assertEqual([call["path"] for call in self.calls()], ["config"])

    def test_upload_checkpath_failure_is_returned(self):
        result = self.invoke("uploads", 9)
        self.assertEqual(result.returncode, 9, result.stderr)
        self.assertIn("checkpath fixture: configured failure", result.stderr)
        self.assertTrue(self.config.is_dir())
        self.assertFalse(self.uploads.exists())

    def test_wrong_types_and_symlinks_fail_without_mutating_the_target(self):
        for label in ("config", "uploads"):
            for kind in ("regular-file", "symlink", "dangling-symlink"):
                with self.subTest(path=label, kind=kind):
                    for path in (self.config, self.uploads):
                        if path.is_symlink() or path.is_file():
                            path.unlink()
                        elif path.is_dir():
                            path.rmdir()
                    log = self.work / "calls.jsonl"
                    if log.exists():
                        log.unlink()
                    target = self.work / "outside-target"
                    if not target.exists():
                        target.mkdir(mode=0o700)
                    sentinel = target / "operator-data"
                    sentinel.write_bytes(b"untouched target")
                    path = self.work / label
                    if kind == "regular-file":
                        path.write_bytes(b"wrong-type sentinel")
                    else:
                        destination = (
                            target if kind == "symlink" else self.work / "missing"
                        )
                        path.symlink_to(destination, target_is_directory=True)
                    result = self.invoke()
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
                    self.assertEqual(sentinel.read_bytes(), b"untouched target")
                    self.assertNotIn(label, [call["path"] for call in self.calls()])
                    if kind == "regular-file":
                        self.assertEqual(path.read_bytes(), b"wrong-type sentinel")
                    else:
                        self.assertTrue(path.is_symlink())


if __name__ == "__main__":
    unittest.main()
