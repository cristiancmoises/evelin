# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Exercise Debian configure hooks with private account and command doubles.

No host accounts, real chown, systemd manager or installed files are touched.
The doubles update synthetic accounts and real owned fixture files and modes.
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
HOOKS = (
    "packaging/debian/postinst",
    "packaging/debian-source/debian/evelin-server.postinst",
)
COMMANDS = (
    "getent",
    "addgroup",
    "adduser",
    "install",
    "mkdir",
    "touch",
    "chown",
    "chmod",
    "systemctl",
)
DOUBLE = """import json, os, pathlib, sys
root = pathlib.Path(os.environ['DEBIAN_FIXTURE_ROOT'])
database = root / 'accounts.json'
state = json.loads(database.read_text())
command = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with (root / 'calls.jsonl').open('a') as output:
    output.write(json.dumps({'command': command, 'args': args}) + '\\n')

def fail(message, code=9):
    print('Debian fixture: ' + message, file=sys.stderr)
    sys.exit(code)

def path(raw):
    candidate = pathlib.Path(raw)
    if not candidate.is_absolute() or '..' in candidate.parts or not candidate.resolve().is_relative_to(root):
        fail('path outside the owned fixture')
    return candidate

def owner(raw):
    if raw not in ('evelin', 'root:evelin', 'evelin:evelin') or state['group'] is None:
        fail('missing or unexpected group')

def save():
    database.write_text(json.dumps(state))

if command == 'getent':
    if len(args) != 2 or args[1] != 'evelin' or args[0] not in ('passwd', 'group'):
        fail('unexpected getent arguments')
    found = state['user' if args[0] == 'passwd' else 'group']
    if found is None:
        sys.exit(2)
    print('synthetic evelin entry')
elif command == 'addgroup':
    if args != ['--system', 'evelin'] or state['group'] is not None:
        fail('unexpected or duplicate group creation')
    if os.environ['DEBIAN_FIXTURE_FAIL_ADDGROUP'] == '7':
        fail('configured addgroup failure', 7)
    state['group'] = {'name': 'evelin', 'gid': 81234}
    save()
elif command == 'adduser':
    if args[-1:] != ['evelin'] or '--system' not in args or state['user'] is not None:
        fail('unexpected or duplicate user creation')
    allowed = {'--system', '--group', '--no-create-home'}
    values = {'--ingroup', '--home', '--shell', '--gecos'}
    parsed = {}
    index = 0
    while index < len(args) - 1:
        option = args[index]
        if option in allowed:
            parsed[option] = True
            index += 1
        elif option in values and index + 1 < len(args) - 1:
            parsed[option] = args[index + 1]
            index += 2
        else:
            fail('unexpected adduser arguments')
    if '--ingroup' in parsed:
        if parsed['--ingroup'] != 'evelin' or state['group'] is None:
            fail('ingroup requires the existing named group')
    elif '--group' in parsed:
        if state['group'] is None:
            state['group'] = {'name': 'evelin', 'gid': 81234}
    else:
        fail('missing primary group selection')
    if '--home' not in parsed or '--shell' not in parsed or '--no-create-home' not in parsed:
        fail('missing expected new account settings')
    path(parsed['--home'])
    state['user'] = {'name': 'evelin', 'uid': 81235, 'gid': state['group']['gid'],
                     'home': parsed['--home'], 'shell': parsed['--shell']}
    save()
elif command == 'install':
    if len(args) != 8 or args[:2] != ['-d', '-o'] or args[2] != 'evelin' or args[3:5] != ['-g', 'evelin'] or args[5:7] != ['-m', '0750']:
        fail('unexpected install arguments')
    owner(args[4])
    destination = path(args[7])
    destination.mkdir(parents=True, exist_ok=True)
    destination.chmod(0o750)
elif command == 'mkdir':
    if len(args) != 2 or args[0] != '-p':
        fail('unexpected mkdir arguments')
    path(args[1]).mkdir(parents=True, exist_ok=True)
elif command == 'touch':
    if len(args) != 1:
        fail('unexpected touch arguments')
    path(args[0]).touch()
elif command == 'chown':
    if len(args) != 2:
        fail('unexpected chown arguments')
    owner(args[0])
    path(args[1])
    # Record the synthetic owner request only, never call a host chown.
elif command == 'chmod':
    if len(args) != 2 or args[0] not in ('750', '640'):
        fail('unexpected chmod arguments')
    path(args[1]).chmod(int(args[0], 8))
elif command == 'systemctl':
    if args != ['daemon-reload']:
        fail('unexpected service manager operation')
else:
    fail('unapproved command')
"""


@unittest.skipUnless(os.name == "posix", "Debian hooks require a POSIX shell")
class DebianServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        shell = shutil.which("sh")
        self.assertIsNotNone(shell, "a POSIX shell is a fixture prerequisite")
        self.shell = str(Path(shell or "").resolve())
        temporary = tempfile.TemporaryDirectory(prefix="evelin-debian-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.bin = self.work / "bin"
        self.bin.mkdir()
        python = str(Path(sys.executable).resolve())
        for command in COMMANDS:
            double = self.bin / command
            double.write_text(f"#!{python} -I\n" + DOUBLE)
            double.chmod(0o700)
        self.account = {
            "name": "evelin",
            "uid": 41234,
            "gid": 41235,
            "home": "operator-home",
            "shell": "operator-shell",
        }
        self.group = {"name": "evelin", "gid": 51234}

    def prepare(self, hook: str, user: bool, group: bool) -> None:
        self.root = self.work / ("binary" if hook == HOOKS[0] else "source")
        self.root.mkdir()
        self.state = self.root / "state"
        self.config = self.root / "config"
        self.uploads = self.root / "uploads"
        self.manager = self.root / "systemd"
        self.manager.mkdir()
        self.database = self.root / "accounts.json"
        self.database.write_text(
            json.dumps(
                {
                    "user": self.account if user else None,
                    "group": self.group if group else None,
                }
            )
        )
        replacements = {
            "/run/systemd/system": self.manager,
            "/var/lib/evelin": self.state,
            "/etc/evelin": self.config,
            "/srv/uploads": self.uploads,
            "/usr/sbin/nologin": self.root / "nologin",
            "/dev/null": self.root / "discard",
        }
        source = (ROOT / hook).read_text()
        for old, new in replacements.items():
            source = source.replace(old, shlex.quote(str(new)))
        self.hook = self.root / "postinst"
        self.hook.write_text(source)

    def invoke(
        self, failure: str = "", previous: str = ""
    ) -> subprocess.CompletedProcess[str]:
        arguments = ["configure", previous] if previous else ["configure"]
        result = subprocess.run(
            [self.shell, str(self.hook), *arguments],
            env={
                "PATH": str(self.bin),
                "HOME": str(self.root),
                "LC_ALL": "C",
                "DEBIAN_FIXTURE_ROOT": str(self.root),
                "DEBIAN_FIXTURE_FAIL_ADDGROUP": failure,
                "PYTHONDONTWRITEBYTECODE": "1",
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        self.assertLess(len(result.stdout) + len(result.stderr), 8192)
        return result

    def accounts(self) -> dict:
        return json.loads(self.database.read_text())

    def calls(self, command: str) -> list[dict]:
        log = self.root / "calls.jsonl"
        return [
            entry
            for entry in map(json.loads, log.read_text().splitlines())
            if entry["command"] == command
        ]

    def test_existing_user_gets_missing_group_without_account_changes(self) -> None:
        for hook in HOOKS:
            with self.subTest(hook=hook):
                self.prepare(hook, user=True, group=False)
                result = self.invoke()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.accounts()["user"], self.account)
                self.assertIsNotNone(self.accounts()["group"])
                self.assertTrue(self.state.is_dir())
                self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o750)
                self.assertEqual(self.calls("adduser"), [])

    def test_existing_group_is_selected_for_new_user(self) -> None:
        for hook in HOOKS:
            with self.subTest(hook=hook):
                self.prepare(hook, user=False, group=True)
                result = self.invoke()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.accounts()["group"], self.group)
                self.assertEqual(self.accounts()["user"]["gid"], self.group["gid"])
                self.assertEqual(self.calls("addgroup"), [])

    def test_fresh_install_creates_accounts_and_owned_state(self) -> None:
        for hook in HOOKS:
            with self.subTest(hook=hook):
                self.prepare(hook, user=False, group=False)
                result = self.invoke()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(
                    self.accounts()["user"]["gid"], self.accounts()["group"]["gid"]
                )
                self.assertTrue(self.state.is_dir())

    def test_second_configure_does_not_recreate_accounts_or_change_state(self) -> None:
        for hook in HOOKS:
            with self.subTest(hook=hook):
                self.prepare(hook, user=True, group=False)
                first = self.invoke()
                self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
                accounts = self.database.read_bytes()
                before = self.state.stat()
                creations = self.calls("addgroup") + self.calls("adduser")
                second = self.invoke()
                self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
                self.assertEqual(self.database.read_bytes(), accounts)
                self.assertEqual(self.state.stat(), before)
                self.assertEqual(
                    self.calls("addgroup") + self.calls("adduser"), creations
                )

    def test_existing_account_and_operator_files_are_preserved(self) -> None:
        for hook in HOOKS:
            with self.subTest(hook=hook):
                self.prepare(hook, user=True, group=True)
                paths = (self.state, self.config, self.uploads)
                for path in paths:
                    path.mkdir(mode=0o700)
                    (path / "operator-sentinel").write_bytes(
                        b"synthetic operator state"
                    )
                authorization = self.config / "authorized_keys"
                authorization.write_bytes(b"synthetic authorization sentinel")
                authorization.chmod(0o600)
                before = [path.stat() for path in (*paths, authorization)]
                result = self.invoke()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(
                    self.accounts(), {"user": self.account, "group": self.group}
                )
                self.assertEqual(
                    [path.stat() for path in (*paths, authorization)], before
                )
                self.assertEqual(
                    authorization.read_bytes(), b"synthetic authorization sentinel"
                )
                for path in paths:
                    self.assertEqual(
                        (path / "operator-sentinel").read_bytes(),
                        b"synthetic operator state",
                    )
                self.assertEqual(self.calls("chown"), [])

    def test_existing_state_symlink_is_preserved(self) -> None:
        for hook in HOOKS:
            with self.subTest(hook=hook):
                self.prepare(hook, user=True, group=True)
                target = self.root / "operator-state"
                target.mkdir(mode=0o700)
                sentinel = target / "operator-sentinel"
                sentinel.write_bytes(b"synthetic symlinked state")
                self.state.symlink_to(target, target_is_directory=True)
                before = target.stat()
                result = self.invoke()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(self.state.is_symlink())
                self.assertEqual(target.stat(), before)
                self.assertEqual(sentinel.read_bytes(), b"synthetic symlinked state")

    def unpacked_config(self) -> None:
        # dpkg creates the directory while unpacking the example conffile.
        self.config.mkdir(mode=0o755)
        self.config.chmod(0o755)
        (self.config / "server.example.toml").write_bytes(b"packaged example")

    def test_first_configure_restricts_directory_created_by_unpack(self) -> None:
        self.prepare(HOOKS[0], user=False, group=False)
        self.unpacked_config()
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o750)
        self.assertIn(
            {"command": "chown", "args": ["root:evelin", str(self.config)]},
            self.calls("chown"),
        )

    def test_upgrade_configure_keeps_existing_directory_mode(self) -> None:
        self.prepare(HOOKS[0], user=True, group=True)
        self.unpacked_config()
        result = self.invoke(previous="4.5.1-1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o755)
        self.assertNotIn(
            {"command": "chown", "args": ["root:evelin", str(self.config)]},
            self.calls("chown"),
        )

    def test_group_creation_failure_stops_before_account_or_state_changes(self) -> None:
        for hook in HOOKS:
            with self.subTest(hook=hook):
                self.prepare(hook, user=True, group=False)
                before = self.database.read_bytes()
                result = self.invoke(failure="7")
                self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
                self.assertIn("configured addgroup failure", result.stderr)
                self.assertEqual(self.database.read_bytes(), before)
                self.assertFalse(self.state.exists())
                self.assertFalse(self.config.exists())
                self.assertFalse(self.uploads.exists())
                self.assertEqual(self.calls("adduser"), [])
                self.assertEqual(self.calls("install"), [])


if __name__ == "__main__":
    unittest.main()
