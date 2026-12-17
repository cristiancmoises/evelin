# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Run copied Debian/Ubuntu rules with finite private command doubles.

Only make, its POSIX shell and the test interpreter are real tools. No package,
installer, compiler, account, service or archive command is executed.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RULES = (
    "packaging/debian-source/debian/rules",
    "packaging/ubuntu-source/debian/rules",
)
COMPONENTS = ("client", "server", "agent", "linux")
COMMANDS = ("python3", "rustc", "sed", "rm", "install", "dh_installdocs")
DOUBLE = """import json, os, pathlib, sys
root = pathlib.Path(os.environ['EVELIN_RULES_FIXTURE_ROOT'])
command = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]

def refuse():
    print('rules fixture: unapproved command or arguments', file=sys.stderr)
    sys.exit(97)

def record(operation, component=''):
    if component and component not in ('client', 'server', 'agent', 'linux'):
        refuse()
    log = root / 'calls.jsonl'
    if log.stat().st_size > 4096:
        refuse()
    with log.open('a') as output:
        output.write(json.dumps([operation, component]) + '\\n')
    if (operation == os.environ['EVELIN_RULES_FAIL_OPERATION'] and
            component == os.environ['EVELIN_RULES_FAIL_COMPONENT']):
        print('rules fixture: injected failure ' + operation + ':' + component +
              ' exit17', file=sys.stderr)
        sys.exit(17)
    marker = root / 'markers' / (operation + '-' + component)
    with marker.open('x') as output:
        output.write('completed ' + operation + ':' + component + '\\n')
    marker.chmod(0o600)

metadata = {
    'host': 'x86_64-unknown-linux-gnu',
    'release': os.environ['EVELIN_RULES_RUST_VERSION'],
    'commit-hash': os.environ['EVELIN_RULES_RUST_COMMIT'],
}
if len(args) > 32 or sum(map(len, args)) > 4096:
    refuse()
if command == 'rustc':
    if args != ['-vV']:
        refuse()
    for key, value in metadata.items():
        print(key + ': ' + value)
elif command == 'sed':
    if len(args) != 2 or args[0] != '-n':
        refuse()
    key = next((key for key in metadata if args[1] == 's/^' + key + ': //p'), None)
    if key is None:
        refuse()
    source = sys.stdin.read(4097)
    if len(source) > 4096:
        refuse()
    lines = source.splitlines()
    if lines != [key + ': ' + value for key, value in metadata.items()]:
        refuse()
    print(metadata[key])
elif command == 'python3':
    if '--component' not in args or args.index('--component') + 1 >= len(args):
        refuse()
    component = args[args.index('--component') + 1]
    expected = [
        'scripts/install-native.py', '--destdir', 'debian/evelin-' + component,
        '--bin-dir', 'target/release', '--vendor-dir', 'vendor',
        '--component', component, '--runtime-manifest', str(root / 'runtime/manifest.json'),
        '--runtime-dir', str(root / 'runtime/files'), '--target', metadata['host'],
        '--rust-version', metadata['release'], '--rust-commit', metadata['commit-hash'],
    ]
    if args != expected:
        refuse()
    record('installer', component)
elif command == 'rm':
    if len(args) != 2:
        refuse()
    component = next((value for value in ('client', 'server', 'agent', 'linux')
                      if args[0] == 'debian/evelin-' + value +
                      '/usr/share/doc/evelin-' + value + '/INSTALL.md'), None)
    if component is None or args[1] != args[0].replace('INSTALL.md', 'INSTALL.pt-BR.md'):
        refuse()
    record('rm', component)
elif command == 'install':
    if len(args) != 5 or args[:4] != [
            '-m', '0644', 'debian/README.Debian', 'debian/README.Debian.pt-BR']:
        refuse()
    component = next((value for value in ('client', 'server', 'agent', 'linux')
                      if args[4] == 'debian/evelin-' + value +
                      '/usr/share/doc/evelin-' + value + '/'), None)
    if component is None:
        refuse()
    record('install', component)
elif command == 'dh_installdocs':
    if args:
        refuse()
    record('dh_installdocs')
else:
    refuse()
"""


@unittest.skipUnless(os.name == "posix", "Debian rules require a POSIX shell")
class DebianRulesTests(unittest.TestCase):
    def setUp(self) -> None:
        make = os.environ.get("EVELIN_RULES_TEST_MAKE") or shutil.which("make")
        shell = os.environ.get("EVELIN_RULES_TEST_SH") or shutil.which("sh")
        self.assertIsNotNone(make, "actual GNU make is a fixture prerequisite")
        self.assertIsNotNone(shell, "a POSIX shell is a fixture prerequisite")
        self.make = str(Path(make or "").resolve(strict=True))
        self.shell = str(Path(shell or "").resolve(strict=True))
        self.python = str(Path(sys.executable).resolve(strict=True))

    def invoke(self, rules: str, operation: str = "", component: str = ""):
        target = (
            "override_dh_installdocs"
            if operation == "install"
            else "override_dh_auto_install"
        )
        with tempfile.TemporaryDirectory(prefix="evelin-rules-test-") as directory:
            work = Path(directory)
            (work / "bin").mkdir(mode=0o700)
            (work / "debian").mkdir(mode=0o700)
            (work / "markers").mkdir(mode=0o700)
            copied = work / "debian/rules"
            copied.write_bytes((ROOT / rules).read_bytes())
            copied.chmod(0o600)
            log = work / "calls.jsonl"
            log.touch(mode=0o600)
            for command in COMMANDS:
                double = work / "bin" / command
                double.write_text(f"#!{self.python} -I\n" + DOUBLE)
                double.chmod(0o700)
            ubuntu = "ubuntu-source" in rules
            result = subprocess.run(
                [
                    self.make,
                    "--no-print-directory",
                    "-f",
                    str(copied),
                    f"SHELL={self.shell}",
                    "SOURCE_DATE_EPOCH=0",
                    "RUSTFLAGS=",
                    f"EVELIN_RUNTIME_DIR={work / 'runtime'}",
                    target,
                ],
                cwd=work,
                env={
                    "PATH": str(work / "bin"),
                    "HOME": str(work),
                    "TMPDIR": str(work),
                    "LANG": "C",
                    "LC_ALL": "C",
                    "MAKEFLAGS": "",
                    "GNUMAKEFLAGS": "",
                    "MAKEFILES": "",
                    "EVELIN_RULES_FIXTURE_ROOT": str(work),
                    "EVELIN_RULES_FAIL_OPERATION": operation,
                    "EVELIN_RULES_FAIL_COMPONENT": component,
                    "EVELIN_RULES_RUST_VERSION": "1.93.1" if ubuntu else "1.96.1",
                    "EVELIN_RULES_RUST_COMMIT": (
                        "01f6ddf7588f42ae2d7eb0a2f21d44e8e96674cf"
                        if ubuntu
                        else "31fca3adb283cc9dfd56b49cdee9a96eb9c96ffd"
                    ),
                },
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            calls = [tuple(json.loads(line)) for line in log.read_text().splitlines()]
            markers = {
                marker.name: marker.read_text()
                for marker in (work / "markers").iterdir()
            }
        self.assertFalse(work.exists(), "owned fixture cleanup precedes assertions")
        self.assertLess(len(result.stdout) + len(result.stderr), 32768)
        return result, calls, markers

    @staticmethod
    def completed(calls):
        return {
            operation + "-" + component: f"completed {operation}:{component}\n"
            for operation, component in calls
        }

    def assert_stops(self, rules: str, operation: str, component: str) -> None:
        result, calls, markers = self.invoke(rules, operation, component)
        index = COMPONENTS.index(component)
        prefix = [(operation, value) for value in COMPONENTS[: index + 1]]
        if operation == "rm":
            prefix = [("installer", value) for value in COMPONENTS] + prefix
        elif operation == "install":
            prefix = [("dh_installdocs", "")] + prefix
        self.assertIn(f"injected failure {operation}:{component} exit17", result.stderr)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("Error 17", result.stderr)
        self.assertEqual(calls, prefix, "no later component or recipe line may run")
        self.assertEqual(markers, self.completed(prefix[:-1]))

    def test_installer_failure_stops_later_components_and_next_recipe_line(
        self,
    ) -> None:
        for rules in RULES:
            for component in COMPONENTS:
                with self.subTest(rules=rules, component=component):
                    self.assert_stops(rules, "installer", component)

    def test_removal_failure_stops_later_components(self) -> None:
        for rules in RULES:
            for component in COMPONENTS:
                with self.subTest(rules=rules, component=component):
                    self.assert_stops(rules, "rm", component)

    def test_operator_docs_failure_stops_later_components(self) -> None:
        for rules in RULES:
            for component in COMPONENTS:
                with self.subTest(rules=rules, component=component):
                    self.assert_stops(rules, "install", component)

    def test_success_completes_all_components_in_order(self) -> None:
        for rules in RULES:
            for operation in ("", "install"):
                with self.subTest(rules=rules, operation=operation):
                    result, calls, markers = self.invoke(rules, operation)
                    expected = (
                        [("dh_installdocs", "")]
                        + [("install", value) for value in COMPONENTS]
                        if operation
                        else [("installer", value) for value in COMPONENTS]
                        + [("rm", value) for value in COMPONENTS]
                    )
                    self.assertEqual(
                        result.returncode, 0, result.stdout + result.stderr
                    )
                    self.assertEqual(result.stderr, "")
                    self.assertEqual(calls, expected)
                    self.assertEqual(markers, self.completed(expected))


if __name__ == "__main__":
    unittest.main()
