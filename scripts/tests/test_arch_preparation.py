# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Arch preparation/staging fixtures; no compiler or package hooks are run."""

import hashlib
import shutil
import subprocess
import unittest
from pathlib import Path

import test_native_service

ROOT = Path(__file__).resolve().parents[2]


class ArchPreparationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.native = test_native_service.NativeServerServiceTests()
        self.native.setUp()
        self.addCleanup(self.native.doCleanups)
        self.work = self.native.fixture.work
        self.bash = shutil.which("bash")
        self.assertIsNotNone(self.bash, "fixture requires Bash")
        self.tools = self.work / "tools"
        self.tools.mkdir(mode=0o700)
        for name in ("sed", "install", "cat", "sha256sum"):
            tool = shutil.which(name)
            self.assertIsNotNone(tool, f"fixture requires {name}")
            (self.tools / name).symlink_to(Path(str(tool)).resolve())
        for name in ("home", "tmp"):
            (self.work / name).mkdir(mode=0o700)
        self.environment = {
            "PATH": str(self.tools),
            "HOME": str(self.work / "home"),
            "TMPDIR": str(self.work / "tmp"),
            "LANG": "C",
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def shell(self, script: str, *args: str) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [str(self.bash), "--noprofile", "--norc", "-c", script, "fixture", *args],
            cwd=self.work,
            env=self.environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertLess(len(result.stdout) + len(result.stderr), 32768)
        return result

    def test_local_source_checksums_match_both_recipe_declarations(self) -> None:
        result = self.shell(
            'set -eu\nsource "$1"\n'
            'test "${#source[@]}" -eq "${#sha256sums[@]}"\n'
            'for i in "${!source[@]}"; do\n'
            ' printf "%s\\t%s\\n" "${source[$i]}" "${sha256sums[$i]}"\n'
            "done\n",
            str(ROOT / "packaging/arch/PKGBUILD"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        recipe = dict(line.split("\t") for line in result.stdout.splitlines())
        fields: dict[str, list[str]] = {"source": [], "sha256sums": []}
        for line in (ROOT / "packaging/arch/.SRCINFO").read_text().splitlines():
            key, separator, value = line.strip().partition(" = ")
            if separator and key in fields:
                fields[key].append(value)
        self.assertEqual(len(fields["source"]), len(fields["sha256sums"]))
        metadata = dict(zip(fields["source"], fields["sha256sums"], strict=True))
        self.assertEqual(recipe, metadata)
        self.assertEqual(len(recipe), 5)
        for name in ("evelin.sysusers", "evelin.tmpfiles"):
            path = ROOT / "packaging/arch" / name
            with self.subTest(source=name):
                expected = hashlib.sha256(path.read_bytes()).hexdigest()
                self.assertEqual(recipe[name], expected)
                self.assertEqual(metadata[name], expected)

    def test_prepared_server_stages_with_arch_executable_paths(self) -> None:
        source = self.work / f"evelin-{self.native.fixture.manifest['version']}"
        self.native.fixture.repo.rename(source)
        self.native.fixture.repo = source
        runtime = self.work / "runtime-notices"
        runtime.mkdir(mode=0o700)
        shutil.copyfile(
            ROOT / "packaging/runtime-profiles/native-arch-x86_64.json",
            runtime / "manifest.json",
        )
        result = self.shell(
            'set -eu\numask 077\nsource "$1"\n'
            "rustc() {\n"
            ' test "$#" -eq 1 && test "$1" = -vV || return 64\n'
            ' printf "%s\\n" "host: x86_64-unknown-linux-gnu" '
            '"release: 1.98.1" "commit-hash: 48a229ceaefd4985c50990b14116b6d856af0985"\n'
            "}\n"
            "cargo() {\n"
            ' test "$#" -eq 5 && test "$1" = fetch && test "$2" = --locked '
            '&& test "$3" = --offline && test "$4" = --target '
            '&& test "$5" = x86_64-unknown-linux-gnu || return 64\n'
            ' printf "%s\\n" "$@" > "$srcdir/cargo-fixture-call"\n'
            "}\n"
            'srcdir="$2"\nprepare\n',
            str(ROOT / "packaging/arch/PKGBUILD"),
            str(self.work),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            (self.work / "cargo-fixture-call").read_text().splitlines(),
            ["fetch", "--locked", "--offline", "--target", "x86_64-unknown-linux-gnu"],
        )
        staged = self.native.stage_server("/usr/bin")
        self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
        self.assertEqual(
            self.native.staged_unit(),
            self.native.unit.replace(
                b"=/usr/sbin/evelin-server ", b"=/usr/bin/evelin-server "
            ),
        )
        self.assertEqual(
            (self.work / "output/usr/bin/evelin-server").read_bytes(),
            (source / "bin/evelin-server").read_bytes(),
        )
        self.assertFalse((self.work / "output/usr/sbin/evelin-server").exists())


if __name__ == "__main__":
    unittest.main()
