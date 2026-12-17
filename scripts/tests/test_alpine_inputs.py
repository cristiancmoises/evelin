# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Alpine source pins and installed guides; no package or binary is executed."""

import hashlib
import re
import shutil
import unittest
from pathlib import Path

import test_native_service as native_fixtures

ROOT = Path(__file__).resolve().parents[2]
LOCAL_INPUTS = {
    "test-multicall-validators.patch": "packaging/alpine/test-multicall-validators.patch",
    "evelin-server.initd": "packaging/alpine/evelin-server.initd",
    "evelin-server.confd": "packaging/alpine/evelin-server.confd",
    "README.md": "packaging/alpine/README.md",
    "README.pt-BR.md": "packaging/alpine/README.pt-BR.md",
    "install-native.py": "scripts/install-native.py",
    "release_support.py": "scripts/release_support.py",
    "runtime-notice-targets.json": "packaging/runtime-notice-targets.json",
}
GUIDES = (("en", "README.md"), ("pt-br", "README.pt-BR.md"))


class AlpineInputTests(unittest.TestCase):
    def test_declared_local_input_checksums_match_current_files(self) -> None:
        recipe = (ROOT / "packaging/alpine/APKBUILD").read_text(encoding="utf-8")
        blocks = re.findall(r'(?ms)^sha512sums="\n(.*?)^"$', recipe)
        self.assertEqual(len(blocks), 1, "expected one literal checksum table")
        entries = {}
        for line in blocks[0].splitlines():
            match = re.fullmatch(r"([0-9a-f]{128})  ([A-Za-z0-9_.-]+)", line)
            if match is None:
                self.fail("invalid literal checksum entry: " + line)
            digest, filename = match.groups()
            self.assertNotIn(filename, entries, "duplicate source checksum")
            entries[filename] = digest
        # The historical source/vendor/runtime archives need separate validation.
        for filename, source in LOCAL_INPUTS.items():
            with self.subTest(filename=filename):
                self.assertIn(filename, entries)
                self.assertEqual(
                    entries[filename],
                    hashlib.sha512((ROOT / source).read_bytes()).hexdigest(),
                )

    def test_installed_operator_guide_links_resolve(self) -> None:
        fixture = native_fixtures.NativeServerServiceTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        for language, _ in GUIDES:
            path = Path("docs") / language / "getting-started.md"
            shutil.copyfile(ROOT / path, fixture.fixture.repo / path)
        result = fixture.stage_server("/usr/sbin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        output = fixture.fixture.work / "output"
        guide_dir = output / "usr/share/doc/evelin-alpine"
        guide_dir.mkdir()
        for language, filename in GUIDES:
            shutil.copyfile(ROOT / "packaging/alpine" / filename, guide_dir / filename)
            self.assertEqual(
                (
                    output
                    / f"usr/share/doc/evelin-server/getting-started.{language}.md"
                ).read_bytes(),
                (ROOT / f"docs/{language}/getting-started.md").read_bytes(),
            )
        # Check the simple inline file links used by these two fixed guide pages.
        for _, filename in GUIDES:
            guide = guide_dir / filename
            for target in re.findall(
                r"\[[^\]]*\]\(([^\s)]+)\)", guide.read_text(encoding="utf-8")
            ):
                if target.startswith(("#", "/")) or re.match(
                    r"^[A-Za-z][A-Za-z0-9+.-]*:", target
                ):
                    continue
                with self.subTest(guide=filename, target=target):
                    self.assertTrue(
                        (guide.parent / target.split("#", 1)[0]).is_file(),
                        "installed guide points to a missing file",
                    )

    def test_first_start_identifies_installed_documentation(self) -> None:
        for language, filename in GUIDES:
            with self.subTest(guide=filename):
                guide = (ROOT / "packaging/alpine" / filename).read_text(
                    encoding="utf-8"
                )
                self.assertIn("`evelin-doc`", guide)
                self.assertTrue(
                    f"`/usr/share/doc/evelin-server/getting-started.{language}.md`"
                    in guide,
                    "first-start instructions omit the installed guide path",
                )


if __name__ == "__main__":
    unittest.main()
