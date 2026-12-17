# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Check the maintained operator documentation declared for binary archives."""

import json
import posixpath
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUIDE_PAIRS = (
    ("packaging/README.md", "packaging/README.pt-BR.md"),
    ("packaging/guix/README.md", "packaging/guix/README.pt-BR.md"),
    ("packaging/arch/README.md", "packaging/arch/README.pt-BR.md"),
    ("crates/evelin-linux/README.md", "crates/evelin-linux/README.pt-BR.md"),
)
OPERATOR_TARGETS = tuple(path for pair in GUIDE_PAIRS for path in pair) + (
    "packaging/systemd/evelin-server.service",
    "packaging/systemd/evelin-agent.service",
    "packaging/openrc/evelin-server.initd",
    "packaging/alpine/evelin-server.initd",
    "packaging/guix/COPYING",
)
GUIDE_PAGES = (
    "README.md",
    "README.pt-BR.md",
    "INSTALL.md",
    "INSTALL.pt-BR.md",
    "docs/PLATFORM_BUILDS.md",
    "docs/pt-br/PLATFORM_BUILDS.md",
    "docs/en/getting-started.md",
    "docs/pt-br/getting-started.md",
    "docs/en/linux-integration.md",
    "docs/pt-br/linux-integration.md",
) + tuple(path for pair in GUIDE_PAIRS for path in pair)


class ArchiveDocumentationTests(unittest.TestCase):
    def test_book_navigation_and_edit_links_cover_both_languages(self):
        book = ROOT / "docs/book"
        config = tomllib.loads((book / "book.toml").read_text(encoding="utf-8"))
        src = config["book"]["src"]
        summary = (book / src / "SUMMARY.md").read_text(encoding="utf-8")
        chapters = [
            Path(target)
            for target in re.findall(r"\[[^\]]+\]\(([^)#]+\.md)\)", summary)
        ]
        english = {path for path in chapters if path.parts[0] != "pt-br"}
        self.assertTrue(english)
        self.assertCountEqual(chapters, english | {Path("pt-br") / p for p in english})
        for chapter in chapters:
            with self.subTest(chapter=chapter):
                target = book / src / chapter
                self.assertTrue(target.is_file())
                edit = config["output"]["html"]["edit-url-template"].format(
                    path=(Path(src) / chapter).as_posix()
                )
                self.assertTrue(
                    edit.endswith("/" + target.relative_to(ROOT).as_posix()), edit
                )
                other = (
                    Path("pt-br") / chapter
                    if chapter in english
                    else chapter.relative_to("pt-br")
                )
                switch = posixpath.relpath(other.as_posix(), chapter.parent.as_posix())
                self.assertIn(f"]({switch})", target.read_text(encoding="utf-8"))
        examples = re.compile(r"^```(?:sh|toml)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
        for chapter in english:
            with self.subTest(examples=chapter):
                original = (book / src / chapter).read_text(encoding="utf-8")
                translated = (book / src / "pt-br" / chapter).read_text(
                    encoding="utf-8"
                )
                self.assertEqual(
                    examples.findall(original), examples.findall(translated)
                )

    def test_operator_installation_and_help_links_are_declared_in_archive_payload(self):
        payload = json.loads(
            (ROOT / "packaging/archive-payload.json").read_text(encoding="utf-8")
        )
        documentation = payload["documentation"]
        self.assertIsInstance(documentation, list)
        self.assertTrue(all(isinstance(path, str) for path in documentation))
        documented = set(documentation)
        declared = documented | set(payload["examples"]) | set(payload["manuals"])
        for omitted in (
            "docs/en/untracked-private-fixture.md",
            "examples/scratch.toml",
            "man/scratch.1",
        ):
            self.assertNotIn(omitted, declared)

        # Only ordinary inline local file links in fixed guide pages are needed.
        # This does not require source, policy, or evidence references to ship.
        linked = set()
        for guide in GUIDE_PAGES:
            fence = ""
            for line in (ROOT / guide).read_text(encoding="utf-8").splitlines():
                marker = re.match(r"^\s*(`{3,}|~{3,})", line)
                if marker:
                    if not fence:
                        fence = marker.group(1)
                    elif marker.group(1)[0] == fence[0] and len(marker.group(1)) >= len(
                        fence
                    ):
                        fence = ""
                    continue
                if fence:
                    continue
                for match in re.finditer(r"\[[^\]]*\]\(([^\s)]+)[^)]*\)", line):
                    target = match.group(1).strip("<>")
                    if target.startswith(("#", "/")) or re.match(
                        r"^[A-Za-z][A-Za-z0-9+.-]*:", target
                    ):
                        continue
                    target = target.split("#", 1)[0].split("?", 1)[0]
                    if target:
                        linked.add(
                            posixpath.normpath(
                                posixpath.join(posixpath.dirname(guide), target)
                            )
                        )

        for target in OPERATOR_TARGETS:
            with self.subTest(target=target):
                self.assertIn(target, linked, "operator target lacks a maintained link")
                self.assertTrue((ROOT / target).is_file(), "linked file is missing")
                self.assertIn(
                    target, documented, "linked operator file is omitted from archives"
                )


if __name__ == "__main__":
    unittest.main()
