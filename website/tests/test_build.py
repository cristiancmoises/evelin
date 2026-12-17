# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

import copy
from html.parser import HTMLParser
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


WEBSITE = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("evelin_website_build", WEBSITE / "build.py")
BUILD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(BUILD)


class MetaPolicies(HTMLParser):
    def __init__(self):
        super().__init__()
        self.policies = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "meta" and values.get("http-equiv", "").lower() == "content-security-policy":
            self.policies.append(values.get("content", ""))


class ReleaseManifestValidationTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((WEBSITE / "release.json").read_text())

    def validate(self, data):
        return BUILD.validate_release_manifest(data)

    def test_current_manifest_is_valid(self):
        stable, version, assets = self.validate(self.data)
        self.assertEqual(version, "4.4.0")
        self.assertEqual(stable["status"], "PUBLISHED")
        self.assertTrue(assets)

    def test_release_tag_must_match_stable_version(self):
        data = copy.deepcopy(self.data)
        data["stable"]["release_url"] = data["stable"]["release_url"].replace(
            "v4.4.0", "v4.3.0"
        )
        with self.assertRaisesRegex(ValueError, "release tag"):
            self.validate(data)

    def test_asset_url_filename_must_match_displayed_name(self):
        data = copy.deepcopy(self.data)
        data["stable"]["assets"][0]["url"] = data["stable"]["assets"][0][
            "url"
        ].replace("CARGO_AUDIT-v4.4.0.txt", "VALIDATION-v4.4.0.txt")
        with self.assertRaisesRegex(ValueError, "asset name"):
            self.validate(data)

    def test_unknown_signing_state_is_rejected(self):
        data = copy.deepcopy(self.data)
        data["stable"]["signing"] = "TRUSTED"
        with self.assertRaisesRegex(ValueError, "signing state"):
            self.validate(data)

    def test_rendered_verification_matches_the_release_in_both_languages(self):
        stable = self.data["stable"]
        for signing, name in (("SIGNED", "SHA256SUMS"), ("UNSIGNED", f"SHA256SUMS-v{stable['version']}")):
            with self.subTest(signing=signing), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                stable["signing"] = signing
                asset = next(a for a in stable["assets"] if a["name"] == name)
                manifest = root / "release.json"
                manifest.write_text(json.dumps(self.data))
                out = root / "site"
                subprocess.run([sys.executable, str(WEBSITE / "build.py"), "--manifest", str(manifest),
                                "--out", str(out)], check=True, capture_output=True)
                for filename, unsigned in (("index.html", "This release is unsigned"),
                                           ("pt-br.html", "O lançamento não tem assinatura")):
                    page = (out / filename).read_text()
                    self.assertIn(f'<a href="{asset["url"]}"><code>{name}</code></a>', page)
                    self.assertEqual(unsigned in page, signing == "UNSIGNED")
                    self.assertEqual("scripts/multisig-verify.sh" in page, signing == "SIGNED")

    def test_signed_release_without_the_signed_checksum_file_produces_no_pages(self):
        stable = self.data["stable"]
        stable["signing"] = "SIGNED"
        stable["assets"] = [a for a in stable["assets"] if a["name"] != "SHA256SUMS"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "release.json"
            manifest.write_text(json.dumps(self.data))
            out = root / "site"
            result = subprocess.run(
                [sys.executable, str(WEBSITE / "build.py"), "--manifest", str(manifest), "--out", str(out)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing SHA256SUMS", result.stderr)
            self.assertFalse(out.exists())

    def test_meta_policy_does_not_claim_http_only_protection(self):
        # CSP delivered through HTML cannot enforce these directives.
        # Framing restrictions must be verified in the deployed HTTP headers.
        unsupported = {"frame-ancestors", "report-uri", "sandbox"}
        for filename in ("index.html", "pt-br.html"):
            with self.subTest(filename=filename):
                parser = MetaPolicies()
                parser.feed((WEBSITE / "templates" / filename).read_text())
                self.assertEqual(len(parser.policies), 1)
                directives = {}
                for part in parser.policies[0].split(";"):
                    fields = part.split(None, 1)
                    if fields:
                        directives[fields[0]] = fields[1] if len(fields) == 2 else ""
                self.assertFalse(unsupported.intersection(directives))
                for name in ("default-src", "script-src", "base-uri", "form-action"):
                    self.assertEqual(directives[name], "'none'")


if __name__ == "__main__":
    unittest.main()
