# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Manual-generator regressions with local fixture binaries; no Rust build."""

import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(os.environ.get("EVELIN_GEN_MAN_SOURCE", ROOT / "scripts/gen-man.py"))
PAGES = (
    ("evelin-server", "8"),
    ("evelin-client", "1"),
    ("evelin-keygen", "1"),
    ("evelin-keyscan", "1"),
    ("evelin-agent", "1"),
    ("evelin-multisig-verify", "1"),
)


class ManualGeneratorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evelin-gen-man-test-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        (self.repo / "scripts").mkdir()
        self.script = self.repo / "scripts/gen-man.py"
        self.script.write_bytes(SOURCE.read_bytes())
        self.man = self.repo / "man"
        self.bins = self.repo / "fixture-binaries"
        self.bins.mkdir()
        self.cargo = self.repo / "Cargo.toml"
        self.cargo.write_text('[workspace.package]\nversion = "8.7.6"\n', encoding="utf-8")
        self.env = {"PATH": os.defpath, "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}
        for binary, _ in PAGES:
            self.write_binary(binary)

    def write_binary(self, name, *, version="8.7.6", help_exit=0,
                     version_exit=0, help_text=None, reported_name=None):
        # These producers match clap's top-level --help/--version contract.
        if help_text is None:
            help_text = (
                "\x1b[1mFixture command description\x1b[0m\n\n"
                f"Usage: {name} [OPTIONS] <TARGET>\n\n"
                "Arguments:\n"
                "  <TARGET>  Remote destination\n\n"
                "Options:\n"
                "  -c, --config <PATH>  Read the selected configuration\n"
                "          and its pinned host identity\n"
                "  -h, --help           Print help\n"
                "  -V, --version        Print version\n"
            )
        output = f"{reported_name or name} {version}\n"
        script = (
            f"#!{sys.executable}\n"
            "import os, sys\n"
            "if os.environ.get('NO_COLOR') != '1':\n"
            "    raise SystemExit(98)\n"
            "if sys.argv[1:] == ['--version']:\n"
            f"    sys.stdout.write({output!r})\n"
            f"    raise SystemExit({version_exit})\n"
            "if sys.argv[1:] == ['--help']:\n"
            f"    sys.stdout.write({help_text!r})\n"
            f"    raise SystemExit({help_exit})\n"
            "raise SystemExit(99)\n"
        )
        producer = self.bins / name
        producer.write_text(script, encoding="utf-8")
        producer.chmod(0o755)

    def seed_manuals(self):
        self.man.mkdir()
        original = {}
        for name, section in PAGES:
            filename = f"{name}.{section}"
            original[filename] = f"maintained manual for {name}\n".encode()
            (self.man / filename).write_bytes(original[filename])
        original["evelin.conf.5"] = b"hand-written configuration manual\n"
        (self.man / "evelin.conf.5").write_bytes(original["evelin.conf.5"])
        return original

    def invoke(self):
        return subprocess.run(
            [sys.executable, str(self.script), str(self.bins)],
            env=self.env, capture_output=True, text=True, timeout=15,
        )

    def assert_manuals_unchanged(self, original):
        self.assertEqual({p.name for p in self.man.iterdir()}, set(original))
        for name, content in original.items():
            with self.subTest(manual=name):
                self.assertEqual((self.man / name).read_bytes(), content)

    def load_module(self):
        spec = importlib.util.spec_from_file_location("gen_man_fixture", self.script)
        module = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, "argv", [str(self.script), str(self.bins)]):
            spec.loader.exec_module(module)
        return module

    def test_import_does_not_create_output_directory(self):
        # Restoring import-time mkdir would mutate the fixture workspace.
        self.load_module()
        self.assertFalse(self.man.exists())

    def test_matching_workspace_and_binary_versions_render_current_manuals(self):
        # A hardcoded release label or lost clap sections breaks this output.
        original = self.seed_manuals()
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("generated 6 man pages", result.stdout)
        self.assertEqual({p.name for p in self.man.iterdir()}, set(original))
        for name, section in PAGES:
            with self.subTest(binary=name):
                page = (self.man / f"{name}.{section}").read_text(encoding="utf-8")
                self.assertIn(f".Dt {name.upper()} {section}\n", page)
                self.assertIn(".Op [OPTIONS] <TARGET>\n", page)
                self.assertIn(".Sh ARGUMENTS\n", page)
                self.assertIn(".It <TARGET>\nRemote destination\n", page)
                self.assertIn(".It -c, --config <PATH>\n", page)
                self.assertIn("Read the selected configuration and its pinned host identity\n", page)
                self.assertIn("evelin v8.7.6 post-quantum", page)
                self.assertNotIn("v1.4.0", page)
                self.assertNotIn("\x1b", page)
                self.assertIn(".Sh AUTHORS\n.An SecurityOps Aq Mt sac@securityops.co\n", page)
        self.assertEqual((self.man / "evelin.conf.5").read_bytes(), original["evelin.conf.5"])

    def test_late_wrong_binary_version_preserves_existing_manuals(self):
        # Skipping the selected binary's version check accepts stale output.
        original = self.seed_manuals()
        self.write_binary("evelin-multisig-verify", version="8.7.5")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("version", result.stderr.lower())
        self.assert_manuals_unchanged(original)

    def test_wrong_binary_identity_preserves_existing_manuals(self):
        # Matching just the version would accept the wrong selected program.
        original = self.seed_manuals()
        self.write_binary("evelin-multisig-verify", reported_name="different-command")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assert_manuals_unchanged(original)

    def test_late_missing_binary_preserves_existing_manuals(self):
        # Converting a missing producer to empty help used to publish a page.
        original = self.seed_manuals()
        (self.bins / "evelin-multisig-verify").unlink()
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assert_manuals_unchanged(original)

    def test_late_nonzero_help_with_valid_usage_preserves_existing_manuals(self):
        # A failed producer's apparently valid stdout must not become a manual.
        original = self.seed_manuals()
        self.write_binary("evelin-multisig-verify", help_exit=9)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assert_manuals_unchanged(original)

    def test_nonzero_version_with_correct_stdout_preserves_existing_manuals(self):
        # Accepting version stdout while ignoring its failure loses the guard.
        original = self.seed_manuals()
        self.write_binary("evelin-multisig-verify", version_exit=7)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assert_manuals_unchanged(original)

    def test_successful_help_without_usage_preserves_existing_manuals(self):
        # An empty or unrelated successful response cannot describe this CLI.
        for help_text in ("", "producer diagnostic only\n"):
            with self.subTest(help_text=help_text):
                self.write_binary("evelin-multisig-verify", help_text=help_text)
                if not self.man.exists():
                    original = self.seed_manuals()
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assert_manuals_unchanged(original)

    def test_oversized_version_preserves_existing_manuals(self):
        original = self.seed_manuals()
        self.write_binary("evelin-multisig-verify", version="8.7.6" + " " * 8192)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("output limit", result.stderr.lower())
        self.assert_manuals_unchanged(original)

    def test_oversized_help_preserves_existing_manuals(self):
        original = self.seed_manuals()
        self.write_binary("evelin-multisig-verify", help_text="Usage: evelin-multisig-verify [OPTIONS]\n" + "x" * (2 << 20))
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("output limit", result.stderr.lower())
        self.assert_manuals_unchanged(original)

    def test_stalled_producer_preserves_existing_manuals(self):
        for argument in ("--version", "--help"):
            with self.subTest(argument=argument):
                if not self.man.exists():
                    original = self.seed_manuals()
                self.write_binary("evelin-multisig-verify")
                path = self.bins / "evelin-multisig-verify"
                text = path.read_text().replace("import os, sys\n", "import os, sys, time\nif sys.argv[1:] == [" + repr(argument) + "]:\n    time.sleep(1)\n")
                path.write_text(text)
                module = self.load_module()
                with mock.patch.object(module, "PRODUCER_TIMEOUT", 0.25, create=True), mock.patch.object(sys, "argv", [str(self.script), str(self.bins)]):
                    with self.assertRaises(TimeoutError), redirect_stdout(io.StringIO()):
                        module.main()
                self.assert_manuals_unchanged(original)

    def test_eof_before_producer_exit_is_deadline_bounded(self):
        original = self.seed_manuals()
        self.write_binary("evelin-multisig-verify")
        path = self.bins / "evelin-multisig-verify"
        text = path.read_text().replace("import os, sys\n", "import os, sys, time\nif sys.argv[1:] == ['--version']:\n    sys.stdout.write('evelin-multisig-verify 8.7.6\\n')\n    sys.stdout.flush()\n    os.close(1)\n    os.close(2)\n    time.sleep(1)\n    raise SystemExit(0)\n")
        path.write_text(text)
        module = self.load_module()
        with mock.patch.object(module, "PRODUCER_TIMEOUT", 0.25, create=True), mock.patch.object(sys, "argv", [str(self.script), str(self.bins)]):
            with self.assertRaises(TimeoutError), redirect_stdout(io.StringIO()):
                module.main()
        self.assert_manuals_unchanged(original)

    @unittest.skipUnless(hasattr(os, "fork"), "Unix process-group producer cleanup")
    def test_descendant_holding_output_pipe_is_deadline_bounded(self):
        original = self.seed_manuals()
        self.write_binary("evelin-multisig-verify")
        path = self.bins / "evelin-multisig-verify"
        text = path.read_text().replace("import os, sys\n", "import os, sys, time\nif sys.argv[1:] == ['--version']:\n    child = os.fork()\n    if child == 0:\n        time.sleep(1)\n        os._exit(0)\n")
        path.write_text(text)
        module = self.load_module()
        with mock.patch.object(module, "PRODUCER_TIMEOUT", 0.25, create=True), mock.patch.object(sys, "argv", [str(self.script), str(self.bins)]):
            with self.assertRaises(TimeoutError), redirect_stdout(io.StringIO()):
                module.main()
        self.assert_manuals_unchanged(original)

    def test_late_render_failure_preserves_existing_manuals(self):
        # Publishing each render immediately changes earlier pages on failure.
        original = self.seed_manuals()
        module = self.load_module()
        real_render = module.render_mdoc

        def fail_last_render(name, *args, **kwargs):
            if name == "evelin-multisig-verify":
                raise RuntimeError("fixture late render failure")
            return real_render(name, *args, **kwargs)

        with mock.patch.object(module, "render_mdoc", side_effect=fail_last_render):
            with mock.patch.object(sys, "argv", [str(self.script), str(self.bins)]):
                with redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                    module.main()
        self.assert_manuals_unchanged(original)

    def test_late_staging_write_failure_preserves_existing_manuals(self):
        # Writing pages to their live destinations before staging all is unsafe.
        original = self.seed_manuals()
        module = self.load_module()
        real_write = Path.write_text

        def fail_last_write(path, *args, **kwargs):
            if path.name == "evelin-multisig-verify.1":
                raise OSError("fixture late staging write failure")
            return real_write(path, *args, **kwargs)

        with mock.patch.object(Path, "write_text", new=fail_last_write):
            with mock.patch.object(sys, "argv", [str(self.script), str(self.bins)]):
                with redirect_stdout(io.StringIO()), self.assertRaises(OSError):
                    module.main()
        self.assert_manuals_unchanged(original)


if __name__ == "__main__":
    unittest.main()
