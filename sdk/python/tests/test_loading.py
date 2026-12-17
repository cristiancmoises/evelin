# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Real-library loader regressions; run only in an isolated build environment.

EVELIN_TEST_LIB must name a separately built libevelin from this source.
The wrong-ABI fixture is compiled here from a single, inert C function.
No server, network connection or operator identity is used.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import uuid


SDK = Path(__file__).resolve().parents[1]
ROOT = SDK.parents[1]


def metadata_value(path, section, field):
    contents = path.read_text(encoding="utf-8")
    block = re.search(
        rf"(?ms)^\[{re.escape(section)}\]\s*\n(.*?)(?=^\[|\Z)", contents
    )
    if block is None:
        raise AssertionError(f"Missing metadata section {section}")
    value = re.search(rf'(?m)^{re.escape(field)}\s*=\s*"([^"]+)"', block[1])
    if value is None:
        raise AssertionError(f"Missing metadata field {section}.{field}")
    return value[1]


class NativeLoadingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.real_library = Path(os.environ["EVELIN_TEST_LIB"]).resolve(strict=True)
        cls.scratch = tempfile.TemporaryDirectory(prefix="evelin-python-loader-")
        cls.addClassCleanup(cls.scratch.cleanup)
        cls.work = Path(cls.scratch.name)
        compiler = os.environ.get("EVELIN_TEST_CC") or shutil.which("cc")
        if not compiler:
            raise AssertionError("A native C compiler is a loader-test prerequisite")
        cls.wrong_library = cls.work / "wrong-abi.so"
        fixture = (
            "/* SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial */\n"
            "#include <stdint.h>\n"
            "uint32_t evln_abi_version(void) { return UINT32_C(0x00020000); }\n"
        )
        compiler_env = {
            "PATH": os.environ["PATH"], "LC_ALL": "C",
            "TMPDIR": os.environ.get("TMPDIR", str(cls.work)),
        }
        compiled = subprocess.run(
            [compiler, "-shared", "-fPIC", "-x", "c", "-", "-o", str(cls.wrong_library)],
            input=fixture, text=True, env=compiler_env, capture_output=True,
            timeout=30,
        )
        if compiled.returncode != 0:
            raise AssertionError(
                f"Wrong-ABI native fixture compilation failed ({compiled.returncode})\n"
                f"stdout:\n{compiled.stdout}\nstderr:\n{compiled.stderr}"
            )
        cls.native_version = metadata_value(ROOT / "Cargo.toml", "workspace.package", "version")

    @contextmanager
    def library_path(self, path):
        previous = os.environ.get("EVELIN_LIB")
        os.environ["EVELIN_LIB"] = str(path)
        try:
            yield
        finally:
            if previous is None:
                os.environ.pop("EVELIN_LIB", None)
            else:
                os.environ["EVELIN_LIB"] = previous

    def fresh_module(self):
        spec = importlib.util.spec_from_file_location(
            "evelin_loading_test_" + uuid.uuid4().hex, SDK / "evelin/__init__.py"
        )
        module = importlib.util.module_from_spec(spec)
        with self.library_path(self.work / "not-installed.so"):
            spec.loader.exec_module(module)
        self.assertIsNone(module._lib)
        return module

    def identity(self):
        path = self.work / ("test-only-" + uuid.uuid4().hex + ".key")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii") as output:
            output.write("evelin-identity v1\n" + os.urandom(32).hex() + "\n")
        return path

    def pins(self, content):
        path = self.work / ("pins-" + uuid.uuid4().hex)
        path.write_text(content, encoding="utf-8")
        return path

    def test_import_without_native_library_remains_available(self):
        module = self.fresh_module()
        self.assertTrue(callable(module.Client))
        self.assertTrue(callable(module.libevelin_version))

    def test_runtime_package_version_matches_declared_metadata(self):
        module = self.fresh_module()
        self.assertEqual(module.__version__, metadata_value(SDK / "pyproject.toml", "project", "version"))

    def test_readme_metadata_refers_to_existing_source_document(self):
        readme = metadata_value(SDK / "pyproject.toml", "project", "readme")
        self.assertTrue((SDK / readme).is_file(), readme)

    def test_public_version_call_loads_a_library_that_appears_later(self):
        module = self.fresh_module()
        with self.library_path(self.real_library):
            self.assertEqual(module.libevelin_version(), self.native_version)

    def test_missing_library_does_not_poison_a_later_successful_load(self):
        module = self.fresh_module()
        with self.library_path(self.work / "still-not-installed.so"):
            with self.assertRaises(OSError):
                module.libevelin_version()
        self.assertIsNone(module._lib)
        with self.library_path(self.real_library):
            self.assertEqual(module.libevelin_version(), self.native_version)

    def test_wrong_abi_is_rejected_before_publication_and_can_be_corrected(self):
        module = self.fresh_module()
        with self.library_path(self.wrong_library):
            with self.assertRaisesRegex(RuntimeError, "ABI mismatch"):
                module._get_lib()
            self.assertIsNone(module._lib)
            with self.assertRaisesRegex(RuntimeError, "ABI mismatch"):
                module.libevelin_version()
        self.assertIsNone(module._lib)
        with self.library_path(self.real_library):
            self.assertEqual(module.libevelin_version(), self.native_version)

    def test_concurrent_first_loads_share_one_fully_bound_real_library(self):
        module = self.fresh_module()
        original_find = module._find_libevelin

        def slow_real_find():
            # Widen the race deterministically; discovery still opens the actual
            # separately built library, without a fake native API or signatures.
            time.sleep(0.03)
            return original_find()

        module._find_libevelin = slow_real_find
        start = threading.Barrier(8)

        def load():
            start.wait(timeout=5)
            return module._get_lib()

        with self.library_path(self.real_library):
            with ThreadPoolExecutor(max_workers=8) as executor:
                futures = [executor.submit(load) for _ in range(8)]
                libraries = [future.result(timeout=5) for future in futures]
        self.assertEqual(len({id(library) for library in libraries}), 1)
        for library in libraries:
            # Real native calls check both the integer ABI and string-pointer ABI.
            self.assertEqual(library.evln_abi_version(), 1 << 16)
            self.assertEqual(library.evln_version_string(), self.native_version.encode())

    def test_late_load_supports_real_client_handles_and_idempotent_close(self):
        module = self.fresh_module()
        identity = self.identity()
        pins = self.pins("# test-only allowed identity\n" + "a" * 64 + " # pin\n")
        with self.library_path(self.real_library):
            for _ in range(3):
                with module.Client(identity=identity, known_hosts=pins) as client:
                    self.assertIsInstance(client._handle, ctypes.c_void_p)
                    self.assertIsNotNone(client._handle.value)
                self.assertIsNone(client._handle)
                client.close()

    def test_late_load_reports_real_trust_and_identity_errors(self):
        module = self.fresh_module()
        identity = self.identity()
        malformed = self.pins("a" * 64 + "\ninvalid\n")
        with self.library_path(self.real_library):
            with self.assertRaises(module.EvelinError) as rejected:
                module.Client(identity=identity, known_hosts=malformed)
            self.assertEqual(rejected.exception.code, 8)
            self.assertIsInstance(rejected.exception.errstr, str)
            with self.assertRaises(module.EvelinError) as missing_identity:
                module.Client(identity=self.work / "missing.key")
            self.assertEqual(missing_identity.exception.code, 3)
            with module.Client(identity=identity) as client:
                with self.assertRaises(module.EvelinError) as unpinned:
                    client.connect("no-dial.invalid", 9, timeout_ms=1)
                self.assertEqual(unpinned.exception.code, 8)


if __name__ == "__main__":
    unittest.main()
