# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Synthetic archive/staging boundary regressions; binaries are never executed."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

from archive_fixtures import open_zupt_tar

ROOT = Path(__file__).resolve().parents[2]


class ReleaseStagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evelin-stage-test-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.repo = self.work / "source"
        (self.repo / "scripts").mkdir(parents=True)
        for name in ("release_support.py", "release_archive.py", "package-release.py", "install-native.py", "generate-release-notices.py", "runtime-notices.py"):
            shutil.copyfile(ROOT / "scripts" / name, self.repo / "scripts" / name)
        for name in ("release-manifest.json", "archive-payload.json", "runtime-notice-targets.json"):
            path = self.repo / "packaging" / name
            path.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / "packaging" / name, path)
        self.manifest = json.loads((self.repo / "packaging/release-manifest.json").read_text())
        payload = json.loads((self.repo / "packaging/archive-payload.json").read_text())
        paths = [name for category in ("documentation", "examples", "manuals") for name in payload[category]]
        paths += ["packaging/completions/" + name for name in ("evelin-client.fish", "evelin-server.fish", "ev.fish", "evelin.bash")]
        paths += ["crates/evelin-capi/include/evelin.h", ".cargo/config.toml", "rust-toolchain.toml"]
        for name in paths:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"Public synthetic fixture; no actual keys or executable code.\n")
        (self.repo / "Cargo.toml").write_text('[workspace.package]\nversion="' + self.manifest["version"] + '"\n')
        (self.repo / "Cargo.lock").write_text('[[package]]\nname="example"\nversion="1.2.3"\nsource="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="' + "1" * 64 + '"\n')
        self.crate = self.repo / "vendor/example-1.2.3"
        self.crate.mkdir(parents=True)
        (self.crate / "Cargo.toml").write_bytes(b'[package]\nname="example"\nversion="1.2.3"\nlicense-file="terms/legal.txt"\n')
        (self.crate / "terms").mkdir()
        self.license = b"Exact synthetic copyright and permission fixture\r\n"
        (self.crate / "terms/legal.txt").write_bytes(self.license)
        (self.crate / "LICENSE").write_bytes(b"Separately named license fixture\n")
        self.checksum()
        (self.repo / "bin").mkdir()
        for platform in self.manifest["platforms"].values():
            for name in platform["binaries"] + platform["libraries"]:
                (self.repo / "bin" / name).write_bytes(b"Synthetic fixture, never executed\n")
        (self.repo / "runtime").mkdir()
        content = b"Synthetic runtime attribution fixture; no real compiler or release.\r\n"
        (self.repo / "runtime/NOTICE").write_bytes(content)
        self.runtime = {"schema_version": 1, "status": "COLLECTED", "profile": "synthetic-test-only",
                        "target": "x86_64-unknown-linux-musl", "compiler": {"version": "1.93.0", "commit": "0" * 40},
                        "linkage": {"libc": "static"},
                        "sources": [{"id": "fixture", "origin": "synthetic:local-test", "version": "0",
                                     "scope": "Synthetic test data; no actual source redistribution", "sha256": hashlib.sha256(content).hexdigest()}],
                        "files": [{"path": "NOTICE", "source_id": "fixture", "sha256": hashlib.sha256(content).hexdigest(),
                                   "roles": ["rust-project", "rust-std-registry", "compiler-builtins", "crt", "libc-static"]}]}
        self.save_runtime()

    def save_runtime(self):
        (self.repo / "runtime.json").write_text(json.dumps(self.runtime, indent=2) + "\n")

    def checksum(self):
        files = {str(p.relative_to(self.crate)): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in self.crate.rglob("*") if p.is_file() and p.name != ".cargo-checksum.json"}
        (self.crate / ".cargo-checksum.json").write_text(json.dumps({"package": "1" * 64, "files": files}))

    def invoke(self, kind, name="output", platform="linux-x86_64-musl", env=None):
        output = self.work / name
        args = ["--vendor-dir", str(self.repo / "vendor")]
        runtime_args = ["--runtime-manifest", str(self.repo / "runtime.json"), "--runtime-dir", str(self.repo / "runtime")]
        if kind == "notices":
            script = "generate-release-notices.py"
            args += ["--output", str(output)]
        elif kind == "native":
            script = "install-native.py"
            args += ["--bin-dir", str(self.repo / "bin"), "--destdir", str(output), "--component", "client"]
            args += runtime_args + ["--target", "x86_64-unknown-linux-musl", "--rust-version", "1.93.0", "--rust-commit", "0" * 40]
        elif kind == "runtime":
            script = "runtime-notices.py"
            args = runtime_args + ["--target", "x86_64-unknown-linux-musl", "--rust-version", "1.93.0", "--rust-commit", "0" * 40, "--output", str(output)]
        else:
            script = "package-release.py"
            args += ["--bin-dir", str(self.repo / "bin"), "--platform", platform, "--out", str(output),
                     "--toolchain", "1.93.0 synthetic", "--source-commit", "0" * 40,
                     "--build-environment", "synthetic test; no actual build", "--validation", "BUILD_ONLY"]
            args += runtime_args
        return subprocess.run([sys.executable, str(self.repo / "scripts" / script), *args],
                              capture_output=True, text=True, timeout=20, env=env)

    def assert_rejected_by_all(self):
        for kind in ("notices", "native", "archive"):
            with self.subTest(kind=kind):
                result = self.invoke(kind, kind)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                output = self.work / kind
                self.assertFalse(output.is_file())
                self.assertFalse(output.is_dir() and list(output.iterdir()))

    def test_notice_and_manifest_tampering_rejected_by_all_consumers(self):
        for name in ("LICENSE", "terms/legal.txt", "Cargo.toml"):
            with self.subTest(name=name):
                path = self.crate / name
                old = path.read_bytes()
                path.write_bytes(old + b"\n# altered bytes\n")
                self.assert_rejected_by_all()
                path.write_bytes(old)

    def test_missing_duplicate_and_unlocked_vendor_crates_rejected(self):
        copy = self.repo / "vendor/duplicate"
        shutil.copytree(self.crate, copy)
        self.assert_rejected_by_all()
        shutil.rmtree(copy)
        manifest = self.crate / "Cargo.toml"
        manifest.write_bytes(manifest.read_bytes().replace(b'1.2.3', b'1.2.4'))
        self.checksum()
        self.assert_rejected_by_all()
        shutil.rmtree(self.crate)
        self.assert_rejected_by_all()

    def test_notice_symlink_and_declared_escape_rejected(self):
        outside = self.work / "outside.txt"
        outside.write_bytes(self.license)
        path = self.crate / "terms/legal.txt"
        path.unlink()
        path.symlink_to(outside)
        self.assert_rejected_by_all()
        path.unlink()
        path.write_bytes(self.license)
        manifest = self.crate / "Cargo.toml"
        manifest.write_bytes(manifest.read_bytes().replace(b'terms/legal.txt', b'../outside.txt'))
        self.checksum()
        self.assert_rejected_by_all()

    def test_symlinked_vendor_directory_is_rejected(self):
        original = self.work / "external-crate"
        self.crate.rename(original)
        self.crate.symlink_to(original, target_is_directory=True)
        self.assert_rejected_by_all()

    def test_staging_symlink_components_and_leaf_cannot_write_outside(self):
        for suffix in ("", "usr", "usr/bin/evelin-client"):
            with self.subTest(suffix=suffix):
                name = "stage-" + str(len(suffix))
                target = self.work / name / suffix
                outside = self.work / (name + "-external")
                if suffix.endswith("evelin-client"):
                    outside.write_bytes(b"external sentinel")
                else:
                    outside.mkdir()
                target.parent.mkdir(parents=True, exist_ok=True)
                target.symlink_to(outside, target_is_directory=outside.is_dir())
                result = self.invoke("native", name)
                self.assertEqual(result.returncode, 2, result.stderr)
                if outside.is_dir():
                    self.assertEqual(list(outside.iterdir()), [])
                else:
                    self.assertEqual(outside.read_bytes(), b"external sentinel")

    def test_staging_replaces_hardlink_without_modifying_external_inode(self):
        outside = self.work / "external-binary"
        outside.write_bytes(b"external sentinel")
        outside.chmod(0o600)
        target = self.work / "stage/usr/bin/evelin-client"
        target.parent.mkdir(parents=True)
        os.link(outside, target)
        for attempt in range(2):
            result = self.invoke("native", "stage")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(outside.read_bytes(), b"external sentinel")
            self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o600)
            self.assertEqual(target.read_bytes(), (self.repo / "bin/evelin-client").read_bytes())
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)
        notice = self.work / "stage/usr/share/doc/evelin-client/third-party/example-1.2.3/terms/legal.txt"
        self.assertEqual(notice.read_bytes(), self.license)

    def test_archive_output_directory_or_ancestor_symlink_cannot_write_outside(self):
        outside = self.work / "outside-archive-output"
        outside.mkdir()
        for suffix in ("", "/nested"):
            link = self.work / "linked-archive-output"
            link.symlink_to(outside, target_is_directory=True)
            result = self.invoke("archive", "linked-archive-output" + suffix)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(list(outside.iterdir()), [])
            link.unlink()

    def test_archives_preserve_notices_alias_and_only_declared_public_payload(self):
        for name in ("docs/en/untracked-private-fixture.md", "examples/scratch.toml", "man/scratch.1"):
            (self.repo / name).write_bytes(b"Synthetic private marker; never a real secret\n")
        result = self.invoke("archive", "archive")
        self.assertEqual(result.returncode, 0, result.stderr)
        with open_zupt_tar(next((self.work / "archive").glob("*.zupt"))) as archive:
            members = {p.name.split("/", 1)[1]: p for p in archive.getmembers() if "/" in p.name}
            self.assertFalse(any("scratch" in name or "private-fixture" in name for name in members))
            self.assertTrue(members["share/man/man1/ev.1"].issym())
            self.assertEqual(members["share/man/man1/ev.1"].linkname, "evelin-client.1")
            notice = members["share/doc/evelin/third-party/example-1.2.3/terms/legal.txt"]
            self.assertEqual(archive.extractfile(notice).read(), self.license)
            for helper in ("evelin-fixed-export-pg-dump", "evelin-fixed-export-forgejo-tar", "evelin-fixed-export-forgejo-tar-validator", "evelin-sandbox-probe", "evelin-seccomp-probe"):
                self.assertIn(f"bin/{helper}", members)
                self.assertIn(f"share/man/man1/{helper}.1", members)

    def test_zupt_round_trip_preserves_executable_modes_aliases_and_exact_notice_bytes(self):
        result = self.invoke("archive", "zupt-output")
        self.assertEqual(result.returncode, 0, result.stderr)
        base = "evelin-v" + self.manifest["version"] + "-linux-x86_64-musl"
        archive_path = self.work / "zupt-output" / (base + ".zupt")
        self.assertTrue(archive_path.is_file(), "release archives must use the genuine .zupt format")
        self.assertEqual({path.name for path in archive_path.parent.iterdir()},
                         {base + ".zupt", base + ".zupt.sha256"})
        tool = shutil.which("zupt")
        self.assertIsNotNone(tool, "zupt is a release archive test prerequisite")
        for command in ([tool, "test", str(archive_path)],
                        [tool, "extract", "-o", str(self.work / "zupt-extracted"), str(archive_path)]):
            checked = subprocess.run(command, capture_output=True, text=True, timeout=20)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        extracted = self.work / "zupt-extracted"
        self.assertEqual({path.name for path in extracted.iterdir()}, {base + ".tar"})
        with tarfile.open(extracted / (base + ".tar"), "r:") as payload:
            members = {member.name: member for member in payload.getmembers()}
            binary = members[base + "/bin/evelin-client"]
            self.assertEqual(binary.mode, 0o755)
            self.assertEqual(payload.extractfile(binary).read(), (self.repo / "bin/evelin-client").read_bytes())
            alias = members[base + "/bin/ev"]
            self.assertTrue(alias.issym())
            self.assertEqual(alias.linkname, "evelin-client")
            self.assertEqual(members[base + "/share/man/man1/ev.1"].linkname, "evelin-client.1")
            self.assertEqual(payload.extractfile(base + "/share/doc/evelin/third-party/example-1.2.3/terms/legal.txt").read(),
                             self.license)
            self.assertTrue(all(member.uid == member.gid == member.mtime == 0 for member in members.values()))
        expected = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        self.assertEqual(archive_path.with_name(archive_path.name + ".sha256").read_text(),
                         expected + "  " + archive_path.name + "\n")

    def test_existing_zupt_archive_is_never_replaced(self):
        output = self.work / "existing-zupt"
        output.mkdir()
        archive = output / ("evelin-v" + self.manifest["version"] + "-linux-x86_64-musl.zupt")
        archive.write_bytes(b"Existing reviewed archive fixture; never executed.\n")
        before = archive.read_bytes()
        result = self.invoke("archive", "existing-zupt")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("refusing to overwrite", result.stderr)
        self.assertEqual(archive.read_bytes(), before)
        self.assertEqual(list(output.iterdir()), [archive])

    def failing_zupt_environment(self, fault):
        tool = shutil.which("zupt")
        self.assertIsNotNone(tool, "zupt is a release archive test prerequisite")
        tools = self.work / ("tools-" + fault)
        tools.mkdir()
        wrapper = tools / "zupt"
        wrapper.write_text(
            "#!" + sys.executable + "\n"
            "import pathlib, subprocess, sys\n"
            "fault = " + repr(fault) + "\n"
            "if fault == 'integrity' and sys.argv[1] == 'test':\n"
            "    sys.exit(7)\n"
            "result = subprocess.run([" + repr(tool) + ", *sys.argv[1:]])\n"
            "mutations = {'version': 7, 'encrypted': 8, 'reserved-header': 52, 'trailer': -1}\n"
            "if result.returncode == 0 and fault in mutations and sys.argv[1] == 'compress':\n"
            "    path = pathlib.Path(sys.argv[-2])\n"
            "    data = bytearray(path.read_bytes())\n"
            "    data[mutations[fault]] ^= 1\n"
            "    path.write_bytes(data)\n"
            "if result.returncode == 0 and fault == 'round-trip' and sys.argv[1] == 'extract':\n"
            "    option = '--output' if '--output' in sys.argv else '-o'\n"
            "    output = pathlib.Path(sys.argv[sys.argv.index(option) + 1])\n"
            "    for payload in output.glob('*.tar'):\n"
            "        with payload.open('ab') as target:\n"
            "            target.write(b'Changed extraction fixture')\n"
            "sys.exit(result.returncode)\n")
        wrapper.chmod(0o755)
        return {"PATH": str(tools) + os.pathsep + os.environ["PATH"], "LC_ALL": "C"}

    def test_zupt_integrity_failure_cannot_publish_archive_or_checksum(self):
        result = self.invoke("archive", "failed-integrity", env=self.failing_zupt_environment("integrity"))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("zupt test failed with exit code 7", result.stderr)
        output = self.work / "failed-integrity"
        self.assertFalse(output.exists() and list(output.iterdir()))

    def test_zupt_extraction_mismatch_cannot_publish_archive_or_checksum(self):
        result = self.invoke("archive", "failed-round-trip", env=self.failing_zupt_environment("round-trip"))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Zupt extraction differs from the original tar payload", result.stderr)
        output = self.work / "failed-round-trip"
        self.assertFalse(output.exists() and list(output.iterdir()))

    def assert_mutated_zupt_rejected(self, fault):
        name = "rejected-" + fault
        result = self.invoke("archive", name, env=self.failing_zupt_environment(fault))
        self.assertEqual(result.returncode, 2, result.stderr)
        diagnostic = {
            "version": "unsupported Zupt release header or format version",
            "encrypted": "only ordinary unencrypted Zupt release headers may be normalized",
            "reserved-header": "only ordinary unencrypted Zupt release headers may be normalized",
            "trailer": "original Zupt archive integrity trailer differs",
        }[fault]
        self.assertIn(diagnostic, result.stderr)
        output = self.work / name
        self.assertFalse(output.exists() and list(output.iterdir()))

    def test_zupt_wrong_version_cannot_publish_archive_or_checksum(self):
        self.assert_mutated_zupt_rejected("version")

    def test_zupt_encrypted_header_cannot_publish_archive_or_checksum(self):
        self.assert_mutated_zupt_rejected("encrypted")

    def test_zupt_reserved_header_cannot_publish_archive_or_checksum(self):
        self.assert_mutated_zupt_rejected("reserved-header")

    def test_zupt_modified_trailer_cannot_publish_archive_or_checksum(self):
        self.assert_mutated_zupt_rejected("trailer")

    def test_windows_archive_rejects_mislabeled_executables(self):
        self.runtime["target"] = "x86_64-pc-windows-gnu"
        self.runtime["linkage"]["libc"] = "system"
        self.runtime["files"][0]["roles"].append("mingw-runtime")
        (self.repo / "runtime.json").write_text(json.dumps(self.runtime))
        result = self.invoke("archive", platform="windows-x86_64")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Windows executable", result.stderr)
        self.assertFalse(any((self.work / "output").iterdir()))

    def test_public_payload_symlink_is_rejected(self):
        path = self.repo / "examples/client.toml"
        path.unlink()
        outside = self.work / "private-config"
        outside.write_text("Synthetic private marker\n")
        path.symlink_to(outside)
        result = self.invoke("archive")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("symlink", result.stderr)

    def test_valid_generator_keeps_exact_nonstandard_license_bytes(self):
        result = self.invoke("notices")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"--- terms/legal.txt (exact source bytes) ---\n" + self.license,
                      (self.work / "output").read_bytes())

    def test_archive_payload_and_historical_matrix_are_explicit(self):
        manifest = self.manifest
        self.assertEqual(len(manifest["artifacts"]), 42)
        self.assertEqual(len({p["name"] for p in manifest["artifacts"]}), 42)
        libraries = {"linux-x86_64-musl": ["libevelin.a"], "linux-aarch64-gnu-client": [],
                     "android-aarch64": ["libevelin.a", "libevelin.so"],
                     "freebsd14-amd64": ["libevelin.a", "libevelin.so"],
                     "macos-x86_64": ["libevelin.a", "libevelin.dylib"],
                     "macos-aarch64": ["libevelin.a", "libevelin.dylib"], "windows-x86_64": []}
        self.assertEqual({k: p["libraries"] for k, p in manifest["platforms"].items()}, libraries)

    def assert_runtime_rejected(self):
        for kind in ("runtime", "native", "archive"):
            with self.subTest(kind=kind):
                result = self.invoke(kind, kind)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                output = self.work / kind
                self.assertFalse(output.is_file())
                self.assertFalse(output.is_dir() and list(output.iterdir()))

    def test_runtime_profile_must_match_actual_target_version_commit_and_linkage(self):
        original = json.dumps(self.runtime)
        for field, value in (("status", "NOT_BUILT"), ("target", "x86_64-apple-darwin")):
            self.runtime = json.loads(original)
            self.runtime[field] = value
            self.save_runtime()
            self.assert_runtime_rejected()
        for field, value in (("version", "1.92.0"), ("commit", "wrong")):
            self.runtime = json.loads(original)
            self.runtime["compiler"][field] = value
            self.save_runtime()
            self.assert_runtime_rejected()
        self.runtime = json.loads(original)
        self.runtime["linkage"]["libc"] = "dynamic"
        self.save_runtime()
        result = self.invoke("archive", "archive")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("linkage", result.stderr)

    def test_runtime_missing_coverage_and_source_provenance_rejected(self):
        original = json.dumps(self.runtime)
        for role in self.runtime["files"][0]["roles"][:]:
            self.runtime = json.loads(original)
            self.runtime["files"][0]["roles"].remove(role)
            self.save_runtime()
            self.assert_runtime_rejected()
        self.runtime = json.loads(original)
        self.runtime["files"][0]["source_id"] = "unknown"
        self.save_runtime()
        self.assert_runtime_rejected()
        self.runtime = json.loads(original)
        self.runtime["sources"][0]["sha256"] = "not-an-artifact-hash"
        self.save_runtime()
        self.assert_runtime_rejected()

    def test_runtime_tampering_missing_extra_and_symlink_files_rejected(self):
        path = self.repo / "runtime/NOTICE"
        old = path.read_bytes()
        path.write_bytes(old + b"tamper")
        self.assert_runtime_rejected()
        path.unlink()
        self.assert_runtime_rejected()
        outside = self.work / "outside-notice"
        outside.write_bytes(old)
        path.symlink_to(outside)
        self.assert_runtime_rejected()
        path.unlink()
        path.write_bytes(old)
        (self.repo / "runtime/unexpected").write_bytes(b"not in reviewed input")
        self.assert_runtime_rejected()

    def test_runtime_escape_duplicate_and_empty_notice_rejected(self):
        original = json.dumps(self.runtime)
        self.runtime["files"][0]["path"] = "../runtime/NOTICE"
        self.save_runtime()
        self.assert_runtime_rejected()
        self.runtime = json.loads(original)
        self.runtime["files"].append(dict(self.runtime["files"][0]))
        self.save_runtime()
        self.assert_runtime_rejected()
        self.runtime = json.loads(original)
        (self.repo / "runtime/NOTICE").write_bytes(b"")
        self.runtime["files"][0]["sha256"] = hashlib.sha256(b"").hexdigest()
        self.save_runtime()
        self.assert_runtime_rejected()

    def test_runtime_flat_output_preserves_exact_bytes_and_never_overwrites(self):
        result = self.invoke("runtime", "rendered")
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.work / "rendered"
        self.assertEqual({p.name for p in output.iterdir()}, {"RUNTIME-NOTICES.txt", "RUNTIME-NOTICES.json"})
        expected = {p.name: p.read_bytes() for p in output.iterdir()}
        self.assertEqual(expected["RUNTIME-NOTICES.json"], (self.repo / "runtime.json").read_bytes())
        self.assertIn((self.repo / "runtime/NOTICE").read_bytes(), expected["RUNTIME-NOTICES.txt"])
        result = self.invoke("runtime", "rendered")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()}, expected)
        result = self.invoke("native", "staged")
        self.assertEqual(result.returncode, 0, result.stderr)
        native = self.work / "staged/usr/share/doc/evelin-client/third-party-runtime"
        self.assertEqual({p.name: p.read_bytes() for p in native.iterdir()}, expected)
        result = self.invoke("archive", "archived")
        self.assertEqual(result.returncode, 0, result.stderr)
        with open_zupt_tar(next((self.work / "archived").glob("*.zupt"))) as archive:
            actual = {Path(p.name).name: archive.extractfile(p).read() for p in archive.getmembers()
                      if p.isfile() and "/third-party-runtime/" in p.name}
        self.assertEqual(actual, expected)

    def test_runtime_output_symlink_cannot_write_outside(self):
        outside = self.work / "outside-runtime"
        outside.mkdir()
        (self.work / "rendered").symlink_to(outside, target_is_directory=True)
        result = self.invoke("runtime", "rendered")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(list(outside.iterdir()), [])

    def test_generator_supplement_does_not_change_cargo_notice_bytes(self):
        plain = self.invoke("notices", "cargo-only.txt")
        self.assertEqual(plain.returncode, 0, plain.stderr)
        command = [sys.executable, str(self.repo / "scripts/generate-release-notices.py"),
                   "--vendor-dir", str(self.repo / "vendor"), "--output", str(self.work / "combined-cargo.txt"),
                   "--runtime-manifest", str(self.repo / "runtime.json"), "--runtime-dir", str(self.repo / "runtime"),
                   "--runtime-output", str(self.work / "supplement"), "--target", "x86_64-unknown-linux-musl",
                   "--rust-version", "1.93.0", "--rust-commit", "0" * 40]
        combined = subprocess.run(command, capture_output=True, text=True, timeout=20)
        self.assertEqual(combined.returncode, 0, combined.stderr)
        self.assertEqual((self.work / "combined-cargo.txt").read_bytes(), (self.work / "cargo-only.txt").read_bytes())
        self.assertEqual({p.name for p in (self.work / "supplement").iterdir()}, {"RUNTIME-NOTICES.txt", "RUNTIME-NOTICES.json"})


if __name__ == "__main__":
    unittest.main()
