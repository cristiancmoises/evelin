# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Black-box regression tests for release tooling; no network or signing keys."""

from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash")


class DetachedSignatureTests(unittest.TestCase):
    def test_dry_run_never_writes_a_signature(self):
        with tempfile.TemporaryDirectory(prefix="evelin-sign-test-") as tmp:
            sbom = Path(tmp) / "sbom.json"
            sbom.write_text('{}\n')
            env = {"PATH": os.environ["PATH"], "LC_ALL": "C"}
            env.update(EVELIN_DRY_RUN="1")
            result = subprocess.run([BASH, str(ROOT / "scripts/sign-sbom.sh"), str(sbom)],
                                    env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(Path(str(sbom) + ".sig").exists())

    def test_failed_signing_preserves_existing_signature(self):
        with tempfile.TemporaryDirectory(prefix="evelin-sign-test-") as tmp:
            root = Path(tmp)
            sbom = root / "sbom.json"
            sbom.write_text('{}\n')
            signature = root / "sbom.json.sig"
            signature.write_bytes(b"previous signature")
            env = {"PATH": os.environ["PATH"], "LC_ALL": "C"}
            env.update(EVELIN_RELEASE_KEY=str(root / "missing-key"))
            result = subprocess.run([BASH, str(ROOT / "scripts/sign-sbom.sh"), str(sbom)],
                                    env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertEqual(signature.read_bytes(), b"previous signature")

    def test_detached_signature_authenticates_exact_sbom_bytes(self):
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl, "openssl is a signing-test prerequisite")
        with tempfile.TemporaryDirectory(prefix="evelin-sign-test-") as tmp:
            root = Path(tmp)
            key, public, sbom = (root / name for name in ("test-only.pem", "public.pem", "sbom.json"))
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(key)],
                           check=True, capture_output=True, timeout=10)
            key.chmod(0o600)
            subprocess.run([openssl, "pkey", "-in", str(key), "-pubout", "-out", str(public)],
                           check=True, capture_output=True, timeout=10)
            sbom.write_text('{"test":"ephemeral signing identity"}\n')
            env = {"PATH": os.environ["PATH"], "LC_ALL": "C", "EVELIN_RELEASE_KEY": str(key)}
            result = subprocess.run([BASH, str(ROOT / "scripts/sign-sbom.sh"), str(sbom)],
                                    env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            signature = root / "sbom.json.sig"
            self.assertEqual(len(signature.read_bytes()), 64)
            command = [openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(public),
                       "-rawin", "-in", str(sbom), "-sigfile", str(signature)]
            valid = subprocess.run(command, capture_output=True, timeout=10)
            self.assertEqual(valid.returncode, 0, valid.stderr)
            sbom.write_text('{"test":"changed"}\n')
            changed = subprocess.run(command, capture_output=True, timeout=10)
            self.assertNotEqual(changed.returncode, 0)
            self.assertEqual(list(root.glob("*.tmp.*")), [])


class SourceInventoryTests(unittest.TestCase):
    def test_version_registry_digest_and_licenses_come_from_source_inputs(self):
        with tempfile.TemporaryDirectory(prefix="evelin-sbom-test-") as tmp:
            root = Path(tmp)
            manifest, lock, metadata = (root / name for name in ("Cargo.toml", "Cargo.lock", "metadata.json"))
            manifest.write_text('[workspace.package]\nversion = "8.7.6"\n')
            source = "registry+https://github.com/rust-lang/crates.io-index"
            checksum = "1" * 64
            lock.write_text(
                f'[[package]]\nname = "example"\nversion = "1.2.3"\nsource = "{source}"\nchecksum = "{checksum}"\n'
            )
            metadata.write_text(json.dumps({"packages": [{"name": "example", "version": "1.2.3", "source": source, "license": "MIT"}]}))
            command = [sys.executable, str(ROOT / "scripts/generate-sbom.py"),
                       "--manifest-path", str(manifest), "--lockfile", str(lock), "--metadata-json", str(metadata)]
            result = json.loads(subprocess.check_output(command, text=True, timeout=10))
            self.assertEqual(result["metadata"]["component"]["version"], "8.7.6")
            self.assertEqual(result["components"][0]["hashes"][0]["content"], checksum)
            self.assertEqual(result["components"][0]["licenses"], [{"expression": "MIT"}])
            properties = {p["name"]: p["value"] for p in result["metadata"]["properties"]}
            self.assertEqual(properties["evelin:cargo-lock-sha256"], hashlib.sha256(lock.read_bytes()).hexdigest())
            self.assertEqual(result, json.loads(subprocess.check_output(command, text=True, timeout=10)))
            manifest.write_text('[workspace.package]\nversion = "8.7.7"\n')
            changed = json.loads(subprocess.check_output(command, text=True, timeout=10))
            self.assertNotEqual(result["serialNumber"], changed["serialNumber"])


class MultisigVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evelin-release-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tools = self.root / "bin"
        self.tools.mkdir()
        for name in ("awk", "mktemp", "wc", "basename", "rm", "rmdir", "cat", "head"):
            source = shutil.which(name)
            self.assertIsNotNone(source, f"test prerequisite missing: {name}")
            (self.tools / name).symlink_to(source)
        self.signatures = self.root / "signatures"
        self.signatures.mkdir()
        self.keys = self.root / "keys"
        self.keys.mkdir()
        self.policy = self.root / "signers.toml"
        self.policy.write_text(
            '[policy]\nm = 1\nn = 1\nmin_jurisdictions = 1\n\n'
            '[[signers]]\nslot = 1\njurisdiction = "BR"\nstatus = "active"\n'
            f'fingerprint = "{"0" * 64}"\n'
        )
        (self.signatures / "MANIFEST").write_bytes(
            b"# Evelin v-test release manifest (SHA256SUMS format)\n"
        )
        (self.signatures / "1.sig").write_bytes(b"invalid signature\n")
        (self.keys / "1.pk").write_bytes(b"invalid public key\n")

    def invoke(self, *args):
        return subprocess.run(
            [BASH, str(ROOT / "scripts/multisig-verify.sh"), *args],
            env={"PATH": str(self.tools), "LC_ALL": "C", "TMPDIR": str(self.root)},
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def verify(self):
        return self.invoke(
            "--tag", "v-test", "--signers", str(self.policy),
            "--signatures", str(self.signatures), "--keys", str(self.keys),
        )

    def install_accepting_verifier(self):
        verifier = self.tools / "evelin-multisig-verify"
        verifier.write_text("#!/bin/sh\nexit 0\n")
        verifier.chmod(0o755)

    def test_missing_crypto_verifier_never_accepts_signature_presence(self):
        result = self.verify()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("required but was not found", result.stderr)
        self.assertNotIn("verified for", result.stdout)

    def test_invalid_signature_rejected_by_real_verifier(self):
        verifier = shutil.which("evelin-multisig-verify")
        if verifier is None:
            self.skipTest("build or install evelin-multisig-verify to exercise cryptography")
        (self.tools / "evelin-multisig-verify").symlink_to(verifier)
        result = self.verify()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("CRYPTO FAIL", result.stderr)
        self.assertNotIn("verified for", result.stdout)

    def test_missing_option_argument_reports_usage(self):
        for flag in ("--tag", "--signers", "--signatures", "--keys"):
            with self.subTest(flag=flag):
                result = self.invoke(flag)
                self.assertEqual(result.returncode, 3)
                self.assertIn("Usage:", result.stderr)

    def test_manifest_release_identity_must_match_requested_tag(self):
        self.install_accepting_verifier()
        (self.signatures / "MANIFEST").write_bytes(
            b"# Evelin v-old release manifest (SHA256SUMS format)\n"
        )
        result = self.verify()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("manifest release tag", result.stderr)
        self.assertNotIn("verified for", result.stdout)

    def test_noncanonical_slot_alias_cannot_add_a_vote(self):
        self.install_accepting_verifier()
        self.policy.write_text(
            '[policy]\nm = 3\nn = 3\nmin_jurisdictions = 2\n\n'
            '[[signers]]\nslot = 1\njurisdiction = "BR"\nstatus = "active"\n'
            f'fingerprint = "{"0" * 64}"\n\n'
            '[[signers]]\nslot = 2\njurisdiction = "US"\nstatus = "active"\n'
            f'fingerprint = "{"1" * 64}"\n'
        )
        (self.signatures / "2.sig").write_bytes(b"validity delegated to fixture\n")
        (self.keys / "2.pk").write_bytes(b"fixture key\n")
        (self.signatures / "01.sig").write_bytes(b"alias of slot one\n")
        (self.keys / "01.pk").write_bytes(b"alias key\n")

        result = self.verify()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("noncanonical signature slot", result.stderr)
        self.assertNotIn("verified for", result.stdout)

    def test_oversized_manifest_is_rejected_before_crypto(self):
        self.install_accepting_verifier()
        (self.signatures / "MANIFEST").write_bytes(
            b"# Evelin v-test release manifest (SHA256SUMS format)\n"
            + b"x" * (1024 * 1024)
        )
        result = self.verify()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("manifest exceeds", result.stderr)
        self.assertNotIn("verified for", result.stdout)


class ArchiveContractTests(unittest.TestCase):
    def invoke(self, root, platform):
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts/package-release.py"),
             "--bin-dir", str(root / "bin"), "--vendor-dir", str(root / "vendor"),
             "--runtime-manifest", str(root / "runtime.json"), "--runtime-dir", str(root / "runtime"),
             "--platform", platform, "--out", str(root / "out"),
             "--toolchain", "test fixture", "--source-commit", "0" * 40,
             "--build-environment", "synthetic fixture, not a release", "--validation", "BUILD_ONLY"],
            capture_output=True, text=True, timeout=10)

    def test_missing_historical_library_blocks_archive(self):
        manifest = json.loads((ROOT / "packaging/release-manifest.json").read_text())
        with tempfile.TemporaryDirectory(prefix="evelin-archive-test-") as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            for name in manifest["platforms"]["linux-x86_64-musl"]["binaries"]:
                (root / "bin" / name).write_bytes(b"synthetic fixture, never executed")
            result = self.invoke(root, "linux-x86_64-musl")
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("required platform payload missing: libevelin.a", result.stderr)
            self.assertFalse((root / "out").exists())

    def test_existing_archive_is_never_replaced(self):
        manifest = json.loads((ROOT / "packaging/release-manifest.json").read_text())
        with tempfile.TemporaryDirectory(prefix="evelin-archive-test-") as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            for name in manifest["platforms"]["windows-x86_64"]["binaries"]:
                (root / "bin" / name).write_bytes(b"synthetic fixture, never executed")
            (root / "out").mkdir()
            archive = root / "out" / ("evelin-v" + manifest["version"] + "-windows-x86_64.zupt")
            archive.write_bytes(b"existing reviewed artifact")
            result = self.invoke(root, "windows-x86_64")
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("refusing to overwrite", result.stderr)
            self.assertEqual(archive.read_bytes(), b"existing reviewed artifact")


class DependencyNoticeTests(unittest.TestCase):
    def test_exact_license_bytes_are_retained_and_tampering_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="evelin-notice-test-") as tmp:
            root = Path(tmp)
            crate = root / "vendor/example-1.2.3"
            crate.mkdir(parents=True)
            manifest = b'[package]\nname="example"\nversion="1.2.3"\nlicense="MIT"\n'
            license_bytes = b"Synthetic copyright fixture\r\nExact license bytes\r\n"
            (crate / "Cargo.toml").write_bytes(manifest)
            (crate / "LICENSE").write_bytes(license_bytes)
            checksum = "1" * 64
            (crate / ".cargo-checksum.json").write_text(json.dumps({"package": checksum, "files": {
                "Cargo.toml": hashlib.sha256(manifest).hexdigest(),
                "LICENSE": hashlib.sha256(license_bytes).hexdigest()}}))
            lock = root / "Cargo.lock"
            lock.write_text('[[package]]\nname="example"\nversion="1.2.3"\nsource="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="' + checksum + '"\n')
            output = root / "notices.txt"
            cmd = [sys.executable, str(ROOT / "scripts/generate-release-notices.py"),
                   "--vendor-dir", str(root / "vendor"), "--lockfile", str(lock), "--output", str(output)]
            valid = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            self.assertEqual(valid.returncode, 0, valid.stderr)
            self.assertIn(license_bytes, output.read_bytes())
            old = output.read_bytes()
            repeated = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            self.assertEqual(repeated.returncode, 2)
            self.assertEqual(output.read_bytes(), old)
            output.unlink()
            (crate / "LICENSE").write_bytes(b"tampered notice")
            changed = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            self.assertEqual(changed.returncode, 2)
            self.assertIn("differs from Cargo vendor file checksum", changed.stderr)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
