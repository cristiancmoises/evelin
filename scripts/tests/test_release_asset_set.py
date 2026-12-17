# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Synthetic byte-set tests, never real binaries or release approval evidence."""

import contextlib
import hashlib
import io
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


class ReleaseAssetSetTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="evelin-asset-set-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.assets = self.work / "assets"
        self.assets.mkdir()
        contract = json.loads((ROOT / "packaging/release-manifest.json").read_text())
        self.names = [item["name"] for item in contract["artifacts"]]
        self.aggregates = ["SHA256SUMS", "SHA256SUMS-v" + contract["version"]]
        for name in self.names:
            if name not in self.aggregates:
                (self.assets / name).write_bytes(
                    b"Synthetic byte fixture, not a release artifact.\n"
                )
        for name in self.names:
            if name.endswith(".sha256"):
                target = name.removesuffix(".sha256")
                (self.assets / name).write_text(self.line(target))
        self.aggregate()

    def line(self, name):
        return (
            hashlib.sha256((self.assets / name).read_bytes()).hexdigest()
            + "  "
            + name
            + "\n"
        )

    def aggregate(self):
        text = "".join(
            self.line(name)
            for name in sorted(self.names)
            if name not in self.aggregates
        )
        for name in self.aggregates:
            (self.assets / name).write_text(text)

    def test_emit_manifest_repeats_the_same_bytes_during_staging(self):
        tag = self.aggregates[1].removeprefix("SHA256SUMS-")
        expected = (
            f"# Evelin {tag} release manifest (SHA256SUMS format)\n"
            + (self.assets / self.aggregates[0]).read_text()
        ).encode("ascii")
        for name in self.aggregates:
            (self.assets / name).unlink()
        for staged in range(len(self.aggregates) + 1):
            with self.subTest(staged=staged):
                before = {p.name: p.read_bytes() for p in self.assets.iterdir()}
                result = self.invoke("--emit-manifest", text=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)
                self.assertEqual(
                    before, {p.name: p.read_bytes() for p in self.assets.iterdir()}
                )
                if staged < len(self.aggregates):
                    (self.assets / self.aggregates[staged]).write_bytes(result.stdout)
        reference = self.work / "MANIFEST"
        reference.write_bytes(expected)
        verified = self.invoke("--reference-manifest", reference)
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_emit_manifest_refuses_an_existing_different_aggregate(self):
        before = (self.assets / self.aggregates[0]).read_bytes()
        result = self.invoke("--emit-manifest")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual((self.assets / self.aggregates[0]).read_bytes(), before)

    def test_emit_manifest_requires_every_payload_and_valid_detached_checksums(self):
        for name in self.aggregates:
            (self.assets / name).unlink()
        sidecar = next(self.assets.glob("*.sha256"))
        sidecar.write_text(
            "0" * 64 + "  " + sidecar.name.removesuffix(".sha256") + "\n"
        )
        corrupt = self.invoke("--emit-manifest")
        self.assertNotEqual(corrupt.returncode, 0)
        self.assertIn("detached checksum", corrupt.stderr)
        self.assertEqual(corrupt.stdout, "")
        sidecar.unlink()
        incomplete = self.invoke("--emit-manifest")
        self.assertNotEqual(incomplete.returncode, 0)
        self.assertIn("missing=", incomplete.stderr)
        self.assertEqual(incomplete.stdout, "")

    def invoke(self, *extra, text=True):
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/verify-release-assets.py"),
                "--artifacts-dir",
                str(self.assets),
                *extra,
            ],
            capture_output=True,
            text=text,
            timeout=10,
            check=False,
        )

    def test_complete_42_asset_set_checks_exact_bytes_and_reports_limited_scope(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["required_assets"], 42)
        self.assertEqual(set(report["assets"]), set(self.names))
        self.assertEqual(report["status"], "ASSET_SET_AND_DIGESTS_VERIFIED")
        self.assertIn("no publisher authentication", report["scope"])

    def test_aggregate_is_parsed_from_a_single_bounded_snapshot(self):
        archive = self.assets / self.aggregates[0]
        identity = archive.stat()
        opens = []
        reads = []
        fdopen = os.fdopen

        class RecordingReader(io.BufferedReader):
            def read(self, size: int | None = -1, /):
                reads.append(-1 if size is None else size)
                return super().read(size)

        def record_open(fd, mode):
            if os.path.samestat(os.fstat(fd), identity):
                opens.append(fd)
                return RecordingReader(io.FileIO(fd, mode))
            return fdopen(fd, mode)

        script = ROOT / "scripts/verify-release-assets.py"
        with (
            mock.patch.object(sys, "path", [str(script.parent), *sys.path]),
            mock.patch.object(
                sys, "argv", [str(script), "--artifacts-dir", str(self.assets)]
            ),
            mock.patch.object(os, "fdopen", record_open),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            runpy.run_path(str(script), run_name="__main__")

        self.assertEqual(len(reads), 1)
        self.assertGreater(reads[0], 0)
        self.assertLessEqual(reads[0], identity.st_size + 1)
        self.assertEqual(len(opens), 2, "one snapshot and one final digest readback")

    def test_checksum_list_size_boundary(self):
        manifest = self.assets / self.aggregates[0]
        with manifest.open("wb") as stream:
            stream.truncate(1024 * 1024)
        at_limit = self.invoke()
        self.assertEqual(at_limit.returncode, 2)
        self.assertIn("invalid or duplicate checksum entry", at_limit.stderr)

        with manifest.open("ab") as stream:
            stream.write(b"\n")
        above_limit = self.invoke()
        self.assertEqual(above_limit.returncode, 2)
        self.assertIn("checksum inventory is too large", above_limit.stderr)

    def test_both_aggregates_must_match_the_reference_bytes(self):
        reference = self.work / "reference"
        canonical = (self.assets / self.aggregates[0]).read_bytes()
        reference.write_bytes(canonical)
        matched = self.invoke("--reference-manifest", reference)
        self.assertEqual(matched.returncode, 0, matched.stderr)
        report = json.loads(matched.stdout)
        self.assertIn("no publisher authentication", report["scope"])
        self.assertEqual(
            report["reference_manifest_sha256"], hashlib.sha256(canonical).hexdigest()
        )

        for name in self.aggregates:
            with self.subTest(name=name):
                aggregate = self.assets / name
                aggregate.write_bytes(canonical.replace(b"\n", b"\r\n"))
                self.assertEqual(self.invoke().returncode, 0)
                mismatch = self.invoke("--reference-manifest", reference)
                self.assertEqual(mismatch.returncode, 2)
                self.assertIn(
                    name + " differs from reference manifest", mismatch.stderr
                )
                self.assertEqual(mismatch.stdout, "")
                aggregate.write_bytes(canonical)

    def test_signed_manifest_and_complete_asset_set(self):
        openssl = shutil.which("openssl")
        if (
            os.name != "posix"
            or not shutil.which("bash")
            or not openssl
            or not shutil.which("evelin-multisig-verify")
        ):
            self.skipTest("requires OpenSSL ML-DSA and a built Evelin verifier")

        def crypto(*args, input_data=None):
            result = subprocess.run(
                [openssl, *args],
                input=input_data,
                capture_output=True,
                check=True,
                timeout=10,
            )
            return result.stdout

        algorithms = subprocess.run(
            [openssl, "list", "-signature-algorithms"],
            capture_output=True,
            check=False,
            timeout=10,
        )
        if algorithms.returncode or b"ML-DSA-87" not in algorithms.stdout:
            self.skipTest("OpenSSL does not provide ML-DSA-87")

        bundle = self.work / "signatures"
        keys = self.work / "keys"
        bundle.mkdir(mode=0o700)
        keys.mkdir(mode=0o700)
        tag = self.aggregates[1].removeprefix("SHA256SUMS-")
        header = f"# Evelin {tag} release manifest (SHA256SUMS format)\n".encode()
        manifest = bundle / "MANIFEST"
        manifest.write_bytes(header + (self.assets / self.aggregates[0]).read_bytes())
        for name in self.aggregates:
            shutil.copyfile(manifest, self.assets / name)

        policy = self.work / "signers.toml"
        rows = ["[policy]", "m = 2", "n = 2", "min_jurisdictions = 2"]
        for slot, jurisdiction in enumerate(("BR", "US"), start=1):
            # Fixture keys live only in this process and the OpenSSL subprocesses.
            private = crypto("genpkey", "-algorithm", "ML-DSA-87")
            public = crypto("pkey", "-pubout", "-outform", "DER", input_data=private)
            # RFC 9881 SubjectPublicKeyInfo for ML-DSA-87 and its raw 2592-byte key.
            prefix = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
            self.assertEqual(len(public), len(prefix) + 2592)
            self.assertEqual(public[: len(prefix)], prefix)
            pk = public[len(prefix) :]
            (keys / f"{slot}.pk").write_bytes(pk)
            sig = crypto(
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                "/dev/stdin",
                "-in",
                str(manifest),
                input_data=private,
            )
            (bundle / f"{slot}.sig").write_bytes(sig)
            rows.extend(
                [
                    "",
                    "[[signers]]",
                    f"slot = {slot}",
                    f'jurisdiction = "{jurisdiction}"',
                    'algorithm = "ml-dsa-87"',
                    'status = "active"',
                    f'fingerprint = "{hashlib.sha256(pk).hexdigest()}"',
                ]
            )
        policy.write_text("\n".join(rows) + "\n")

        def verify():
            return subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts/multisig-verify.sh"),
                    "--tag",
                    tag,
                    "--signers",
                    str(policy),
                    "--signatures",
                    str(bundle),
                    "--keys",
                    str(keys),
                    "--artifacts-dir",
                    str(self.assets),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=12,
            )

        result = verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("release assets match the signed manifest", result.stdout)
        versioned = self.assets / self.aggregates[1]
        versioned.write_bytes(
            header + versioned.read_bytes()[len(header) :].replace(b"\n", b"\r\n")
        )
        result = verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            self.aggregates[1] + " differs from reference manifest", result.stderr
        )
        self.assertNotIn("release assets match the signed manifest", result.stdout)
        shutil.copyfile(manifest, versioned)
        (bundle / "2.sig").unlink()
        result = verify()
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("release assets match the signed manifest", result.stdout)

    def test_missing_mac_or_extra_private_file_rejected(self):
        mac = next(name for name in self.names if name.endswith("macos-aarch64.zupt"))
        raw = (self.assets / mac).read_bytes()
        (self.assets / mac).unlink()
        self.assertEqual(self.invoke().returncode, 2)
        (self.assets / mac).write_bytes(raw)
        (self.assets / "private-inventory.json").write_text(
            "Synthetic private-file sentinel"
        )
        self.assertEqual(self.invoke().returncode, 2)

    def test_aggregates_accept_the_multisig_header_only_for_the_current_release(self):
        version = self.aggregates[1].removeprefix("SHA256SUMS-")
        header = f"# Evelin {version} release manifest (SHA256SUMS format)\n".encode()
        for name in self.aggregates:
            path = self.assets / name
            path.write_bytes(header + path.read_bytes())
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        inventory = json.loads(result.stdout)["assets"]
        for name in self.aggregates:
            data = (self.assets / name).read_bytes()
            self.assertEqual(
                inventory[name]["sha256"], hashlib.sha256(data).hexdigest()
            )

        manifest = self.assets / self.aggregates[0]
        manifest.write_bytes(
            manifest.read_bytes().replace(
                header, header.replace(version.encode(), b"v0.0.0")
            )
        )
        self.assertEqual(self.invoke().returncode, 2)

    def test_detached_checksum_does_not_accept_an_aggregate_header(self):
        detached = self.assets / next(n for n in self.names if n.endswith(".sha256"))
        version = self.aggregates[1].removeprefix("SHA256SUMS-")
        header = f"# Evelin {version} release manifest (SHA256SUMS format)\n".encode()
        detached.write_bytes(header + detached.read_bytes())
        self.aggregate()
        self.assertEqual(self.invoke().returncode, 2)

    def test_checksum_lists_accept_crlf_but_reject_cr_only_separators(self):
        path = self.assets / self.aggregates[0]
        canonical = path.read_bytes()
        path.write_bytes(canonical.replace(b"\n", b"\r\n"))
        self.assertEqual(self.invoke().returncode, 0)
        path.write_bytes(canonical.replace(b"\n", b"\r"))
        self.assertEqual(self.invoke().returncode, 2)

    def test_tampered_payload_or_detached_checksum_rejected_even_with_updated_aggregate(
        self,
    ):
        name = next(name for name in self.names if name.endswith("windows-x86_64.zupt"))
        (self.assets / name).write_bytes(b"changed payload")
        self.assertEqual(self.invoke().returncode, 2)
        self.aggregate()
        self.assertEqual(self.invoke().returncode, 2)

    def test_symlink_and_incomplete_or_duplicate_checksum_inventory_rejected(self):
        name = next(name for name in self.names if name.endswith(".rpm"))
        outside = self.work / "outside"
        shutil.copyfile(self.assets / name, outside)
        (self.assets / name).unlink()
        (self.assets / name).symlink_to(outside)
        self.assertEqual(self.invoke().returncode, 2)
        (self.assets / name).unlink()
        shutil.copyfile(outside, self.assets / name)
        aggregate = self.assets / self.aggregates[0]
        original = aggregate.read_text()
        aggregate.write_text(original + original.splitlines(keepends=True)[0])
        self.assertEqual(self.invoke().returncode, 2)
        aggregate.write_text("".join(original.splitlines(keepends=True)[1:]))
        self.assertEqual(self.invoke().returncode, 2)


if __name__ == "__main__":
    unittest.main()
