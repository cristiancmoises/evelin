#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Manual native Apple development build; no release, signing, or SDK export.

Requires the reviewed-commit workflow and GitHub's standard macOS 15 image.
The collect-runtime mode records bounded, read-only runtime/notice metadata
before vendoring or compilation; it exports no SDK or compiler payload files.
Setup downloads Rust 1.93.0 and locked dependencies. Compilation and CLI smoke
run through sandbox-exec with cleared environment, no network, read-only source,
vendor and toolchain access, and one private writable output directory. Missing
or incompatible sandbox/Xcode tooling fails closed; never retry unconfined.
This prepared runner must itself pass on Apple hardware before claiming results.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import tomllib


BINS = ["evelin-server", "evelin-client", "evelin-keygen", "evelin-multisig-verify"]
RUST_COMMIT = "254b59607d4417e9dffbc307138ae5c86280fe4c"
NATIVE_ARTIFACT_MAX_BYTES = 512 * 1024 * 1024


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def open_parent_nofollow(path):
    """Pin each directory without following producer-controlled symlinks."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or path.name in ("", ".", ".."):
        raise ValueError("native artifact path must be absolute and normalized")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open("/", flags)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        return directory
    except BaseException:
        os.close(directory)
        raise


def file_identity(metadata):
    return tuple(getattr(metadata, field) for field in
                 ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"))


def inspect_and_retain(binary, destination, inspector):
    """Inspect only a bounded snapshot outside the build sandbox's write roots.

    The coordinator owns destination's private directory. This is not isolation
    from unsandboxed same-UID processes, nor a hard filesystem-I/O deadline.
    Cargo's regular hardlinked outputs are allowed; the snapshot is independent.
    """
    binary, destination = Path(binary), Path(destination)
    source_parent = open_parent_nofollow(binary)
    destination_parent = source_fd = destination_fd = None
    created = False
    try:
        source_fd = os.open(binary.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                            os.O_CLOEXEC, dir_fd=source_parent)
        before = os.fstat(source_fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("native artifact must be a regular file")
        if before.st_size > NATIVE_ARTIFACT_MAX_BYTES:
            raise ValueError("native artifact size exceeds byte bound")
        destination_parent = open_parent_nofollow(destination)
        destination_fd = os.open(destination.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                                 dir_fd=destination_parent)
        created = True
        with os.fdopen(destination_fd, "wb", closefd=False) as retained:
            remaining = before.st_size
            while remaining:
                block = os.read(source_fd, min(64 * 1024, remaining))
                if not block:
                    raise ValueError("native artifact shrank during capture")
                retained.write(block)
                remaining -= len(block)
            if os.read(source_fd, 1):
                raise ValueError("native artifact grew during capture")
            retained.flush()
            os.fchmod(destination_fd, stat.S_IMODE(before.st_mode) & 0o777)
            os.fsync(destination_fd)
        after = os.fstat(source_fd)
        named = os.stat(binary.name, dir_fd=source_parent, follow_symlinks=False)
        if file_identity(before) != file_identity(after) or file_identity(after) != file_identity(named):
            raise ValueError("native artifact changed during capture")
        return inspector(destination)
    except BaseException:
        if created:
            os.unlink(destination.name, dir_fd=destination_parent)
        raise
    finally:
        for descriptor in (destination_fd, source_fd, destination_parent, source_parent):
            if descriptor is not None:
                os.close(descriptor)


def capture(argv, **kwargs):
    return subprocess.check_output(argv, text=True, timeout=60, **kwargs).strip()


def bounded(argv, *, env, cwd, log, timeout):
    start = time.monotonic()
    with log.open("w") as output:
        child = subprocess.Popen(argv, env=env, cwd=cwd, stdout=output,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
            code = 124
    return {"argv": argv, "exit_code": code, "seconds": time.monotonic() - start,
            "log": log.name, "log_sha256": digest(log)}


def inspect_macho(binary, architecture, deployment):
    item = {"name": binary.name, "sha256": digest(binary), "bytes": binary.stat().st_size,
            "format": capture(["/usr/bin/file", "-b", str(binary)]),
            "load_commands": capture(["/usr/bin/otool", "-l", str(binary)]),
            "architecture": capture(["/usr/bin/lipo", "-archs", str(binary)])}
    minimums = re.findall(r"\bcmd LC_BUILD_VERSION\b(?:(?!\nLoad command).)*?\bminos ([0-9.]+)", item["load_commands"], re.S)
    minimums += re.findall(r"\bcmd LC_VERSION_MIN_MACOSX\b(?:(?!\nLoad command).)*?\bversion ([0-9.]+)", item["load_commands"], re.S)
    expected_minimum = (tuple(map(int, deployment.split('.'))) + (0, 0, 0))[:3]
    actual_minimum = (tuple(map(int, minimums[0].split('.'))) + (0, 0, 0))[:3] if len(minimums) == 1 else None
    if item["architecture"] != architecture or actual_minimum != expected_minimum:
        raise RuntimeError(f"Mach-O architecture/deployment metadata mismatch: {binary.name}")
    item["minimum_os"] = minimums[0]
    signature = subprocess.run(["/usr/bin/codesign", "--display", "--verbose=4", str(binary)], capture_output=True, text=True, timeout=30)
    item["codesign_display"] = {"exit_code": signature.returncode, "output": signature.stdout + signature.stderr}
    if signature.returncode == 0:
        capture(["/usr/bin/codesign", "--verify", "--strict", str(binary)], stderr=subprocess.STDOUT)
        item["code_signature"] = "VERIFIED_AD_HOC" if "Signature=adhoc" in signature.stderr else "VERIFIED_OTHER_SIGNATURE"
    elif "not signed at all" in signature.stderr:
        item["code_signature"] = "UNSIGNED"
    else:
        raise RuntimeError(f"could not inspect code signature: {binary.name}")
    return item


def collect_runtime_metadata(developer, sdk, toolchain, resource, target):
    """Record scoped source identities for subsequent notice/license review.

    No collected text or runtime object is copied. Missing candidate paths are
    recorded, not interpreted as an absence of attribution obligations. This
    cannot produce a COLLECTED runtime manifest or authorize a binary build.
    """
    roots = {"xcode": developer.parent, "sdk": sdk, "rust": toolchain,
             "clang-resource": resource}
    candidates = {
        "xcode": ["Resources/License.rtf", "Resources/English.lproj/License.rtf",
                  "Resources/LicenseInfo.plist",
                  "Developer/Toolchains/XcodeDefault.xctoolchain/usr/share/clang/LICENSE.txt",
                  "Developer/Toolchains/XcodeDefault.xctoolchain/usr/share/clang/LICENSE.TXT"],
        "sdk": ["SDKSettings.json", "SDKSettings.plist", "License.rtf", "LICENSE",
                "usr/lib/libSystem.tbd", "usr/lib/libSystem.B.tbd"],
        "rust": ["share/doc/rust/COPYRIGHT", "share/doc/rust/LICENSE-MIT",
                 "share/doc/rust/LICENSE-APACHE", "share/doc/rust/COPYRIGHT-library.html"],
        "clang-resource": [],
    }
    # Only scoped runtime archive/notice directories, never a recursive SDK or
    # compiler-tree export. Symlinks are recorded without following them.
    for key, directory, patterns in [
        ("rust", toolchain / "lib/rustlib" / target / "lib",
         ["libstd-*.rlib", "libcompiler_builtins-*.rlib", "libunwind-*.rlib"]),
        ("rust", toolchain / "share/doc/rust/licenses", ["*.txt"]),
        ("clang-resource", resource / "lib/darwin", ["libclang_rt.osx.a", "libclang_rt.eprintf.a"]),
    ]:
        if directory.is_symlink():
            raise RuntimeError("runtime collection directory must not be a symlink")
        for pattern in patterns:
            candidates[key].extend(str(p.relative_to(roots[key])) for p in sorted(directory.glob(pattern)))
    inventory, total = [], 0
    for key in sorted(candidates):
        for relative in sorted(set(candidates[key])):
            path = roots[key] / relative
            item = {"root": key, "path": relative}
            # Do not follow intermediate or final symlinks while collecting.
            below = path.relative_to(roots[key])
            cursor = roots[key]
            linked = False
            for part in below.parts:
                cursor /= part
                if cursor.is_symlink():
                    linked = True
                    break
            if linked:
                item["status"] = "SYMLINK_NOT_FOLLOWED"
            elif not path.exists():
                item["status"] = "ABSENT_CANDIDATE"
            elif not path.is_file():
                raise RuntimeError("runtime collection candidate is not a regular file")
            else:
                size = path.stat().st_size
                total += size
                if size > 512 * 1024 * 1024 or total > 2 * 1024 * 1024 * 1024:
                    raise RuntimeError("runtime collection byte bound exceeded")
                item.update(status="HASHED_METADATA_ONLY", bytes=size, sha256=digest(path))
            inventory.append(item)
            if len(inventory) > 128:
                raise RuntimeError("runtime collection entry bound exceeded")
    return {"status": "NEEDS_SOURCE_AND_LICENSE_REVIEW", "validation_level": "NOT_BUILT",
            "scope": "Read-only file identities; no SDK, compiler, runtime archive or license text exported. Missing candidates and hashes do not establish notice completeness or redistribution permission.",
            "roots": {key: str(value) for key, value in roots.items()}, "files": inventory,
            "next_steps": ["Review actual Apple/Xcode terms and identify the runtime source revisions corresponding to this runner.",
                           "Combine reviewed scoped runtime notices with the matching Rust standard-library source inventory; do not export SDK trees.",
                           "Create and review a hash-bound COLLECTED profile and external files bundle before selecting build mode."]}


def main():
    if sys.platform != "darwin" or os.geteuid() == 0:
        raise RuntimeError("requires an unprivileged native macOS runner")
    commit = os.environ["EVELIN_REVIEWED_COMMIT"]
    target = os.environ["EVELIN_MACOS_TARGET"]
    deployment = os.environ["EVELIN_MACOS_DEPLOYMENT"]
    mode = os.environ.get("EVELIN_MACOS_MODE", "build")
    if mode not in ("build", "collect-runtime"):
        raise RuntimeError("mode must be build or collect-runtime")
    expected = {"x86_64-apple-darwin": ("x86_64", "10.14"),
                "aarch64-apple-darwin": ("arm64", "11.0")}
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise RuntimeError("reviewed_commit must be a full lowercase commit SHA")
    if expected.get(target) != (os.uname().machine, deployment):
        raise RuntimeError("native architecture or deployment target mismatch")
    if capture(["git", "rev-parse", "HEAD"]) != commit:
        raise RuntimeError("checkout differs from reviewed commit")
    artifacts = Path(os.environ["RUNNER_TEMP"]).resolve() / "evelin-macos-artifacts"
    artifacts.mkdir(mode=0o700)
    stage = Path(tempfile.mkdtemp(prefix="evelin-macos-", dir=os.environ["RUNNER_TEMP"])).resolve()
    record = {"status": "PREPARING", "validation_level": "NOT_BUILT", "commit": commit, "mode": mode,
              "target": target, "deployment_target": deployment, "jobs": 2,
              "runner_image": {name: os.environ.get(name) for name in ["ImageOS", "ImageVersion"]},
              "commands": [], "artifacts": [], "scope": "Development only; no peer handshake, PTY, minimum-OS runtime, signing or notarization coverage"}
    report = artifacts / "provenance.json"
    try:
        developer = Path("/Applications/Xcode_16.4.app/Contents/Developer").resolve()
        setup_env = dict(os.environ, DEVELOPER_DIR=str(developer))
        xcode = capture(["/usr/bin/xcodebuild", "-version"], env=setup_env)
        sdk = Path(capture(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"], env=setup_env)).resolve()
        sdk_version = capture(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"], env=setup_env)
        clang = Path(capture(["/usr/bin/xcrun", "--find", "clang"], env=setup_env)).resolve()
        ar = capture(["/usr/bin/xcrun", "--find", "ar"], env=setup_env)
        if xcode != "Xcode 16.4\nBuild version 16F6" or sdk_version != "15.5":
            raise RuntimeError("required Xcode16.4/16F6 and SDK15.5 unavailable; no fallback")
        if mode == "build" and not Path("/usr/bin/sandbox-exec").is_file():
            raise RuntimeError("sandbox-exec unavailable; unconfined compilation forbidden")
        record.update(xcode=xcode, sdk_version=sdk_version, sdk_settings_sha256=digest(sdk / "SDKSettings.json"),
                      clang=capture([str(clang), "--version"], env=setup_env), clang_sha256=digest(clang),
                      os=capture(["/usr/bin/sw_vers"]), kernel=capture(["/usr/bin/uname", "-rm"]),
                      hardware=capture(["/usr/sbin/sysctl", "hw.model", "hw.ncpu", "hw.memsize"]))
        subprocess.run(["rustup", "toolchain", "install", "1.93.0", "--profile", "minimal", "--target", target], check=True, timeout=600)
        cargo = Path(capture(["rustup", "which", "--toolchain", "1.93.0", "cargo"])).resolve()
        toolchain = cargo.parent.parent
        record.update(rustc=capture([str(toolchain / "bin/rustc"), "-Vv"]), cargo=capture([str(cargo), "-Vv"]),
                      cargo_sha256=digest(cargo), rustc_sha256=digest(toolchain / "bin/rustc"))
        if "release: 1.93.0" not in record["rustc"].splitlines() or "commit-hash: " + RUST_COMMIT not in record["rustc"].splitlines():
            raise RuntimeError("installed Rust compiler differs from pinned version/commit")
        if mode == "collect-runtime":
            resource = Path(capture([str(clang), "-print-resource-dir"], env=setup_env)).resolve()
            inventory = collect_runtime_metadata(developer, sdk, toolchain, resource, target)
            destination = artifacts / "runtime-collection.json"
            destination.write_text(json.dumps(inventory, indent=2) + "\n")
            record.update(status="RUNTIME_METADATA_COLLECTED", validation_level="NOT_BUILT",
                          runtime_collection_sha256=digest(destination), sdk_redistributed=False,
                          scope="Read-only native runtime/notice metadata after toolchain preparation; no vendoring, compilation, binary smoke or completed notice profile")
            return
        source = stage / "source"
        vendor = stage / "vendor"
        output = stage / "output"
        protected_probes = stage / "retained-probes"
        source.mkdir()
        output.mkdir()
        protected_probes.mkdir(mode=0o700)
        archive = stage / "source.tar"
        with archive.open("wb") as destination:
            subprocess.run(["git", "archive", "--format=tar", commit], stdout=destination, check=True, timeout=60)
        subprocess.run(["/usr/bin/tar", "-xf", str(archive), "-C", str(source)], check=True, timeout=60)
        manifest = json.loads((source / "packaging/release-manifest.json").read_text())
        cargo_version = tomllib.loads((source / "Cargo.toml").read_text())["workspace"]["package"]["version"]
        if manifest["version"] != cargo_version:
            raise RuntimeError("manifest version differs from Cargo workspace version")
        platform = "macos-x86_64" if target.startswith("x86_64") else "macos-aarch64"
        if manifest["platforms"][platform]["binaries"] != BINS:
            raise RuntimeError("native binary list differs from expected release manifest")
        record.update(version=manifest["version"], source_archive_sha256=digest(archive), cargo_lock_sha256=digest(source / "Cargo.lock"))
        cargo_home = output / "cargo-home"
        cargo_home.mkdir()
        env = {"PATH": f"{toolchain / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin", "CARGO_HOME": str(cargo_home),
               "RUSTC": str(toolchain / "bin/rustc"), "RUSTDOC": str(toolchain / "bin/rustdoc"),
               "CARGO_TARGET_DIR": str(output / "target"), "CARGO_BUILD_JOBS": "2",
               "RUSTFLAGS": "-D warnings", "DEVELOPER_DIR": str(developer), "SDKROOT": str(sdk),
               "MACOSX_DEPLOYMENT_TARGET": deployment, "TMPDIR": str(output), "LC_ALL": "C",
               "CC": str(clang), "AR": ar, "CARGO_TARGET_" + target.upper().replace("-", "_") + "_LINKER": str(clang)}
        command = [str(cargo), "vendor", "--locked", "--versioned-dirs", str(vendor)]
        result = bounded(command, env=env, cwd=source, log=artifacts / "vendor.log", timeout=600)
        record["commands"].append(result)
        if result["exit_code"]:
            raise RuntimeError("locked vendoring failed")
        (cargo_home / "config.toml").write_text('[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = ' + json.dumps(str(vendor)) + '\n')
        inventory = {str(p.relative_to(vendor)): digest(p) for p in sorted(vendor.rglob("*")) if p.is_file()}
        record["vendor_tree_sha256"] = hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()
        # Deny by default; build children cannot read runner checkout/.git,
        # credentials, or the surrounding runner account's files. SDK is input.
        profile = stage / "build.sb"
        read_paths = [source, vendor, toolchain, developer, artifacts, protected_probes, Path("/System"), Path("/usr"),
                      Path("/bin"), Path("/sbin"), Path("/Library/Developer"),
                      Path("/Library/Apple"), Path("/private/etc"), Path("/private/var/db/dyld")]
        profile.write_text('(version 1)\n(deny default)\n(allow process-exec process-fork sysctl-read mach-lookup)\n'
                           '(allow signal (target self))\n(allow file-read-metadata)\n'
                           + '(allow file-read* file-map-executable ' + ' '.join('(subpath ' + json.dumps(str(p)) + ')' for p in read_paths) + ')\n'
                           + '(allow file-read* file-write* file-map-executable (subpath ' + json.dumps(str(output)) + '))\n'
                           + '(allow file-read* (literal "/dev/urandom") (literal "/dev/random"))\n'
                           + '(allow file-read* file-write* (literal "/dev/null"))\n')
        record["sandbox_profile_sha256"] = digest(profile)
        sandbox = ["/usr/bin/sandbox-exec", "-f", str(profile)]
        sentinel = stage / "synthetic-private-sentinel"
        sentinel.write_text("synthetic fixture, no real credential\n")
        for label, argv in [("deny-private-read", ["/bin/cat", str(sentinel)]),
                            ("deny-source-write", ["/usr/bin/touch", str(source / ".write-probe")])]:
            result = bounded(sandbox + argv, env=env, cwd=source, log=artifacts / f"{label}.log", timeout=10)
            record["commands"].append(result)
            if result["exit_code"] == 0 or result["exit_code"] == 124:
                raise RuntimeError(f"sandbox negative probe failed: {label}")
        # A listening loopback socket makes connection denial distinguishable
        # from an absent network endpoint; no external host is contacted.
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            result = bounded(sandbox + ["/usr/bin/curl", "--max-time", "2", f"http://127.0.0.1:{listener.getsockname()[1]}"],
                             env=env, cwd=source, log=artifacts / "deny-network.log", timeout=10)
            record["commands"].append(result)
            if result["exit_code"] in (0, 124) or select.select([listener], [], [], 0)[0]:
                raise RuntimeError("sandbox failed to deny loopback connection")
        env["CARGO_NET_OFFLINE"] = "true"
        command = sandbox + [str(cargo), "build", "--offline", "--locked", "--release", "--target", target,
                             "-j2", "-p", "evelin-server", "-p", "evelin-client", "--features", "evelin-server/pty-shell,evelin-session/pty-shell"]
        for name in BINS:
            command.extend(["--bin", name])
        result = bounded(command, env=env, cwd=source, log=artifacts / "build.log", timeout=1800)
        record["commands"].append(result)
        if result["exit_code"]:
            raise RuntimeError("native build failed; inspect retained log")
        # Link the dylib with its relocatable install ID from the outset.
        # Post-link install_name_tool would invalidate arm64's linker-generated
        # ad-hoc signature. No Developer ID signing identity is supplied here.
        command = sandbox + [str(cargo), "rustc", "--offline", "--locked", "--release", "--target", target,
                             "-j2", "-p", "evelin-capi", "--lib", "--features", "evelin-session/pty-shell,evelin-handshake/io",
                             "--", "-C", "link-arg=-Wl,-install_name,@rpath/libevelin.dylib"]
        result = bounded(command, env=env, cwd=source, log=artifacts / "build-capi.log", timeout=1800)
        record["commands"].append(result)
        if result["exit_code"]:
            raise RuntimeError("native C API build failed")
        record.update(status="BUILD_SUCCEEDED", validation_level="BUILD_ONLY")
        bin_dir = output / "target" / target / "release"
        for name in BINS:
            binary = bin_dir / name
            item = inspect_and_retain(
                binary, artifacts / name,
                lambda path: inspect_macho(path, expected[target][0], deployment))
            record["artifacts"].append(item)
            result = bounded(sandbox + [str(artifacts / name), "--version"], env=env, cwd=source,
                             log=artifacts / f"{name}-version.log", timeout=10)
            record["commands"].append(result)
            if result["exit_code"] or (artifacts / result["log"]).read_text().strip() != f"{name} {manifest['version']}":
                raise RuntimeError(f"native CLI version smoke failed: {name}")
        shared = bin_dir / "libevelin.dylib"

        def inspect_shared(path):
            item = inspect_macho(path, expected[target][0], deployment)
            install_id = capture(["/usr/bin/otool", "-D", str(path)]).splitlines()[1:]
            if install_id != ["@rpath/libevelin.dylib"]:
                raise RuntimeError("C API dylib install ID is not relocatable")
            item["install_id"] = install_id[0]
            return item

        shared_info = inspect_and_retain(shared, artifacts / shared.name, inspect_shared)
        record["artifacts"].append(shared_info)

        def inspect_payload(path):
            item = {"name": path.name, "sha256": digest(path), "bytes": path.stat().st_size}
            if path.suffix == ".a":
                item["architecture"] = capture(["/usr/bin/lipo", "-archs", str(path)])
                if item["architecture"] != expected[target][0]:
                    raise RuntimeError("C API static library architecture mismatch")
            return item

        for payload in [bin_dir / "libevelin.a", source / "crates/evelin-capi/include/evelin.h"]:
            item = inspect_and_retain(payload, artifacts / payload.name, inspect_payload)
            record["artifacts"].append(item)
        probe = protected_probes / "capi-version.c"
        probe.write_text('#include <evelin.h>\n#include <stdio.h>\nint main(void) { puts(evln_version_string()); return evln_abi_version() == (1u << 16) ? 0 : 1; }\n')
        probe_binary = output / "capi-version"
        command = sandbox + [str(clang), str(probe), "-I" + str(artifacts),
                             "-L" + str(artifacts), "-levelin", "-Wl,-rpath," + str(artifacts), "-o", str(probe_binary)]
        result = bounded(command, env=env, cwd=source, log=artifacts / "capi-probe-build.log", timeout=60)
        record["commands"].append(result)
        if result["exit_code"]:
            raise RuntimeError("C API version probe did not link")
        retained_probe = protected_probes / "capi-version"
        record["capi_probe"] = inspect_and_retain(
            probe_binary, retained_probe,
            lambda path: inspect_macho(path, expected[target][0], deployment))
        result = bounded(sandbox + [str(retained_probe)], env=env, cwd=source, log=artifacts / "capi-probe.log", timeout=10)
        record["commands"].append(result)
        if result["exit_code"] or (artifacts / result["log"]).read_text().strip() != cargo_version:
            raise RuntimeError("C API version/ABI smoke failed")
        record["assembly"] = "Four binaries and both libraries are flat in this artifact for scripts/package-release.py --bin-dir; evelin.h is a hash-checked copy of the exact source header. Assemble bilingual docs from the same reviewed commit."
        record.update(status="CLI_SMOKE_SUCCEEDED", validation_level="SMOKE_TESTED", sdk_redistributed=False)
    except Exception as error:
        record["error"] = str(error)
        record["status"] = "FAILED"
        raise
    finally:
        report.write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    main()
