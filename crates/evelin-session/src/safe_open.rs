// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Strict-resolve filesystem open for filecopy.
//!
//! On Linux ≥ 5.6, `openat2(2)` accepts a `resolve` field that
//! refuses to follow any path component that escapes a starting
//! directory. We use `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS` so:
//!
//! - `..` never escapes the allow-root,
//! - any symlink anywhere on the path makes `openat2` fail with
//!   `ELOOP`,
//! - magic links in `/proc/self/fd/*` etc. are refused.
//!
//! On older kernels (and non-Linux) we fall back to the v0.1
//! defense (the in-handler O_NOFOLLOW + the upfront
//! canonicalize/symlink-metadata check). The fallback is logged
//! once at startup.
//!
//! We deliberately put this in its own module so that the test
//! suite can exercise the strict path independently of the
//! whole filecopy state machine.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::path::Path;

/// Result of a strict open. The kernel returned an `OwnedFd`
/// that's pinned beneath the requested root.
#[cfg(target_os = "linux")]
pub fn open_beneath_create_excl(
    root: &Path,
    relative: &Path,
    mode_octal: u32,
) -> std::io::Result<OwnedFd> {
    // Open the root directory itself with O_DIRECTORY|O_PATH so
    // we can pass it as the dirfd to openat2. RESOLVE_BENEATH
    // anchors all subsequent resolution to this fd.
    let root_fd = rustix::fs::open(
        root,
        OFlags::DIRECTORY | OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| std::io::Error::other(format!("open root {}: {e:?}", root.display())))?;

    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let oflags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    let mode = Mode::from_bits_truncate(mode_octal);

    openat2(&root_fd, relative, oflags, mode, resolve).map_err(|e| {
        std::io::Error::other(format!(
            "openat2(create) {}: {e:?}",
            relative.display()
        ))
    })
}

#[cfg(target_os = "linux")]
pub fn open_beneath_read(root: &Path, relative: &Path) -> std::io::Result<OwnedFd> {
    let root_fd = rustix::fs::open(
        root,
        OFlags::DIRECTORY | OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| std::io::Error::other(format!("open root {}: {e:?}", root.display())))?;

    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let oflags = OFlags::RDONLY | OFlags::CLOEXEC;
    openat2(&root_fd, relative, oflags, Mode::empty(), resolve).map_err(|e| {
        std::io::Error::other(format!(
            "openat2(read) {}: {e:?}",
            relative.display()
        ))
    })
}

/// Returns true if `openat2(RESOLVE_BENEATH)` is available on
/// this kernel. Calling once probes; the result is not cached
/// (caller may cache).
#[cfg(target_os = "linux")]
pub fn beneath_supported() -> bool {
    // Probe by attempting an openat2 on /tmp with no name; we
    // expect ENOENT-or-similar from the path lookup, NOT
    // ENOSYS or EOPNOTSUPP. The kernel returns ENOSYS on
    // unsupported.
    let probe = rustix::fs::open(
        "/",
        OFlags::DIRECTORY | OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    );
    match probe {
        Err(_) => false,
        Ok(fd) => match openat2(
            &fd,
            ".evelin-probe-nonexistent",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH,
        ) {
            // Got past the syscall — anything except ENOSYS means
            // openat2 is wired up.
            Err(e) => {
                let raw = e.raw_os_error();
                raw != libc::ENOSYS && raw != libc::EOPNOTSUPP
            }
            Ok(_) => true, // shouldn't happen for this name
        },
    }
}

// ---- Non-Linux: no-op fallbacks. Callers who need strict
//      resolution detect via `beneath_supported() == false`
//      and fall back to the canonicalize + O_NOFOLLOW path.

#[cfg(not(target_os = "linux"))]
pub fn beneath_supported() -> bool {
    false
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn detects_beneath_support() {
        // We can't assert true/false universally — the test
        // runner kernel may or may not support openat2. We just
        // assert the function returns without panicking and is
        // consistent on a second call.
        let a = beneath_supported();
        let b = beneath_supported();
        assert_eq!(a, b);
    }

    #[test]
    fn open_beneath_refuses_dot_dot_traversal() {
        if !beneath_supported() {
            eprintln!("openat2 not available; skipping");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let traversal = Path::new("../escape.bin");
        let res = open_beneath_create_excl(&root, traversal, 0o600);
        assert!(res.is_err(), "../-traversal must fail under RESOLVE_BENEATH");
    }

    #[test]
    fn open_beneath_refuses_symlink_in_path() {
        if !beneath_supported() {
            eprintln!("openat2 not available; skipping");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        // Create a symlink inside root that points outside.
        std::os::unix::fs::symlink("/etc", root.join("etc-link")).unwrap();
        // Try to open root/etc-link/passwd via the strict path.
        let res = open_beneath_create_excl(
            &root,
            Path::new("etc-link/passwd"),
            0o600,
        );
        assert!(res.is_err(), "symlink in path must fail under RESOLVE_NO_SYMLINKS");
    }
}
