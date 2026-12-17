// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Validate the dedicated writable directory used by the Linux audit rule.
//!
//! This is a startup check, not a defense against root or the service UID
//! changing the directory concurrently. Those principals remain trusted.

use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

// Identity files may not exist yet when --init is requested. Resolve their
// existing ancestors as well as existing symlink aliases before comparing.
fn resolve_existing_ancestor(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(resolved) => Ok(resolved),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // canonicalize also reports NotFound for a dangling symlink.
            // Treating that as an absent lexical filename could hide a future
            // identity target inside the writable audit directory (--init).
            match path.symlink_metadata() {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(invalid("protected path contains an unresolved symlink"));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            let absolute = std::path::absolute(path)?;
            let name = absolute
                .file_name()
                .ok_or_else(|| invalid("cannot resolve protected audit-path boundary"))?;
            let parent = absolute
                .parent()
                .ok_or_else(|| invalid("cannot resolve protected audit-path boundary"))?;
            Ok(resolve_existing_ancestor(parent)?.join(name))
        }
        Err(error) => Err(error),
    }
}

fn audit_entry_name(name: &[u8], active: &[u8]) -> bool {
    if name == active {
        return true;
    }
    let Some(suffix) = name
        .strip_prefix(active)
        .and_then(|tail| tail.strip_prefix(b"."))
    else {
        return false;
    };
    suffix
        .first()
        .is_some_and(|first| matches!(first, b'1'..=b'9'))
        && suffix.iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(suffix)
            .ok()
            .and_then(|text| text.parse::<u32>().ok())
            .is_some()
}

/// Return a canonical audit file path without creating files or directories.
/// The parent must contain only this log and its numbered rotations, and must
/// not contain configured identity, authorization, or configuration files.
pub(crate) fn prepare_confined_path(path: &Path, protected_paths: &[&Path]) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("audit_log.path must name a file in a dedicated directory"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let directory = parent.canonicalize()?;
    if directory.parent().is_none() {
        return Err(invalid("audit directory must not be the filesystem root"));
    }
    let uid = rustix::process::geteuid().as_raw();
    for ancestor in directory.ancestors() {
        let metadata = ancestor.metadata()?;
        let shared_sticky_ancestor =
            ancestor != directory && metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
        if !metadata.is_dir()
            || (metadata.uid() != 0 && metadata.uid() != uid)
            || (metadata.mode() & 0o022 != 0 && !shared_sticky_ancestor)
        {
            return Err(invalid(
                "audit directory and ancestors must be owned by root or the service UID and not group/other writable (root-owned sticky ancestors are permitted)",
            ));
        }
    }
    for protected in protected_paths {
        if resolve_existing_ancestor(protected)?.starts_with(&directory) {
            return Err(invalid(
                "audit directory must not contain identity, authorized-keys, or configuration paths",
            ));
        }
    }
    for entry in directory.read_dir()? {
        let entry = entry?;
        if !audit_entry_name(entry.file_name().as_bytes(), name.as_bytes()) {
            return Err(invalid("audit directory contains an unrelated entry"));
        }
        let metadata = entry.path().symlink_metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || (metadata.uid() != 0 && metadata.uid() != uid)
            || metadata.mode() & 0o022 != 0
        {
            return Err(invalid(
                "audit files must be regular, singly linked, root/service-owned, and not group/other writable",
            ));
        }
    }
    Ok(directory.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn accepts_dedicated_directory_and_existing_rotations() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.log");
        assert_eq!(prepare_confined_path(&path, &[]).unwrap(), path);
        for suffix in ["", ".1", ".20"] {
            std::fs::write(directory.path().join(format!("audit.log{suffix}")), "event").unwrap();
        }
        assert!(prepare_confined_path(&path, &[]).is_ok());
    }

    #[test]
    fn rejects_root_shared_or_writable_directories() {
        assert!(prepare_confined_path(Path::new("/audit.log"), &[]).is_err());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.log");
        std::fs::write(directory.path().join("unrelated"), "private").unwrap();
        assert!(prepare_confined_path(&path, &[]).is_err());
        std::fs::remove_file(directory.path().join("unrelated")).unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(prepare_confined_path(&path, &[]).is_err());
    }

    #[test]
    fn rejects_protected_paths_before_creation_and_through_aliases() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("audit");
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("audit.log");
        let missing_identity = directory.join("future/identity.key");
        assert!(prepare_confined_path(&path, &[&missing_identity]).is_err());
        let alias = fixture.path().join("alias");
        symlink(&directory, &alias).unwrap();
        assert!(prepare_confined_path(&path, &[&alias.join("authorized_keys")]).is_err());
        assert!(prepare_confined_path(&path, &[&path]).is_err());
        assert_eq!(
            prepare_confined_path(&alias.join("audit.log"), &[]).unwrap(),
            path
        );
    }

    #[test]
    fn rejects_symlink_hardlink_and_nonregular_log_entries() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("audit");
        std::fs::create_dir(&directory).unwrap();
        let outside = fixture.path().join("private");
        std::fs::write(&outside, "private").unwrap();
        let path = directory.join("audit.log");
        symlink(&outside, &path).unwrap();
        assert!(prepare_confined_path(&path, &[]).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::hard_link(&outside, &path).unwrap();
        assert!(prepare_confined_path(&path, &[]).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(prepare_confined_path(&path, &[]).is_err());
    }

    #[test]
    fn rejects_dangling_protected_symlinks_into_audit_directory() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("audit");
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("audit.log");
        for name in ["identity.key", "authorized_keys", "server.toml"] {
            let alias = fixture.path().join(name);
            symlink(directory.join(name), &alias).unwrap();
            assert!(prepare_confined_path(&path, &[&alias]).is_err());
        }
        let alias = fixture.path().join("missing-parent");
        symlink(directory.join("not-yet-created"), &alias).unwrap();
        assert!(prepare_confined_path(&path, &[&alias.join("identity.key")]).is_err());
        assert_eq!(directory.read_dir().unwrap().count(), 0);
    }
}
