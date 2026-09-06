// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![cfg(target_os = "linux")]

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use evelin_session::fixed_export::FixedExportFormat;
use evelin_session::fixed_export::staging::{FixedExportStaging, FixedExportStagingError};

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

#[test]
fn partial_is_random_same_directory_and_exact_mode_0600() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    let first = FixedExportStaging::create(&final_path).unwrap();
    let second = FixedExportStaging::create(&directory.path().join("other.dump")).unwrap();

    assert_eq!(first.partial_path().parent(), Some(directory.path()));
    assert_eq!(second.partial_path().parent(), Some(directory.path()));
    assert_ne!(first.partial_path(), second.partial_path());
    assert_eq!(first.final_path(), final_path);
    assert_eq!(
        std::fs::metadata(first.partial_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn preexisting_final_regular_file_is_refused_untouched() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    std::fs::write(&final_path, b"existing").unwrap();

    assert!(matches!(
        FixedExportStaging::create(&final_path),
        Err(FixedExportStagingError::DestinationExists)
    ));
    assert_eq!(std::fs::read(&final_path).unwrap(), b"existing");
}

#[test]
fn preexisting_final_symlink_including_dangling_is_refused() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    std::os::unix::fs::symlink(directory.path().join("missing"), &final_path).unwrap();

    assert!(matches!(
        FixedExportStaging::create(&final_path),
        Err(FixedExportStagingError::DestinationExists)
    ));
    assert!(
        std::fs::symlink_metadata(&final_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn pgdmp_prefix_can_be_fragmented_across_writes() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    let mut staged = FixedExportStaging::create(&final_path).unwrap();

    staged.write_all(b"P").unwrap();
    staged.write_all(b"GD").unwrap();
    staged.write_all(b"MPpayload").unwrap();
    assert_eq!(staged.total_bytes(), 12);
    staged.validate_postgresql_custom_format().unwrap();
}

#[test]
fn short_or_wrong_postgresql_magic_fails_and_cleans_partial() {
    for payload in [&b"PGDM"[..], &b"WRONGpayload"[..]] {
        let directory = private_tempdir();
        let final_path = directory.path().join("database.dump");
        let mut staged = FixedExportStaging::create(&final_path).unwrap();
        let partial_path = staged.partial_path().to_path_buf();
        staged.write_all(payload).unwrap();

        assert!(matches!(
            staged.promote(),
            Err(FixedExportStagingError::InvalidPostgresqlCustomFormat)
        ));
        assert!(!final_path.exists());
        assert!(!partial_path.exists());
    }
}

#[test]
fn forgejo_tar_format_is_distinct_and_promotes_only_after_validation() {
    let directory = private_tempdir();
    let final_path = directory.path().join("forgejo.tar");
    let mut header = [0u8; 512];
    header[257..263].copy_from_slice(b"ustar\0");
    let mut staged = FixedExportStaging::create(&final_path).unwrap();
    staged.write_all(&header[..200]).unwrap();
    assert!(matches!(
        staged.validate_format(FixedExportFormat::ForgejoTarPax),
        Err(FixedExportStagingError::InvalidForgejoTarPaxFormat)
    ));
    staged.write_all(&header[200..]).unwrap();
    staged
        .validate_format(FixedExportFormat::ForgejoTarPax)
        .unwrap();
    staged.promote().unwrap();
    assert_eq!(std::fs::read(final_path).unwrap(), header);
}

#[test]
fn successful_promotion_syncs_and_preserves_complete_content() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    let mut staged = FixedExportStaging::create(&final_path).unwrap();
    let partial_path = staged.partial_path().to_path_buf();
    staged.write_all(b"PGDMPcomplete archive").unwrap();
    staged.flush_and_sync().unwrap();

    let promoted = staged.promote().unwrap();
    assert_eq!(promoted, final_path);
    assert!(!partial_path.exists());
    assert_eq!(
        std::fs::read(&final_path).unwrap(),
        b"PGDMPcomplete archive"
    );
    assert_eq!(
        std::fs::metadata(&final_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn destination_creation_race_is_no_clobber_and_cleans_partial() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    let mut staged = FixedExportStaging::create(&final_path).unwrap();
    let partial_path = staged.partial_path().to_path_buf();
    staged.write_all(b"PGDMPnew archive").unwrap();

    std::fs::write(&final_path, b"racing owner").unwrap();
    let result = staged.promote();
    assert!(matches!(result, Err(FixedExportStagingError::Io(_))));
    assert_eq!(std::fs::read(&final_path).unwrap(), b"racing owner");
    assert!(!partial_path.exists());
}

#[test]
fn destination_symlink_race_is_no_clobber() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    let outside = directory.path().join("outside");
    std::fs::write(&outside, b"outside").unwrap();
    let mut staged = FixedExportStaging::create(&final_path).unwrap();
    staged.write_all(b"PGDMPnew archive").unwrap();

    std::os::unix::fs::symlink(&outside, &final_path).unwrap();
    assert!(matches!(
        staged.promote(),
        Err(FixedExportStagingError::Io(_))
    ));
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
    assert!(
        std::fs::symlink_metadata(&final_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn normal_drop_removes_only_owned_partial() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    let staged = FixedExportStaging::create(&final_path).unwrap();
    let partial_path = staged.partial_path().to_path_buf();
    assert!(partial_path.exists());
    drop(staged);
    assert!(!partial_path.exists());
}

#[test]
fn cleanup_does_not_remove_replacement_at_partial_path() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    let staged = FixedExportStaging::create(&final_path).unwrap();
    let partial_path = staged.partial_path().to_path_buf();
    let original = std::fs::metadata(&partial_path).unwrap();

    std::fs::remove_file(&partial_path).unwrap();
    std::fs::write(&partial_path, b"replacement").unwrap();
    let replacement = std::fs::metadata(&partial_path).unwrap();
    assert!(original.dev() != replacement.dev() || original.ino() != replacement.ino());

    drop(staged);
    assert_eq!(std::fs::read(&partial_path).unwrap(), b"replacement");
}

#[test]
fn replacement_partial_is_never_promoted() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    let mut staged = FixedExportStaging::create(&final_path).unwrap();
    let partial_path = staged.partial_path().to_path_buf();
    staged.write_all(b"PGDMPoriginal").unwrap();

    std::fs::remove_file(&partial_path).unwrap();
    std::fs::write(&partial_path, b"PGDMPreplacement").unwrap();
    std::fs::set_permissions(&partial_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    assert!(matches!(
        staged.promote(),
        Err(FixedExportStagingError::PartialIdentityChanged)
    ));
    assert!(!final_path.exists());
    assert_eq!(std::fs::read(&partial_path).unwrap(), b"PGDMPreplacement");
}

#[test]
fn partial_mode_change_is_never_promoted() {
    let directory = private_tempdir();
    let final_path = directory.path().join("database.dump");
    let mut staged = FixedExportStaging::create(&final_path).unwrap();
    let partial_path = staged.partial_path().to_path_buf();
    staged.write_all(b"PGDMParchive").unwrap();
    std::fs::set_permissions(&partial_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    assert!(matches!(
        staged.promote(),
        Err(FixedExportStagingError::PartialIdentityChanged)
    ));
    assert!(!final_path.exists());
}

#[test]
fn invalid_destination_without_filename_is_rejected() {
    assert!(matches!(
        FixedExportStaging::create(std::path::Path::new("/")),
        Err(FixedExportStagingError::InvalidDestination)
    ));
}

#[test]
fn symlink_in_parent_path_is_rejected() {
    let directory = private_tempdir();
    let real_parent = directory.path().join("real");
    let linked_parent = directory.path().join("linked");
    std::fs::create_dir(&real_parent).unwrap();
    std::os::unix::fs::symlink(&real_parent, &linked_parent).unwrap();

    let result = FixedExportStaging::create(&linked_parent.join("database.dump"));
    assert!(matches!(result, Err(FixedExportStagingError::Io(_))));
    assert!(std::fs::read_dir(&real_parent).unwrap().next().is_none());
}

#[test]
fn parent_directory_must_exist_and_be_a_directory() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing").join("database.dump");
    assert!(matches!(
        FixedExportStaging::create(&missing),
        Err(FixedExportStagingError::Io(_))
    ));

    let regular = directory.path().join("regular");
    std::fs::write(&regular, b"not a directory").unwrap();
    assert!(matches!(
        FixedExportStaging::create(&regular.join("database.dump")),
        Err(FixedExportStagingError::Io(_))
    ));
}
