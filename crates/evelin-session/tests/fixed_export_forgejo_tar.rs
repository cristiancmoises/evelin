// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::io::Cursor;

use evelin_session::fixed_export::forgejo_tar::{
    ForgejoTarError, ForgejoTarLimits, validate_forgejo_tar,
};

const BLOCK: usize = 512;

fn write_octal(field: &mut [u8], value: u64) {
    let encoded = format!("{:0width$o}\0", value, width = field.len() - 1);
    field.copy_from_slice(encoded.as_bytes());
}

fn append_member(
    archive: &mut Vec<u8>,
    name: &[u8],
    kind: u8,
    mode: u64,
    link: &[u8],
    payload: &[u8],
) {
    append_member_with_owner(archive, name, kind, mode, link, payload, 1000, 1000);
}

#[allow(clippy::too_many_arguments)]
fn append_member_with_owner(
    archive: &mut Vec<u8>,
    name: &[u8],
    kind: u8,
    mode: u64,
    link: &[u8],
    payload: &[u8],
    uid: u64,
    gid: u64,
) {
    assert!(name.len() <= 100);
    assert!(link.len() <= 100);
    let mut header = [0u8; BLOCK];
    header[..name.len()].copy_from_slice(name);
    write_octal(&mut header[100..108], mode);
    write_octal(&mut header[108..116], uid);
    write_octal(&mut header[116..124], gid);
    write_octal(&mut header[124..136], payload.len() as u64);
    write_octal(&mut header[136..148], 1_700_000_000);
    header[148..156].fill(b' ');
    header[156] = kind;
    header[157..157 + link.len()].copy_from_slice(link);
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    archive.extend_from_slice(&header);
    archive.extend_from_slice(payload);
    let padding = (BLOCK - payload.len() % BLOCK) % BLOCK;
    archive.resize(archive.len() + padding, 0);
}

fn finish(mut archive: Vec<u8>) -> Vec<u8> {
    archive.resize(archive.len() + BLOCK * 2, 0);
    archive
}

fn baseline(extra: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut archive = Vec::new();
    append_member(&mut archive, b"data", b'5', 0o750, b"", b"");
    append_member(&mut archive, b"forgejo-repositories", b'5', 0o750, b"", b"");
    append_member(
        &mut archive,
        b"data/attachments/safe-object",
        b'0',
        0o640,
        b"",
        b"payload",
    );
    extra(&mut archive);
    finish(archive)
}

fn validate(bytes: &[u8]) -> Result<(), ForgejoTarError> {
    validate_forgejo_tar(&mut Cursor::new(bytes), ForgejoTarLimits::default()).map(|_| ())
}

fn pax_record(key: &[u8], value: &[u8]) -> Vec<u8> {
    let body_len = key.len() + 1 + value.len() + 1;
    let mut length = body_len + 2;
    loop {
        let next = body_len + length.to_string().len() + 1;
        if next == length {
            break;
        }
        length = next;
    }
    let mut record = format!("{length} ").into_bytes();
    record.extend_from_slice(key);
    record.push(b'=');
    record.extend_from_slice(value);
    record.push(b'\n');
    assert_eq!(record.len(), length);
    record
}

#[test]
fn accepts_small_allowlisted_archive_and_counts_payload() {
    let bytes = baseline(|_| {});
    let receipt =
        validate_forgejo_tar(&mut Cursor::new(bytes), ForgejoTarLimits::default()).unwrap();
    assert_eq!(receipt.members, 3);
    assert_eq!(receipt.regular_bytes, 7);
    assert_eq!((receipt.source_uid, receipt.source_gid), (1000, 1000));
}

#[test]
fn rejects_root_or_inconsistent_archive_owners() {
    let root_owned = finish({
        let mut archive = Vec::new();
        append_member_with_owner(
            &mut archive,
            b"data/attachments/item",
            b'0',
            0o600,
            b"",
            b"item",
            0,
            1000,
        );
        archive
    });
    assert!(matches!(
        validate(&root_owned),
        Err(ForgejoTarError::UnsafeOwner)
    ));

    let mixed = baseline(|archive| {
        append_member_with_owner(
            archive,
            b"data/attachments/other",
            b'0',
            0o600,
            b"",
            b"item",
            1001,
            1000,
        );
    });
    assert!(matches!(
        validate(&mixed),
        Err(ForgejoTarError::UnsafeOwner)
    ));
}

#[test]
fn rejects_every_non_allowlisted_secret_config_ephemeral_and_hook_path() {
    for path in [
        b"actions_id_token/private.pem".as_slice(),
        b"custom/theme".as_slice(),
        b"data/.env".as_slice(),
        b"data/.ssh/key".as_slice(),
        b"data/actions_id_token/private.pem".as_slice(),
        b"data/f3/item".as_slice(),
        b"data/forgejo.db".as_slice(),
        b"data/home/profile".as_slice(),
        b"data/jwt/private.pem".as_slice(),
        b"data/log/item".as_slice(),
        b"data/queues/item".as_slice(),
        b"data/sessions/item".as_slice(),
        b"data/tmp/item".as_slice(),
        b"forgejo-repositories/alice/example.git/FETCH_HEAD".as_slice(),
        b"forgejo-repositories/alice/example.git/config".as_slice(),
        b"forgejo-repositories/alice/example.git/hooks/pre-receive".as_slice(),
        b"forgejo-repositories/alice/example.git/objects/info/alternates".as_slice(),
        b"forgejo-repositories/alice/example.git/objects/info/http-alternates".as_slice(),
        b"home/profile".as_slice(),
        b"jwt/private.pem".as_slice(),
    ] {
        let bytes = baseline(|archive| {
            append_member(archive, path, b'0', 0o600, b"", b"forbidden");
        });
        assert!(matches!(validate(&bytes), Err(ForgejoTarError::UnsafePath)));
    }
}

#[test]
fn rejects_absolute_parent_duplicate_and_type_collision_paths() {
    for path in [b"/data/absolute".as_slice(), b"data/../escape".as_slice()] {
        let bytes = baseline(|archive| {
            append_member(archive, path, b'0', 0o600, b"", b"bad");
        });
        assert!(matches!(validate(&bytes), Err(ForgejoTarError::UnsafePath)));
    }
    let duplicate = baseline(|archive| {
        append_member(
            archive,
            b"data/attachments/safe-object",
            b'0',
            0o600,
            b"",
            b"again",
        );
    });
    assert!(matches!(
        validate(&duplicate),
        Err(ForgejoTarError::DuplicatePath)
    ));
    let collision = baseline(|archive| {
        append_member(
            archive,
            b"data/attachments/safe-object/child",
            b'0',
            0o600,
            b"",
            b"bad",
        );
    });
    assert!(matches!(
        validate(&collision),
        Err(ForgejoTarError::PathTypeCollision)
    ));
}

#[test]
fn rejects_special_entries_unsafe_modes_and_nonzero_link_payloads() {
    for (kind, mode, payload) in [
        (b'3', 0o600, b"".as_slice()),
        (b'0', 0o660, b"bad".as_slice()),
        (b'0', 0o4600, b"bad".as_slice()),
        (b'2', 0o777, b"payload".as_slice()),
    ] {
        let bytes = baseline(|archive| {
            append_member(
                archive,
                b"data/attachments/unsafe",
                kind,
                mode,
                b"data/attachments/safe-object",
                payload,
            );
        });
        assert!(validate(&bytes).is_err());
    }
}

#[test]
fn rejects_all_symlink_and_hardlink_members_by_default() {
    for target in [
        b"../../outside".as_slice(),
        b"../custom/conf/app.ini".as_slice(),
        b"/etc/passwd".as_slice(),
    ] {
        let bytes = baseline(|archive| {
            append_member(archive, b"data/attachments/link", b'2', 0o777, target, b"");
        });
        assert!(matches!(
            validate(&bytes),
            Err(ForgejoTarError::UnsupportedHeader)
        ));
    }
    let hardlink = baseline(|archive| {
        append_member(
            archive,
            b"data/attachments/forward",
            b'1',
            0o600,
            b"data/attachments/later",
            b"",
        );
        append_member(
            archive,
            b"data/attachments/later",
            b'0',
            0o600,
            b"",
            b"later",
        );
    });
    assert!(matches!(
        validate(&hardlink),
        Err(ForgejoTarError::UnsupportedHeader)
    ));

    let missing = baseline(|archive| {
        append_member(
            archive,
            b"data/attachments/missing-link",
            b'2',
            0o777,
            b"absent-object",
            b"",
        );
    });
    assert!(matches!(
        validate(&missing),
        Err(ForgejoTarError::UnsupportedHeader)
    ));
}

#[test]
fn pax_accepts_safe_path_but_rejects_unknown_duplicate_and_unsafe_keys() {
    let valid = baseline(|archive| {
        let payload = pax_record(b"path", b"data/attachments/pax-object");
        append_member(archive, b"PaxHeaders/item", b'x', 0o600, b"", &payload);
        append_member(
            archive,
            b"data/attachments/placeholder",
            b'0',
            0o600,
            b"",
            b"pax",
        );
    });
    assert!(validate(&valid).is_ok());

    for payload in [
        pax_record(b"SCHILY.xattr.user.test", b"unsafe"),
        {
            let mut value = pax_record(b"path", b"data/attachments/one");
            value.extend_from_slice(&pax_record(b"path", b"data/attachments/two"));
            value
        },
        pax_record(b"path", b"custom/conf/app.ini"),
    ] {
        let bytes = baseline(|archive| {
            append_member(archive, b"PaxHeaders/item", b'x', 0o600, b"", &payload);
            append_member(
                archive,
                b"data/attachments/placeholder",
                b'0',
                0o600,
                b"",
                b"pax",
            );
        });
        assert!(validate(&bytes).is_err());
    }
}

#[test]
fn rejects_truncation_bad_checksum_nonzero_trailer_and_expansion_limits() {
    let bytes = baseline(|_| {});
    assert!(matches!(
        validate(&bytes[..bytes.len() - 1]),
        Err(ForgejoTarError::TrailingData | ForgejoTarError::Truncated)
    ));
    let mut checksum = bytes.clone();
    checksum[0] ^= 1;
    assert!(matches!(
        validate(&checksum),
        Err(ForgejoTarError::InvalidHeader)
    ));
    let mut trailing = bytes.clone();
    trailing.extend_from_slice(&[1; BLOCK]);
    assert!(matches!(
        validate(&trailing),
        Err(ForgejoTarError::TrailingData)
    ));

    for limits in [
        ForgejoTarLimits {
            max_members: 2,
            ..ForgejoTarLimits::default()
        },
        ForgejoTarLimits {
            max_regular_bytes: 6,
            max_single_file_bytes: 6,
            ..ForgejoTarLimits::default()
        },
        ForgejoTarLimits {
            max_single_file_bytes: 6,
            ..ForgejoTarLimits::default()
        },
    ] {
        assert!(validate_forgejo_tar(&mut Cursor::new(&bytes), limits).is_err());
    }
}

#[test]
fn rejects_missing_required_roots_and_empty_archive() {
    let only_data = finish({
        let mut archive = Vec::new();
        append_member(&mut archive, b"data", b'5', 0o750, b"", b"");
        append_member(
            &mut archive,
            b"data/attachments/item",
            b'0',
            0o600,
            b"",
            b"item",
        );
        archive
    });
    assert!(matches!(
        validate(&only_data),
        Err(ForgejoTarError::MissingRequiredRoot)
    ));
    assert!(matches!(
        validate(&[0; BLOCK * 2]),
        Err(ForgejoTarError::EmptyArchive)
    ));
}

#[test]
fn rejects_deep_paths_that_amplify_retained_namespace_bytes() {
    let bytes = baseline(|archive| {
        for index in 0..17 {
            let mut path = format!("data/attachments/branch-{index:02}/").into_bytes();
            for _ in 0..2024 {
                path.extend_from_slice(b"a/");
            }
            path.extend_from_slice(b"file");
            assert!(path.len() <= 4096);
            let payload = pax_record(b"path", &path);
            append_member(archive, b"PaxHeaders/item", b'x', 0o600, b"", &payload);
            append_member(
                archive,
                b"data/attachments/placeholder",
                b'0',
                0o600,
                b"",
                b"x",
            );
        }
    });
    assert!(bytes.len() <= 100 * 1024);
    assert!(matches!(validate(&bytes), Err(ForgejoTarError::ByteLimit)));
}

#[test]
fn accepts_shared_deep_ancestry_without_recounting_existing_keys() {
    let bytes = baseline(|archive| {
        let mut parent = b"data/attachments/shared/".to_vec();
        for _ in 0..2024 {
            parent.extend_from_slice(b"a/");
        }
        for index in 0..17 {
            let mut path = parent.clone();
            path.extend_from_slice(format!("file-{index:02}").as_bytes());
            let payload = pax_record(b"path", &path);
            append_member(archive, b"PaxHeaders/item", b'x', 0o600, b"", &payload);
            append_member(
                archive,
                b"data/attachments/placeholder",
                b'0',
                0o600,
                b"",
                b"x",
            );
        }
    });
    assert!(validate(&bytes).is_ok());
}

#[test]
fn rejects_ancestor_type_collisions_in_both_archive_orders() {
    for kind in *b"05" {
        for child_first in [false, true] {
            let bytes = baseline(|archive| {
                for is_child in [child_first, !child_first] {
                    if is_child {
                        append_member(
                            archive,
                            b"data/attachments/future-parent/child",
                            kind,
                            0o600,
                            b"",
                            b"",
                        );
                    } else {
                        append_member(
                            archive,
                            b"data/attachments/future-parent",
                            b'0',
                            0o600,
                            b"",
                            b"parent",
                        );
                    }
                }
            });
            assert!(matches!(
                validate(&bytes),
                Err(ForgejoTarError::PathTypeCollision)
            ));
        }
    }
    let parent_directory = baseline(|archive| {
        append_member(
            archive,
            b"data/attachments/future-parent/child",
            b'0',
            0o600,
            b"",
            b"child",
        );
        append_member(
            archive,
            b"data/attachments/future-parent",
            b'5',
            0o700,
            b"",
            b"",
        );
    });
    assert!(validate(&parent_directory).is_ok());
}
