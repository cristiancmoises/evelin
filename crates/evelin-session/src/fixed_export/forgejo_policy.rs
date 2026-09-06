// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Canonical path policy shared by the Forgejo archive producer and parser.
//!
//! Keep all namespace and sensitive-path decisions here.  The canonical hash
//! is part of the fixed-export definition, while the helper executable hash
//! additionally binds the exact implementation of these rules.

#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

pub const POLICY_VERSION: &[u8] = b"evelin-forgejo-archive-path-policy-v4";
pub const MAX_ARCHIVE_PATH_BYTES: usize = 4096;
/// Symlink members remain disabled until live Forgejo inventory proves one is
/// required and a separate fd-relative no-follow extraction design exists.
pub const ALLOW_ARCHIVED_SYMLINKS: bool = false;

pub const INCLUDED_TOP_LEVEL: &[&[u8]] = &[
    b"actions_artifacts",
    b"attachments",
    b"avatars",
    b"data",
    b"forgejo-repositories",
    b"indexers",
    b"lfs",
    b"packages",
    b"repo-archive",
    b"repo-avatars",
    b"repos",
];

pub const REQUIRED_TOP_LEVEL: &[&[u8]] = &[b"data", b"forgejo-repositories"];

pub const IGNORED_TOP_LEVEL: &[&[u8]] = &[
    b".bash_logout",
    b".bashrc",
    b".config",
    b".face",
    b".face.icon",
    b".profile",
    b"actions_log",
    b"actions_id_token",
    b"conf",
    b"custom",
    b"f3",
    b"home",
    b"jwt",
];

pub const INCLUDED_DATA_CHILDREN: &[&[u8]] = &[
    b"attachments",
    b"avatars",
    b"indexers",
    b"packages",
    b"repo-archive",
    b"repo-avatars",
];

pub const IGNORED_DATA_CHILDREN: &[&[u8]] = &[
    b"actions_id_token",
    b"f3",
    b"forgejo.db",
    b"forgejo.db-shm",
    b"forgejo.db-wal",
    b"home",
    b"jwt",
];

const CANONICAL_RULE_LABELS: &[&[u8]] = &[
    b"canonical-relative-path-no-control-components",
    b"component-dot-env-and-prefix",
    b"component-gnupg-ssh-hooks-log-queues-sessions-tmp",
    b"basename-app-ini-and-prefix",
    b"basename-private-key-names",
    b"data-sqlite-forgejo-and-gitea-sidecars",
    b"bare-repository-config-and-credential-files",
    b"bare-repository-fetch-head",
    b"bare-repository-alternate-object-stores",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceClass {
    Included,
    Ignored,
    Unknown,
}

pub fn classify_top_level(name: &[u8]) -> NamespaceClass {
    if INCLUDED_TOP_LEVEL.contains(&name) {
        NamespaceClass::Included
    } else if IGNORED_TOP_LEVEL.contains(&name) {
        NamespaceClass::Ignored
    } else {
        NamespaceClass::Unknown
    }
}

pub fn classify_data_child(name: &[u8]) -> NamespaceClass {
    if INCLUDED_DATA_CHILDREN.contains(&name) {
        NamespaceClass::Included
    } else if IGNORED_DATA_CHILDREN.contains(&name) {
        NamespaceClass::Ignored
    } else {
        NamespaceClass::Unknown
    }
}

/// Whether a source-relative path belongs to a permitted archive namespace.
pub fn source_relative_is_archived(relative: &[u8]) -> bool {
    if relative.is_empty() {
        return false;
    }
    let mut components = relative.split(|byte| *byte == b'/');
    let Some(top) = components.next() else {
        return false;
    };
    if top == b"data" {
        let Some(child) = components.next() else {
            return true;
        };
        return INCLUDED_DATA_CHILDREN.contains(&child);
    }
    INCLUDED_TOP_LEVEL.contains(&top) && top != b"data"
}

/// Whether a path is denied even when it is beneath an included namespace.
pub fn excluded_source_relative(relative: &[u8]) -> bool {
    let parts: Vec<&[u8]> = relative.split(|byte| *byte == b'/').collect();
    if parts.is_empty() {
        return false;
    }
    if parts.iter().any(|part| {
        matches!(
            *part,
            b".gnupg" | b".ssh" | b"hooks" | b"log" | b"queues" | b"sessions" | b"tmp"
        ) || *part == b".env"
            || part.starts_with(b".env.")
    }) {
        return true;
    }
    let basename = parts.last().copied().unwrap_or_default();
    if matches!(
        basename,
        b"id_dsa" | b"id_ecdsa" | b"id_ed25519" | b"id_rsa" | b"key.pem" | b"private.pem"
    ) || basename == b"app.ini"
        || basename.starts_with(b"app.ini.")
    {
        return true;
    }
    if parts.windows(2).any(|window| {
        window[0].ends_with(b".git")
            && matches!(
                window[1],
                b"config" | b"config.worktree" | b"credential-store" | b"credentials"
            )
    }) {
        return true;
    }
    if parts.iter().enumerate().any(|(index, part)| {
        part.ends_with(b".git")
            && matches!(
                &parts[index + 1..],
                [b"FETCH_HEAD"]
                    | [b"objects", b"info", b"alternates"]
                    | [b"objects", b"info", b"http-alternates"]
            )
    }) {
        return true;
    }
    matches!(
        parts.as_slice(),
        [b"data", b"forgejo.db"]
            | [b"data", b"forgejo.db-shm"]
            | [b"data", b"forgejo.db-wal"]
            | [b"data", b"gitea.db"]
            | [b"data", b"gitea.db-shm"]
            | [b"data", b"gitea.db-wal"]
    )
}

pub fn archive_path_is_allowed(relative: &[u8]) -> bool {
    canonical_relative_path_is_safe(relative)
        && source_relative_is_archived(relative)
        && !excluded_source_relative(relative)
}

/// Exact canonical byte-path grammar emitted by the in-process producer.
pub fn canonical_relative_path_is_safe(relative: &[u8]) -> bool {
    !relative.is_empty()
        && relative.len() <= MAX_ARCHIVE_PATH_BYTES
        && !relative.starts_with(b"/")
        && !relative.iter().any(|byte| byte.is_ascii_control())
        && relative
            .split(|byte| *byte == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b"..")
}

/// Canonical non-secret hash of the namespace and sensitive-path policy.
pub fn canonical_policy_sha256() -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"evelin-forgejo-archive-policy\0");
    digest.update(POLICY_VERSION);
    digest.update(b"\0max-archive-path-bytes\0");
    digest.update((MAX_ARCHIVE_PATH_BYTES as u64).to_be_bytes());
    digest.update(b"\0allow-archived-symlinks\0");
    digest.update([u8::from(ALLOW_ARCHIVED_SYMLINKS)]);
    hash_list(&mut digest, b"include-top", INCLUDED_TOP_LEVEL);
    hash_list(&mut digest, b"require-top", REQUIRED_TOP_LEVEL);
    hash_list(&mut digest, b"ignore-top", IGNORED_TOP_LEVEL);
    hash_list(&mut digest, b"include-data", INCLUDED_DATA_CHILDREN);
    hash_list(&mut digest, b"ignore-data", IGNORED_DATA_CHILDREN);
    hash_list(&mut digest, b"rule", CANONICAL_RULE_LABELS);
    digest.finalize().into()
}

fn hash_list(digest: &mut Sha256, tag: &[u8], values: &[&[u8]]) {
    for value in values {
        digest.update(b"\0");
        digest.update(tag);
        digest.update(b"\0");
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_members_have_one_class_and_hash_is_stable() {
        for value in INCLUDED_TOP_LEVEL {
            assert_eq!(classify_top_level(value), NamespaceClass::Included);
            assert!(!IGNORED_TOP_LEVEL.contains(value));
        }
        for value in IGNORED_TOP_LEVEL {
            assert_eq!(classify_top_level(value), NamespaceClass::Ignored);
        }
        for value in INCLUDED_DATA_CHILDREN {
            assert_eq!(classify_data_child(value), NamespaceClass::Included);
            assert!(!IGNORED_DATA_CHILDREN.contains(value));
        }
        assert_eq!(canonical_policy_sha256(), canonical_policy_sha256());
        assert_ne!(canonical_policy_sha256(), [0; 32]);
    }

    #[test]
    fn representative_emittable_and_excluded_paths_share_one_decision() {
        for allowed in [
            b"data".as_slice(),
            b"data/attachments/object".as_slice(),
            b"forgejo-repositories/account/repository.git/objects/object".as_slice(),
            b"lfs/object".as_slice(),
        ] {
            assert!(archive_path_is_allowed(allowed));
        }
        for denied in [
            b"conf/app.ini".as_slice(),
            b"custom/templates/page".as_slice(),
            b"data/jwt/private.pem".as_slice(),
            b"data/attachments/.env.production".as_slice(),
            b"forgejo-repositories/account/repository.git/config".as_slice(),
            b"forgejo-repositories/account/repository.git/hooks/pre-receive".as_slice(),
            b"forgejo-repositories/account/repository.git/objects/info/alternates".as_slice(),
            b"/data/attachments/absolute".as_slice(),
            b"data/../custom/app.ini".as_slice(),
            b"data/attachments//object".as_slice(),
        ] {
            assert!(!archive_path_is_allowed(denied));
        }
    }
}
