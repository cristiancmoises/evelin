// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![cfg(unix)]
#![forbid(unsafe_code)]

#[path = "../src/fixed_export_policy.rs"]
#[allow(dead_code)]
mod fixed_export_policy;

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use evelin_config::{FixedExportPolicy, FixedExporter};
use evelin_keys::AuthorizedKeys;
use evelin_session::fixed_export::{FixedExportFormat, FixedExportOpen};
use fixed_export_policy::{
    FixedExportAdmissionError, FixedExportPolicyError, ValidatedFixedExportRegistry,
};

const CLIENT: [u8; 32] = [0x42; 32];
const DEFINITION: [u8; 32] = [0x24; 32];

struct SocketFixture {
    _directory: tempfile::TempDir,
    _listener: std::os::unix::net::UnixListener,
    path: std::path::PathBuf,
}

fn socket_fixture() -> SocketFixture {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.path().join("producer.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    SocketFixture {
        _directory: directory,
        _listener: listener,
        path,
    }
}

fn authorized_keys() -> AuthorizedKeys {
    let mut authorized = AuthorizedKeys::default();
    authorized.insert(CLIENT, "fixed-export-test");
    authorized
}

fn exporter(path: std::path::PathBuf) -> FixedExporter {
    let socket_metadata = std::fs::symlink_metadata(&path).ok();
    let parent_metadata = path
        .parent()
        .and_then(|parent| std::fs::metadata(parent).ok());
    let current_uid = socket_metadata.as_ref().map_or(0, MetadataExt::uid);
    let current_gid = socket_metadata.as_ref().map_or(0, MetadataExt::gid);
    FixedExporter {
        id: "forgejo-postgresql-v1".into(),
        socket_path: path,
        socket_owner_uid: current_uid,
        socket_parent_uid: parent_metadata.as_ref().map_or(0, MetadataExt::uid),
        backend_peer_uid: current_uid,
        backend_peer_gid: current_gid,
        format: 1,
        definition_sha256: hex::encode(DEFINITION),
        allowed_client_fingerprints: vec![hex::encode(CLIENT)],
        max_bytes: 64 * 1024 * 1024,
        ready_timeout_seconds: 10,
        idle_timeout_seconds: 300,
        max_runtime_seconds: 21_600,
        commit_timeout_seconds: 60,
    }
}

fn open() -> FixedExportOpen {
    FixedExportOpen {
        producer_id: "forgejo-postgresql-v1".into(),
        expected_format: FixedExportFormat::PostgreSqlCustom,
        client_max_bytes: 64 * 1024 * 1024,
        expected_definition_sha256: DEFINITION,
    }
}

#[test]
fn disabled_registry_denies_without_requiring_live_socket() {
    let policy = FixedExportPolicy {
        enabled: false,
        max_concurrent: 1,
        exporters: vec![exporter("/run/not-required-while-disabled.sock".into())],
    };
    let registry = ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()).unwrap();
    assert_eq!(
        registry.admit(&open(), &CLIENT).unwrap_err(),
        FixedExportAdmissionError::PolicyDenied
    );
}

#[test]
fn enabled_registry_validates_socket_and_authorizes_exact_pins() {
    let fixture = socket_fixture();
    let policy = FixedExportPolicy {
        enabled: true,
        max_concurrent: 1,
        exporters: vec![exporter(fixture.path.clone())],
    };
    let registry = ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()).unwrap();
    let (validated, permit) = registry.admit(&open(), &CLIENT).unwrap();
    assert_eq!(validated.socket_path, fixture.path);
    assert!(validated.backend_identity.is_some());

    assert_eq!(
        registry.admit(&open(), &CLIENT).unwrap_err(),
        FixedExportAdmissionError::Busy
    );
    drop(permit);
    assert!(registry.admit(&open(), &CLIENT).is_ok());
}

#[test]
fn forgejo_tar_format_is_authorized_only_with_an_exact_format_pin() {
    let fixture = socket_fixture();
    let mut configured = exporter(fixture.path);
    configured.id = "forgejo-files-v1".into();
    configured.format = FixedExportFormat::ForgejoTarPax.wire_value();
    let policy = FixedExportPolicy {
        enabled: true,
        max_concurrent: 1,
        exporters: vec![configured],
    };
    let registry = ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()).unwrap();
    let mut request = open();
    request.producer_id = "forgejo-files-v1".into();
    request.expected_format = FixedExportFormat::ForgejoTarPax;
    assert!(registry.admit(&request, &CLIENT).is_ok());

    request.expected_format = FixedExportFormat::PostgreSqlCustom;
    assert_eq!(
        registry.admit(&request, &CLIENT).unwrap_err(),
        FixedExportAdmissionError::PolicyDenied
    );
}

#[test]
fn authorization_failures_are_indistinguishable() {
    let fixture = socket_fixture();
    let policy = FixedExportPolicy {
        enabled: true,
        max_concurrent: 1,
        exporters: vec![exporter(fixture.path)],
    };
    let registry = ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()).unwrap();

    let mut wrong_id = open();
    wrong_id.producer_id = "unknown".into();
    let mut wrong_definition = open();
    wrong_definition.expected_definition_sha256[0] ^= 1;
    for (request, fingerprint) in [
        (wrong_id, CLIENT),
        (wrong_definition, CLIENT),
        (open(), [0x99; 32]),
    ] {
        assert_eq!(
            registry.admit(&request, &fingerprint).unwrap_err(),
            FixedExportAdmissionError::PolicyDenied
        );
    }
}

#[test]
fn malformed_and_duplicate_definitions_fail_closed() {
    let fixture = socket_fixture();
    let mut invalid = exporter(fixture.path.clone());
    invalid.max_bytes = 0;
    let policy = FixedExportPolicy {
        enabled: true,
        max_concurrent: 1,
        exporters: vec![invalid],
    };
    assert!(matches!(
        ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()),
        Err(FixedExportPolicyError::InvalidExporter)
    ));

    let duplicate = exporter(fixture.path);
    let policy = FixedExportPolicy {
        enabled: true,
        max_concurrent: 1,
        exporters: vec![duplicate.clone(), duplicate],
    };
    assert!(matches!(
        ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()),
        Err(FixedExportPolicyError::DuplicateExporter)
    ));
}

#[test]
fn unknown_or_duplicate_client_fingerprints_fail_closed() {
    let fixture = socket_fixture();
    let mut unknown = exporter(fixture.path.clone());
    unknown.allowed_client_fingerprints = vec![hex::encode([0x99; 32])];
    let policy = FixedExportPolicy {
        enabled: true,
        max_concurrent: 1,
        exporters: vec![unknown],
    };
    assert!(matches!(
        ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()),
        Err(FixedExportPolicyError::InvalidClientAllowList)
    ));

    let mut duplicate = exporter(fixture.path);
    duplicate.allowed_client_fingerprints = vec![hex::encode(CLIENT), hex::encode(CLIENT)];
    let policy = FixedExportPolicy {
        enabled: true,
        max_concurrent: 1,
        exporters: vec![duplicate],
    };
    assert!(matches!(
        ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()),
        Err(FixedExportPolicyError::InvalidClientAllowList)
    ));
}

#[test]
fn enabled_registry_rejects_symlinked_socket_paths_and_writable_parent() {
    let fixture = socket_fixture();
    let linked_socket = fixture._directory.path().join("linked.sock");
    std::os::unix::fs::symlink(&fixture.path, &linked_socket).unwrap();
    let policy = FixedExportPolicy {
        enabled: true,
        max_concurrent: 1,
        exporters: vec![exporter(linked_socket)],
    };
    assert!(matches!(
        ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()),
        Err(FixedExportPolicyError::InvalidSocket)
    ));

    std::fs::set_permissions(
        fixture._directory.path(),
        std::fs::Permissions::from_mode(0o770),
    )
    .unwrap();
    let policy = FixedExportPolicy {
        enabled: true,
        max_concurrent: 1,
        exporters: vec![exporter(fixture.path)],
    };
    assert!(matches!(
        ValidatedFixedExportRegistry::from_config(&policy, &authorized_keys()),
        Err(FixedExportPolicyError::InvalidSocket)
    ));
}
