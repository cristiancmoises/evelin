// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

mod common;

use evelin_cell::{
    Backend, CELL_CONTEXT_MAX_LEN, CellError, CellType, ContextField, EvelinProtocolVersion,
    Transport,
};

#[test]
fn canonical_context_roundtrips_and_digest_is_stable() {
    let context = common::context(EvelinProtocolVersion::V2);
    let encoded = context.encode().unwrap();
    let decoded = evelin_cell::CellSessionContext::decode(&encoded).unwrap();
    assert_eq!(decoded, context);
    assert_eq!(decoded.digest().unwrap(), context.digest().unwrap());
    assert!(encoded.len() <= CELL_CONTEXT_MAX_LEN);
}

#[test]
fn exact_match_rejects_every_required_security_dimension() {
    let expected = common::context(EvelinProtocolVersion::V2);

    macro_rules! mismatch {
        ($field:ident, $value:expr, $error:ident) => {{
            let mut actual = expected.clone();
            actual.$field = $value;
            assert_eq!(
                actual.ensure_exact_match(&expected),
                Err(CellError::ContextMismatch(ContextField::$error))
            );
        }};
    }

    mismatch!(
        evelin_protocol_version,
        EvelinProtocolVersion::V1,
        EvelinProtocolVersion
    );
    mismatch!(device_id, [9; 32], DeviceId);
    mismatch!(cell_id, "browser-blue".into(), CellId);
    mismatch!(instance_id, [8; 32], InstanceId);
    mismatch!(cell_type, CellType::Quarantine, CellType);
    mismatch!(backend, Backend::DisposableMicrovm, Backend);
    mismatch!(policy_digest, [7; 32], PolicyDigest);
    mismatch!(policy_generation, 8, PolicyGeneration);
    mismatch!(template_digest, [6; 32], TemplateDigest);
    mismatch!(template_generation, 6, TemplateGeneration);
    mismatch!(source_cell, "quarantine-red".into(), SourceCell);
    mismatch!(destination_service, "tor-cell".into(), DestinationService);
    mismatch!(
        requested_capabilities,
        vec!["audit".into(), "filecopy".into(), "portal".into()],
        RequestedCapabilities
    );
    mismatch!(
        granted_capabilities,
        vec!["filecopy".into()],
        GrantedCapabilities
    );
    mismatch!(transport, Transport::Unix, Transport);
    mismatch!(boot_nonce, [6; 32], BootNonce);
    mismatch!(rollback_counter, 12, RollbackCounter);
    mismatch!(channel_purpose, "cell-status".into(), ChannelPurpose);
}

#[test]
fn validation_rejects_noncanonical_or_ambient_authority() {
    let mut context = common::context(EvelinProtocolVersion::V2);
    context.requested_capabilities = vec!["portal".into(), "filecopy".into()];
    assert_eq!(
        context.validate(),
        Err(CellError::NonCanonicalCapabilities("requested"))
    );

    let mut context = common::context(EvelinProtocolVersion::V2);
    context.requested_capabilities = vec!["*".into(), "portal".into()];
    assert_eq!(context.validate(), Err(CellError::WildcardCapability));

    let mut context = common::context(EvelinProtocolVersion::V2);
    context.granted_capabilities = vec!["network-admin".into()];
    assert_eq!(
        context.validate(),
        Err(CellError::GrantedCapabilityNotRequested)
    );

    let mut context = common::context(EvelinProtocolVersion::V2);
    context.cell_id = "../../host".into();
    assert_eq!(
        context.validate(),
        Err(CellError::InvalidIdentifier { field: "cell ID" })
    );

    let mut context = common::context(EvelinProtocolVersion::V2);
    context.policy_digest = [0; 32];
    assert_eq!(
        context.validate(),
        Err(CellError::ZeroValue("policy digest"))
    );
}

#[test]
fn parser_rejects_unknown_version_truncation_trailing_and_oversize() {
    let encoded = common::context(EvelinProtocolVersion::V2).encode().unwrap();

    let mut wrong_version = encoded.clone();
    wrong_version[8..10].copy_from_slice(&2u16.to_be_bytes());
    assert!(matches!(
        evelin_cell::CellSessionContext::decode(&wrong_version),
        Err(CellError::UnsupportedVersion {
            kind: "cell context",
            version: 2
        })
    ));

    assert_eq!(
        evelin_cell::CellSessionContext::decode(&encoded[..encoded.len() - 1]),
        Err(CellError::UnexpectedEof("cell context"))
    );

    let mut trailing = encoded;
    trailing.push(0);
    assert_eq!(
        evelin_cell::CellSessionContext::decode(&trailing),
        Err(CellError::TrailingData("cell context"))
    );

    let oversized = vec![0; CELL_CONTEXT_MAX_LEN + 1];
    assert!(matches!(
        evelin_cell::CellSessionContext::decode(&oversized),
        Err(CellError::FrameTooLarge {
            kind: "cell context",
            ..
        })
    ));
}
