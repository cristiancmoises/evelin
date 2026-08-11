// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

mod common;

use evelin_cell::{
    Backend, CellError, DELEGATED_MANIFEST_MAX_LEN, DelegatedIdentityClaims,
    DelegatedIdentityManifest, DelegatedIdentityPolicy, EvelinProtocolVersion, ManifestField,
};

fn make_claims() -> (
    evelin_cell::CellSessionContext,
    evelin_crypto::SigSecretKey,
    DelegatedIdentityClaims,
) {
    let context = common::context(EvelinProtocolVersion::V2);
    let subject = common::fresh_identity();
    let claims = DelegatedIdentityClaims {
        subject_identity: subject.public_key(),
        cell_id: context.cell_id.clone(),
        cell_type: context.cell_type,
        backend: context.backend,
        policy_digest: context.policy_digest,
        policy_generation: context.policy_generation,
        template_digest: context.template_digest,
        template_generation: context.template_generation,
        permitted_capabilities: context.granted_capabilities.clone(),
        issuance_generation: 9,
        not_before_unix_seconds: 1_000,
        expires_at_unix_seconds: 1_100,
        rollback_counter: context.rollback_counter,
        revocation_id: [0x88; 32],
    };
    (context, subject, claims)
}

fn policy<'a>(
    root: &'a evelin_crypto::SigSecretKey,
    subject: &'a evelin_crypto::SigSecretKey,
    context: &'a evelin_cell::CellSessionContext,
    revoked_ids: &'a [[u8; 32]],
) -> DelegatedIdentityPolicy<'a> {
    DelegatedIdentityPolicy {
        trust_root: root.public_key(),
        expected_subject: subject.public_key(),
        expected_context: context,
        now_unix_seconds: 1_050,
        maximum_lifetime_seconds: 100,
        minimum_issuance_generation: 9,
        minimum_rollback_counter: 11,
        revoked_ids,
    }
}

#[test]
fn explicit_root_manifest_roundtrips_and_verifies() {
    let root = common::fresh_identity();
    let (context, subject, claims) = make_claims();
    let manifest = DelegatedIdentityManifest::issue(claims.clone(), &root).unwrap();
    let encoded = manifest.encode().unwrap();
    assert!(encoded.len() <= DELEGATED_MANIFEST_MAX_LEN);
    let decoded = DelegatedIdentityManifest::decode(&encoded).unwrap();
    assert_eq!(decoded.claims(), &claims);
    decoded
        .verify(&policy(&root, &subject, &context, &[]))
        .unwrap();
}

#[test]
fn wrong_root_subject_and_signed_context_are_rejected() {
    let root = common::fresh_identity();
    let wrong_root = common::fresh_identity();
    let wrong_subject = common::fresh_identity();
    let (context, subject, claims) = make_claims();
    let manifest = DelegatedIdentityManifest::issue(claims, &root).unwrap();

    assert_eq!(
        manifest.verify(&policy(&wrong_root, &subject, &context, &[])),
        Err(CellError::UntrustedIssuer)
    );
    assert_eq!(
        manifest.verify(&policy(&root, &wrong_subject, &context, &[])),
        Err(CellError::ManifestMismatch(ManifestField::SubjectIdentity))
    );

    let mut wrong_backend = context.clone();
    wrong_backend.backend = Backend::Esquema;
    assert_eq!(
        manifest.verify(&policy(&root, &subject, &wrong_backend, &[])),
        Err(CellError::ManifestMismatch(ManifestField::Backend))
    );

    let mut wrong_policy = context.clone();
    wrong_policy.policy_digest = [0x99; 32];
    assert_eq!(
        manifest.verify(&policy(&root, &subject, &wrong_policy, &[])),
        Err(CellError::ManifestMismatch(ManifestField::PolicyDigest))
    );

    let mut broader_caps = context.clone();
    broader_caps.granted_capabilities = vec!["filecopy".into(), "portal".into()];
    assert_eq!(
        manifest.verify(&policy(&root, &subject, &broader_caps, &[])),
        Err(CellError::ManifestMismatch(ManifestField::Capabilities))
    );
}

#[test]
fn expiry_lifetime_generation_counter_and_revocation_fail_closed() {
    let root = common::fresh_identity();
    let (context, subject, claims) = make_claims();
    let manifest = DelegatedIdentityManifest::issue(claims, &root).unwrap();

    let mut not_yet = policy(&root, &subject, &context, &[]);
    not_yet.now_unix_seconds = 999;
    assert_eq!(
        manifest.verify(&not_yet),
        Err(CellError::IdentityNotYetValid)
    );

    let mut expired = policy(&root, &subject, &context, &[]);
    expired.now_unix_seconds = 1_100;
    assert_eq!(manifest.verify(&expired), Err(CellError::IdentityExpired));

    let mut lifetime = policy(&root, &subject, &context, &[]);
    lifetime.maximum_lifetime_seconds = 99;
    assert_eq!(
        manifest.verify(&lifetime),
        Err(CellError::IdentityLifetimeExceeded)
    );

    let mut generation = policy(&root, &subject, &context, &[]);
    generation.minimum_issuance_generation = 10;
    assert_eq!(
        manifest.verify(&generation),
        Err(CellError::StaleIssuanceGeneration)
    );

    let mut counter = policy(&root, &subject, &context, &[]);
    counter.minimum_rollback_counter = 12;
    assert_eq!(
        manifest.verify(&counter),
        Err(CellError::StaleRollbackCounter)
    );

    let revoked_ids = [[0x88; 32]];
    assert_eq!(
        manifest.verify(&policy(&root, &subject, &context, &revoked_ids)),
        Err(CellError::IdentityRevoked)
    );
}

#[test]
fn signature_tampering_and_parser_versioning_are_rejected() {
    let root = common::fresh_identity();
    let (context, subject, claims) = make_claims();
    let manifest = DelegatedIdentityManifest::issue(claims, &root).unwrap();

    let mut signature_tamper = manifest.encode().unwrap();
    *signature_tamper.last_mut().unwrap() ^= 1;
    let signature_tamper = DelegatedIdentityManifest::decode(&signature_tamper).unwrap();
    assert_eq!(
        signature_tamper.verify(&policy(&root, &subject, &context, &[])),
        Err(CellError::SignatureInvalid)
    );

    let mut wrong_version = manifest.encode().unwrap();
    wrong_version[8..10].copy_from_slice(&2u16.to_be_bytes());
    assert!(matches!(
        DelegatedIdentityManifest::decode(&wrong_version),
        Err(CellError::UnsupportedVersion {
            kind: "delegated identity",
            version: 2
        })
    ));

    let mut wrong_algorithm = manifest.encode().unwrap();
    wrong_algorithm[10..12].copy_from_slice(&2u16.to_be_bytes());
    assert!(matches!(
        DelegatedIdentityManifest::decode(&wrong_algorithm),
        Err(CellError::UnsupportedSignatureAlgorithm(2))
    ));

    let mut trailing = manifest.encode().unwrap();
    trailing.push(0);
    assert!(matches!(
        DelegatedIdentityManifest::decode(&trailing),
        Err(CellError::TrailingData("delegated identity"))
    ));

    let oversized = vec![0; DELEGATED_MANIFEST_MAX_LEN + 1];
    assert!(matches!(
        DelegatedIdentityManifest::decode(&oversized),
        Err(CellError::FrameTooLarge {
            kind: "delegated identity",
            ..
        })
    ));
}

#[test]
fn malformed_or_ambient_claims_cannot_be_issued() {
    let root = common::fresh_identity();
    let (_, _, mut claims) = make_claims();
    claims.permitted_capabilities = vec!["*".into()];
    assert_eq!(
        DelegatedIdentityManifest::issue(claims, &root).unwrap_err(),
        CellError::WildcardCapability
    );

    let (_, _, mut claims) = make_claims();
    claims.permitted_capabilities = vec!["portal".into(), "filecopy".into()];
    assert_eq!(
        DelegatedIdentityManifest::issue(claims, &root).unwrap_err(),
        CellError::NonCanonicalCapabilities("delegated")
    );

    let (_, _, mut claims) = make_claims();
    claims.expires_at_unix_seconds = claims.not_before_unix_seconds;
    assert_eq!(
        DelegatedIdentityManifest::issue(claims, &root).unwrap_err(),
        CellError::InvalidValidityWindow
    );
}
