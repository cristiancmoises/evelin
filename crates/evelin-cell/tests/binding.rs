// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

mod common;

use evelin_cell::{
    BINDING_FRAME_LEN, Backend, BindingRole, CellError, ContextBindingFrame, EvelinProtocolVersion,
};

#[test]
fn both_authenticated_peers_bind_the_same_context() {
    let fixture = common::handshake(EvelinProtocolVersion::V2);
    let context = common::context(EvelinProtocolVersion::V2);

    let client_frame = ContextBindingFrame::sign(
        BindingRole::Initiator,
        &context,
        &fixture.client_output,
        &fixture.client_identity,
    )
    .unwrap();
    let server_frame = ContextBindingFrame::sign(
        BindingRole::Responder,
        &context,
        &fixture.server_output,
        &fixture.server_identity,
    )
    .unwrap();

    let client_frame = ContextBindingFrame::decode(&client_frame.encode()).unwrap();
    let server_frame = ContextBindingFrame::decode(&server_frame.encode()).unwrap();
    assert_eq!(client_frame.encode().len(), BINDING_FRAME_LEN);
    assert_eq!(server_frame.encode().len(), BINDING_FRAME_LEN);

    client_frame
        .verify_remote(
            BindingRole::Initiator,
            &context,
            &fixture.server_output,
            &fixture.server_identity.public_key(),
        )
        .unwrap();
    server_frame
        .verify_remote(
            BindingRole::Responder,
            &context,
            &fixture.client_output,
            &fixture.client_identity.public_key(),
        )
        .unwrap();
}

#[test]
fn policy_backend_or_purpose_change_is_rejected_before_signature_use() {
    let fixture = common::handshake(EvelinProtocolVersion::V2);
    let context = common::context(EvelinProtocolVersion::V2);
    let frame = ContextBindingFrame::sign(
        BindingRole::Responder,
        &context,
        &fixture.server_output,
        &fixture.server_identity,
    )
    .unwrap();

    for changed in [
        {
            let mut changed = context.clone();
            changed.backend = Backend::Esquema;
            changed
        },
        {
            let mut changed = context.clone();
            changed.policy_digest = [0x44; 32];
            changed
        },
        {
            let mut changed = context.clone();
            changed.channel_purpose = "cell-status".into();
            changed
        },
    ] {
        assert_eq!(
            frame.verify_remote(
                BindingRole::Responder,
                &changed,
                &fixture.client_output,
                &fixture.client_identity.public_key(),
            ),
            Err(CellError::ContextDigestMismatch)
        );
    }
}

#[test]
fn role_transcript_exact_keys_and_signature_are_all_enforced() {
    let fixture = common::handshake(EvelinProtocolVersion::V2);
    let context = common::context(EvelinProtocolVersion::V2);
    let frame = ContextBindingFrame::sign(
        BindingRole::Responder,
        &context,
        &fixture.server_output,
        &fixture.server_identity,
    )
    .unwrap();

    assert_eq!(
        frame.verify_remote(
            BindingRole::Initiator,
            &context,
            &fixture.client_output,
            &fixture.client_identity.public_key(),
        ),
        Err(CellError::RoleMismatch)
    );

    let wrong_local = common::fresh_identity();
    assert_eq!(
        frame.verify_remote(
            BindingRole::Responder,
            &context,
            &fixture.client_output,
            &wrong_local.public_key(),
        ),
        Err(CellError::PeerIdentityMismatch)
    );

    let mut transcript_tamper = frame.encode();
    transcript_tamper[8 + 2 + 1 + 64] ^= 1;
    let transcript_tamper = ContextBindingFrame::decode(&transcript_tamper).unwrap();
    assert_eq!(
        transcript_tamper.verify_remote(
            BindingRole::Responder,
            &context,
            &fixture.client_output,
            &fixture.client_identity.public_key(),
        ),
        Err(CellError::TranscriptMismatch)
    );

    let mut signer_tamper = frame.encode();
    signer_tamper[8 + 2 + 1 + 64 + 64] ^= 1;
    let signer_tamper = ContextBindingFrame::decode(&signer_tamper).unwrap();
    assert_eq!(
        signer_tamper.verify_remote(
            BindingRole::Responder,
            &context,
            &fixture.client_output,
            &fixture.client_identity.public_key(),
        ),
        Err(CellError::SignerIdentityMismatch)
    );

    let mut signature_tamper = frame.encode();
    *signature_tamper.last_mut().unwrap() ^= 1;
    let signature_tamper = ContextBindingFrame::decode(&signature_tamper).unwrap();
    assert_eq!(
        signature_tamper.verify_remote(
            BindingRole::Responder,
            &context,
            &fixture.client_output,
            &fixture.client_identity.public_key(),
        ),
        Err(CellError::SignatureInvalid)
    );
}

#[test]
fn parser_is_fixed_size_and_versioned() {
    assert!(matches!(
        ContextBindingFrame::decode(&vec![0; BINDING_FRAME_LEN - 1]),
        Err(CellError::UnexpectedEof("context binding"))
    ));
    assert!(matches!(
        ContextBindingFrame::decode(&vec![0; BINDING_FRAME_LEN + 1]),
        Err(CellError::FrameTooLarge {
            kind: "context binding",
            ..
        })
    ));

    let fixture = common::handshake(EvelinProtocolVersion::V1);
    let context = common::context(EvelinProtocolVersion::V1);
    let frame = ContextBindingFrame::sign(
        BindingRole::Initiator,
        &context,
        &fixture.client_output,
        &fixture.client_identity,
    )
    .unwrap();
    let mut encoded = frame.encode();
    encoded[8..10].copy_from_slice(&2u16.to_be_bytes());
    assert!(matches!(
        ContextBindingFrame::decode(&encoded),
        Err(CellError::UnsupportedVersion {
            kind: "context binding",
            version: 2
        })
    ));
}
