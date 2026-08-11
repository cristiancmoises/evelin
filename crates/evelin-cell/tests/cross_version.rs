// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

mod common;

use evelin_cell::{
    BindingRole, CellError, ContextBindingFrame, ContextField, EvelinProtocolVersion,
};
use evelin_handshake::{FINISH_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_LEN};

#[test]
fn post_handshake_binding_preserves_v1_wire_and_authenticates() {
    let fixture = common::handshake(EvelinProtocolVersion::V1);
    assert_eq!(fixture.hello_client.len(), HELLO_CLIENT_LEN);
    assert_eq!(fixture.hello_server.len(), HELLO_SERVER_LEN);
    assert_eq!(fixture.finish.len(), FINISH_LEN);

    let context = common::context(EvelinProtocolVersion::V1);
    let binding = ContextBindingFrame::sign(
        BindingRole::Initiator,
        &context,
        &fixture.client_output,
        &fixture.client_identity,
    )
    .unwrap();
    binding
        .verify_remote(
            BindingRole::Initiator,
            &context,
            &fixture.server_output,
            &fixture.server_identity.public_key(),
        )
        .unwrap();
}

#[test]
fn post_handshake_binding_preserves_v2_wire_and_authenticates() {
    let fixture = common::handshake(EvelinProtocolVersion::V2);
    assert_eq!(
        u16::from_be_bytes([fixture.hello_client[4], fixture.hello_client[5]]),
        2
    );
    assert_eq!(
        u16::from_be_bytes([fixture.hello_server[4], fixture.hello_server[5]]),
        2
    );
    assert_eq!(fixture.finish.len(), FINISH_LEN);

    let context = common::context(EvelinProtocolVersion::V2);
    let binding = ContextBindingFrame::sign(
        BindingRole::Responder,
        &context,
        &fixture.server_output,
        &fixture.server_identity,
    )
    .unwrap();
    binding
        .verify_remote(
            BindingRole::Responder,
            &context,
            &fixture.client_output,
            &fixture.client_identity.public_key(),
        )
        .unwrap();
}

#[test]
fn core_protocol_versions_have_distinct_contexts_and_cannot_cross_verify() {
    let v1 = common::context(EvelinProtocolVersion::V1);
    let v2 = common::context(EvelinProtocolVersion::V2);
    assert_ne!(v1.digest().unwrap(), v2.digest().unwrap());
    assert_eq!(
        v1.ensure_exact_match(&v2),
        Err(CellError::ContextMismatch(
            ContextField::EvelinProtocolVersion
        ))
    );

    let fixture = common::handshake(EvelinProtocolVersion::V1);
    let binding = ContextBindingFrame::sign(
        BindingRole::Initiator,
        &v1,
        &fixture.client_output,
        &fixture.client_identity,
    )
    .unwrap();
    assert_eq!(
        binding.verify_remote(
            BindingRole::Initiator,
            &v2,
            &fixture.server_output,
            &fixture.server_identity.public_key(),
        ),
        Err(CellError::ContextDigestMismatch)
    );
}
