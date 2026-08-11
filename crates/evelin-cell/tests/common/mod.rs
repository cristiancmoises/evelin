// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![allow(dead_code)]

use evelin_cell::{
    Backend, CELL_EXTENSION_VERSION, CellSessionContext, CellType, EvelinProtocolVersion, Transport,
};
use evelin_core::{Error, Result as EvelinResult};
use evelin_crypto::{SigSecretKey, sig};
use evelin_handshake::{Capabilities, ClientHandshake, HandshakeOutput, ServerHandshake, cap};

pub struct HandshakeFixture {
    pub client_output: HandshakeOutput,
    pub server_output: HandshakeOutput,
    pub client_identity: SigSecretKey,
    pub server_identity: SigSecretKey,
    pub hello_client: Vec<u8>,
    pub hello_server: Vec<u8>,
    pub finish: Vec<u8>,
}

pub fn handshake(version: EvelinProtocolVersion) -> HandshakeFixture {
    let client_identity = sig::generate_keypair_os();
    let server_identity = sig::generate_keypair_os();
    let client_seed = client_identity.to_seed();
    let server_seed = server_identity.to_seed();
    let client_fingerprint = client_identity.public_key().fingerprint();
    let server_fingerprint = server_identity.public_key().fingerprint();

    let authorize_server = move |fingerprint: &[u8; 32]| -> EvelinResult<()> {
        if fingerprint == &server_fingerprint {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    };
    let authorize_client = move |fingerprint: &[u8; 32]| -> EvelinResult<()> {
        if fingerprint == &client_fingerprint {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    };

    let offers = match version {
        EvelinProtocolVersion::V1 => (None, None),
        EvelinProtocolVersion::V2 => {
            let mut client = Capabilities::new();
            client.set_flag(cap::REKEY).unwrap();
            let mut server = Capabilities::new();
            server.set_flag(cap::REKEY).unwrap();
            (Some(client), Some(server))
        }
    };

    let (client_state, hello_client) = ClientHandshake::start(
        SigSecretKey::from_seed(&client_seed),
        &authorize_server,
        offers.0,
    )
    .unwrap();
    let (server_state, hello_server) = ServerHandshake::respond(
        SigSecretKey::from_seed(&server_seed),
        &hello_client,
        &authorize_client,
        offers.1,
    )
    .unwrap();
    let (client_output, finish) = client_state.finish(&hello_server).unwrap();
    let server_output = server_state.finalize(&finish).unwrap();
    assert_eq!(client_output.transcript_hash, server_output.transcript_hash);

    HandshakeFixture {
        client_output,
        server_output,
        client_identity,
        server_identity,
        hello_client,
        hello_server,
        finish,
    }
}

pub fn context(version: EvelinProtocolVersion) -> CellSessionContext {
    CellSessionContext {
        extension_version: CELL_EXTENSION_VERSION,
        evelin_protocol_version: version,
        device_id: [1; 32],
        cell_id: "browser-red".into(),
        instance_id: [2; 32],
        cell_type: CellType::App,
        backend: Backend::Microvm,
        policy_digest: [3; 32],
        policy_generation: 7,
        template_digest: [4; 32],
        template_generation: 5,
        source_cell: "browser-red".into(),
        destination_service: "firewall-cell".into(),
        requested_capabilities: vec!["filecopy".into(), "portal".into()],
        granted_capabilities: vec!["portal".into()],
        transport: Transport::Vsock,
        boot_nonce: [5; 32],
        rollback_counter: 11,
        channel_purpose: "cell-control".into(),
    }
}

pub fn fresh_identity() -> SigSecretKey {
    sig::generate_keypair_os()
}
