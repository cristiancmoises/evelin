// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#![allow(clippy::type_complexity)]
//
// End-to-end: real TCP socket, real handshake on both sides,
// real record-layer roundtrip. This is the ground-truth
// integration test for the v0.1 protocol.

use evelin_core::{Error, Result};
use evelin_crypto::{os_rng, sig};
use evelin_handshake::{
    ClientHandshake, FINISH_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_LEN, ServerHandshake,
};
use evelin_record::{RecordReceiver, RecordSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn tcp_handshake_and_record_roundtrip() {
    let mut rng = os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);

    let server_fp = server_id.public_key().fingerprint();
    let client_fp = client_id.public_key().fingerprint();

    let server_seed = server_id.to_seed();
    let client_seed = client_id.to_seed();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = tokio::spawn(async move {
        let (mut sock, _peer) = listener.accept().await.unwrap();
        sock.set_nodelay(true).unwrap();

        let mut hc_buf = vec![0u8; HELLO_CLIENT_LEN];
        sock.read_exact(&mut hc_buf).await.unwrap();

        let id = evelin_crypto::SigSecretKey::from_seed(&server_seed);
        let allow_client_fp = client_fp;
        let auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &allow_client_fp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });
        let (st, hs_bytes) = ServerHandshake::respond(id, &hc_buf, &auth, None).unwrap();

        sock.write_all(&hs_bytes).await.unwrap();
        sock.flush().await.unwrap();

        let mut fin_buf = vec![0u8; FINISH_LEN];
        sock.read_exact(&mut fin_buf).await.unwrap();
        let mut out = st.finalize(&fin_buf).unwrap();
        assert_eq!(out.peer_identity.fingerprint(), client_fp);

        let (read_half, write_half) = sock.into_split();
        let mut recv = RecordReceiver::new(
            read_half,
            std::mem::replace(
                &mut out.inbound,
                evelin_crypto::Aead::new(
                    &evelin_crypto::AeadKey::from_bytes([0u8; 32]),
                    evelin_core::Direction::ClientToServer,
                ),
            ),
        );
        let mut send = RecordSender::new(
            write_half,
            std::mem::replace(
                &mut out.outbound,
                evelin_crypto::Aead::new(
                    &evelin_crypto::AeadKey::from_bytes([0u8; 32]),
                    evelin_core::Direction::ServerToClient,
                ),
            ),
        );

        // Echo three records.
        for _ in 0..3 {
            let pt = recv.recv().await.unwrap();
            send.send(&pt).await.unwrap();
        }
    });

    let client_handle = tokio::spawn(async move {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.set_nodelay(true).unwrap();

        let id = evelin_crypto::SigSecretKey::from_seed(&client_seed);
        let allow_server_fp = server_fp;
        let auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &allow_server_fp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });

        let (client_st, hc_bytes) = ClientHandshake::start(id, &auth, None).unwrap();
        sock.write_all(&hc_bytes).await.unwrap();
        sock.flush().await.unwrap();

        let mut hs_buf = vec![0u8; HELLO_SERVER_LEN];
        sock.read_exact(&mut hs_buf).await.unwrap();

        let (mut out, fin_bytes) = client_st.finish(&hs_buf).unwrap();
        sock.write_all(&fin_bytes).await.unwrap();
        sock.flush().await.unwrap();

        assert_eq!(out.peer_identity.fingerprint(), server_fp);

        let (read_half, write_half) = sock.into_split();
        let mut send = RecordSender::new(
            write_half,
            std::mem::replace(
                &mut out.outbound,
                evelin_crypto::Aead::new(
                    &evelin_crypto::AeadKey::from_bytes([0u8; 32]),
                    evelin_core::Direction::ClientToServer,
                ),
            ),
        );
        let mut recv = RecordReceiver::new(
            read_half,
            std::mem::replace(
                &mut out.inbound,
                evelin_crypto::Aead::new(
                    &evelin_crypto::AeadKey::from_bytes([0u8; 32]),
                    evelin_core::Direction::ServerToClient,
                ),
            ),
        );

        let payloads: Vec<&[u8]> = vec![b"hello evelin", b"second message", b"third"];
        for p in &payloads {
            send.send(p).await.unwrap();
            let echoed = recv.recv().await.unwrap();
            assert_eq!(echoed.as_slice(), *p);
        }
    });

    let (s, c) = tokio::join!(server_handle, client_handle);
    s.unwrap();
    c.unwrap();
}
