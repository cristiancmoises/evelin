// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#![allow(clippy::type_complexity)]
//
// v4.0 Sprint 3 ground truth: a real protocol-v2 handshake over a
// real TCP socket, using length-aware framing. This proves that the
// v2 capability block (which makes the HelloClient/HelloServer
// variable-length) can be read correctly off a stream, and it
// documents the exact framing recipe the client/server binaries
// use. If this passes, v2 is genuinely live over the wire.

use evelin_core::{Error, PROTOCOL_V2, Result};
use evelin_crypto::{os_rng, sig};
use evelin_handshake::framing::{read_hello_client, read_hello_server};
use evelin_handshake::{
    Capabilities, ClientHandshake, FINISH_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_LEN, ServerHandshake,
    cap,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn client_offer() -> Capabilities {
    let mut c = Capabilities::new();
    c.set_u8(cap::MAX_FRAME_LOG2, 21).unwrap(); // 2 MiB
    c.set_flag(cap::REKEY).unwrap();
    c
}

fn server_offer() -> Capabilities {
    let mut s = Capabilities::new();
    s.set_u8(cap::MAX_FRAME_LOG2, 20).unwrap(); // 1 MiB
    s.set_flag(cap::REKEY).unwrap();
    s
}

// Offers that negotiate DOWN to a value the record layer actually
// honours (18 = 256 KiB, inside the [16 KiB, 1 MiB] clamp range and
// below the 1 MiB default), so the gating is observable.
fn client_offer_small() -> Capabilities {
    let mut c = Capabilities::new();
    c.set_u8(cap::MAX_FRAME_LOG2, 19).unwrap(); // 512 KiB
    c
}
fn server_offer_small() -> Capabilities {
    let mut s = Capabilities::new();
    s.set_u8(cap::MAX_FRAME_LOG2, 18).unwrap(); // 256 KiB
    s
}

// A v2 peer omitting MAX_FRAME must not relax the other peer's advertised
// acceptance bound. Complete the real pinned handshake in both directions;
// the deliberately oversized sender represents an authenticated faulty peer.
#[tokio::test]
async fn v2_omitted_peer_cap_does_not_relax_advertised_record_limit() {
    use evelin_record::{RecordReceiver, RecordSender};
    for receiving_server in [true, false] {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut rng = os_rng();
            let client_id = sig::generate_keypair(&mut rng);
            let server_id = sig::generate_keypair(&mut rng);
            let client_fp = client_id.public_key().fingerprint();
            let server_fp = server_id.public_key().fingerprint();
            let authorize_client = |fp: &[u8; 32]| {
                if fp == &client_fp {
                    Ok(())
                } else {
                    Err(Error::Unauthorized)
                }
            };
            let authorize_server = |fp: &[u8; 32]| {
                if fp == &server_fp {
                    Ok(())
                } else {
                    Err(Error::Unauthorized)
                }
            };
            let mut bounded = Capabilities::new();
            bounded.set_u8(cap::MAX_FRAME_LOG2, 14).unwrap();
            let empty = Capabilities::new();
            let (client_offer, server_offer) = if receiving_server {
                (empty, bounded)
            } else {
                (bounded, empty)
            };
            let (client, hello) =
                ClientHandshake::start(client_id, &authorize_server, Some(client_offer)).unwrap();
            let (server, reply) =
                ServerHandshake::respond(server_id, &hello, &authorize_client, Some(server_offer))
                    .unwrap();
            let (client, finish) = client.finish(&reply).unwrap();
            let server = server.finalize(&finish).unwrap();
            assert_eq!(client.peer_identity.fingerprint(), server_fp);
            assert_eq!(server.peer_identity.fingerprint(), client_fp);
            assert_eq!(client.negotiated, server.negotiated);
            let (sending, receiving) = if receiving_server {
                (client, server)
            } else {
                (server, client)
            };
            let (writer, reader) = tokio::io::duplex(64 * 1024);
            let mut sender = RecordSender::new(writer, sending.outbound);
            let mut receiver = RecordReceiver::new(reader, receiving.inbound);
            // This is the conditional setup used by the client/server binaries.
            if let Some(limit) = receiving.negotiated.max_frame_bytes() {
                receiver.set_max_frame_len(limit);
            }
            let small = vec![0x17; 1024];
            sender.send(&small).await.unwrap();
            sender.flush().await.unwrap();
            assert_eq!(receiver.recv().await.unwrap(), small);
            sender.send(&vec![0x28; 20 * 1024]).await.unwrap();
            sender.flush().await.unwrap();
            let result = receiver.recv().await;
            assert!(
                matches!(result, Err(Error::FrameTooLarge(_))),
                "receiving_server={receiving_server}, cap={}, accepted_oversized={}",
                receiver.max_frame_len(),
                result.is_ok()
            );
        })
        .await
        .expect("bounded dummy handshake/record test");
    }
}

#[tokio::test]
async fn tcp_v2_handshake_over_socket_negotiates() {
    let mut rng = os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);
    let server_fp = server_id.public_key().fingerprint();
    let client_fp = client_id.public_key().fingerprint();
    let server_seed = server_id.to_seed();
    let client_seed = client_id.to_seed();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // ---- server task ----
    let server_handle = tokio::spawn(async move {
        let (mut sock, _peer) = listener.accept().await.unwrap();
        sock.set_nodelay(true).unwrap();

        // length-aware read of the (v2) HelloClient
        let hc_buf = read_hello_client(&mut sock, true).await.unwrap();

        let id = evelin_crypto::SigSecretKey::from_seed(&server_seed);
        let allow = client_fp;
        let auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &allow {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });

        let (st, hs_bytes) =
            ServerHandshake::respond(id, &hc_buf, &auth, Some(server_offer())).unwrap();
        // server answered v2
        assert_eq!(u16::from_be_bytes([hs_bytes[4], hs_bytes[5]]), PROTOCOL_V2);
        sock.write_all(&hs_bytes).await.unwrap();
        sock.flush().await.unwrap();

        let mut fin_buf = vec![0u8; FINISH_LEN];
        sock.read_exact(&mut fin_buf).await.unwrap();
        let out = st.finalize(&fin_buf).unwrap();
        assert_eq!(out.peer_identity.fingerprint(), client_fp);
        // negotiated: min(21,20)=20, rekey true
        assert_eq!(out.negotiated.max_frame_log2, Some(20));
        assert!(out.negotiated.rekey);
        out.transcript_hash
    });

    // ---- client task ----
    let client_handle = tokio::spawn(async move {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.set_nodelay(true).unwrap();

        let id = evelin_crypto::SigSecretKey::from_seed(&client_seed);
        let allow = server_fp;
        let auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &allow {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });

        let (st, hc_bytes) = ClientHandshake::start(id, &auth, Some(client_offer())).unwrap();
        assert_eq!(u16::from_be_bytes([hc_bytes[4], hc_bytes[5]]), PROTOCOL_V2);
        sock.write_all(&hc_bytes).await.unwrap();
        sock.flush().await.unwrap();

        // length-aware read of the (v2) HelloServer
        let hs_buf = read_hello_server(&mut sock, true).await.unwrap();
        let (out, fin_bytes) = st.finish(&hs_buf).unwrap();
        sock.write_all(&fin_bytes).await.unwrap();
        sock.flush().await.unwrap();

        assert_eq!(out.negotiated.max_frame_log2, Some(20));
        assert!(out.negotiated.rekey);
        out.transcript_hash
    });

    let server_th = server_handle.await.unwrap();
    let client_th = client_handle.await.unwrap();
    // Both sides derived the same transcript hash over a real socket.
    assert_eq!(server_th, client_th);
}

#[tokio::test]
async fn tcp_v1_client_against_v2_server_falls_back_over_socket() {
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
        let hc_buf = read_hello_client(&mut sock, true).await.unwrap();
        // v1 client → header says v1
        assert_eq!(u16::from_be_bytes([hc_buf[4], hc_buf[5]]), 1);
        let id = evelin_crypto::SigSecretKey::from_seed(&server_seed);
        let allow = client_fp;
        let auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &allow {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });
        // v2-capable server, but client is v1 → answers v1 byte-identical
        let (st, hs_bytes) =
            ServerHandshake::respond(id, &hc_buf, &auth, Some(server_offer())).unwrap();
        assert_eq!(hs_bytes.len(), HELLO_SERVER_LEN);
        assert_eq!(u16::from_be_bytes([hs_bytes[4], hs_bytes[5]]), 1);
        sock.write_all(&hs_bytes).await.unwrap();
        let mut fin_buf = vec![0u8; FINISH_LEN];
        sock.read_exact(&mut fin_buf).await.unwrap();
        let out = st.finalize(&fin_buf).unwrap();
        assert_eq!(out.negotiated, evelin_handshake::Negotiated::default());
        out.transcript_hash
    });

    let client_handle = tokio::spawn(async move {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let id = evelin_crypto::SigSecretKey::from_seed(&client_seed);
        let allow = server_fp;
        let auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &allow {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });
        // client offers nothing → v1
        let (st, hc_bytes) = ClientHandshake::start(id, &auth, None).unwrap();
        assert_eq!(hc_bytes.len(), HELLO_CLIENT_LEN);
        sock.write_all(&hc_bytes).await.unwrap();
        let hs_buf = read_hello_server(&mut sock, true).await.unwrap();
        let (out, fin_bytes) = st.finish(&hs_buf).unwrap();
        sock.write_all(&fin_bytes).await.unwrap();
        out.transcript_hash
    });

    let s = server_handle.await.unwrap();
    let c = client_handle.await.unwrap();
    assert_eq!(s, c);
}

// v4.0 Sprint 4: the negotiated MAX_FRAME_LOG2 actually drives the
// record layer. Negotiate 18 (256 KiB), apply it to real
// RecordSender/RecordReceiver on both ends, and confirm the clamp
// took effect and a frame larger than v1's 16 KiB (but within the
// negotiated 256 KiB) roundtrips over the socket.
#[tokio::test]
async fn tcp_v2_negotiated_frame_size_gates_record_layer() {
    use evelin_record::{RecordReceiver, RecordSender};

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
        let (sock, _peer) = listener.accept().await.unwrap();
        let mut sock = sock;
        let hc_buf = read_hello_client(&mut sock, true).await.unwrap();
        let id = evelin_crypto::SigSecretKey::from_seed(&server_seed);
        let allow = client_fp;
        let auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &allow {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });
        let (st, hs_bytes) =
            ServerHandshake::respond(id, &hc_buf, &auth, Some(server_offer_small())).unwrap();
        sock.write_all(&hs_bytes).await.unwrap();
        let mut fin_buf = vec![0u8; FINISH_LEN];
        sock.read_exact(&mut fin_buf).await.unwrap();
        let out = st.finalize(&fin_buf).unwrap();
        // min(19,18) = 18 -> 256 KiB
        assert_eq!(out.negotiated.max_frame_bytes(), Some(262_144));

        let (read_half, write_half) = sock.into_split();
        let mut sender = RecordSender::new(write_half, out.outbound);
        let mut receiver = RecordReceiver::new(read_half, out.inbound);
        if let Some(b) = out.negotiated.max_frame_bytes() {
            sender.set_max_frame_len(b);
            receiver.set_max_frame_len(b);
        }
        // clamp took effect (default would be 1 MiB)
        assert_eq!(sender.max_frame_len(), 262_144);
        assert_eq!(receiver.max_frame_len(), 262_144);

        // receive one big frame from the client (128 KiB > v1's 16 KiB)
        let got = receiver.recv().await.unwrap();
        assert_eq!(got.len(), 128 * 1024);
        assert!(got.iter().all(|&b| b == 0xAB));
        // echo it back
        sender.send(&got).await.unwrap();
        sender.flush().await.unwrap();
    });

    let client_handle = tokio::spawn(async move {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let id = evelin_crypto::SigSecretKey::from_seed(&client_seed);
        let allow = server_fp;
        let auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &allow {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });
        let (st, hc_bytes) = ClientHandshake::start(id, &auth, Some(client_offer_small())).unwrap();
        sock.write_all(&hc_bytes).await.unwrap();
        let hs_buf = read_hello_server(&mut sock, true).await.unwrap();
        let (out, fin_bytes) = st.finish(&hs_buf).unwrap();
        sock.write_all(&fin_bytes).await.unwrap();
        assert_eq!(out.negotiated.max_frame_bytes(), Some(262_144));

        let (read_half, write_half) = sock.into_split();
        let mut sender = RecordSender::new(write_half, out.outbound);
        let mut receiver = RecordReceiver::new(read_half, out.inbound);
        if let Some(b) = out.negotiated.max_frame_bytes() {
            sender.set_max_frame_len(b);
            receiver.set_max_frame_len(b);
        }
        // send a 128 KiB frame (would exceed the 16 KiB v1 cap)
        let payload = vec![0xABu8; 128 * 1024];
        sender.send(&payload).await.unwrap();
        sender.flush().await.unwrap();
        // read the echo back
        let echoed = receiver.recv().await.unwrap();
        assert_eq!(echoed, payload);
    });

    server_handle.await.unwrap();
    client_handle.await.unwrap();
}

// v4.1 (F-5): the framing reader rejects a declared caps length
// above the canonical maximum (16 642 bytes) BEFORE reading it. The
// synthetic stream provides 70 000 trailing bytes, so an unbounded
// reader would happily consume them — the bound must trip first.
// A length of exactly MAX_CAPS_BLOCK_LEN passes the reader (decode
// later rejects garbage; the reader's job is only the byte bound).
#[tokio::test]
async fn framing_rejects_oversized_caps_block_before_reading() {
    use evelin_handshake::{
        HEADER_LEN, HELLO_SERVER_FIXED_BODY_LEN, HELLO_SERVER_SIG_LEN, MAX_CAPS_BLOCK_LEN,
    };

    // header: magic(4) || version(2) || msg_type(1) || reserved(1) —
    // only the version bytes are inspected by the reader.
    let mut oversized = vec![0u8; HEADER_LEN];
    oversized[4..6].copy_from_slice(&evelin_core::PROTOCOL_V2.to_be_bytes());
    oversized.extend_from_slice(&vec![0u8; HELLO_SERVER_FIXED_BODY_LEN]);
    oversized.extend_from_slice(&(u16::MAX).to_be_bytes()); // caps_len = 65 535
    oversized.extend_from_slice(&vec![0u8; 70_000]); // plenty to read if unbounded
    let mut r: &[u8] = &oversized;
    let err = read_hello_server(&mut r, true).await.unwrap_err();
    assert!(
        matches!(
            err,
            evelin_core::Error::Wire("caps block exceeds canonical maximum")
        ),
        "expected the canonical-maximum bound, got {err:?}"
    );

    // boundary: exactly MAX_CAPS_BLOCK_LEN is accepted by the READER
    // (proves the bound is not off-by-one); structural validity is
    // decode's job, not the reader's.
    let mut max_ok = vec![0u8; HEADER_LEN];
    max_ok[4..6].copy_from_slice(&evelin_core::PROTOCOL_V2.to_be_bytes());
    max_ok.extend_from_slice(&vec![0u8; HELLO_SERVER_FIXED_BODY_LEN]);
    max_ok.extend_from_slice(&(MAX_CAPS_BLOCK_LEN as u16).to_be_bytes());
    max_ok.extend_from_slice(&vec![0u8; MAX_CAPS_BLOCK_LEN]);
    max_ok.extend_from_slice(&vec![0u8; HELLO_SERVER_SIG_LEN]);
    let expected_len = max_ok.len();
    let mut r: &[u8] = &max_ok;
    let buf = read_hello_server(&mut r, true).await.unwrap();
    assert_eq!(buf.len(), expected_len);
}
