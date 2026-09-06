// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#![allow(clippy::type_complexity)]
//
// Adversarial MITM tests for the handshake. Each test
// constructs a real client + real server, runs the protocol up
// to HelloServer, then acts as a man-in-the-middle that tampers
// with one specific field. The legitimate client must REJECT
// every tampered HelloServer and never derive session keys.
//
// All setup is inlined inside each test rather than factored
// into a helper because `ClientHandshake<'a>` borrows the auth
// callback and can't outlive a function frame.
#![forbid(unsafe_code)]

use evelin_core::{Error, Result};
use evelin_crypto::{os_rng, sig};
use evelin_handshake::{ClientHandshake, HELLO_SERVER_LEN, ServerHandshake};

fn tamper_at_offset_must_reject(off: usize) {
    let mut rng = os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);
    let server_fp = server_id.public_key().fingerprint();
    let client_fp = client_id.public_key().fingerprint();

    let allow_server_fp = server_fp;
    let allow_client_fp = client_fp;
    let client_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
        if fp == &allow_server_fp {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    });
    let server_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
        if fp == &allow_client_fp {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    });

    let (client_st, hc_bytes) = ClientHandshake::start(client_id, &client_auth, None).unwrap();
    let (_server_st, mut hs_bytes) =
        ServerHandshake::respond(server_id, &hc_bytes, &server_auth, None).unwrap();
    assert_eq!(hs_bytes.len(), HELLO_SERVER_LEN);
    assert!(off < hs_bytes.len(), "test bug: offset out of range");

    hs_bytes[off] ^= 0x01;

    if client_st.finish(&hs_bytes).is_ok() {
        panic!(
            "MITM: tampering at offset {off} (HelloServer field) was \
             ACCEPTED — critical security regression!"
        );
    }
}

#[test]
fn mitm_signature_byte_flip_is_rejected() {
    tamper_at_offset_must_reject(HELLO_SERVER_LEN - 100);
}

#[test]
fn mitm_signature_first_byte_is_rejected() {
    // sig starts at: header(8) + id_pk(2592) + kem_ct(1568) + nonce(32) = 4200
    tamper_at_offset_must_reject(8 + 2592 + 1568 + 32);
}

#[test]
fn mitm_signature_last_byte_is_rejected() {
    tamper_at_offset_must_reject(HELLO_SERVER_LEN - 1);
}

#[test]
fn mitm_kem_ct_byte_flip_is_rejected() {
    tamper_at_offset_must_reject(8 + 2592 + 500);
}

#[test]
fn mitm_server_nonce_byte_flip_is_rejected() {
    tamper_at_offset_must_reject(8 + 2592 + 1568 + 16);
}

#[test]
fn mitm_server_id_pk_byte_flip_is_rejected() {
    tamper_at_offset_must_reject(8 + 1000);
}

#[test]
fn mitm_substitute_entirely_different_server_id_is_rejected() {
    let mut rng = os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);
    let server_fp = server_id.public_key().fingerprint();
    let client_fp = client_id.public_key().fingerprint();

    let allow_server_fp = server_fp;
    let allow_client_fp = client_fp;
    let client_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
        if fp == &allow_server_fp {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    });
    let server_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
        if fp == &allow_client_fp {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    });

    let (client_st, hc_bytes) = ClientHandshake::start(client_id, &client_auth, None).unwrap();
    let (_server_st, mut hs_bytes) =
        ServerHandshake::respond(server_id, &hc_bytes, &server_auth, None).unwrap();

    let attacker_id = sig::generate_keypair(&mut rng);
    let attacker_pk_bytes = attacker_id.public_key().to_bytes();
    let attacker_fp = attacker_id.public_key().fingerprint();
    assert_ne!(attacker_fp, server_fp, "test sanity");

    hs_bytes[8..(8 + 2592)].copy_from_slice(&attacker_pk_bytes[..]);

    if client_st.finish(&hs_bytes).is_ok() {
        panic!(
            "MITM substituted attacker id_pk and was ACCEPTED — \
             critical security regression!"
        );
    }
}

#[test]
fn mitm_replay_old_hello_server_is_rejected() {
    let hs_a = {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);
        let server_fp = server_id.public_key().fingerprint();
        let client_fp = client_id.public_key().fingerprint();
        let client_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &server_fp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });
        let server_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
            if fp == &client_fp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        });
        let (_client_st, hc_bytes) = ClientHandshake::start(client_id, &client_auth, None).unwrap();
        let (_server_st, hs_bytes) =
            ServerHandshake::respond(server_id, &hc_bytes, &server_auth, None).unwrap();
        hs_bytes
    };

    let mut rng = os_rng();
    let server_id_b = sig::generate_keypair(&mut rng);
    let client_id_b = sig::generate_keypair(&mut rng);
    let server_fp_b = server_id_b.public_key().fingerprint();
    let allow_b: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
        if fp == &server_fp_b {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    });
    let (client_st_b, _hc_b_bytes) = ClientHandshake::start(client_id_b, &allow_b, None).unwrap();

    if client_st_b.finish(&hs_a).is_ok() {
        panic!(
            "Replay: HelloServer from session A was ACCEPTED by \
             session B's client — transcript binding broken!"
        );
    }
}

#[test]
fn mitm_truncated_hello_server_is_rejected() {
    let mut rng = os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);
    let server_fp = server_id.public_key().fingerprint();
    let client_fp = client_id.public_key().fingerprint();
    let client_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
        if fp == &server_fp {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    });
    let server_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
        if fp == &client_fp {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    });
    let (client_st, hc_bytes) = ClientHandshake::start(client_id, &client_auth, None).unwrap();
    let (_server_st, mut hs_bytes) =
        ServerHandshake::respond(server_id, &hc_bytes, &server_auth, None).unwrap();
    hs_bytes.pop();
    if client_st.finish(&hs_bytes).is_ok() {
        panic!("truncated HelloServer was accepted — must reject!");
    }
}

#[test]
fn mitm_oversize_hello_server_is_rejected() {
    let mut rng = os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);
    let server_fp = server_id.public_key().fingerprint();
    let client_fp = client_id.public_key().fingerprint();
    let client_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
        if fp == &server_fp {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    });
    let server_auth: Box<dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync> = Box::new(move |fp| {
        if fp == &client_fp {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    });
    let (client_st, hc_bytes) = ClientHandshake::start(client_id, &client_auth, None).unwrap();
    let (_server_st, mut hs_bytes) =
        ServerHandshake::respond(server_id, &hc_bytes, &server_auth, None).unwrap();
    hs_bytes.push(0x42);
    if client_st.finish(&hs_bytes).is_ok() {
        panic!("oversize HelloServer was accepted — must reject!");
    }
}
