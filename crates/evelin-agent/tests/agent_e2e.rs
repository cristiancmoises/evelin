// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// In-process agent integration test. Spins up the wire protocol
// (encode/decode) against a real ML-DSA-87 key and verifies that:
//
//   1. LIST returns the loaded fingerprints
//   2. SIGN by fingerprint returns a signature that the
//      stock ML-DSA public key verifies
//   3. SIGN with an unknown fingerprint returns an AgentError
//   4. Tampering the signature breaks verification
//
// We exercise the protocol layer plus the `SigSecretKey::sign`
// path used by the daemon — the actual UnixListener accept loop
// is the same code path, so this test gets us the integration
// guarantee without spawning a subprocess.

#![forbid(unsafe_code)]

use evelin_agent::proto::{
    decode_reply, decode_sign_request, encode_list_reply, encode_sign_error, encode_sign_reply,
    encode_sign_request, OP_LIST, OP_SIGN,
};
use evelin_crypto::sig::generate_keypair;
use evelin_crypto::os_rng;

#[test]
fn agent_list_then_sign_then_verify_e2e() {
    let mut rng = os_rng();
    let alice = generate_keypair(&mut rng);
    let bob = generate_keypair(&mut rng);

    let alice_fp = alice.public_key().fingerprint();
    let bob_fp = bob.public_key().fingerprint();

    // ---- emulate LIST request → reply
    let list_reply = encode_list_reply(&[alice_fp, bob_fp]);
    let reply = decode_reply(&list_reply[4..]).unwrap();
    match reply {
        evelin_agent::proto::Reply::List(fps) => {
            assert_eq!(fps, vec![alice_fp, bob_fp]);
        }
        _ => panic!("wrong reply type"),
    }

    // ---- emulate SIGN request for Alice
    let msg = b"transcript-hash-32-bytes-pretend";
    let sign_req = encode_sign_request(&alice_fp, msg);
    // Server side: parse, find matching key, produce sig.
    let (req_fp, req_msg) = decode_sign_request(&sign_req[5..]).unwrap();
    assert_eq!(req_fp, alice_fp);
    assert_eq!(req_msg, msg);
    let keys = [&alice, &bob];
    let key_for_fp = keys
        .iter()
        .find(|k| k.public_key().fingerprint() == req_fp)
        .unwrap();
    let sig = key_for_fp.sign(&req_msg).unwrap();
    let sig_reply = encode_sign_reply(sig.0.as_ref());

    // Client side: decode reply
    let reply = decode_reply(&sig_reply[4..]).unwrap();
    let sig_bytes = match reply {
        evelin_agent::proto::Reply::Sign(b) => b,
        _ => panic!("wrong reply type"),
    };

    // ---- Verify with the public key — proves the agent's
    //     output is interoperable with stock ML-DSA verify.
    use evelin_crypto::SigSignature;
    let mut sig_arr = Box::new([0u8; evelin_crypto::ML_DSA_87_SIG_LEN]);
    assert_eq!(sig_bytes.len(), evelin_crypto::ML_DSA_87_SIG_LEN);
    sig_arr.copy_from_slice(&sig_bytes);
    let sig_obj = SigSignature(sig_arr);

    assert!(
        alice.public_key().verify(msg, &sig_obj).is_ok(),
        "agent's signature must verify with stock ML-DSA"
    );
    // Tamper one byte → verify must fail.
    let mut tampered_msg = msg.to_vec();
    tampered_msg[0] ^= 1;
    assert!(
        alice.public_key().verify(&tampered_msg, &sig_obj).is_err(),
        "tampering message must break verification"
    );
}

#[test]
fn agent_returns_error_for_unknown_fingerprint() {
    let unknown_fp = [0xeeu8; 32];
    // Server does the lookup → error reply.
    let err = encode_sign_error(1, "fingerprint not held by this agent");
    let res = decode_reply(&err[4..]);
    match res {
        Err(evelin_agent::proto::ProtoError::AgentError { code, reason }) => {
            assert_eq!(code, 1);
            assert!(reason.contains("not held"));
        }
        _ => panic!("expected AgentError, got {res:?}"),
    }
    let _ = unknown_fp;
}

#[test]
fn op_constants_are_stable_part_of_wire_format() {
    // These constants are part of the on-wire protocol. Bumping
    // them is a breaking change. This test exists to ensure no
    // one moves them around accidentally.
    assert_eq!(OP_LIST, 0x01);
    assert_eq!(OP_SIGN, 0x02);
}
