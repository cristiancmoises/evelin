// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Real PKCS#11 integration test against SoftHSM2.
//
// Prerequisites (CI provisions these):
//   - libsofthsm2 installed at one of the standard paths
//     or selected explicitly with SOFTHSM2_MODULE
//   - $HOME/.config/softhsm2/softhsm2.conf points at a writable
//     token directory
//   - a token labeled "evelin-test" initialized with PIN 1234
//
// What this test proves end-to-end:
//   1. We can load the SoftHSM2 module by file path.
//   2. We can find the named token among slots.
//   3. We can open a session and log in with the user PIN.
//   4. We can generate an Ed25519 key pair on the token.
//   5. The public key has the correct length (32 bytes).
//   6. The private key is non-extractable.
//   7. We can sign with the HSM-resident private key.
//   8. The signature verifies via PKCS#11 (HSM-side verify).
//   9. The signature also verifies under stock ed25519-dalek
//      (independent check that the HSM key behaves like a real
//      Ed25519 key, not just round-trips with itself).

#![forbid(unsafe_code)]

use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use evelin_hsm::HsmHandle;
use std::path::PathBuf;

const PIN: &str = "1234";
const TOKEN_LABEL: &str = "evelin-test";

fn module_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SOFTHSM2_MODULE") {
        let path = PathBuf::from(path);
        assert!(path.is_file(), "explicit SoftHSM2 module must exist");
        return Some(path);
    }
    for p in [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/local/lib/softhsm/libsofthsm2.so",
    ] {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    None
}

#[test]
fn softhsm2_full_lifecycle() {
    let Some(module) = module_path() else {
        eprintln!("SKIPPED: SoftHSM2 module not installed");
        return;
    };

    let hsm = HsmHandle::open(&module, TOKEN_LABEL, PIN).expect("open session");

    // 1. Generate a fresh key pair on the HSM. Use a unique
    //    label per run so re-runs don't collide.
    let label = format!(
        "evelin-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (pk_bytes, pubh, privh) = hsm.generate_ed25519(&label).expect("generate keypair");

    assert_eq!(pk_bytes.len(), 32, "Ed25519 public key must be 32 bytes");

    // 2. Sign a message of every size class we care about.
    let messages: Vec<Vec<u8>> = vec![
        b"".to_vec(),                               // empty
        b"evelin-release-manifest-v0.1.0".to_vec(), // typical
        vec![0xAB; 1024],                           // 1KB
    ];

    // Build a stock ed25519-dalek verifier from the raw 32-byte
    // public key the HSM gave us. This is the independent oracle:
    // if the dalek verifier disagrees with PKCS#11 on a signature,
    // the HSM is producing something that *isn't* Ed25519.
    let pk_array: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .expect("HSM returned wrong public key length");
    let dalek_pk = ed25519_dalek::VerifyingKey::from_bytes(&pk_array)
        .expect("HSM public key bytes must be a valid Ed25519 point");

    for msg in &messages {
        let sig = hsm.sign_ed25519(privh, msg).expect("sign");
        assert_eq!(sig.len(), 64, "Ed25519 signature must be 64 bytes");

        // 3a. HSM-side verify.
        hsm.verify_ed25519(pubh, msg, &sig)
            .expect("HSM-side verify must accept its own signature");

        // 3b. Cross-check with a tampered message — must fail.
        let mut tampered = msg.clone();
        tampered.push(0xFF);
        let bad = hsm.verify_ed25519(pubh, &tampered, &sig);
        assert!(bad.is_err(), "tampered message must not verify");

        // 3c. Independent verification with stock ed25519-dalek.
        // The HSM and dalek are completely separate codebases; if
        // they agree the signature verifies, we have strong evidence
        // the HSM key is a real Ed25519 key, not a self-consistent
        // stub.
        let sig_array: [u8; 64] = sig
            .as_slice()
            .try_into()
            .expect("HSM returned wrong signature length");
        let dalek_sig = ed25519_dalek::Signature::from_bytes(&sig_array);
        dalek_pk
            .verify_strict(msg, &dalek_sig)
            .expect("stock ed25519-dalek must verify the HSM-produced signature");

        // 3d. And dalek must reject the tampered message too.
        let dalek_bad = dalek_pk.verify_strict(&tampered, &dalek_sig);
        assert!(
            dalek_bad.is_err(),
            "stock ed25519-dalek must reject the tampered message"
        );
    }

    // End the creator's logged-in session before examining the persisted key
    // through a fresh native context. Inspect policy flags, never private bytes.
    drop(hsm);
    let ctx = Pkcs11::new(&module).expect("reload module");
    ctx.initialize(CInitializeArgs::OsThreads)
        .expect("initialize fresh context");
    let slot = ctx
        .get_slots_with_token()
        .expect("list token slots")
        .into_iter()
        .find(|slot| {
            ctx.get_token_info(*slot)
                .expect("token info")
                .label()
                .trim_end()
                == TOKEN_LABEL
        })
        .expect("find disposable token");
    let authenticated = ctx
        .open_rw_session(slot)
        .expect("open authenticated session");
    authenticated
        .login(UserType::User, Some(&AuthPin::new(PIN.into())))
        .expect("login to inspect key policy");
    let selector = [
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::Label(label.as_bytes().to_vec()),
    ];
    let keys = authenticated
        .find_objects(&selector)
        .expect("find generated key");
    assert_eq!(keys.len(), 1, "generated private key must be unique");
    let policy = authenticated
        .get_attributes(
            keys[0],
            &[
                AttributeType::Private,
                AttributeType::Sensitive,
                AttributeType::Extractable,
            ],
        )
        .expect("read Boolean key policy");
    assert!(
        policy.contains(&Attribute::Private(true)),
        "key must require login"
    );
    assert!(
        policy.contains(&Attribute::Sensitive(true)),
        "key must be sensitive"
    );
    assert!(
        policy.contains(&Attribute::Extractable(false)),
        "key must be non-extractable"
    );
    authenticated.logout().expect("logout");
    drop(authenticated);
    let anonymous = ctx
        .open_ro_session(slot)
        .expect("open fresh anonymous session");
    assert!(
        anonymous
            .find_objects(&selector)
            .expect("anonymous lookup")
            .is_empty(),
        "anonymous session must not obtain a handle to the private key"
    );

    eprintln!(
        "SoftHSM2 e2e: keygen + 3 sign/verify cycles + tamper-detection + \
         dalek cross-verification + private/sensitive/non-extractable flags + \
         fresh anonymous lookup denial all passed"
    );
}
