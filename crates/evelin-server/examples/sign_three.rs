// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// One-shot helper for the shell-script e2e test: generate
// three real ML-DSA-87 signing keys, sign a manifest with each,
// and emit the slot/fingerprint mapping on stdout.

use evelin_crypto::sig::generate_keypair_os;

fn main() {
    let manifest_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/tmp/multisig-e2e/signatures/MANIFEST".to_string());
    let key_dir = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "/tmp/multisig-e2e/keys".to_string());
    let sig_dir = std::env::args()
        .nth(3)
        .unwrap_or_else(|| "/tmp/multisig-e2e/signatures".to_string());

    let manifest = std::fs::read(&manifest_path).expect("read manifest");
    for slot in 1..=3u32 {
        let sk = generate_keypair_os();
        let pk = sk.public_key();
        let sig = sk.sign(&manifest).expect("sign");
        std::fs::write(format!("{key_dir}/{slot}.pk"), pk.to_bytes().as_ref()).unwrap();
        std::fs::write(format!("{sig_dir}/{slot}.sig"), sig.0.as_ref()).unwrap();
        println!(
            "slot={slot} fingerprint={}",
            hex::encode(pk.fingerprint())
        );
    }
}
