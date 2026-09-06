// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Adversarial test specifically for the openat2(RESOLVE_BENEATH)
// defense added in v0.2.
//
// Threat model: an attacker controls one of the *intermediate*
// directory components on the path between the allow-root and
// the file. Between policy.check (canonicalize step) and the
// actual open, the attacker swaps that directory for a symlink
// pointing outside the root. v0.1's canonicalize+O_NOFOLLOW
// only protects the *final* component; a symlink swap on an
// intermediate component would let the attacker write outside.
//
// v0.2's defense: dispatch_filecopy probes the destination via
// openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) before
// accepting the channel. ANY symlink anywhere in the path
// triggers a kernel-level ELOOP, and the channel is rejected
// at OpenFailure time before any bytes flow.
//
// We can't easily produce the actual race in a test (it would
// require multi-threaded swap timing), but we can produce the
// symlink-in-intermediate-component condition statically and
// assert that filecopy refuses it. This is equivalent: if the
// defense catches a static symlink, it catches a dynamic swap
// too — both surface the same way to openat2.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use evelin_channel::Mux;
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::filecopy::{
    FILECOPY_CHANNEL_TYPE, FileCopyPolicy, client_upload, dispatch_filecopy,
};
use evelin_session::safe_open;
use tokio::io::duplex;

async fn paired_muxes() -> (
    Mux,
    Mux,
    tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
) {
    let (a, b) = duplex(64 * 1024);
    let key_c2s = AeadKey::from_bytes([0x42u8; 32]);
    let key_s2c = AeadKey::from_bytes([0x77u8; 32]);
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);
    let cs = RecordSender::new(a_write, Aead::new(&key_c2s, Direction::ClientToServer));
    let cr = RecordReceiver::new(a_read, Aead::new(&key_s2c, Direction::ServerToClient));
    let ss = RecordSender::new(b_write, Aead::new(&key_s2c, Direction::ServerToClient));
    let sr = RecordReceiver::new(b_read, Aead::new(&key_c2s, Direction::ClientToServer));
    let (cm, _ci, _ct) = Mux::spawn(cs, cr);
    let (sm, si, _st) = Mux::spawn(ss, sr);
    (cm, sm, si)
}

#[tokio::test]
async fn upload_with_symlink_in_intermediate_component_is_refused() {
    if !safe_open::beneath_supported() {
        eprintln!("openat2(BENEATH) unsupported on this kernel; skipping");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("allowed-root");
    std::fs::create_dir(&root).unwrap();

    // Inside the root, create a *symlink* "subdir" that points
    // to a directory outside the root. This emulates a
    // post-canonicalize swap attack: the attacker has placed a
    // symlink where a directory used to be.
    let outside_real = tmp.path().join("attacker-controlled");
    std::fs::create_dir(&outside_real).unwrap();
    let evil_link = root.join("subdir");
    std::os::unix::fs::symlink(&outside_real, &evil_link).unwrap();

    // The destination path the malicious client requests:
    //   <root>/subdir/dropped.bin
    // Where "subdir" is the symlink. Without openat2 defense,
    // the bytes would land in <attacker-controlled>/dropped.bin.
    let destination = root.join("subdir").join("dropped.bin");

    // ---- run a fake server that runs dispatch_filecopy with
    //      a policy permitting the root.
    let (client_mux, server_mux, mut server_inbound) = paired_muxes().await;
    let policy = Arc::new(FileCopyPolicy {
        allow_roots: vec![root.clone()],
        allow_download: true,
        allow_upload: true,
        max_file_size: 0,
    });
    let server_task = tokio::spawn(async move {
        let p = Arc::clone(&policy);
        if let Some(open) = server_inbound.recv().await {
            let mux2 = server_mux.clone();
            tokio::spawn(async move {
                if open.channel_type == FILECOPY_CHANNEL_TYPE {
                    let _ = dispatch_filecopy(&mux2, open, &p).await;
                } else {
                    let _ = mux2.reject_inbound(open.peer_id, 3, "unknown").await;
                    drop(open.reply);
                }
            });
        }
    });

    // ---- prepare a small local source file
    let src = tmp.path().join("source.bin");
    std::fs::write(&src, b"this-must-not-leave-the-root").unwrap();

    // ---- attempt the upload — must fail.
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        client_upload(&client_mux, &src, destination.to_str().unwrap(), 0o600),
    )
    .await
    .expect("upload timed out");
    assert!(
        res.is_err(),
        "upload through symlinked intermediate component must fail"
    );

    // ---- assert the attacker-controlled directory was NOT
    //      written to.
    let leaked = outside_real.join("dropped.bin");
    assert!(
        !leaked.exists(),
        "attacker-controlled directory must not contain the dropped file: {}",
        leaked.display()
    );

    // ---- and the destination path under the root also wasn't
    //      created (the channel was rejected before any bytes
    //      flowed).
    assert!(
        !destination.exists()
            || destination
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink(),
        "destination must not be a regular file after rejection"
    );

    server_task.abort();
}
