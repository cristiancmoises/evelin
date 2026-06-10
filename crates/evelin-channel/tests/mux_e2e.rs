// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// End-to-end test of the channel multiplexer.
//
// Two `Mux` instances are wired over an in-memory duplex pair.
// They exchange real AEAD-encrypted records (with a fixed test
// key) and we assert that the mux correctly handles:
//   - opening / accepting a channel
//   - sending data both directions
//   - sending out-of-band requests with replies
//   - closing the channel
//   - rejecting an open
//   - opening multiple channels simultaneously and demuxing data

#![forbid(unsafe_code)]

use evelin_channel::params::{ExecRequest, ExitStatus};
use evelin_channel::{Mux, MuxError, OpenFailure};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use tokio::io::duplex;

fn make_test_aead_pair() -> (Aead, Aead, Aead, Aead) {
    // Two AEAD keys (one per direction). Each side has a
    // sender (its outbound key + outbound direction) and a
    // receiver (the peer's outbound key + same direction).
    let key_c2s = AeadKey([0xAB; 32]);
    let key_s2c = AeadKey([0xCD; 32]);
    let client_send = Aead::new(&key_c2s, Direction::ClientToServer);
    let server_recv = Aead::new(&key_c2s, Direction::ClientToServer);
    let server_send = Aead::new(&key_s2c, Direction::ServerToClient);
    let client_recv = Aead::new(&key_s2c, Direction::ServerToClient);
    (client_send, server_recv, server_send, client_recv)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mux_open_send_close() {
    let (client_to_server, server_from_client) = duplex(64 * 1024);
    let (server_to_client, client_from_server) = duplex(64 * 1024);

    let (cs, sr, ss, cr) = make_test_aead_pair();

    let client_mux = Mux::spawn(
        RecordSender::new(client_to_server, cs),
        RecordReceiver::new(client_from_server, cr),
    );
    let server_mux = Mux::spawn(
        RecordSender::new(server_to_client, ss),
        RecordReceiver::new(server_from_client, sr),
    );

    let (client, _client_inbound, _client_tasks) = client_mux;
    let (server, mut server_inbound, _server_tasks) = server_mux;

    // Server: accept whatever the client opens.
    let server_clone = server.clone();
    let server_loop = tokio::spawn(async move {
        let inbound = server_inbound.recv().await.expect("inbound open");
        assert_eq!(inbound.channel_type, "session");
        let mut handle = server_clone
            .accept_inbound(inbound.peer_id, vec![])
            .await
            .expect("accept");

        // Wait for an exec request.
        let req = handle.request_rx.recv().await.expect("request");
        assert_eq!(req.request_type, "exec");
        let exec = ExecRequest::decode(&req.params).unwrap();
        assert_eq!(exec.command, "/bin/echo hello");
        if req.want_reply {
            server_clone.reply_success(handle.local_id).await.unwrap();
        }

        // "Run" the command: send echo of the command back.
        server_clone
            .send_data(handle.local_id, b"hello\n")
            .await
            .unwrap();
        // Send exit-status request (no reply expected).
        let exit = ExitStatus { code: 0 };
        server_clone
            .send_request(handle.local_id, "exit-status", false, exit.encode())
            .await
            .unwrap();
        server_clone.send_eof(handle.local_id).await.unwrap();
        server_clone.send_close(handle.local_id).await.unwrap();
    });

    // Client: open session, request exec, read output.
    let mut client_handle = client.open("session", vec![]).await.expect("open");
    assert!(client_handle.remote_id.is_some());

    let exec = ExecRequest {
        command: "/bin/echo hello".into(),
    };
    client
        .send_request(client_handle.local_id, "exec", true, exec.encode())
        .await
        .unwrap();

    let success = client_handle
        .reply_rx
        .recv()
        .await
        .expect("reply for exec");
    assert!(success);

    // Read until close.
    let mut got = Vec::new();
    while let Some(chunk) = client_handle.data_rx.recv().await {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, b"hello\n");

    // Read the exit-status request.
    let exit_req = client_handle
        .request_rx
        .recv()
        .await
        .expect("exit-status request");
    assert_eq!(exit_req.request_type, "exit-status");
    let exit = ExitStatus::decode(&exit_req.params).unwrap();
    assert_eq!(exit.code, 0);

    // Wait for close signal from peer.
    let _ = client_handle.closed_rx.await;

    server_loop.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mux_open_rejected() {
    let (a, b) = duplex(64 * 1024);
    let (c, d) = duplex(64 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();

    let (client, _, _ct) =
        Mux::spawn(RecordSender::new(a, cs), RecordReceiver::new(d, cr));
    let (server, mut server_inbound, _st) =
        Mux::spawn(RecordSender::new(c, ss), RecordReceiver::new(b, sr));

    // Server: reject everything.
    let server_loop = tokio::spawn(async move {
        let inbound = server_inbound.recv().await.unwrap();
        server
            .reject_inbound(inbound.peer_id, 4, "administratively prohibited")
            .await
            .unwrap();
    });

    let result = client.open("session", vec![]).await;
    match result {
        Err(evelin_channel::MuxError::OpenRejected(OpenFailure {
            reason_code,
            reason,
        })) => {
            assert_eq!(reason_code, 4);
            assert_eq!(reason, "administratively prohibited");
        }
        other => panic!("expected OpenRejected, got {other:?}"),
    }

    server_loop.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mux_concurrent_channels_demux_correctly() {
    // Open 3 channels simultaneously and verify each receives
    // only its own data.
    let (a, b) = duplex(256 * 1024);
    let (c, d) = duplex(256 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();

    let (client, _, _ct) =
        Mux::spawn(RecordSender::new(a, cs), RecordReceiver::new(d, cr));
    let (server, mut server_inbound, _st) =
        Mux::spawn(RecordSender::new(c, ss), RecordReceiver::new(b, sr));

    // Server: for each inbound, spawn a task that echoes a
    // marker derived from the channel-type params.
    let server_clone = server.clone();
    let server_loop = tokio::spawn(async move {
        for _ in 0..3 {
            let inbound = server_inbound.recv().await.unwrap();
            let marker = inbound.params.clone();
            let s = server_clone.clone();
            tokio::spawn(async move {
                let h = s.accept_inbound(inbound.peer_id, vec![]).await.unwrap();
                // Send 100 chunks of `marker` so we can confirm
                // demux even under load.
                for _ in 0..10 {
                    s.send_data(h.local_id, &marker).await.unwrap();
                }
                s.send_eof(h.local_id).await.unwrap();
                s.send_close(h.local_id).await.unwrap();
            });
        }
    });

    let h_a = client.open("session", b"AAA".to_vec()).await.unwrap();
    let h_b = client.open("session", b"BBB".to_vec()).await.unwrap();
    let h_c = client.open("session", b"CCC".to_vec()).await.unwrap();

    let collect = |mut h: evelin_channel::ChannelHandle, want: &'static [u8]| {
        async move {
            let mut bytes = Vec::new();
            // Bound the drain with the closed signal so the test
            // cannot hang on a missed EOF.
            tokio::select! {
                _ = async {
                    while let Some(chunk) = h.data_rx.recv().await {
                        assert!(chunk == want, "wrong chunk on channel; got {chunk:?} want {want:?}");
                        bytes.extend_from_slice(&chunk);
                    }
                } => {}
                _ = &mut h.closed_rx => {
                    while let Ok(chunk) = h.data_rx.try_recv() {
                        assert!(chunk == want, "wrong chunk on channel; got {chunk:?} want {want:?}");
                        bytes.extend_from_slice(&chunk);
                    }
                }
            }
            bytes
        }
    };

    let (ra, rb, rc) = tokio::join!(
        collect(h_a, b"AAA"),
        collect(h_b, b"BBB"),
        collect(h_c, b"CCC"),
    );
    assert_eq!(ra.len(), 10 * 3);
    assert_eq!(rb.len(), 10 * 3);
    assert_eq!(rc.len(), 10 * 3);

    server_loop.await.unwrap();
}

// ============================================================
// v4.1: the mux sizes data chunks and pre-flights requests
// against the LIVE record frame budget (the v2-negotiated frame
// size when present), not the static MAX_DATA_LEN. Regression for
// the deep-review finding: under a negotiated 16 KiB frame, a
// 1020 KiB chunk would previously exceed the record limit and the
// writer task would kill the connection mid-transfer.
// ============================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn negotiated_small_frame_fragments_data_and_rejects_big_request() {
    let (client_to_server, server_from_client) = duplex(256 * 1024);
    let (server_to_client, client_from_server) = duplex(256 * 1024);

    let (cs, sr, ss, cr) = make_test_aead_pair();

    // Simulate a v2 handshake that negotiated 16 KiB frames: the
    // binaries call set_max_frame_len on sender AND receiver before
    // Mux::spawn — do exactly that on both ends.
    const NEGOTIATED: usize = 16 * 1024;
    let mut c_send = RecordSender::new(client_to_server, cs);
    let mut c_recv = RecordReceiver::new(client_from_server, cr);
    c_send.set_max_frame_len(NEGOTIATED);
    c_recv.set_max_frame_len(NEGOTIATED);
    let mut s_send = RecordSender::new(server_to_client, ss);
    let mut s_recv = RecordReceiver::new(server_from_client, sr);
    s_send.set_max_frame_len(NEGOTIATED);
    s_recv.set_max_frame_len(NEGOTIATED);

    let (client, _ci, _ct) = Mux::spawn(c_send, c_recv);
    let (server, mut server_inbound, _st) = Mux::spawn(s_send, s_recv);

    // Server: accept, then read until 100 KiB arrived; echo length.
    let server_clone = server.clone();
    let server_loop = tokio::spawn(async move {
        let inbound = server_inbound.recv().await.expect("inbound open");
        let mut handle = server_clone
            .accept_inbound(inbound.peer_id, vec![])
            .await
            .expect("accept");
        let mut got: Vec<u8> = Vec::new();
        while got.len() < 100 * 1024 {
            let chunk = handle.data_rx.recv().await.expect("data");
            // every individual Data payload must fit the negotiated
            // record: <= 16 KiB - tag - data-overhead
            assert!(
                chunk.len() <= NEGOTIATED,
                "oversized data record under negotiated frame: {}",
                chunk.len()
            );
            got.extend_from_slice(&chunk);
        }
        got
    });

    let handle = client
        .open("session", vec![])
        .await
        .expect("open over 16 KiB frames");

    // a) 100 KiB through 16 KiB frames: must arrive intact.
    let payload: Vec<u8> = (0..100 * 1024).map(|i| (i % 251) as u8).collect();
    client
        .send_data(handle.local_id, &payload)
        .await
        .expect("send_data must fragment to the live frame budget");

    let got = server_loop.await.unwrap();
    assert_eq!(got.len(), payload.len());
    assert_eq!(got, payload, "fragmented stream must reassemble byte-identically");

    // b) a legal-size (< MAX_PARAM_LEN) request that exceeds the
    // negotiated frame: fails ITS OWN call, gracefully.
    let big_params = vec![0u8; 32 * 1024]; // 32 KiB > 16 KiB frame
    let err = client
        .send_request(handle.local_id, "exec", false, big_params)
        .await
        .expect_err("oversized request must be rejected");
    assert!(
        matches!(err, MuxError::RequestTooLarge { .. }),
        "expected RequestTooLarge, got {err:?}"
    );

    // c) the connection survived (b): small traffic still flows.
    client
        .send_data(handle.local_id, b"still alive")
        .await
        .expect("connection must survive a rejected oversized request");
}
