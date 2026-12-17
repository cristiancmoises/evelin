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

#[tokio::test]
async fn first_record_confirmation_requires_an_authenticated_peer_record() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    for (records, matching_key) in [(0, true), (2, true), (1, false)] {
        let (client_send, other_key, server_send, client_recv) = make_test_aead_pair();
        let (server_transport, client_transport) = duplex(4096);
        let key = if matching_key { server_send } else { other_key };
        let mut server = RecordSender::new(server_transport, key);
        let confirmations = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&confirmations);
        let (_client, _opens, tasks) = Mux::spawn_with_first_record(
            RecordSender::new(tokio::io::sink(), client_send),
            RecordReceiver::new(client_transport, client_recv),
            move || {
                observed.fetch_add(1, Ordering::Relaxed);
            },
        );
        assert_eq!(confirmations.load(Ordering::Relaxed), 0);
        for sender_id in 1..=records {
            let open = evelin_channel::ChannelMsg::Open {
                sender_id,
                channel_type: "session".into(),
                params: vec![],
            };
            server.send(&open.encode().unwrap()).await.unwrap();
        }
        drop(server);
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), tasks.reader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.is_ok(), matching_key);
        assert_eq!(
            confirmations.load(Ordering::Relaxed),
            usize::from(records > 0 && matching_key)
        );
    }
}

// A transport whose buffered bytes are immediately ready. This models a
// socket burst without relying on kernel timing or Tokio's socket budget.
struct ReadyBurstReader {
    state: std::sync::Arc<std::sync::Mutex<ReadyBurst>>,
}

struct ReadyBurst {
    bytes: Vec<u8>,
    position: usize,
    available: usize,
    waker: Option<std::task::Waker>,
}

impl tokio::io::AsyncRead for ReadyBurstReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut state = self.state.lock().unwrap();
        if state.position == state.available {
            state.waker = Some(cx.waker().clone());
            return std::task::Poll::Pending;
        }
        let n = buffer.remaining().min(state.available - state.position);
        buffer.put_slice(&state.bytes[state.position..state.position + n]);
        state.position += n;
        std::task::Poll::Ready(Ok(()))
    }
}

const READY_BURST_PAYLOAD_BYTES: usize = 256 * 1024;
// The byte-limit regression must authenticate at least 16 MiB. Unoptimized
// crypto alone can exceed five seconds, so give debug builds a larger finite
// budget without relaxing the release scheduling deadline or data assertions.
const READY_BURST_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(if cfg!(debug_assertions) { 20 } else { 5 });

async fn ready_bulk_channel(
    records: usize,
) -> (
    Mux,
    evelin_channel::ChannelHandle,
    evelin_channel::mux::MuxTasks,
) {
    use evelin_channel::wire::ChannelMsg;

    let (client_send, server_recv, server_send, _) = make_test_aead_pair();
    let mut encoder = RecordSender::new(Vec::new(), client_send);
    encoder
        .send(
            &ChannelMsg::Open {
                sender_id: 42,
                channel_type: "session".into(),
                params: vec![],
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    // Open's encoded wire length: prefix + authenticated channel message.
    let open_len = 4
        + 16
        + ChannelMsg::Open {
            sender_id: 42,
            channel_type: "session".into(),
            params: vec![],
        }
        .encode()
        .unwrap()
        .len();
    // The first inbound channel receives local id one.
    for sequence in 0..records {
        encoder
            .send_owned_no_flush(
                ChannelMsg::Data {
                    recipient_id: 1,
                    data: vec![sequence as u8; READY_BURST_PAYLOAD_BYTES],
                }
                .encode()
                .unwrap(),
            )
            .await
            .unwrap();
    }
    encoder
        .send(&ChannelMsg::Eof { recipient_id: 1 }.encode().unwrap())
        .await
        .unwrap();
    let state = std::sync::Arc::new(std::sync::Mutex::new(ReadyBurst {
        bytes: encoder.into_inner(),
        position: 0,
        available: open_len,
        waker: None,
    }));
    let (server, mut inbound, tasks) = Mux::spawn(
        RecordSender::new(Vec::new(), server_send),
        RecordReceiver::new(
            ReadyBurstReader {
                state: state.clone(),
            },
            server_recv,
        ),
    );
    let open = inbound.recv().await.unwrap();
    let handle = server.accept_inbound(open.peer_id, vec![]).await.unwrap();
    drop(open.reply);
    assert_eq!(handle.local_id, 1);
    {
        let mut state = state.lock().unwrap();
        state.available = state.bytes.len();
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    }
    (server, handle, tasks)
}

#[tokio::test]
async fn ready_bulk_transport_does_not_starve_active_channel_reader() {
    const RECORDS: usize = 64;
    let (_server, mut handle, tasks) = ready_bulk_channel(RECORDS).await;
    tokio::time::timeout(READY_BURST_TIMEOUT, async {
        for sequence in 0..RECORDS {
            let bytes = handle
                .data_rx
                .recv()
                .await
                .expect("active reader lost burst data");
            assert_eq!(bytes.len(), READY_BURST_PAYLOAD_BYTES);
            assert!(bytes.iter().all(|byte| *byte == sequence as u8));
        }
        assert!(handle.data_rx.recv().await.is_none());
    })
    .await
    .expect("active channel reader was starved");
    tasks.reader.abort();
    tasks.writer.abort();
    let _ = tokio::join!(tasks.reader, tasks.writer);
}

#[tokio::test]
async fn ready_bulk_transport_closes_stalled_data_reader_with_bounded_retry() {
    // Exceed the application queue, its one in-flight frame, and the 8 MiB
    // ingress queue while deliberately retaining data_rx without reading it.
    let (_server, mut handle, tasks) = ready_bulk_channel(96).await;
    tokio::time::timeout(READY_BURST_TIMEOUT, &mut handle.closed_rx)
        .await
        .expect("stalled data reader prevented bounded channel closure")
        .expect("channel close signal disappeared");
    assert!(
        !tasks.reader.is_finished(),
        "one stalled channel killed the reader"
    );
    tasks.reader.abort();
    tasks.writer.abort();
    let _ = tokio::join!(tasks.reader, tasks.writer);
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

    let success = client_handle.reply_rx.recv().await.expect("reply for exec");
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
    let _ = (&mut client_handle.closed_rx).await;

    server_loop.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mux_open_rejected() {
    let (a, b) = duplex(64 * 1024);
    let (c, d) = duplex(64 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();

    let (client, _, _ct) = Mux::spawn(RecordSender::new(a, cs), RecordReceiver::new(d, cr));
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

    let (client, _, _ct) = Mux::spawn(RecordSender::new(a, cs), RecordReceiver::new(d, cr));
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
            // Close reports protocol closure immediately; complete
            // delivery is represented by data_rx reaching None after
            // its bounded forwarding queue has drained.
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while let Some(chunk) = h.data_rx.recv().await {
                    assert!(
                        chunk == want,
                        "wrong chunk on channel; got {chunk:?} want {want:?}"
                    );
                    bytes.extend_from_slice(&chunk);
                }
            })
            .await
            .expect("channel data drain timed out");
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

    // Server: accept and retain the complete handle while the client
    // verifies that a rejected oversized request did not damage this
    // same logical channel.
    let (payload_tx, payload_rx) = tokio::sync::oneshot::channel();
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
        payload_tx.send(got).expect("report fragmented payload");
        handle.data_rx.recv().await.expect("post-rejection data")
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

    let got = payload_rx.await.expect("fragmented payload result");
    assert_eq!(got.len(), payload.len());
    assert_eq!(
        got, payload,
        "fragmented stream must reassemble byte-identically"
    );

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
    assert_eq!(server_loop.await.unwrap(), b"still alive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_read_eof_closes_every_live_channel_handle() {
    let (client_to_server, server_from_client) = duplex(64 * 1024);
    let (server_to_client, client_from_server) = duplex(64 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();

    let (client, _client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(client_to_server, cs),
        RecordReceiver::new(client_from_server, cr),
    );
    let (server, mut server_inbound, server_tasks) = Mux::spawn(
        RecordSender::new(server_to_client, ss),
        RecordReceiver::new(server_from_client, sr),
    );

    let server_clone = server.clone();
    let accept = tokio::spawn(async move {
        let inbound = server_inbound.recv().await.expect("inbound open");
        server_clone
            .accept_inbound(inbound.peer_id, vec![])
            .await
            .expect("accept")
    });
    let client_handle = client.open("session", vec![]).await.expect("open");
    let mut server_handle = accept.await.expect("accept task");

    // Simulate the client process/transport disappearing without a
    // logical Eof or Close message. Aborting both client pumps drops
    // both in-memory transport halves.
    client_tasks.reader.abort();
    client_tasks.writer.abort();
    let _ = client_tasks.reader.await;
    let _ = client_tasks.writer.await;
    drop(client_handle);
    drop(client);

    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        &mut server_handle.closed_rx,
    )
    .await
    .expect("transport EOF did not close live channel")
    .expect("closed signal sender disappeared");
    assert!(server_handle.data_rx.recv().await.is_none());
    assert!(server_handle.request_rx.recv().await.is_none());
    assert!(server_handle.reply_rx.recv().await.is_none());

    server_tasks.reader.abort();
    server_tasks.writer.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_side_or_coordinated_transport_shutdown_closes_every_live_channel_handle() {
    let (client_to_server, server_from_client) = duplex(64 * 1024);
    let (server_to_client, client_from_server) = duplex(64 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();

    let (client, _client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(client_to_server, cs),
        RecordReceiver::new(client_from_server, cr),
    );
    let (server, mut server_inbound, mut server_tasks) = Mux::spawn(
        RecordSender::new(server_to_client, ss),
        RecordReceiver::new(server_from_client, sr),
    );

    let server_clone = server.clone();
    let accept = tokio::spawn(async move {
        let inbound = server_inbound.recv().await.expect("inbound open");
        server_clone
            .accept_inbound(inbound.peer_id, vec![])
            .await
            .expect("accept")
    });
    let client_handle = client.open("session", vec![]).await.expect("open");
    let mut server_handle = accept.await.expect("accept task");

    // Drop only the peer's read half. Its write half remains alive,
    // so the server cannot rely on read EOF to wake the channel.
    client_tasks.reader.abort();
    let _ = client_tasks.reader.await;
    let send_result = server
        .send_data(server_handle.local_id, b"force write failure")
        .await;
    if let Err(error) = send_result {
        assert!(
            matches!(error, MuxError::WriterDead),
            "unexpected coordinated-shutdown send error: {error:?}"
        );
    }

    let _writer_result =
        tokio::time::timeout(std::time::Duration::from_secs(2), &mut server_tasks.writer)
            .await
            .expect("writer did not observe peer read-half loss")
            .expect("writer task panicked");
    // The peer reader's cancellation guard can close its sibling
    // writer first, letting our reader observe EOF and cooperatively
    // cancel this writer with Ok. A direct write failure returns Err.
    // Both are valid terminal transport outcomes.
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        &mut server_handle.closed_rx,
    )
    .await
    .expect("transport write error did not close live channel")
    .expect("closed signal sender disappeared");

    drop(client_handle);
    drop(client);
    client_tasks.writer.abort();
    server_tasks.reader.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_accept_cannot_reopen_a_transport_already_closed() {
    let (client_to_server, server_from_client) = duplex(64 * 1024);
    let (server_to_client, client_from_server) = duplex(64 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();

    let (client, _client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(client_to_server, cs),
        RecordReceiver::new(client_from_server, cr),
    );
    let (server, mut server_inbound, mut server_tasks) = Mux::spawn(
        RecordSender::new(server_to_client, ss),
        RecordReceiver::new(server_from_client, sr),
    );

    let opener = client.clone();
    let pending_open = tokio::spawn(async move { opener.open("session", vec![]).await });
    let inbound = server_inbound.recv().await.expect("inbound open");

    // Let the application retain the queued InboundOpen while the
    // complete peer transport disappears. Once reader_loop marks the
    // mux closed, a late accept must not create a fresh ChannelEntry.
    client_tasks.reader.abort();
    client_tasks.writer.abort();
    let _ = client_tasks.reader.await;
    let _ = client_tasks.writer.await;
    drop(client);
    tokio::time::timeout(std::time::Duration::from_secs(2), &mut server_tasks.reader)
        .await
        .expect("server reader did not observe transport loss")
        .expect("server reader task panicked")
        .expect("server reader returned an unexpected error");

    let error = server
        .accept_inbound(inbound.peer_id, vec![])
        .await
        .expect_err("closed transport accepted a delayed channel");
    assert!(matches!(error, MuxError::WriterDead));

    pending_open.abort();
    let _ = pending_open.await;
    server_tasks.writer.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saturated_channel_cannot_block_the_transport_reader_forever() {
    let (client_to_server, server_from_client) = duplex(64 * 1024);
    let (server_to_client, client_from_server) = duplex(64 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();

    let (client, _client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(client_to_server, cs),
        RecordReceiver::new(client_from_server, cr),
    );
    let (server, mut server_inbound, mut server_tasks) = Mux::spawn(
        RecordSender::new(server_to_client, ss),
        RecordReceiver::new(server_from_client, sr),
    );

    let first_opener = client.clone();
    let first_open = tokio::spawn(async move { first_opener.open("session", vec![]).await });
    let inbound = server_inbound.recv().await.expect("first inbound open");
    let mut server_handle = server
        .accept_inbound(inbound.peer_id, vec![])
        .await
        .expect("accept first channel");
    let client_handle = first_open
        .await
        .expect("first open task")
        .expect("open first channel");

    // Keep request_rx alive without draining it. The ninth request
    // exceeds its per-channel capacity. Only this channel should be
    // closed; the sole transport reader and unrelated channels must
    // continue making progress.
    for _ in 0..9 {
        if client
            .send_request(client_handle.local_id, "window-change", false, vec![])
            .await
            .is_err()
        {
            break;
        }
    }

    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        &mut server_handle.closed_rx,
    )
    .await
    .expect("channel saturation did not close the offending channel")
    .expect("closed signal sender disappeared");
    assert!(
        !server_tasks.reader.is_finished(),
        "one saturated channel terminated the transport reader"
    );

    let second_opener = client.clone();
    let second_open = tokio::spawn(async move { second_opener.open("session", vec![]).await });
    let inbound = server_inbound.recv().await.expect("second inbound open");
    let mut second_server_handle = server
        .accept_inbound(inbound.peer_id, vec![])
        .await
        .expect("accept second channel");
    let second_client_handle = second_open
        .await
        .expect("second open task")
        .expect("open second channel");
    client
        .send_data(second_client_handle.local_id, b"still alive")
        .await
        .expect("send on unrelated channel");
    let data = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        second_server_handle.data_rx.recv(),
    )
    .await
    .expect("unrelated channel stalled")
    .expect("unrelated channel closed");
    assert_eq!(data, b"still alive");

    drop(client_handle);
    drop(second_client_handle);
    drop(client);
    client_tasks.reader.abort();
    client_tasks.writer.abort();
    let _ = client_tasks.reader.await;
    let _ = client_tasks.writer.await;
    tokio::time::timeout(std::time::Duration::from_secs(2), &mut server_tasks.reader)
        .await
        .expect("transport EOF remained hidden after channel saturation")
        .expect("server reader task panicked")
        .expect("server reader returned an unexpected error");
    tokio::time::timeout(std::time::Duration::from_secs(2), &mut server_tasks.writer)
        .await
        .expect("reader shutdown did not cancel the sibling writer")
        .expect("server writer task panicked")
        .expect("server writer returned an unexpected error");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_last_mux_owner_cancels_both_transport_pumps() {
    let (outbound, _peer_reader) = duplex(64 * 1024);
    let (_peer_writer, inbound) = duplex(64 * 1024);
    let (send_aead, _, _, recv_aead) = make_test_aead_pair();
    let (mux, inbound_opens, mut tasks) = Mux::spawn(
        RecordSender::new(outbound, send_aead),
        RecordReceiver::new(inbound, recv_aead),
    );

    // Keep both peer transport halves alive. Pump completion must be
    // caused by local ownership ending, not by a synthetic peer EOF.
    drop(inbound_opens);
    drop(mux);
    tokio::time::timeout(std::time::Duration::from_secs(2), &mut tasks.writer)
        .await
        .expect("last Mux drop left the writer pump detached")
        .expect("writer task panicked")
        .expect("writer returned an unexpected error");
    tokio::time::timeout(std::time::Duration::from_secs(2), &mut tasks.reader)
        .await
        .expect("writer shutdown did not cancel the reader pump")
        .expect("reader task panicked")
        .expect("reader returned an unexpected error");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aborting_both_mux_pumps_closes_retained_channels_and_mux_state() {
    let (client_to_server, server_from_client) = duplex(64 * 1024);
    let (server_to_client, client_from_server) = duplex(64 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();
    let (client, _client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(client_to_server, cs),
        RecordReceiver::new(client_from_server, cr),
    );
    let (server, mut server_inbound, _server_tasks) = Mux::spawn(
        RecordSender::new(server_to_client, ss),
        RecordReceiver::new(server_from_client, sr),
    );

    let opener = client.clone();
    let open = tokio::spawn(async move { opener.open("session", vec![]).await });
    let inbound = server_inbound.recv().await.expect("inbound open");
    let _server_handle = server
        .accept_inbound(inbound.peer_id, vec![])
        .await
        .expect("accept channel");
    let mut client_handle = open.await.expect("open task").expect("open channel");

    client_tasks.reader.abort();
    client_tasks.writer.abort();
    let _ = client_tasks.reader.await;
    let _ = client_tasks.writer.await;

    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        &mut client_handle.closed_rx,
    )
    .await
    .expect("aborted pumps stranded retained channel")
    .expect("closed signal sender disappeared");
    assert!(matches!(
        client
            .send_data(client_handle.local_id, b"after abort")
            .await,
        Err(MuxError::WriterDead)
    ));
    assert!(matches!(
        client.open("after-abort", vec![]).await,
        Err(MuxError::WriterDead)
    ));
}

#[tokio::test(start_paused = true)]
async fn orderly_close_cannot_overtake_already_decoded_data() {
    const RECORDS: usize = 128;
    let (client_to_server, server_from_client) = duplex(256 * 1024);
    let (server_to_client, client_from_server) = duplex(256 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();
    let (client, _client_inbound, _client_tasks) = Mux::spawn(
        RecordSender::new(client_to_server, cs),
        RecordReceiver::new(client_from_server, cr),
    );
    let (server, mut server_inbound, _server_tasks) = Mux::spawn(
        RecordSender::new(server_to_client, ss),
        RecordReceiver::new(server_from_client, sr),
    );

    let opener = client.clone();
    let open = tokio::spawn(async move { opener.open("session", vec![]).await });
    let inbound = server_inbound.recv().await.expect("inbound open");
    let mut server_handle = server
        .accept_inbound(inbound.peer_id, vec![])
        .await
        .expect("accept");
    let client_handle = open.await.expect("open task").expect("open");

    for sequence in 0..RECORDS {
        client
            .send_data(client_handle.local_id, &(sequence as u32).to_be_bytes())
            .await
            .expect("queue ordered data");
    }
    client
        .send_eof(client_handle.local_id)
        .await
        .expect("queue EOF");
    client
        .send_close(client_handle.local_id)
        .await
        .expect("queue Close");

    // A later Open cannot reach the server application until the
    // preceding Data, EOF, and Close records have all been decoded.
    // Keep the first data receiver paused while that proves the
    // orderly-close worker is blocked behind its full bounded queue.
    let probe_opener = client.clone();
    let probe_open = tokio::spawn(async move { probe_opener.open("probe", vec![]).await });
    let probe = server_inbound.recv().await.expect("probe inbound open");
    assert_eq!(server_handle.data_rx.len(), 32);
    server
        .reject_inbound(probe.peer_id, 4, "probe complete")
        .await
        .expect("reject probe");
    assert!(matches!(
        probe_open.await.expect("probe open task"),
        Err(MuxError::OpenRejected(_))
    ));

    // closed_rx reports the peer's Close immediately; it must not be
    // held hostage by an application that has not started draining
    // its bounded data queue.
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        &mut server_handle.closed_rx,
    )
    .await
    .expect("Close signal waited for unread data")
    .expect("closed signal sender disappeared");

    // Advance past the former five-second worker-abort deadline. An
    // orderly Close must retain all bounded, already-decoded Data even
    // when the application has not started draining yet.
    tokio::time::advance(std::time::Duration::from_secs(6)).await;
    tokio::task::yield_now().await;

    let mut received = Vec::new();
    while let Some(data) = server_handle.data_rx.recv().await {
        received.push(u32::from_be_bytes(data.try_into().expect("u32 record")));
    }
    assert_eq!(received, (0..RECORDS as u32).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canceled_open_is_closed_after_late_open_ok_without_harming_transport() {
    let (client_to_server, server_from_client) = duplex(64 * 1024);
    let (server_to_client, client_from_server) = duplex(64 * 1024);
    let (cs, sr, ss, cr) = make_test_aead_pair();
    let (client, _client_inbound, _client_tasks) = Mux::spawn(
        RecordSender::new(client_to_server, cs),
        RecordReceiver::new(client_from_server, cr),
    );
    let (server, mut server_inbound, _server_tasks) = Mux::spawn(
        RecordSender::new(server_to_client, ss),
        RecordReceiver::new(server_from_client, sr),
    );

    let canceled_opener = client.clone();
    let canceled_open = tokio::spawn(async move { canceled_opener.open("canceled", vec![]).await });
    let canceled_inbound = server_inbound.recv().await.expect("canceled inbound open");

    // Receiving InboundOpen proves the peer committed the Open record.
    // Cancel before the corresponding OpenOk exists, exercising the
    // pending-open tombstone and late Close path.
    canceled_open.abort();
    assert!(
        canceled_open
            .await
            .expect_err("open task was not canceled")
            .is_cancelled()
    );
    let mut late_handle = server
        .accept_inbound(canceled_inbound.peer_id, vec![])
        .await
        .expect("late accept");
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        &mut late_handle.closed_rx,
    )
    .await
    .expect("late OpenOk was not answered with Close")
    .expect("closed signal sender disappeared");

    // The cancellation is channel-local. A subsequent channel must
    // still open and carry data on the same transport.
    let live_opener = client.clone();
    let live_open = tokio::spawn(async move { live_opener.open("live", vec![]).await });
    let live_inbound = server_inbound.recv().await.expect("live inbound open");
    let mut live_server_handle = server
        .accept_inbound(live_inbound.peer_id, vec![])
        .await
        .expect("accept live channel");
    let live_client_handle = live_open
        .await
        .expect("live open task")
        .expect("open live channel");
    client
        .send_data(live_client_handle.local_id, b"still alive")
        .await
        .expect("send live data");
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            live_server_handle.data_rx.recv(),
        )
        .await
        .expect("live channel stalled")
        .expect("live channel closed"),
        b"still alive"
    );
}
