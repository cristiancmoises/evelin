// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! v2.6 reproducible filecopy throughput benchmark.
//!
//! Runs `client_upload` and `client_download` over a real loopback
//! TCP socket against a real handshake + mux + filecopy server,
//! measuring wall time + computed MB/s for payloads of:
//!   1 KiB, 64 KiB, 1 MiB, 16 MiB, 64 MiB
//!
//! Reproduce:
//!   cargo bench -p evelin-session --bench filecopy_throughput
//!
//! Numbers in `BENCHMARKS.md` come from this harness. They are
//! single-shot real measurements on the build machine, not
//! estimates.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

use evelin_channel::Mux;
use evelin_core::Result as CoreResult;
use evelin_crypto::{sig, SigSecretKey};
use evelin_handshake::{
    ClientHandshake, ServerHandshake, FINISH_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_LEN,
};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::filecopy::{
    client_download, client_upload, dispatch_filecopy, FileCopyPolicy, FILECOPY_CHANNEL_TYPE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Build a real loopback handshake + mux pair, return (client_mux,
/// server_task_handle, server_root_path).
async fn build_pair() -> (Mux, tokio::task::JoinHandle<()>, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let server_root = tmp.path().join("server-root");
    std::fs::create_dir_all(&server_root).unwrap();
    // Leak the tempdir so the dir survives the function return.
    let _ = Box::leak(Box::new(tmp));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();

    let mut rng = evelin_crypto::os_rng();
    let server_id = sig::generate_keypair(&mut rng);
    let client_id = sig::generate_keypair(&mut rng);

    let server_pk_fp = server_id.public_key().fingerprint();
    let client_pk_fp = client_id.public_key().fingerprint();
    let server_seed = server_id.to_seed();
    drop(server_id);

    let server_root_clone = server_root.clone();
    let (server_ready_tx, server_ready_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let _ = server_ready_tx.send(());
        let (mut sock, _peer) = listener.accept().await.expect("accept");
        sock.set_nodelay(true).unwrap();

        let mut hc = vec![0u8; HELLO_CLIENT_LEN];
        sock.read_exact(&mut hc).await.unwrap();

        let identity = SigSecretKey::from_seed(&server_seed);
        let allow_client = move |fp: &[u8; 32]| -> CoreResult<()> {
            if fp == &client_pk_fp {
                Ok(())
            } else {
                Err(evelin_core::Error::Unauthorized)
            }
        };
        let (server_st, hs_bytes) =
            ServerHandshake::respond(identity, &hc, &allow_client, None).unwrap();
        sock.write_all(&hs_bytes).await.unwrap();
        sock.flush().await.unwrap();

        let mut fin = vec![0u8; FINISH_LEN];
        sock.read_exact(&mut fin).await.unwrap();
        let out = server_st.finalize(&fin).unwrap();

        let (read_half, write_half) = sock.into_split();
        let sender = RecordSender::new(write_half, out.outbound);
        let receiver = RecordReceiver::new(read_half, out.inbound);
        let (mux, mut inbound, _tasks) = Mux::spawn(sender, receiver);

        let policy = Arc::new(FileCopyPolicy {
            allow_roots: vec![server_root_clone.clone()],
            allow_download: true,
            allow_upload: true,
            max_file_size: 0, // unbounded for benchmark
        });

        while let Some(open) = inbound.recv().await {
            let mux2 = mux.clone();
            let p = Arc::clone(&policy);
            tokio::spawn(async move {
                if open.channel_type == FILECOPY_CHANNEL_TYPE {
                    let _ = dispatch_filecopy(&mux2, open, &p).await;
                } else {
                    let _ = mux2
                        .reject_inbound(open.peer_id, 3, "unknown channel type")
                        .await;
                    drop(open.reply);
                }
            });
        }
    });

    server_ready_rx.await.unwrap();

    let mut sock = TcpStream::connect(bound).await.unwrap();
    sock.set_nodelay(true).unwrap();

    let allow_server = move |fp: &[u8; 32]| -> CoreResult<()> {
        if fp == &server_pk_fp {
            Ok(())
        } else {
            Err(evelin_core::Error::Unauthorized)
        }
    };

    let (client_st, hc_bytes) = ClientHandshake::start(client_id, &allow_server, None).unwrap();
    sock.write_all(&hc_bytes).await.unwrap();
    sock.flush().await.unwrap();

    let mut hs_buf = vec![0u8; HELLO_SERVER_LEN];
    sock.read_exact(&mut hs_buf).await.unwrap();
    let (out, fin_bytes) = client_st.finish(&hs_buf).unwrap();
    sock.write_all(&fin_bytes).await.unwrap();
    sock.flush().await.unwrap();

    let (read_half, write_half) = sock.into_split();
    let sender = RecordSender::new(write_half, out.outbound);
    let receiver = RecordReceiver::new(read_half, out.inbound);
    let (mux, _inbound, _tasks) = Mux::spawn(sender, receiver);

    (mux, server_task, server_root)
}

fn bench_upload(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let sizes: &[(&str, usize)] = &[
        ("1KiB", 1024),
        ("64KiB", 64 * 1024),
        ("1MiB", 1024 * 1024),
        ("16MiB", 16 * 1024 * 1024),
        ("64MiB", 64 * 1024 * 1024),
    ];

    let mut group = c.benchmark_group("filecopy_upload");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(15));

    for (label, size) in sizes {
        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(label), size, |b, &size| {
            // Build the mux pair ONCE per parameter (not per iteration),
            // then reuse it across all iterations. Building a fresh
            // handshake every iteration exhausts the process's file-
            // descriptor table at criterion's default sample sizes.
            let payload: Vec<u8> = (0..size).map(|i| (i & 0xff) as u8).collect();
            let local_dir = tempfile::tempdir().unwrap();
            let local_src = local_dir.path().join("bench.bin");
            std::fs::write(&local_src, &payload).unwrap();

            let (mux, server_task, server_root) = rt.block_on(build_pair());
            let counter = std::sync::atomic::AtomicU64::new(0);

            b.to_async(&rt).iter_custom(|iters| {
                let local_src = local_src.clone();
                let mux = &mux;
                let counter = &counter;
                let server_root = &server_root;
                async move {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        let n = counter
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let dest = server_root.join(format!("dst-{n}.bin"));
                        let dest_str = dest.to_string_lossy().to_string();
                        let start = std::time::Instant::now();
                        client_upload(mux, &local_src, &dest_str, 0o600)
                            .await
                            .expect("upload failed");
                        total += start.elapsed();
                        // Remove the file so we don't fill disk with
                        // duplicates of the payload across many iters.
                        let _ = std::fs::remove_file(&dest);
                    }
                    total
                }
            });

            // Tear down the long-lived server task at end of param.
            drop(mux);
            server_task.abort();
        });
    }
    group.finish();
}

fn bench_download(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let sizes: &[(&str, usize)] = &[
        ("1KiB", 1024),
        ("64KiB", 64 * 1024),
        ("1MiB", 1024 * 1024),
        ("16MiB", 16 * 1024 * 1024),
        ("64MiB", 64 * 1024 * 1024),
    ];

    let mut group = c.benchmark_group("filecopy_download");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(15));

    for (label, size) in sizes {
        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(label), size, |b, &size| {
            let payload: Vec<u8> = (0..size).map(|i| (i & 0xff) as u8).collect();
            let (mux, server_task, server_root) = rt.block_on(build_pair());
            let src = server_root.join("source.bin");
            std::fs::write(&src, &payload).unwrap();
            let src_str = src.to_string_lossy().to_string();

            b.to_async(&rt).iter_custom(|iters| {
                let src_str = src_str.clone();
                let mux = &mux;
                async move {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        let local_dst_dir = tempfile::tempdir().unwrap();
                        let local_dst = local_dst_dir.path().join("downloaded.bin");
                        let start = std::time::Instant::now();
                        let _ = client_download(mux, &src_str, &local_dst)
                            .await
                            .expect("download failed");
                        total += start.elapsed();
                    }
                    total
                }
            });

            drop(mux);
            server_task.abort();
        });
    }
    group.finish();
}

/// v2.7: handshake-only timing.
///
/// Measures the full client-handshake → server-handshake round
/// trip, excluding any subsequent channel work. Useful for
/// quantifying the post-quantum handshake cost.
///
/// NOTE: each iteration opens fresh TCP sockets + spawns tasks,
/// so this bench is fd-budget-sensitive. We keep sample_size
/// small (10) and clean up aggressively between iters.
fn bench_handshake(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let mut group = c.benchmark_group("handshake");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(15));
    // Cap warm-up to a tiny window so warm-up doesn't burn fds.
    group.warm_up_time(Duration::from_millis(500));

    group.bench_function("ml_kem_1024_ml_dsa_87", |b| {
        b.to_async(&rt).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            // Cap to a small iters count regardless of what
            // criterion asks for; we want to measure handshake
            // cost, not exhaust the fd table.
            let n = iters.min(50);
            for _ in 0..n {
                let start = std::time::Instant::now();
                let (mux, server_task, _root) = build_pair().await;
                total += start.elapsed();
                drop(mux);
                server_task.abort();
                // Give the runtime a chance to actually close the
                // sockets before the next iter.
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Scale total to what criterion expects for `iters`.
            // If we ran fewer than asked, extrapolate. Criterion
            // uses the ratio total/iters; we report (total * iters)
            // / n to keep the per-iter time accurate.
            if n < iters {
                total = total * (iters as u32) / (n as u32);
            }
            total
        });
    });

    group.finish();
}

criterion_group!(benches, bench_upload, bench_download, bench_handshake);
criterion_main!(benches);
