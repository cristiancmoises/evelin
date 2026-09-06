// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! v3.7 isolated AEAD throughput benchmark.
//!
//! Measures the per-direction ChaCha20-Poly1305 ceiling in
//! isolation — `seal` (allocating), `seal_in_place` (v3.2,
//! zero-extra-allocation), and `open` (decrypt) — for a 1 MiB
//! record. This is the number that was MISSING from earlier
//! `BENCHMARKS.md` revisions, which led to the imprecise claim that
//! bulk filecopy was "AEAD-compute-bound". It is not: the AEAD
//! alone runs at ~1.2 GiB/s here (SIMD/AVX2), ~16-24x faster than
//! the ~50-75 MiB/s end-to-end loopback filecopy, so the bulk
//! bottleneck is core contention on the shared single-core test box
//! (client + server tasks + loopback + mpsc + disk), not the
//! cipher.
//!
//! Reproduce:
//!   cargo bench -p evelin-crypto --bench aead_throughput

#![forbid(unsafe_code)]

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};

const MIB: usize = 1024 * 1024;

fn bench_aead(c: &mut Criterion) {
    let mut group = c.benchmark_group("aead_1mib");
    group.throughput(Throughput::Bytes(MIB as u64));

    let key = AeadKey::from_bytes([0x42u8; 32]);
    let plaintext = vec![0xA5u8; MIB];

    // seal (allocating): fresh ciphertext Vec each call. We rebuild
    // the Aead every N iterations so the per-direction nonce counter
    // never approaches exhaustion during a long criterion run.
    group.bench_function(BenchmarkId::new("seal", "1MiB"), |b| {
        let mut aead = Aead::new(&key, Direction::ClientToServer);
        let mut n: u32 = 0;
        b.iter(|| {
            let ct = aead.seal(&plaintext).unwrap();
            criterion::black_box(&ct);
            n += 1;
            if n >= 100_000 {
                aead = Aead::new(&key, Direction::ClientToServer);
                n = 0;
            }
        });
    });

    // seal_in_place (v3.2): encrypt a reused buffer in place.
    group.bench_function(BenchmarkId::new("seal_in_place", "1MiB"), |b| {
        let mut aead = Aead::new(&key, Direction::ClientToServer);
        let mut buf = Vec::with_capacity(MIB + 16);
        let mut n: u32 = 0;
        b.iter(|| {
            buf.clear();
            buf.extend_from_slice(&plaintext);
            aead.seal_in_place(&mut buf).unwrap();
            criterion::black_box(&buf);
            n += 1;
            if n >= 100_000 {
                aead = Aead::new(&key, Direction::ClientToServer);
                n = 0;
            }
        });
    });

    // open (decrypt): seal once per direction-pair, then time open.
    group.bench_function(BenchmarkId::new("open", "1MiB"), |b| {
        // Fresh sealer/opener each batch; seal a ciphertext to open.
        b.iter_batched(
            || {
                let mut sealer = Aead::new(&key, Direction::ClientToServer);
                let opener = Aead::new(&key, Direction::ClientToServer);
                let ct = sealer.seal(&plaintext).unwrap();
                (opener, ct)
            },
            |(mut opener, ct)| {
                let pt = opener.open(&ct).unwrap();
                criterion::black_box(pt);
            },
            criterion::BatchSize::SmallInput,
        );
    });

    group.finish();
}

criterion_group!(benches, bench_aead);
criterion_main!(benches);
