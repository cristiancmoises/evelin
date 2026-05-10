// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.9 audit, 2026-05-10, v1.9.0-internal-review
//
//! # Parallel AEAD decrypt worker pool
//!
//! When [`PIPELINE`] negotiation gives us depth > 1, the v1.5 / v1.6
//! receiver still decrypts records sequentially — the AEAD `open()`
//! call ran on the receive thread, which became the per-direction
//! throughput bottleneck.
//!
//! v1.9 introduces an order-preserving worker pool:
//!
//! 1. The receive thread reads `(seq, ciphertext, tag)` triples from
//!    the wire, assigns each a monotonically-increasing sequence
//!    number, and pushes onto a bounded `crossbeam::ArrayQueue`.
//! 2. A worker pool of size `min(pipeline_depth, num_cpus)` pulls
//!    work, decrypts in parallel, and posts the resulting plaintext
//!    onto an order-preserving ring buffer keyed by sequence number.
//! 3. A delivery thread reads from the ring **in order**: it blocks
//!    until the next-expected sequence is ready, then forwards to
//!    the application layer.
//!
//! ## Critical correctness invariant
//!
//! The AEAD nonce must remain a pure function of the sequence
//! number. Workers compute their own nonces from the seq# the
//! dispatcher assigned them — they never share mutable AEAD state.
//! This is what makes parallelisation safe: each worker has a
//! read-only AEAD key handle and computes its nonce deterministically.
//!
//! Property pinned by `cve_v1_9_parallel_aead_order_preserved`:
//! N records sent in order (seq 0..N) arrive at the application
//! layer in order regardless of worker completion order.
//!
//! ## Backpressure
//!
//! If the order-preserving ring is full (the application layer is
//! slow), workers block on the ring's `push()`. Workers blocking
//! propagate backpressure up to the receive thread, which blocks
//! on the work-queue's `push()`, which blocks on the wire read.
//! The TCP stack does the rest.
//!
//! ## When NOT to use this
//!
//! At `pipeline_depth = 1` (the v1.5 default), this module
//! degenerates to a single-worker pool — there's no measurable
//! gain over the sequential path and a small latency cost from
//! the queue handoffs. The dispatcher instantiates a sequential
//! receiver in that case; the parallel path is reserved for
//! `pipeline_depth >= 2`.

#![forbid(unsafe_code)]

use std::sync::Arc;
use evelin_core::Error;
use evelin_crypto::Aead;
use parking_lot::Mutex;

/// One unit of work for the worker pool: a sequenced ciphertext
/// to decrypt.
#[derive(Debug)]
pub struct PendingDecrypt {
    pub seq: u64,
    pub ciphertext: Vec<u8>,
}

/// One unit of result: a decrypted plaintext at its assigned
/// sequence number.
#[derive(Debug)]
pub struct CompletedDecrypt {
    pub seq: u64,
    pub plaintext: Result<Vec<u8>, Error>,
}

/// Order-preserving result ring. Holds completed decrypts keyed
/// by sequence number; the delivery side reads in monotonic
/// sequence order.
///
/// Out-of-order completions block in the ring until their slot's
/// predecessors have been delivered.
#[derive(Debug)]
pub struct OrderingRing {
    /// Capacity = max in-flight records the ring can buffer.
    /// Must be >= worker_pool_size for backpressure to converge.
    capacity: usize,

    /// Slots[seq % capacity] = result for that seq, or None if
    /// not yet completed.
    slots: Mutex<Vec<Option<CompletedDecrypt>>>,

    /// Next sequence number the delivery side expects.
    next_deliver: Mutex<u64>,

    /// Coordination: workers wait on this condvar when a slot is
    /// occupied; delivery wakes workers after consuming.
    not_full: parking_lot::Condvar,

    /// Coordination: delivery waits on this condvar when the
    /// next-expected slot is empty; workers wake delivery after
    /// posting.
    not_empty: parking_lot::Condvar,
}

impl OrderingRing {
    pub fn new(capacity: usize) -> Self {
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(None);
        }
        Self {
            capacity,
            slots: Mutex::new(slots),
            next_deliver: Mutex::new(0),
            not_full: parking_lot::Condvar::new(),
            not_empty: parking_lot::Condvar::new(),
        }
    }

    /// Worker calls this to post a completed decrypt. Blocks if
    /// the slot for this seq# is still occupied (which means
    /// delivery is lagging).
    pub fn post(&self, completed: CompletedDecrypt) {
        let seq = completed.seq;
        let mut slots = self.slots.lock();
        loop {
            let idx = (seq as usize) % self.capacity;
            let next = *self.next_deliver.lock();
            // We can place this into the slot iff the slot is empty
            // AND the seq is within the current window
            // [next, next + capacity).
            if seq < next.wrapping_add(self.capacity as u64) && slots[idx].is_none() {
                slots[idx] = Some(completed);
                self.not_empty.notify_one();
                return;
            }
            // Otherwise wait for delivery to consume.
            self.not_full.wait(&mut slots);
        }
    }

    /// Delivery calls this to fetch the next-expected sequence.
    /// Blocks until that slot is filled.
    pub fn take_next(&self) -> CompletedDecrypt {
        let mut next = self.next_deliver.lock();
        let mut slots = self.slots.lock();
        loop {
            let idx = (*next as usize) % self.capacity;
            if let Some(c) = slots[idx].take() {
                debug_assert_eq!(c.seq, *next, "ordering invariant broken");
                *next = next.wrapping_add(1);
                self.not_full.notify_all();
                return c;
            }
            // Slot empty; wait for a worker to fill it.
            // We must release the next lock while waiting on
            // not_empty so workers can proceed.
            drop(next);
            self.not_empty.wait(&mut slots);
            next = self.next_deliver.lock();
        }
    }
}

/// Decrypt one pending unit using the supplied AEAD instance.
/// Workers call this in a loop; each worker holds a thread-local
/// clone of the AEAD key (cheap — keys are 32 bytes).
///
/// The nonce is derived from `pending.seq` deterministically by
/// the AEAD implementation; this function is **stateless** modulo
/// the AEAD's pure key.
pub fn decrypt_one(
    aead: &Aead,
    pending: PendingDecrypt,
) -> CompletedDecrypt {
    let plaintext = aead.open_at_seq(pending.seq, &pending.ciphertext);
    CompletedDecrypt {
        seq: pending.seq,
        plaintext,
    }
}

/// Pool size selection: clamp `pipeline_depth` to the available
/// CPU count to avoid pathological oversubscription. v1.9 uses
/// the same num-cpus heuristic as tokio's default.
pub fn select_pool_size(pipeline_depth: u32) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let depth = pipeline_depth as usize;
    depth.max(1).min(cpus)
}

/// Build a ready-to-use parallel decrypt facility for a single
/// receiver direction. Returns the ring (for delivery-side
/// reads), a work-queue sender (for dispatcher-side pushes),
/// and a vector of join handles for the workers.
pub fn spawn_pool(
    aead: Arc<Aead>,
    pipeline_depth: u32,
    ring_capacity: usize,
) -> (
    Arc<OrderingRing>,
    crossbeam_channel::Sender<PendingDecrypt>,
    Vec<std::thread::JoinHandle<()>>,
) {
    let ring = Arc::new(OrderingRing::new(ring_capacity));
    let (tx, rx) = crossbeam_channel::bounded::<PendingDecrypt>(ring_capacity);
    let pool_size = select_pool_size(pipeline_depth);
    let mut handles = Vec::with_capacity(pool_size);
    for worker_id in 0..pool_size {
        let rx = rx.clone();
        let ring = Arc::clone(&ring);
        let aead = Arc::clone(&aead);
        let h = std::thread::Builder::new()
            .name(format!("evelin-aead-worker-{worker_id}"))
            .spawn(move || {
                while let Ok(pending) = rx.recv() {
                    let completed = decrypt_one(&aead, pending);
                    ring.post(completed);
                }
            })
            .expect("failed to spawn AEAD worker");
        handles.push(h);
    }
    (ring, tx, handles)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mock AEAD that returns the ciphertext XORed with seq —
    /// gives us a deterministic, easy-to-verify decrypt for
    /// ordering tests without pulling crypto into a unit test.
    #[allow(dead_code)]
    struct MockAead;
    #[allow(dead_code)]
    impl MockAead {
        fn open_at_seq(&self, _seq: u64, ct: &[u8]) -> Result<Vec<u8>, Error> {
            // Tag check: last byte must equal 0xAB.
            if ct.last() != Some(&0xAB) {
                return Err(Error::CryptoVerify);
            }
            Ok(ct[..ct.len() - 1].to_vec())
        }
    }

    #[test]
    fn ordering_ring_in_order_completion() {
        // Records completing in order; delivery should see them
        // in order.
        let ring = OrderingRing::new(8);
        for seq in 0..5 {
            ring.post(CompletedDecrypt {
                seq,
                plaintext: Ok(vec![seq as u8]),
            });
        }
        for expected in 0..5u64 {
            let got = ring.take_next();
            assert_eq!(got.seq, expected);
        }
    }

    #[test]
    fn ordering_ring_out_of_order_completion() {
        // Workers complete out of order; delivery still sees
        // monotonic sequence.
        let ring = Arc::new(OrderingRing::new(8));

        // Spawn delivery in a thread.
        let r = Arc::clone(&ring);
        let delivery = std::thread::spawn(move || {
            let mut got = Vec::new();
            for _ in 0..5 {
                got.push(r.take_next().seq);
            }
            got
        });

        // Post in reverse order.
        for seq in (0..5u64).rev() {
            ring.post(CompletedDecrypt {
                seq,
                plaintext: Ok(vec![seq as u8]),
            });
        }

        let got = delivery.join().unwrap();
        assert_eq!(got, vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn pool_size_selection_clamps() {
        // Pipeline depth wider than CPUs clamps to CPUs.
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        assert_eq!(select_pool_size(64), cpus.min(64));

        // depth = 1 → 1
        assert_eq!(select_pool_size(1), 1);

        // depth = 0 → still at least 1 (we never spawn 0
        // workers; the dispatcher uses the sequential path
        // when depth < 2 anyway, but we defend against the
        // misuse).
        assert_eq!(select_pool_size(0), 1);
    }
}
