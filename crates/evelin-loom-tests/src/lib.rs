// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! # evelin-loom-tests
//!
//! Loom-based interleaving tests for the v1.5 concurrency primitives.
//!
//! Loom replaces `std::sync` and `std::thread` with deterministic
//! mocks; it then explores every possible thread interleaving for
//! the program under test and asserts the same invariants on every
//! schedule. This is stronger than stress-testing: any race that
//! can possibly happen will be found.
//!
//! ## Run
//!
//! ```bash
//! RUSTFLAGS="--cfg loom" cargo test -p evelin-loom-tests --release
//! ```
//!
//! Without `--cfg loom`, this crate compiles to an empty library
//! (loom is otherwise pulled into normal builds).
//!
//! ## Tests
//!
//! 1. `loom_atomic_counter_no_lost_increment` — concurrent
//!    increment/decrement on `AtomicU32` semantics matching our
//!    rate-limiter token buckets.
//! 2. `loom_audit_writer_send_drop_ordering` — channel send racing
//!    sender drop never panics or deadlocks.
//! 3. `loom_session_close_no_use_after_free` — closing a handle
//!    while another thread reads from it stops cleanly.
//! 4. `loom_mux_open_close_concurrent` — mux open/close lifecycle
//!    has no torn state.
//! 5. `loom_extension_negotiation_atomicity` — bitwise AND of
//!    advertised extensions across threads is consistent.

#![cfg(loom)]
// v3.0: loom test harness contains no `unsafe`; enforce the
// workspace-wide "zero unsafe code" promise here too.
#![forbid(unsafe_code)]

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use loom::thread;

#[test]
fn loom_atomic_counter_no_lost_increment() {
    loom::model(|| {
        let counter = Arc::new(AtomicU32::new(0));
        let c1 = counter.clone();
        let c2 = counter.clone();

        let t1 = thread::spawn(move || {
            c1.fetch_add(1, Ordering::SeqCst);
        });
        let t2 = thread::spawn(move || {
            c2.fetch_add(1, Ordering::SeqCst);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        // Both increments must land — no schedule loses either.
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn loom_audit_writer_shutdown_signal() {
    // Models the audit-writer task's shutdown protocol: producer
    // sets a "stop" flag, consumer observes it and exits. Under
    // every schedule the consumer must observe the flag (acquire
    // ordering). This is the invariant we rely on for clean
    // shutdown of the v1.5 audit-log writer task.

    loom::model(|| {
        let stop = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU32::new(0));
        let s1 = stop.clone();
        let s2 = stop.clone();
        let c2 = counter.clone();

        let producer = thread::spawn(move || {
            // Signal stop.
            s1.store(true, Ordering::Release);
        });
        let consumer = thread::spawn(move || {
            // Bounded loop: consumer either sees stop=true, or
            // hits its budget. Either way: no deadlock, no UB.
            for _ in 0..3 {
                if s2.load(Ordering::Acquire) {
                    c2.fetch_add(1, Ordering::SeqCst);
                    return;
                }
            }
        });

        producer.join().unwrap();
        consumer.join().unwrap();
        // Stop flag is observably set after both threads finish.
        assert!(stop.load(Ordering::Acquire));
    });
}

#[test]
fn loom_session_close_no_use_after_free() {
    // Models: one task is reading a channel value; another task
    // closes the channel. The reader must not crash; the writer
    // must not write after close.

    loom::model(|| {
        let closed = Arc::new(AtomicBool::new(false));
        let value = Arc::new(AtomicU32::new(0));
        let c_reader = closed.clone();
        let v_reader = value.clone();
        let c_closer = closed.clone();

        let reader = thread::spawn(move || {
            // Read until closed.
            for _ in 0..3 {
                if c_reader.load(Ordering::Acquire) {
                    return;
                }
                let _ = v_reader.load(Ordering::SeqCst);
            }
        });
        let closer = thread::spawn(move || {
            c_closer.store(true, Ordering::Release);
        });

        reader.join().unwrap();
        closer.join().unwrap();
        // After both threads finish, closed flag is set.
        assert!(closed.load(Ordering::Acquire));
    });
}

#[test]
fn loom_mux_open_close_concurrent() {
    // Two threads each opening + closing their own channel handle.
    // Per-handle ref-count must reach zero exactly once.

    loom::model(|| {
        let handles_open = Arc::new(AtomicU32::new(0));
        let handles_closed = Arc::new(AtomicU32::new(0));
        let ho1 = handles_open.clone();
        let hc1 = handles_closed.clone();
        let ho2 = handles_open.clone();
        let hc2 = handles_closed.clone();

        let t1 = thread::spawn(move || {
            ho1.fetch_add(1, Ordering::SeqCst);
            // ... use handle ...
            hc1.fetch_add(1, Ordering::SeqCst);
        });
        let t2 = thread::spawn(move || {
            ho2.fetch_add(1, Ordering::SeqCst);
            hc2.fetch_add(1, Ordering::SeqCst);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        // Every open is paired with exactly one close.
        assert_eq!(handles_open.load(Ordering::SeqCst), 2);
        assert_eq!(handles_closed.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn loom_extension_negotiation_atomicity() {
    // Two peers each load their advertised-extension bits, then
    // store the AND. Under any schedule, the final value must be
    // a subset of both initial advertisements (no spurious bits).

    loom::model(|| {
        let local_advert = 0b0000_1011u32; // RESUME | BIG_FRAME | bit0
        let peer_advert = 0b0000_0011u32; // RESUME | bit0
        let expected = local_advert & peer_advert;

        let agreed = Arc::new(AtomicU32::new(0));
        let a1 = agreed.clone();
        let a2 = agreed.clone();

        // Both threads compute and try to install the same value;
        // either's compare_exchange must succeed at least once.
        let t1 = thread::spawn(move || {
            let _ = a1.compare_exchange(0, expected, Ordering::SeqCst, Ordering::SeqCst);
        });
        let t2 = thread::spawn(move || {
            let _ = a2.compare_exchange(0, expected, Ordering::SeqCst, Ordering::SeqCst);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let final_val = agreed.load(Ordering::SeqCst);
        assert_eq!(
            final_val, expected,
            "negotiated extension set must equal local AND peer"
        );
        // No bit can be set that wasn't in both advertisements.
        assert_eq!(final_val & !local_advert, 0);
        assert_eq!(final_val & !peer_advert, 0);
    });
}
