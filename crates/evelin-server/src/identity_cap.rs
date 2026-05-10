// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Per-identity concurrent-session cap.
//!
//! After successful handshake, each session counts against its peer's
//! **identity fingerprint** (not their IP). When the same identity
//! already holds `max_sessions_per_identity` sessions open, the next
//! session is refused. Useful for shared-key scenarios where one
//! runaway client could otherwise exhaust [`max_connections`].
//!
//! [`max_connections`]: evelin_config::Limits::max_connections
//!
//! # Lifecycle
//!
//! - Acquire after handshake completes (we need the peer's fingerprint).
//! - Hold for the duration of the session task.
//! - Release on drop (RAII). The session task's normal exit path,
//!   panic, or `?`-induced early-return all release the slot.
//!
//! # Default
//!
//! Cap defaults to 8 concurrent sessions per identity. This is
//! intentionally generous for legitimate operators (rsync over SSH-
//! style workflows can spawn 4–6 channels) but tight enough that a
//! runaway script is caught quickly. Set the cap to 0 to disable.
//!
//! # Disabled
//!
//! `cap = 0` skips the bookkeeping entirely. `try_acquire` returns
//! `Some(IdentitySlot::disabled())` which is a zero-cost guard.

use dashmap::DashMap;
use parking_lot::Mutex;
use std::sync::Arc;

/// The per-identity tracker. Wrap in `Arc` and clone freely across
/// the accept loop and per-connection tasks.
///
/// ## v1.5 concurrency upgrade
///
/// v1.4 used `Mutex<HashMap<[u8;32], u32>>` — every acquire and
/// release took the same global lock. The new accept-loop fast
/// path runs in parallel across worker threads, so contention on
/// that lock became a bottleneck.
///
/// v1.5 uses `DashMap<[u8;32], Mutex<u32>>`: per-shard striping
/// with per-key locking. Two acquisitions for distinct identities
/// running on different cores never block each other.
#[derive(Debug)]
pub struct IdentityRegistry {
    cap: u32,
    counts: DashMap<[u8; 32], Mutex<u32>>,
}

impl IdentityRegistry {
    /// Create a registry with the given cap. `cap = 0` disables the
    /// feature entirely; subsequent `try_acquire` calls will always
    /// succeed and the returned guard is a no-op.
    pub fn new(cap: u32) -> Self {
        Self {
            cap,
            counts: DashMap::new(),
        }
    }

    /// Try to acquire a slot for `fp`. Returns `Some(guard)` on
    /// success — drop the guard to release. Returns `None` when the
    /// cap is reached.
    ///
    /// When `cap == 0`, this always returns `Some(disabled guard)`
    /// without touching the map.
    pub fn try_acquire(self: &Arc<Self>, fp: [u8; 32]) -> Option<IdentitySlot> {
        if self.cap == 0 {
            return Some(IdentitySlot {
                inner: SlotInner::Disabled,
            });
        }
        let entry = self.counts.entry(fp).or_insert_with(|| Mutex::new(0));
        let mut count = entry.value().lock();
        if *count >= self.cap {
            return None;
        }
        *count += 1;
        Some(IdentitySlot {
            inner: SlotInner::Active {
                fp,
                registry: Arc::clone(self),
            },
        })
    }

    /// Number of distinct identities currently holding ≥1 session.
    /// Mostly for tests and operator dashboards.
    #[allow(dead_code)]
    pub fn distinct_identities(&self) -> usize {
        // Filter out zero-count entries so we report the same value
        // as v1.4 (which always removed the key on count→0).
        self.counts.iter().filter(|e| *e.value().lock() > 0).count()
    }

    /// Current session count for `fp`. 0 if absent.
    #[allow(dead_code)]
    pub fn count_for(&self, fp: &[u8; 32]) -> u32 {
        self.counts.get(fp).map(|e| *e.value().lock()).unwrap_or(0)
    }

    pub fn cap(&self) -> u32 {
        self.cap
    }

    fn release(&self, fp: &[u8; 32]) {
        // Take the per-key lock, decrement, and only enter the
        // remove() shard-write path if we hit zero. This keeps the
        // common-case release contention to a per-key Mutex, never
        // the shard write lock.
        let should_remove = if let Some(entry) = self.counts.get(fp) {
            let mut v = entry.value().lock();
            *v = v.saturating_sub(1);
            *v == 0
        } else {
            return;
        };
        if should_remove {
            // Race-safe: `remove_if` re-checks the count under the
            // shard write lock, so we won't drop an entry another
            // thread just incremented.
            self.counts.remove_if(fp, |_, m| *m.lock() == 0);
        }
    }
}

/// RAII guard. Drop releases the slot.
#[derive(Debug)]
pub struct IdentitySlot {
    inner: SlotInner,
}

#[derive(Debug)]
enum SlotInner {
    /// Cap was 0 at acquisition time. Drop is a no-op.
    Disabled,
    /// Real slot. Drop decrements the registry count.
    Active {
        fp: [u8; 32],
        registry: Arc<IdentityRegistry>,
    },
}

impl Drop for IdentitySlot {
    fn drop(&mut self) {
        if let SlotInner::Active { fp, registry } = &self.inner {
            registry.release(fp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn acquire_and_release_decrements_count() {
        let r = Arc::new(IdentityRegistry::new(2));
        let s1 = r.try_acquire(fp(1)).unwrap();
        assert_eq!(r.count_for(&fp(1)), 1);
        let s2 = r.try_acquire(fp(1)).unwrap();
        assert_eq!(r.count_for(&fp(1)), 2);
        drop(s1);
        assert_eq!(r.count_for(&fp(1)), 1);
        drop(s2);
        assert_eq!(r.count_for(&fp(1)), 0);
        assert_eq!(r.distinct_identities(), 0);
    }

    #[test]
    fn cap_prevents_overflow() {
        let r = Arc::new(IdentityRegistry::new(2));
        let _s1 = r.try_acquire(fp(1)).unwrap();
        let _s2 = r.try_acquire(fp(1)).unwrap();
        let s3 = r.try_acquire(fp(1));
        assert!(s3.is_none(), "cap should block 3rd acquisition");
    }

    #[test]
    fn separate_identities_have_separate_caps() {
        let r = Arc::new(IdentityRegistry::new(2));
        let _a1 = r.try_acquire(fp(1)).unwrap();
        let _a2 = r.try_acquire(fp(1)).unwrap();
        // fp(1) at cap; fp(2) should still admit.
        let b = r.try_acquire(fp(2));
        assert!(b.is_some());
        assert_eq!(r.distinct_identities(), 2);
    }

    #[test]
    fn cap_zero_disables_feature() {
        let r = Arc::new(IdentityRegistry::new(0));
        // 1000 acquires, all admitted, none counted.
        let mut slots = Vec::new();
        for _ in 0..1000 {
            slots.push(r.try_acquire(fp(1)).unwrap());
        }
        assert_eq!(r.count_for(&fp(1)), 0);
        assert_eq!(r.distinct_identities(), 0);
    }

    #[test]
    fn cap_one_serializes_one_identity() {
        let r = Arc::new(IdentityRegistry::new(1));
        let s1 = r.try_acquire(fp(1)).unwrap();
        assert!(r.try_acquire(fp(1)).is_none());
        drop(s1);
        // Fresh slot now available.
        assert!(r.try_acquire(fp(1)).is_some());
    }

    // === Adversarial ===

    #[test]
    fn adversarial_churn_never_exceeds_cap() {
        // Open cap, drop, open cap more, repeat — total in flight
        // never exceeds cap at any instant. Verified by checking
        // count_for after every step.
        let cap = 5;
        let r = Arc::new(IdentityRegistry::new(cap));
        for _round in 0..10 {
            let mut slots = Vec::new();
            for _ in 0..cap {
                let s = r.try_acquire(fp(7)).unwrap();
                slots.push(s);
                assert!(r.count_for(&fp(7)) <= cap);
            }
            assert_eq!(r.count_for(&fp(7)), cap);
            assert!(r.try_acquire(fp(7)).is_none());
            // Drop them one by one — count strictly decreases.
            while let Some(s) = slots.pop() {
                let before = r.count_for(&fp(7));
                drop(s);
                let after = r.count_for(&fp(7));
                assert_eq!(after + 1, before);
            }
        }
    }

    #[test]
    fn adversarial_release_via_panic_recovers_slot() {
        // If a session task panics inside a scope holding the slot,
        // the slot is still released (RAII). We simulate with
        // catch_unwind.
        let r = Arc::new(IdentityRegistry::new(1));
        let r_clone = Arc::clone(&r);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = r_clone.try_acquire(fp(9)).unwrap();
            assert_eq!(r_clone.count_for(&fp(9)), 1);
            panic!("session task crashed");
        }));
        assert!(result.is_err());
        // Slot should be back: panic unwound, drop ran.
        assert_eq!(r.count_for(&fp(9)), 0);
        assert!(r.try_acquire(fp(9)).is_some());
    }

    #[test]
    fn adversarial_concurrent_acquire_release_thread_safety() {
        use std::thread;
        let r = Arc::new(IdentityRegistry::new(50));
        let mut handles = Vec::new();
        for t in 0..16 {
            let r2 = Arc::clone(&r);
            handles.push(thread::spawn(move || {
                for _ in 0..1000 {
                    if let Some(g) = r2.try_acquire(fp(t as u8 % 4)) {
                        // Tiny scope — acquire and release.
                        drop(g);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // After all threads finish, every count is 0 — no leaks.
        for f in 0..4u8 {
            assert_eq!(r.count_for(&fp(f)), 0,
                "leak detected for fp={f}");
        }
    }
}
