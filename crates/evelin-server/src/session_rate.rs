// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Per-session request rate limiting.
//!
//! After authentication, cap how fast a single session can open new
//! channels of each kind. This stops a runaway client (or a buggy
//! script) from opening thousands of exec channels in a tight loop
//! and either filling the channel-id space or DoS'ing the host
//! filesystem.
//!
//! Three independent token buckets per session: `exec`, `filecopy`,
//! `forward`. Each bucket has capacity `rate * burst_multiplier` and
//! refills at `rate` tokens per second. A take that finds an empty
//! bucket returns `false`; the caller turns that into a clean
//! channel-open rejection. Per-session state — drops with the session.
//!
//! # Defaults
//!
//! - `exec_per_sec = 10`, burst 30 (legitimate `ssh host cmd` loops)
//! - `filecopy_per_sec = 5`, burst 15 (small file batches)
//! - `forward_per_sec = 20`, burst 60 (port-forward heavy clients)
//!
//! Set any rate to 0 to disable that bucket.

use std::time::Instant;

#[derive(Debug, Clone, Copy)]
pub struct SessionRateConfig {
    pub exec_per_sec: u32,
    pub filecopy_per_sec: u32,
    pub forward_per_sec: u32,
    pub burst_multiplier: u32,
}

impl Default for SessionRateConfig {
    fn default() -> Self {
        Self {
            exec_per_sec: 10,
            filecopy_per_sec: 5,
            forward_per_sec: 20,
            burst_multiplier: 3,
        }
    }
}

/// What kind of channel-open this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    Exec,
    Filecopy,
    Forward,
}

impl RequestKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RequestKind::Exec => "exec",
            RequestKind::Filecopy => "filecopy",
            RequestKind::Forward => "forward",
        }
    }
}

/// One token bucket. `cap == 0` ⇒ disabled (always admit).
#[derive(Debug)]
struct Bucket {
    rate_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl Bucket {
    fn new(rate: u32, burst_mul: u32, now: Instant) -> Self {
        let cap = (rate as f64) * (burst_mul.max(1) as f64);
        Self {
            rate_per_sec: rate as f64,
            capacity: cap,
            tokens: cap,
            last_refill: now,
        }
    }

    fn take_at(&mut self, now: Instant) -> bool {
        if self.rate_per_sec == 0.0 {
            return true; // disabled
        }
        // Refill.
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per-session bucket trio. `Send` so the session task can own it.
#[derive(Debug)]
pub struct SessionRateBuckets {
    exec: Bucket,
    filecopy: Bucket,
    forward: Bucket,
}

impl SessionRateBuckets {
    pub fn new(cfg: SessionRateConfig) -> Self {
        Self::new_at(cfg, Instant::now())
    }

    pub fn new_at(cfg: SessionRateConfig, now: Instant) -> Self {
        let bm = cfg.burst_multiplier.max(1);
        Self {
            exec: Bucket::new(cfg.exec_per_sec, bm, now),
            filecopy: Bucket::new(cfg.filecopy_per_sec, bm, now),
            forward: Bucket::new(cfg.forward_per_sec, bm, now),
        }
    }

    /// Try to consume one token of the given kind. Returns `true` if
    /// admitted, `false` if rate-limited.
    pub fn take(&mut self, kind: RequestKind) -> bool {
        self.take_at(kind, Instant::now())
    }

    pub fn take_at(&mut self, kind: RequestKind, now: Instant) -> bool {
        match kind {
            RequestKind::Exec => self.exec.take_at(now),
            RequestKind::Filecopy => self.filecopy.take_at(now),
            RequestKind::Forward => self.forward.take_at(now),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn cfg(rate: u32) -> SessionRateConfig {
        SessionRateConfig {
            exec_per_sec: rate,
            filecopy_per_sec: rate,
            forward_per_sec: rate,
            burst_multiplier: 3,
        }
    }

    #[test]
    fn admits_within_burst() {
        let now = Instant::now();
        let mut b = SessionRateBuckets::new_at(cfg(10), now);
        // capacity = 10 * 3 = 30. First 30 take()s succeed.
        for _ in 0..30 {
            assert!(b.take_at(RequestKind::Exec, now));
        }
    }

    #[test]
    fn rejects_after_burst_exhausted() {
        let now = Instant::now();
        let mut b = SessionRateBuckets::new_at(cfg(10), now);
        for _ in 0..30 {
            b.take_at(RequestKind::Exec, now);
        }
        assert!(!b.take_at(RequestKind::Exec, now));
    }

    #[test]
    fn refills_over_time() {
        let t0 = Instant::now();
        let mut b = SessionRateBuckets::new_at(cfg(10), t0);
        for _ in 0..30 {
            b.take_at(RequestKind::Exec, t0);
        }
        assert!(!b.take_at(RequestKind::Exec, t0));
        // 1 second later: 10 fresh tokens.
        let t1 = t0 + Duration::from_secs(1);
        for _ in 0..10 {
            assert!(b.take_at(RequestKind::Exec, t1));
        }
        assert!(!b.take_at(RequestKind::Exec, t1));
    }

    #[test]
    fn buckets_are_independent() {
        let now = Instant::now();
        let mut b = SessionRateBuckets::new_at(cfg(2), now);
        // exhaust exec
        for _ in 0..6 {
            b.take_at(RequestKind::Exec, now);
        }
        assert!(!b.take_at(RequestKind::Exec, now));
        // filecopy untouched
        assert!(b.take_at(RequestKind::Filecopy, now));
        assert!(b.take_at(RequestKind::Forward, now));
    }

    #[test]
    fn rate_zero_disables_bucket() {
        let now = Instant::now();
        let c = SessionRateConfig {
            exec_per_sec: 0,
            filecopy_per_sec: 5,
            forward_per_sec: 5,
            burst_multiplier: 3,
        };
        let mut b = SessionRateBuckets::new_at(c, now);
        for _ in 0..10_000 {
            assert!(b.take_at(RequestKind::Exec, now));
        }
        // Other buckets still enforce.
        for _ in 0..15 {
            b.take_at(RequestKind::Filecopy, now);
        }
        assert!(!b.take_at(RequestKind::Filecopy, now));
    }

    #[test]
    fn burst_multiplier_one_means_capacity_eq_rate() {
        let now = Instant::now();
        let c = SessionRateConfig {
            exec_per_sec: 4,
            filecopy_per_sec: 4,
            forward_per_sec: 4,
            burst_multiplier: 1,
        };
        let mut b = SessionRateBuckets::new_at(c, now);
        for _ in 0..4 {
            assert!(b.take_at(RequestKind::Exec, now));
        }
        assert!(!b.take_at(RequestKind::Exec, now));
    }

    #[test]
    fn burst_multiplier_zero_treated_as_one() {
        // operator typo; we don't crash and we don't produce a
        // zero-capacity bucket (which would be "always reject").
        let now = Instant::now();
        let c = SessionRateConfig {
            exec_per_sec: 3,
            filecopy_per_sec: 3,
            forward_per_sec: 3,
            burst_multiplier: 0,
        };
        let mut b = SessionRateBuckets::new_at(c, now);
        for _ in 0..3 {
            assert!(b.take_at(RequestKind::Exec, now));
        }
        assert!(!b.take_at(RequestKind::Exec, now));
    }

    // === Adversarial ===

    #[test]
    fn adversarial_cap_plus_one_pattern() {
        // Starting from full bucket, take() rapidly: cap True's then
        // exactly one False. Refill: True again.
        let t0 = Instant::now();
        let mut b = SessionRateBuckets::new_at(cfg(7), t0);
        // capacity = 7 * 3 = 21
        let mut admits = 0;
        let mut rejects = 0;
        for _ in 0..22 {
            if b.take_at(RequestKind::Exec, t0) {
                admits += 1;
            } else {
                rejects += 1;
            }
        }
        assert_eq!(admits, 21);
        assert_eq!(rejects, 1);
        // Wait long enough to refill all 21.
        let t1 = t0 + Duration::from_secs(10);
        let mut admits2 = 0;
        for _ in 0..21 {
            if b.take_at(RequestKind::Exec, t1) {
                admits2 += 1;
            }
        }
        assert_eq!(admits2, 21);
    }

    #[test]
    fn adversarial_capacity_is_clamped_after_long_idle() {
        // After a session is idle for an hour, the bucket must be
        // clamped to capacity, not "rate * 3600". Otherwise a quiet
        // session would build up an arbitrarily large burst.
        let t0 = Instant::now();
        let mut b = SessionRateBuckets::new_at(cfg(5), t0);
        // Drain.
        for _ in 0..15 {
            b.take_at(RequestKind::Exec, t0);
        }
        // 1 hour later.
        let t1 = t0 + Duration::from_secs(3600);
        // capacity = 5*3 = 15. Exactly 15 admits expected.
        let mut admits = 0;
        for _ in 0..1000 {
            if b.take_at(RequestKind::Exec, t1) {
                admits += 1;
            } else {
                break;
            }
        }
        assert_eq!(admits, 15, "long-idle bucket must clamp to capacity");
    }
}
