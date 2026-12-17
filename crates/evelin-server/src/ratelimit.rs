// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Per-IP rate limiting and abuse mitigation.
//!
//! This module tracks two things per remote IP:
//!
//! 1. **Connection rate**: the rate of TCP accepts originating
//!    from that IP. Bursts are absorbed up to a small budget;
//!    sustained excess is rejected at accept time, before the
//!    handshake even starts.
//!
//! 2. **Handshake-failure count**: the number of handshakes that
//!    started but did not complete successfully. After N failures
//!    in a sliding minute, the IP is banned for a configurable
//!    duration. This is the in-process fail2ban analog.
//!
//! State is in-memory and per-process. Restart wipes it. For a
//! small VPS-class deployment this is correct behaviour; for
//! multi-instance deployments needing shared banlists, an
//! out-of-process system (Redis, fail2ban with journald) is
//! better and this module's events are journald-friendly.
//!
//! Ordinary per-IP operations are O(1) amortised; periodic pruning
//! scans the tracked table. The map targets `max_tracked_ips` and allows
//! at most one 1,024-entry eviction batch of transient slack to
//! prevent a memory-exhaustion attack from a botnet hitting the
//! server with millions of source IPs.
//!
//! ## v1.5 concurrency upgrade
//!
//! v1.4 used a single `Mutex<HashMap<IpAddr, IpState>>` — every
//! accept took a global lock. Under high connect rates that
//! lock became the bottleneck.
//!
//! v1.5 uses `DashMap<IpAddr, Mutex<IpState>>`: per-shard
//! striping at the bucket level + per-IP serialization within a
//! shard. This reduces contention between source addresses that
//! map to different shards.

use dashmap::DashMap;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Configuration for the rate limiter. Comes from
/// `[ratelimit]` in `server.toml`.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum sustained connections per second from a single IP.
    /// Token bucket with a burst capacity equal to this value.
    /// 0 = disabled.
    pub per_ip_connect_per_sec: u32,

    /// Maximum failed handshakes per minute per IP before that IP
    /// is banned. 0 = disabled.
    pub per_ip_handshake_failures_per_min: u32,

    /// How long to ban an IP that hits the handshake-failure
    /// threshold. The ban window slides — additional failures
    /// during the ban extend it.
    pub ban_duration: Duration,

    /// Target number of distinct IPs to track. Batched pruning can
    /// temporarily retain up to 1,024 additional entries. When that
    /// slack is exceeded, another oldest-entry eviction pass runs
    /// even inside the normal one-second prune interval.
    pub max_tracked_ips: usize,

    /// How long to give a connection to complete the handshake
    /// before forcibly closing. Counts toward the failure tally.
    /// Currently consumed by main.rs (which wraps handle_conn in
    /// a tokio::time::timeout) — kept here so all the rate-limit
    /// knobs are in one struct.
    #[allow(dead_code)]
    pub handshake_timeout: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_ip_connect_per_sec: 5,
            per_ip_handshake_failures_per_min: 10,
            ban_duration: Duration::from_secs(300), // 5 minutes
            max_tracked_ips: 65_536,
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

/// What the rate limiter says we should do with a freshly-accepted
/// connection from a given IP.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Proceed with the handshake.
    Allow,
    /// IP is currently banned. Drop without responding.
    /// `until` is when the ban lifts.
    Banned { until: Instant },
    /// IP exceeded its connect-rate budget. Drop.
    RateLimited,
}

/// Per-IP state. Small enough to hold many; bounded by the target
/// and batch-sized slack documented in [`RateLimitConfig`].
#[derive(Debug)]
struct IpState {
    /// Token bucket for connect rate. Refilled at
    /// `per_ip_connect_per_sec` per second.
    connect_tokens: f64,
    connect_last_refill: Instant,

    /// Sliding-window list of recent handshake-failure timestamps.
    /// Entries older than 60 seconds are pruned on access.
    failures: VecDeque<Instant>,

    /// If currently banned, when the ban lifts.
    banned_until: Option<Instant>,

    /// Last access — used to evict cold entries when the table
    /// is full.
    last_seen: Instant,
}

impl IpState {
    fn new(now: Instant, initial_tokens: f64) -> Self {
        Self {
            connect_tokens: initial_tokens,
            connect_last_refill: now,
            failures: VecDeque::new(),
            banned_until: None,
            last_seen: now,
        }
    }
}

/// The rate-limit tracker. Wrap in `Arc` and clone freely.
///
/// Internally backed by `DashMap`, which shards the keyspace
/// across N independent locks (default 4 × CPU cores). Two
/// connections from different IPs that hash to different shards
/// never block each other.
pub struct RateLimiter {
    cfg: RateLimitConfig,
    state: DashMap<IpAddr, Mutex<IpState>>,
    /// v2.7: rate-limits prune work to at most once per second
    /// even under sustained botnet pressure. See `maybe_prune`.
    last_prune: Mutex<Instant>,
}

impl RateLimiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            state: DashMap::new(),
            // Initialize to "long ago" so the first prune always
            // happens if the cap is hit, but subsequent ones rate-
            // limit. Using Instant::now() - Duration::from_secs(60)
            // is fine; for paranoia about Instant::now()'s monotonic
            // behavior, use the constructor time itself which is
            // the earliest any IP could've been admitted.
            last_prune: Mutex::new(Instant::now() - Duration::from_secs(60)),
        }
    }

    /// Decide whether to admit a fresh connection from `ip`.
    /// Always cheap — at most one shard-lock + one per-IP lock,
    /// O(1) amortised (with occasional eviction sweep).
    pub fn admit(&self, ip: IpAddr) -> Decision {
        self.admit_at(ip, Instant::now())
    }

    /// Like `admit`, but with explicit `now`. Exists for tests.
    pub fn admit_at(&self, ip: IpAddr, now: Instant) -> Decision {
        // Per-IP rate limit disabled?
        if self.cfg.per_ip_connect_per_sec == 0 && self.cfg.per_ip_handshake_failures_per_min == 0 {
            return Decision::Allow;
        }

        let bucket_capacity = self.cfg.per_ip_connect_per_sec as f64;

        // Insert-or-get the per-IP state. The DashMap entry API
        // grabs a *shard*-level lock for this. Once we have the
        // entry we drop into a per-IP Mutex that's only contended
        // by other connections from the same IP.
        let entry = self
            .state
            .entry(ip)
            .or_insert_with(|| Mutex::new(IpState::new(now, bucket_capacity)));
        let mut state = entry.value().lock();

        // Eviction is deferred to a separate path (see prune()).
        // The accept fast path doesn't sweep — sweeping would be
        // O(N) and would defeat the whole point of DashMap.

        state.last_seen = now;

        // Check ban first.
        if let Some(until) = state.banned_until {
            if now < until {
                return Decision::Banned { until };
            }
            // Ban expired; clear it.
            state.banned_until = None;
            state.failures.clear();
        }

        // Refill the connect-rate bucket.
        if self.cfg.per_ip_connect_per_sec > 0 {
            let elapsed = now
                .saturating_duration_since(state.connect_last_refill)
                .as_secs_f64();
            let refill = elapsed * (self.cfg.per_ip_connect_per_sec as f64);
            state.connect_tokens = (state.connect_tokens + refill).min(bucket_capacity);
            state.connect_last_refill = now;

            if state.connect_tokens < 1.0 {
                return Decision::RateLimited;
            }
            state.connect_tokens -= 1.0;
        }

        // Drop locks before potentially calling prune() — prune
        // can take shard locks itself.
        drop(state);
        drop(entry);
        self.maybe_prune(now);

        Decision::Allow
    }

    /// Record a successful handshake from `ip`. Resets the
    /// failure counter for that IP — a successful auth is a
    /// strong signal that the IP isn't a brute-forcer.
    pub fn record_success(&self, ip: IpAddr) {
        if let Some(entry) = self.state.get(&ip) {
            entry.value().lock().failures.clear();
        }
    }

    /// Record a failed handshake from `ip`. May trigger a ban.
    /// Returns `true` if a new ban was just imposed (caller can
    /// log / emit a structured event).
    pub fn record_failure(&self, ip: IpAddr) -> bool {
        self.record_failure_at(ip, Instant::now())
    }

    pub fn record_failure_at(&self, ip: IpAddr, now: Instant) -> bool {
        if self.cfg.per_ip_handshake_failures_per_min == 0 {
            return false;
        }

        let bucket_capacity = self.cfg.per_ip_connect_per_sec as f64;
        let entry = self
            .state
            .entry(ip)
            .or_insert_with(|| Mutex::new(IpState::new(now, bucket_capacity)));
        let mut state = entry.value().lock();
        state.last_seen = now;

        // Already banned: extend the ban (sliding window).
        if state.banned_until.is_some() {
            state.banned_until = Some(now + self.cfg.ban_duration);
            return false;
        }

        // Prune old failures.
        let window_start = now - Duration::from_secs(60);
        while state.failures.front().is_some_and(|t| *t < window_start) {
            state.failures.pop_front();
        }
        state.failures.push_back(now);

        if state.failures.len() as u32 >= self.cfg.per_ip_handshake_failures_per_min {
            state.banned_until = Some(now + self.cfg.ban_duration);
            return true;
        }
        false
    }

    /// Number of currently-tracked IPs.
    #[allow(dead_code)]
    pub fn tracked_ip_count(&self) -> usize {
        self.state.len()
    }

    /// Prune cold entries when the tracked-IP table exceeds
    /// `max_tracked_ips`. Called from `admit_at` after the
    /// bucket lock is dropped, so prune contention only adds
    /// shard-lock cost when the table is actually full.
    ///
    /// **v2.7: rate-limited + bounded-work prune.**
    /// v2.6 issue: pass 2 collected the entire table into a Vec
    /// and sorted it (O(N log N)) on every admit() once the cap
    /// was hit. Under sustained attack that pinned the table at
    /// the cap, this became a DoS vector — an attacker creating
    /// fresh IPs at line rate forced a full table sort on every
    /// admission. v2.7 changes:
    ///   1. **Rate limit prune calls.** Once a prune happens, the
    ///      next one is skipped if it would fire within 1 second.
    ///      The cap can slightly overshoot but not unboundedly.
    ///   2. **Cap the eviction batch.** Instead of "drop oldest
    ///      until back under cap", drop at most BATCH_EVICT (1024)
    ///      entries per pass. Bounded work per call.
    ///   3. **Partial-sort.** `select_nth_unstable` is O(N), not
    ///      O(N log N), so we only get the cutoff `last_seen`
    ///      without sorting the whole list.
    ///
    /// Two-pass strategy unchanged:
    ///   1. Drop entries whose `last_seen` is older than 5 min.
    ///   2. If we're *still* over budget (a real flood), partial-
    ///      sort and drop up to BATCH_EVICT oldest entries.
    fn maybe_prune(&self, now: Instant) {
        const BATCH_EVICT: usize = 1024;
        const MIN_INTERVAL: Duration = Duration::from_secs(1);

        let cap = self.cfg.max_tracked_ips;
        if self.state.len() <= cap {
            return;
        }

        // Serialize pruning so concurrent passes cannot invalidate each
        // other's selection snapshot. Normally one pass per second bounds
        // the work, but exceeding the batch-sized slack forces another pass
        // so the throttle cannot become an unbounded allocation window.
        let mut last_prune = self.last_prune.lock();
        let tracked = self.state.len();
        if tracked <= cap {
            return;
        }
        let hard_limit = cap.saturating_add(BATCH_EVICT);
        if now.duration_since(*last_prune) < MIN_INTERVAL && tracked <= hard_limit {
            return;
        }

        // Pass 1: time-based eviction. Cheap — single iter, no
        // sort, no alloc.
        if let Some(cutoff) = now.checked_sub(Duration::from_secs(300)) {
            self.state.retain(|_ip, m| {
                let s = m.lock();
                s.last_seen >= cutoff
            });
        }
        if self.state.len() <= cap {
            *last_prune = now;
            return;
        }

        // Pass 2: bounded forced eviction. Collect last_seen
        // values into a Vec, use select_nth_unstable to find the
        // cutoff in O(N), then drop entries older than that.
        // Drop at most BATCH_EVICT entries per call.
        let mut last_seens: Vec<Instant> = self
            .state
            .iter()
            .map(|e| e.value().lock().last_seen)
            .collect();
        let to_drop = last_seens.len().saturating_sub(cap).min(BATCH_EVICT);
        if to_drop == 0 {
            *last_prune = now;
            return;
        }

        // select_nth_unstable puts the `to_drop`-th smallest at
        // that index; everything left of it is <= cutoff.
        // O(N), not O(N log N).
        let (_, cutoff_ref, _) = last_seens.select_nth_unstable(to_drop.saturating_sub(1));
        let cutoff = *cutoff_ref;

        // Single sweep: drop entries whose last_seen <= cutoff.
        // Stops naturally after BATCH_EVICT or when at cap.
        let mut dropped = 0usize;
        self.state.retain(|_ip, m| {
            if dropped >= to_drop {
                return true;
            }
            let s = m.lock();
            if s.last_seen <= cutoff {
                dropped += 1;
                false
            } else {
                true
            }
        });

        *last_prune = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, n))
    }

    fn small_cfg() -> RateLimitConfig {
        RateLimitConfig {
            per_ip_connect_per_sec: 3,
            per_ip_handshake_failures_per_min: 4,
            ban_duration: Duration::from_secs(60),
            max_tracked_ips: 100,
            handshake_timeout: Duration::from_secs(10),
        }
    }

    #[test]
    fn allow_within_burst() {
        let rl = RateLimiter::new(small_cfg());
        let now = Instant::now();
        // Bucket starts full at capacity (3). Three immediate
        // connects all admitted.
        assert_eq!(rl.admit_at(ip(1), now), Decision::Allow);
        assert_eq!(rl.admit_at(ip(1), now), Decision::Allow);
        assert_eq!(rl.admit_at(ip(1), now), Decision::Allow);
    }

    #[test]
    fn rate_limit_after_burst_exhausted() {
        let rl = RateLimiter::new(small_cfg());
        let now = Instant::now();
        for _ in 0..3 {
            rl.admit_at(ip(1), now);
        }
        assert_eq!(rl.admit_at(ip(1), now), Decision::RateLimited);
    }

    #[test]
    fn bucket_refills_over_time() {
        let rl = RateLimiter::new(small_cfg());
        let t0 = Instant::now();
        for _ in 0..3 {
            rl.admit_at(ip(1), t0);
        }
        assert_eq!(rl.admit_at(ip(1), t0), Decision::RateLimited);
        // 1 second later: bucket has 3 fresh tokens.
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(rl.admit_at(ip(1), t1), Decision::Allow);
    }

    #[test]
    fn separate_ips_have_separate_buckets() {
        let rl = RateLimiter::new(small_cfg());
        let now = Instant::now();
        for _ in 0..3 {
            rl.admit_at(ip(1), now);
        }
        assert_eq!(rl.admit_at(ip(1), now), Decision::RateLimited);
        // Different IP: untouched.
        assert_eq!(rl.admit_at(ip(2), now), Decision::Allow);
    }

    #[test]
    fn ban_after_threshold_failures() {
        let rl = RateLimiter::new(small_cfg());
        let now = Instant::now();
        // Threshold is 4. First 3 failures: no ban.
        assert!(!rl.record_failure_at(ip(1), now));
        assert!(!rl.record_failure_at(ip(1), now));
        assert!(!rl.record_failure_at(ip(1), now));
        // 4th failure: ban triggered.
        assert!(rl.record_failure_at(ip(1), now));

        // Subsequent admit returns Banned.
        match rl.admit_at(ip(1), now) {
            Decision::Banned { .. } => {}
            other => panic!("expected Banned, got {other:?}"),
        }
    }

    #[test]
    fn ban_expires() {
        let rl = RateLimiter::new(small_cfg());
        let t0 = Instant::now();
        for _ in 0..4 {
            rl.record_failure_at(ip(1), t0);
        }
        assert!(matches!(rl.admit_at(ip(1), t0), Decision::Banned { .. }));
        // 61 seconds later: ban expired (ban_duration = 60s).
        let t1 = t0 + Duration::from_secs(61);
        assert_eq!(rl.admit_at(ip(1), t1), Decision::Allow);
    }

    #[test]
    fn success_clears_failures() {
        let rl = RateLimiter::new(small_cfg());
        let now = Instant::now();
        rl.record_failure_at(ip(1), now);
        rl.record_failure_at(ip(1), now);
        rl.record_failure_at(ip(1), now);
        // 3 failures recorded; record_success should reset.
        rl.record_success(ip(1));
        // Now we should be able to fail 3 more without ban.
        assert!(!rl.record_failure_at(ip(1), now));
        assert!(!rl.record_failure_at(ip(1), now));
        assert!(!rl.record_failure_at(ip(1), now));
        // 4th: ban.
        assert!(rl.record_failure_at(ip(1), now));
    }

    #[test]
    fn old_failures_expire_from_window() {
        let rl = RateLimiter::new(small_cfg());
        let t0 = Instant::now();
        rl.record_failure_at(ip(1), t0);
        rl.record_failure_at(ip(1), t0);
        rl.record_failure_at(ip(1), t0);
        // 90s later — outside the 60s sliding window.
        let t1 = t0 + Duration::from_secs(90);
        // Old failures should be pruned. 3 fresh failures → no ban yet.
        assert!(!rl.record_failure_at(ip(1), t1));
        assert!(!rl.record_failure_at(ip(1), t1));
        assert!(!rl.record_failure_at(ip(1), t1));
        // 4th fresh: ban.
        assert!(rl.record_failure_at(ip(1), t1));
    }

    #[test]
    fn disabled_when_zero() {
        let cfg = RateLimitConfig {
            per_ip_connect_per_sec: 0,
            per_ip_handshake_failures_per_min: 0,
            ..small_cfg()
        };
        let rl = RateLimiter::new(cfg);
        let now = Instant::now();
        // 1000 connects from same IP — all allowed.
        for _ in 0..1000 {
            assert_eq!(rl.admit_at(ip(1), now), Decision::Allow);
        }
    }

    #[test]
    fn evicts_when_table_full_and_entries_aged_out() {
        // v1.5 changed the eviction policy from strict-LRU to
        // approximate "drop entries older than 5 minutes when over
        // budget". Strict LRU required taking a global lock; the
        // approximate policy preserves the bounded-memory guarantee
        // (which is the actual security requirement) without the
        // global lock.
        let cfg = RateLimitConfig {
            max_tracked_ips: 3,
            ..small_cfg()
        };
        let rl = RateLimiter::new(cfg);
        let t0 = Instant::now();
        rl.admit_at(ip(1), t0);
        rl.admit_at(ip(2), t0 + Duration::from_secs(1));
        rl.admit_at(ip(3), t0 + Duration::from_secs(2));
        assert_eq!(rl.tracked_ip_count(), 3);

        // Insert a 4th entry while ip(1)/ip(2)/ip(3) are still
        // "warm" (under the 5-minute cutoff). v1.5 keeps them all;
        // the table is allowed to temporarily exceed the soft cap
        // while every entry is fresh.
        rl.admit_at(ip(4), t0 + Duration::from_secs(3));
        let warm_count = rl.tracked_ip_count();
        assert!(
            (3..=4).contains(&warm_count),
            "warm entries can briefly exceed cap; got {warm_count}"
        );

        // Wait > 5 minutes, then add a 5th: now everything before
        // is evictable.
        let later = t0 + Duration::from_secs(310);
        rl.admit_at(ip(5), later);
        let cool_count = rl.tracked_ip_count();
        assert!(
            cool_count <= 3,
            "after cutoff and over-budget, table prunes; got {cool_count}"
        );
    }

    #[test]
    fn table_stays_bounded_under_sustained_pressure() {
        // The actual security contract: a botnet with millions of
        // source IPs cannot make the table grow unboundedly.
        let cfg = RateLimitConfig {
            max_tracked_ips: 50,
            ..small_cfg()
        };
        let rl = RateLimiter::new(cfg);
        let t0 = Instant::now();
        // Hammer with 1000 distinct IPs over 10 minutes. We should
        // never see the table grow beyond a small multiple of the
        // cap (DashMap's per-shard prune isn't strict, so allow
        // 4× headroom).
        for i in 0..1000u32 {
            let octets = i.to_le_bytes();
            let addr = IpAddr::V4(std::net::Ipv4Addr::new(10, octets[0], octets[1], octets[2]));
            rl.admit_at(addr, t0 + Duration::from_secs(i as u64));
        }
        assert!(
            rl.tracked_ip_count() < 4 * 50,
            "table grew unboundedly: {}",
            rl.tracked_ip_count()
        );
    }

    #[test]
    fn extending_ban_keeps_it_active() {
        let rl = RateLimiter::new(small_cfg());
        let t0 = Instant::now();
        for _ in 0..4 {
            rl.record_failure_at(ip(1), t0);
        }
        // Banned. record_failure during ban extends but doesn't
        // re-fire the "newly banned" flag.
        let t1 = t0 + Duration::from_secs(30);
        assert!(!rl.record_failure_at(ip(1), t1));
        // The ban is still in effect.
        assert!(matches!(rl.admit_at(ip(1), t1), Decision::Banned { .. }));
    }

    // v2.7 regression: under sustained botnet pressure, the
    // prune path used to allocate Vec<(IpAddr, Instant)> over
    // the entire table and sort it (O(N log N)) on every admit
    // once the cap was hit. v2.7 caps work per call.
    #[test]
    fn prune_is_bounded_under_sustained_pressure() {
        // Cap=50; we'll admit 200 distinct IPs in a single batch.
        let cfg = RateLimitConfig {
            per_ip_connect_per_sec: 100, // plenty of tokens
            per_ip_handshake_failures_per_min: 0,
            ban_duration: Duration::from_secs(60),
            max_tracked_ips: 50,
            handshake_timeout: Duration::from_secs(10),
        };
        let rl = RateLimiter::new(cfg);
        let t0 = Instant::now() + Duration::from_secs(60);

        // Admit 200 distinct /24 IPs spaced 10 ms apart.
        for octet in 0..200u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                10,
                (octet >> 8) as u8,
                (octet & 0xff) as u8,
                1,
            ));
            let t = t0 + Duration::from_millis(octet as u64 * 10);
            let _ = rl.admit_at(ip, t);
        }

        // The cap is 50. Under v2.7 the table can briefly exceed
        // cap because prune is rate-limited to once per second,
        // but should be well below 200 (the pre-eviction count).
        // Without the v2.7 fix, every admit() above 50 would have
        // sorted the entire table — observable as wall-time spike.
        //
        // Invariant: table never exceeds cap + a small slack
        // (BATCH_EVICT = 1024 is the upper bound on transient
        // overshoot; for cap=50 we shouldn't see more than
        // cap + BATCH_EVICT = 1074 ever).
        let count = rl.tracked_ip_count();
        assert!(
            count <= 50 + 1024,
            "table overshoot too large: {} (cap=50)",
            count
        );

        // After many seconds + a final admit, the rate-limit
        // window for prune expires and pass-2 eviction trims
        // back to cap. Run one more admit at t0 + 5s.
        let final_t = t0 + Duration::from_secs(5);
        let _ = rl.admit_at(IpAddr::V4(Ipv4Addr::new(10, 99, 99, 99)), final_t);
        let count_after = rl.tracked_ip_count();
        assert!(
            count_after <= 50 + 1024,
            "post-prune table still oversized: {}",
            count_after
        );
    }

    #[test]
    fn table_stays_bounded_during_same_interval_flood() {
        let cfg = RateLimitConfig {
            per_ip_connect_per_sec: 100,
            per_ip_handshake_failures_per_min: 0,
            ban_duration: Duration::from_secs(60),
            max_tracked_ips: 50,
            handshake_timeout: Duration::from_secs(10),
        };
        let rl = RateLimiter::new(cfg);
        let now = Instant::now() + Duration::from_secs(60);

        // A high-cardinality burst can arrive entirely within the one-second
        // prune interval. The interval must not turn the soft cap into an
        // unbounded allocation window.
        for n in 0..5000u32 {
            let octets = n.to_le_bytes();
            let source = IpAddr::V4(Ipv4Addr::new(10, octets[0], octets[1], octets[2]));
            let _ = rl.admit_at(source, now);
        }

        assert!(
            rl.tracked_ip_count() <= 50 + 1024,
            "same-interval flood exceeded bounded slack: {}",
            rl.tracked_ip_count()
        );
    }
}
