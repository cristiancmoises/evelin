// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10, v1.8.0-internal-review

//! # evelin-metrics
//!
//! Lock-free atomic counters, gauges, and histograms with a
//! [Prometheus text-format] exposition encoder.
//!
//! [Prometheus text-format]: https://prometheus.io/docs/instrumenting/exposition_formats/
//!
//! ## Why no external metrics crate?
//!
//! The metrics ecosystem in Rust changes its API surface roughly
//! every 18 months (`metrics`, `prometheus`, `prometheus-client`,
//! ...). For evelin we want:
//!
//! 1. Stable surface across the v1.x lifetime
//! 2. Zero new lock contention on the connection-accept fast path
//! 3. Auditable atomic semantics
//! 4. Tiny dependency surface
//!
//! All of these are met by a ~200-line custom module backed by
//! `std::sync::atomic`. The cost is we don't get pre-built
//! exporters for less-common formats (statsd, OTLP, etc.); we ship
//! Prometheus only, which is what 95% of operators use.
//!
//! ## Naming
//!
//! All metric names are prefixed `evelin_`. The label set on each
//! metric is fixed at construction — no dynamic label dimensions
//! that could be exploited to blow up cardinality.
//!
//! ## Thread safety
//!
//! Every recorded operation (`inc`, `add`, `set`, `observe`) is a
//! single atomic operation. The encoder takes a snapshot but does
//! not lock — concurrent updates during snapshot may produce
//! slightly inconsistent inter-metric totals, which is the standard
//! Prometheus behavior and acceptable.
//!
//! ## Quick example
//!
//! ```
//! use evelin_metrics::Metrics;
//!
//! let m = Metrics::default();
//!
//! // Increment counters as events happen on the server's hot path.
//! m.connections_accepted.inc();
//! m.connections_accepted.inc();
//! m.resume_tickets_issued.inc();
//! m.active_sessions.inc();
//!
//! // Render the Prometheus exposition format. This is what the
//! // `/metrics` HTTP endpoint serves.
//! let exposition = m.render_prometheus();
//!
//! // Output is text/plain with HELP / TYPE lines and metric values.
//! assert!(exposition.contains("evelin_connections_accepted_total 2"));
//! assert!(exposition.contains("# TYPE"));
//! assert!(exposition.contains("# HELP"));
//! ```

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// A monotonically-increasing counter. All operations atomic; no
/// locks. Use for things that only go up: total events, total bytes.
#[derive(Debug, Default)]
pub struct Counter {
    inner: AtomicU64,
}

impl Counter {
    pub const fn new() -> Self {
        Self {
            inner: AtomicU64::new(0),
        }
    }

    pub fn inc(&self) {
        self.inner.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(&self, n: u64) {
        self.inner.fetch_add(n, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.inner.load(Ordering::Relaxed)
    }
}

/// A gauge: a value that can go up or down. All operations atomic.
/// Use for things that have a current snapshot value: active
/// sessions, queue depth.
#[derive(Debug, Default)]
pub struct Gauge {
    inner: AtomicU64,
}

impl Gauge {
    pub const fn new() -> Self {
        Self {
            inner: AtomicU64::new(0),
        }
    }

    pub fn set(&self, v: u64) {
        self.inner.store(v, Ordering::Relaxed);
    }

    pub fn inc(&self) {
        self.inner.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec(&self) {
        // Saturating: we never want a session-counter that wrapped
        // through zero to look like u64::MAX.
        let mut cur = self.inner.load(Ordering::Relaxed);
        loop {
            let new = cur.saturating_sub(1);
            match self
                .inner
                .compare_exchange_weak(cur, new, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn get(&self) -> u64 {
        self.inner.load(Ordering::Relaxed)
    }
}

/// A histogram with fixed bucket boundaries. All operations atomic.
/// Use for distributions: handshake duration, frame size.
///
/// Buckets are interpreted as upper bounds in seconds (or whatever
/// unit the caller is consistent about). The implicit `+Inf` bucket
/// at the end captures observations beyond the highest explicit
/// bucket.
pub struct Histogram {
    /// Cumulative counts per bucket. `cumulative[i]` is the count
    /// of observations ≤ `boundaries[i]`. The last entry is `+Inf`.
    cumulative: Vec<AtomicU64>,
    /// Bucket upper bounds. Sorted ascending.
    boundaries: Vec<f64>,
    /// Sum of all observations.
    sum: AtomicU64, // Stored as bits of f64.
    /// Total count.
    count: AtomicU64,
}

impl Histogram {
    /// Create a histogram with explicit bucket boundaries (sorted
    /// ascending). An implicit `+Inf` bucket is always added.
    pub fn new(boundaries: Vec<f64>) -> Self {
        let n = boundaries.len() + 1; // +1 for +Inf
        let cumulative = (0..n).map(|_| AtomicU64::new(0)).collect();
        Self {
            cumulative,
            boundaries,
            sum: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Default buckets for handshake-duration (seconds).
    pub fn handshake_duration_default() -> Self {
        Self::new(vec![
            0.005, 0.010, 0.025, 0.050, 0.100, 0.250, 0.500, 1.0, 2.5, 5.0, 10.0,
        ])
    }

    pub fn observe(&self, value: f64) {
        // Atomically add to sum (treated as f64 via bit cast).
        let mut prev_bits = self.sum.load(Ordering::Relaxed);
        loop {
            let prev = f64::from_bits(prev_bits);
            let new_bits = (prev + value).to_bits();
            match self.sum.compare_exchange_weak(
                prev_bits,
                new_bits,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev_bits = actual,
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);

        // Increment cumulative counts: for every bucket whose
        // upper bound is >= value, including the +Inf last bucket.
        for (i, &b) in self.boundaries.iter().enumerate() {
            if value <= b {
                self.cumulative[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        // +Inf always counts.
        let last = self.cumulative.len() - 1;
        self.cumulative[last].fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_duration(&self, d: Duration) {
        self.observe(d.as_secs_f64());
    }
}

/// The full evelin metric set. Construct one of these at server
/// startup, share via `Arc`, hit the public methods from any
/// number of tasks.
pub struct Metrics {
    // Connection lifecycle
    pub connections_accepted: Counter,
    pub connections_rejected_banned: Counter,
    pub connections_rejected_rate: Counter,
    pub connections_rejected_global: Counter,
    pub connections_rejected_cidr: Counter,

    // Handshake
    pub handshake_duration: Histogram,
    pub handshake_failures: Counter,
    pub handshake_timeouts: Counter,

    // Sessions
    pub active_sessions: Gauge,

    // Audit
    pub audit_events: Counter,

    // Resumption (v1.6)
    pub resume_tickets_issued: Counter,
    pub resume_tickets_redeemed_ok: Counter,
    pub resume_tickets_redeemed_stale: Counter,
    pub resume_tickets_redeemed_replay: Counter,
    pub resume_tickets_redeemed_bad: Counter,

    // Extension negotiation (v1.5)
    pub extension_resume_negotiated: Counter,
    pub extension_big_frame_negotiated: Counter,
    pub extension_pipeline_negotiated: Counter,

    // Record-layer bytes
    pub record_bytes_in: Counter,
    pub record_bytes_out: Counter,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            connections_accepted: Counter::new(),
            connections_rejected_banned: Counter::new(),
            connections_rejected_rate: Counter::new(),
            connections_rejected_global: Counter::new(),
            connections_rejected_cidr: Counter::new(),
            handshake_duration: Histogram::handshake_duration_default(),
            handshake_failures: Counter::new(),
            handshake_timeouts: Counter::new(),
            active_sessions: Gauge::new(),
            audit_events: Counter::new(),
            resume_tickets_issued: Counter::new(),
            resume_tickets_redeemed_ok: Counter::new(),
            resume_tickets_redeemed_stale: Counter::new(),
            resume_tickets_redeemed_replay: Counter::new(),
            resume_tickets_redeemed_bad: Counter::new(),
            extension_resume_negotiated: Counter::new(),
            extension_big_frame_negotiated: Counter::new(),
            extension_pipeline_negotiated: Counter::new(),
            record_bytes_in: Counter::new(),
            record_bytes_out: Counter::new(),
        }
    }

    /// Render the current snapshot as a Prometheus text-format
    /// exposition. Returns a complete HTTP body ready to serve as
    /// `text/plain; version=0.0.4`.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(4096);

        // Counters with no labels.
        write_counter(
            &mut out,
            "evelin_connections_accepted_total",
            "Total TCP connections admitted past initial gates",
            self.connections_accepted.get(),
        );
        write_counter_labeled(
            &mut out,
            "evelin_connections_rejected_total",
            "Total TCP connections rejected, by reason",
            &[
                ("banned", self.connections_rejected_banned.get()),
                ("rate", self.connections_rejected_rate.get()),
                ("global", self.connections_rejected_global.get()),
                ("cidr", self.connections_rejected_cidr.get()),
            ],
        );

        write_counter(
            &mut out,
            "evelin_handshake_failures_total",
            "Handshakes that ended with a non-timeout error",
            self.handshake_failures.get(),
        );
        write_counter(
            &mut out,
            "evelin_handshake_timeouts_total",
            "Handshakes that exceeded the configured timeout",
            self.handshake_timeouts.get(),
        );
        write_histogram(
            &mut out,
            "evelin_handshake_duration_seconds",
            "Handshake duration in seconds",
            &self.handshake_duration,
        );

        write_gauge(
            &mut out,
            "evelin_active_sessions",
            "Number of currently-open sessions",
            self.active_sessions.get(),
        );
        write_counter(
            &mut out,
            "evelin_audit_events_total",
            "Total audit events recorded (any type)",
            self.audit_events.get(),
        );

        write_counter(
            &mut out,
            "evelin_resume_tickets_issued_total",
            "Resumption tickets sealed and sent to clients",
            self.resume_tickets_issued.get(),
        );
        write_counter_labeled(
            &mut out,
            "evelin_resume_tickets_redeemed_total",
            "Resumption ticket presentations, by outcome",
            &[
                ("ok", self.resume_tickets_redeemed_ok.get()),
                ("stale", self.resume_tickets_redeemed_stale.get()),
                ("replay", self.resume_tickets_redeemed_replay.get()),
                ("bad", self.resume_tickets_redeemed_bad.get()),
            ],
        );

        write_counter_labeled(
            &mut out,
            "evelin_extension_negotiated_total",
            "Extension bits agreed during handshake, by extension",
            &[
                ("resume", self.extension_resume_negotiated.get()),
                ("big_frame", self.extension_big_frame_negotiated.get()),
                ("pipeline", self.extension_pipeline_negotiated.get()),
            ],
        );

        write_counter(
            &mut out,
            "evelin_record_bytes_in_total",
            "Total record-layer plaintext bytes received",
            self.record_bytes_in.get(),
        );
        write_counter(
            &mut out,
            "evelin_record_bytes_out_total",
            "Total record-layer plaintext bytes sent",
            self.record_bytes_out.get(),
        );

        out
    }
}

fn write_counter(buf: &mut String, name: &str, help: &str, v: u64) {
    use std::fmt::Write;
    writeln!(buf, "# HELP {name} {help}").unwrap();
    writeln!(buf, "# TYPE {name} counter").unwrap();
    writeln!(buf, "{name} {v}").unwrap();
}

fn write_gauge(buf: &mut String, name: &str, help: &str, v: u64) {
    use std::fmt::Write;
    writeln!(buf, "# HELP {name} {help}").unwrap();
    writeln!(buf, "# TYPE {name} gauge").unwrap();
    writeln!(buf, "{name} {v}").unwrap();
}

fn write_counter_labeled(buf: &mut String, name: &str, help: &str, labels: &[(&str, u64)]) {
    use std::fmt::Write;
    writeln!(buf, "# HELP {name} {help}").unwrap();
    writeln!(buf, "# TYPE {name} counter").unwrap();
    // Distinguish the per-label dimension; the label key for all
    // these is the metric's natural axis (reason, result, ext).
    let label_key = if name.contains("rejected") {
        "reason"
    } else if name.contains("redeemed") {
        "result"
    } else if name.contains("extension") {
        "ext"
    } else {
        "label"
    };
    for (lv, count) in labels {
        writeln!(buf, "{name}{{{label_key}=\"{lv}\"}} {count}").unwrap();
    }
}

fn write_histogram(buf: &mut String, name: &str, help: &str, h: &Histogram) {
    use std::fmt::Write;
    writeln!(buf, "# HELP {name} {help}").unwrap();
    writeln!(buf, "# TYPE {name} histogram").unwrap();
    for (i, &b) in h.boundaries.iter().enumerate() {
        let cum = h.cumulative[i].load(Ordering::Relaxed);
        writeln!(buf, "{name}_bucket{{le=\"{b}\"}} {cum}").unwrap();
    }
    let inf_count = h.cumulative.last().unwrap().load(Ordering::Relaxed);
    writeln!(buf, "{name}_bucket{{le=\"+Inf\"}} {inf_count}").unwrap();
    let sum = f64::from_bits(h.sum.load(Ordering::Relaxed));
    writeln!(buf, "{name}_sum {sum}").unwrap();
    let count = h.count.load(Ordering::Relaxed);
    writeln!(buf, "{name}_count {count}").unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_inc_and_get() {
        let c = Counter::new();
        assert_eq!(c.get(), 0);
        c.inc();
        c.inc();
        c.add(5);
        assert_eq!(c.get(), 7);
    }

    #[test]
    fn counter_concurrent_no_lost_inc() {
        use std::sync::Arc;
        use std::thread;
        let c = Arc::new(Counter::new());
        let mut handles = vec![];
        for _ in 0..16 {
            let c2 = Arc::clone(&c);
            handles.push(thread::spawn(move || {
                for _ in 0..1000 {
                    c2.inc();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(c.get(), 16_000);
    }

    #[test]
    fn gauge_inc_dec_set() {
        let g = Gauge::new();
        g.inc();
        g.inc();
        assert_eq!(g.get(), 2);
        g.dec();
        assert_eq!(g.get(), 1);
        g.set(100);
        assert_eq!(g.get(), 100);
    }

    #[test]
    fn gauge_dec_saturates_at_zero() {
        let g = Gauge::new();
        g.dec();
        g.dec();
        g.dec();
        assert_eq!(g.get(), 0, "gauge must not underflow to u64::MAX");
    }

    #[test]
    fn histogram_observe_updates_buckets() {
        let h = Histogram::new(vec![0.1, 1.0, 10.0]);
        h.observe(0.05);
        h.observe(0.5);
        h.observe(5.0);
        h.observe(50.0);

        // Bucket 0 (≤0.1): only 0.05.
        assert_eq!(h.cumulative[0].load(Ordering::Relaxed), 1);
        // Bucket 1 (≤1.0): 0.05, 0.5.
        assert_eq!(h.cumulative[1].load(Ordering::Relaxed), 2);
        // Bucket 2 (≤10.0): 0.05, 0.5, 5.0.
        assert_eq!(h.cumulative[2].load(Ordering::Relaxed), 3);
        // +Inf: all 4.
        assert_eq!(h.cumulative[3].load(Ordering::Relaxed), 4);
        assert_eq!(h.count.load(Ordering::Relaxed), 4);
        let sum = f64::from_bits(h.sum.load(Ordering::Relaxed));
        assert!((sum - 55.55).abs() < 0.001);
    }

    #[test]
    fn histogram_default_handshake_buckets_make_sense() {
        let h = Histogram::handshake_duration_default();
        // 100ms observation lands in the 100ms bucket and below.
        h.observe(0.1);
        // The bucket that covers 0.1 is index 4 (0.005, 0.010, 0.025, 0.050, 0.100).
        let bucket_4 = h.cumulative[4].load(Ordering::Relaxed);
        assert_eq!(bucket_4, 1);
    }

    #[test]
    fn metrics_default_constructs() {
        let m = Metrics::new();
        assert_eq!(m.connections_accepted.get(), 0);
        assert_eq!(m.active_sessions.get(), 0);
    }

    #[test]
    fn render_prometheus_includes_help_type_and_value() {
        let m = Metrics::new();
        m.connections_accepted.add(42);
        m.active_sessions.set(7);
        m.handshake_duration.observe(0.123);
        m.resume_tickets_issued.inc();
        m.connections_rejected_rate.add(3);

        let out = m.render_prometheus();

        // # HELP and # TYPE lines.
        assert!(out.contains("# HELP evelin_connections_accepted_total"));
        assert!(out.contains("# TYPE evelin_connections_accepted_total counter"));
        assert!(out.contains("evelin_connections_accepted_total 42"));
        assert!(out.contains("evelin_active_sessions 7"));
        assert!(out.contains("evelin_resume_tickets_issued_total 1"));
        // Labeled counter.
        assert!(out.contains("evelin_connections_rejected_total{reason=\"rate\"} 3"));
        // Histogram.
        assert!(out.contains("evelin_handshake_duration_seconds_bucket{le=\""));
        assert!(out.contains("evelin_handshake_duration_seconds_sum"));
        assert!(out.contains("evelin_handshake_duration_seconds_count 1"));
    }

    #[test]
    fn render_prometheus_format_validates() {
        // Sanity-check the exposition format: every non-empty,
        // non-comment line must be `name [labels]value` shape.
        let m = Metrics::new();
        m.connections_accepted.inc();
        m.handshake_duration.observe(0.05);
        let out = m.render_prometheus();

        for line in out.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // After name (and optional {...} labels), there must be
            // a space then a number.
            let parts: Vec<&str> = line.rsplitn(2, ' ').collect();
            assert_eq!(parts.len(), 2, "malformed line: {line:?}");
            let value = parts[0];
            assert!(
                value.parse::<f64>().is_ok(),
                "value {value:?} not numeric in line {line:?}"
            );
        }
    }

    #[test]
    fn observation_during_render_does_not_panic() {
        // Concurrent updates while encoding must not crash; the
        // values may be slightly inconsistent but format stays valid.
        use std::sync::Arc;
        use std::thread;
        let m = Arc::new(Metrics::new());
        let m2 = Arc::clone(&m);
        let h = thread::spawn(move || {
            for _ in 0..10_000 {
                m2.connections_accepted.inc();
                m2.handshake_duration.observe(0.01);
            }
        });
        for _ in 0..20 {
            let _ = m.render_prometheus();
        }
        h.join().unwrap();
    }
}
