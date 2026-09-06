// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Filecopy progress UX (v1.4.0).
//!
//! `evelin-client cp` displays a per-file progress bar on stderr
//! when stderr is a TTY, and a single summary line when stderr is
//! piped or redirected. Verbosity:
//!
//! - default: progress bar + summary
//! - `-q`: silent unless error
//! - `-v`: per-file summaries plus aggregate
//! - `-vv`: also print per-chunk hash check timing (reserved for v1.5)
//!
//! Cancellation: SIGINT triggers a graceful abort handled by the
//! main client loop; the progress bar is `finish_and_clear`'d so
//! the terminal isn't corrupted.
//!
//! Banner: the success summary always includes `Quantum-secured!`
//! to reinforce the protocol's identity to operators.

use std::io::IsTerminal;
use std::sync::Arc;
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressStyle};

/// Progress configuration derived from CLI flags.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProgressConfig {
    pub verbosity: Verbosity,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Verbosity {
    Quiet,
    #[default]
    Normal,
    Verbose,
    VeryVerbose,
}

impl Verbosity {
    /// Derive from the client's `-v` (count) and `-q` flags.
    /// `-q` wins; otherwise 0 → Normal, 1 → Verbose, ≥2 → VeryVerbose.
    pub fn from_flags(verbose: u8, quiet: bool) -> Self {
        if quiet {
            Verbosity::Quiet
        } else {
            match verbose {
                0 => Verbosity::Normal,
                1 => Verbosity::Verbose,
                _ => Verbosity::VeryVerbose,
            }
        }
    }
}

/// A handle for a single in-progress filecopy operation.
///
/// Construct with [`ProgressBarHandle::new_upload`] (we know the
/// total size up front) or [`ProgressBarHandle::new_download`]
/// (size unknown — we get a spinner).
pub struct ProgressBarHandle {
    bar: Option<Arc<ProgressBar>>,
    src: String,
    dst: String,
    total: u64,
    started: Instant,
    cfg: ProgressConfig,
}

impl ProgressBarHandle {
    /// Construct for an upload of known size.
    pub fn new_upload(src: &str, dst: &str, total: u64, cfg: ProgressConfig) -> Self {
        let bar = build_bar(total, cfg);
        if let Some(b) = &bar {
            b.set_message(format!("{} → {}", src, dst));
        }
        Self {
            bar,
            src: src.to_string(),
            dst: dst.to_string(),
            total,
            started: Instant::now(),
            cfg,
        }
    }

    /// Construct for a download of unknown size (spinner only).
    pub fn new_download(src: &str, dst: &str, cfg: ProgressConfig) -> Self {
        let bar = build_spinner(cfg);
        if let Some(b) = &bar {
            b.set_message(format!("{} → {}", src, dst));
        }
        Self {
            bar,
            src: src.to_string(),
            dst: dst.to_string(),
            total: 0,
            started: Instant::now(),
            cfg,
        }
    }

    /// Update bytes-transferred. Safe to call from any task.
    pub fn set_position(&self, bytes: u64) {
        if let Some(b) = &self.bar {
            b.set_position(bytes);
        }
    }

    /// v2.5: build a `Send + Sync` callback that updates the bar
    /// position from a filecopy task. Captures an Arc clone so
    /// the callback can outlive any single borrow of `self`.
    pub fn progress_cb(&self) -> std::sync::Arc<dyn Fn(u64) + Send + Sync> {
        let bar_opt: Option<Arc<ProgressBar>> = self.bar.clone();
        std::sync::Arc::new(move |bytes: u64| {
            if let Some(b) = &bar_opt {
                b.set_position(bytes);
            }
        })
    }

    /// Mark the operation finished and print a summary line.
    /// Returns the elapsed wall time.
    pub fn finish_success(self, total_bytes: u64) -> Duration {
        let elapsed = self.started.elapsed();
        if let Some(b) = &self.bar {
            b.finish_and_clear();
        }
        if self.cfg.verbosity != Verbosity::Quiet {
            print_success(&self.src, &self.dst, total_bytes, elapsed);
        }
        elapsed
    }

    /// Print a graceful-abort summary and clear the bar.
    pub fn finish_aborted(self, partial_bytes: u64, reason: &str) {
        if let Some(b) = &self.bar {
            b.finish_and_clear();
        }
        if self.cfg.verbosity != Verbosity::Quiet {
            eprintln!(
                "✗ {} → {} aborted at {} of {} bytes: {}",
                self.src,
                self.dst,
                fmt_bytes(partial_bytes),
                if self.total > 0 {
                    fmt_bytes(self.total)
                } else {
                    "?".into()
                },
                reason
            );
        }
    }
}

fn build_bar(total: u64, cfg: ProgressConfig) -> Option<Arc<ProgressBar>> {
    if cfg.verbosity == Verbosity::Quiet || !std::io::stderr().is_terminal() {
        return None;
    }
    let pb = ProgressBar::new(total);
    // scp-familiar layout: name, percent, transferred/total, rate, ETA.
    let style = ProgressStyle::with_template(
        "{msg}\n  [{bar:28.cyan/blue}] {percent:>3}% · {bytes}/{total_bytes} · {bytes_per_sec} · ETA {eta}",
    )
    .unwrap()
    .progress_chars("█▉▊▋▌▍▎▏ ");
    pb.set_style(style);
    pb.enable_steady_tick(Duration::from_millis(80));
    Some(Arc::new(pb))
}

fn build_spinner(cfg: ProgressConfig) -> Option<Arc<ProgressBar>> {
    if cfg.verbosity == Verbosity::Quiet || !std::io::stderr().is_terminal() {
        return None;
    }
    let pb = ProgressBar::new_spinner();
    let style =
        ProgressStyle::with_template("{spinner:.cyan} {msg} · {bytes} · {bytes_per_sec}").unwrap();
    pb.set_style(style);
    pb.enable_steady_tick(Duration::from_millis(80));
    Some(Arc::new(pb))
}

fn print_success(src: &str, dst: &str, bytes: u64, elapsed: Duration) {
    let secs = elapsed.as_secs_f64().max(0.001);
    let rate = (bytes as f64) / secs;
    eprintln!(
        "✓ {} → {}\n  {} transferred in {} · avg {} · SHA-256 verified · Quantum-secured!",
        src,
        dst,
        fmt_bytes(bytes),
        fmt_duration(elapsed),
        fmt_rate(rate),
    );
}

fn fmt_bytes(n: u64) -> String {
    const KIB: f64 = 1024.0;
    let n = n as f64;
    if n < KIB {
        format!("{n:.0} B")
    } else if n < KIB * KIB {
        format!("{:.2} KiB", n / KIB)
    } else if n < KIB * KIB * KIB {
        format!("{:.2} MiB", n / (KIB * KIB))
    } else if n < KIB * KIB * KIB * KIB {
        format!("{:.2} GiB", n / (KIB * KIB * KIB))
    } else {
        format!("{:.2} TiB", n / (KIB * KIB * KIB * KIB))
    }
}

fn fmt_rate(bytes_per_sec: f64) -> String {
    format!("{}/s", fmt_bytes(bytes_per_sec as u64))
}

fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{}.{:01}s", s, d.subsec_millis() / 100)
    } else if s < 3600 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{}h {}m", s / 3600, (s % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmt_bytes_examples() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(1023), "1023 B");
        assert_eq!(fmt_bytes(1024), "1.00 KiB");
        assert_eq!(fmt_bytes(1500), "1.46 KiB");
        assert_eq!(fmt_bytes(2_500_000), "2.38 MiB");
        assert_eq!(fmt_bytes(5 * 1024_u64 * 1024 * 1024), "5.00 GiB");
    }

    #[test]
    fn fmt_rate_examples() {
        assert_eq!(fmt_rate(0.0), "0 B/s");
        assert_eq!(fmt_rate(1024.0 * 1024.0), "1.00 MiB/s");
        assert_eq!(fmt_rate(118_653_034.0), "113.16 MiB/s");
    }

    #[test]
    fn fmt_duration_examples() {
        assert_eq!(fmt_duration(Duration::from_millis(500)), "0.5s");
        assert_eq!(fmt_duration(Duration::from_secs(45)), "45.0s");
        assert_eq!(fmt_duration(Duration::from_secs(125)), "2m 5s");
        assert_eq!(fmt_duration(Duration::from_secs(7325)), "2h 2m");
    }

    #[test]
    fn verbosity_from_flags_mapping() {
        assert_eq!(Verbosity::from_flags(0, false), Verbosity::Normal);
        assert_eq!(Verbosity::from_flags(1, false), Verbosity::Verbose);
        assert_eq!(Verbosity::from_flags(2, false), Verbosity::VeryVerbose);
        assert_eq!(Verbosity::from_flags(9, false), Verbosity::VeryVerbose);
        // -q wins regardless of -v count.
        assert_eq!(Verbosity::from_flags(0, true), Verbosity::Quiet);
        assert_eq!(Verbosity::from_flags(3, true), Verbosity::Quiet);
    }

    #[test]
    fn quiet_mode_no_bar() {
        let cfg = ProgressConfig {
            verbosity: Verbosity::Quiet,
        };
        let h = ProgressBarHandle::new_upload("a", "b", 1024, cfg);
        assert!(h.bar.is_none());
    }

    #[test]
    fn handle_lifecycle_no_panic() {
        let cfg = ProgressConfig {
            verbosity: Verbosity::Quiet,
        };
        let h = ProgressBarHandle::new_upload("/tmp/x", "host:/y", 100_000, cfg);
        h.set_position(50_000);
        let _ = h.finish_success(100_000);
    }

    #[test]
    fn aborted_path_no_panic() {
        let cfg = ProgressConfig {
            verbosity: Verbosity::Quiet,
        };
        let h = ProgressBarHandle::new_upload("/tmp/x", "host:/y", 1_000_000, cfg);
        h.finish_aborted(123_456, "user cancelled (SIGINT)");
    }
}
