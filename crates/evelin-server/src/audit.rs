// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Append-only audit log file.
//!
//! Independent from the tracing/journald stream. Auditors want a
//! single file they can ship to a SIEM, retain for years, and parse
//! with `awk` or `cut`. Format:
//!
//! ```text
//! ts=<unix_seconds> kind=<event> [field=value ...]
//! ```
//!
//! One event per line. Values that contain whitespace, `=`, `"`, or
//! any control character are double-quoted. Embedded `"` and `\` are
//! backslash-escaped. Newlines in field values are escaped as `\n`,
//! tabs as `\t`. Result: every record is exactly one physical line,
//! so `awk` / `tail -F` / `wc -l` all work.
//!
//! # Rotation
//!
//! When the file size exceeds `max_bytes`, it's renamed to `<path>.1`
//! and the previous `<path>.N` files shift to `<path>.N+1` (oldest
//! deleted). The active file is reopened in append mode. Rotation
//! runs on the writer thread; failure is logged via `tracing::warn`
//! but does not crash the daemon.
//!
//! # Disabled mode
//!
//! [`AuditLog::disabled()`] returns a no-op log. Call sites use it
//! transparently, so `main.rs` never has to special-case "is logging
//! enabled."
//!
//! # Honeypot mode
//!
//! When `honeypot = true`, `handshake_fail` events include the
//! attacker-presented client fingerprint (`fp=…`). Default redacts
//! the fp to `redacted` to avoid leaking metadata about
//! legitimate-but-failed clients.

use parking_lot::Mutex;
use std::fs::{File, OpenOptions};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::warn;

const AUDIT_QUEUE_CAPACITY: usize = 1024;

/// One audit event. Each variant maps to a distinct `kind=` value.
#[derive(Debug, Clone)]
pub enum AuditEvent<'a> {
    Info {
        message: &'a str,
    },
    Accepted {
        peer: &'a str,
    },
    RejectedCidr {
        peer: &'a str,
        reason: &'a str,
    },
    RejectedRate {
        peer: &'a str,
    },
    RejectedBanned {
        peer: &'a str,
        seconds_remaining: u64,
    },
    RejectedGlobal {
        peer: &'a str,
    },
    HandshakeOk {
        peer: &'a str,
        fp: &'a str,
    },
    HandshakeFail {
        peer: &'a str,
        error_class: &'a str,
        /// Only included when honeypot mode is on. Otherwise the
        /// writer emits `fp=redacted`.
        fp: Option<&'a str>,
    },
    HandshakeTimeout {
        peer: &'a str,
        seconds: u64,
    },
    BanImposed {
        peer: &'a str,
        duration_seconds: u64,
    },
    IdentityCap {
        peer: &'a str,
        fp: &'a str,
        cap: u32,
    },
    SessionRate {
        peer: &'a str,
        fp: &'a str,
        kind: &'a str,
    },
}

/// The audit log handle. Wrap in `Arc` and clone freely.
#[derive(Debug)]
pub struct AuditLog {
    inner: Option<Inner>,
}

#[derive(Debug)]
struct Inner {
    path: PathBuf,
    max_bytes: u64,
    keep_rotated: u32,
    honeypot: bool,
    /// Synchronous fallback writer. Always present.
    state: Mutex<WriterState>,
    /// Async writer channel. Some(_) when the dedicated writer
    /// task is running; None means `record()` falls back to the
    /// sync `state` lock. The async path is enabled in production
    /// via [`AuditLog::start_async_writer`]; tests keep the sync
    /// path so `drop(log)` immediately reflects all writes.
    async_tx: std::sync::OnceLock<tokio::sync::mpsc::Sender<String>>,
    async_dropped: AtomicU64,
}

#[derive(Debug)]
struct WriterState {
    file: File,
    bytes_written: u64,
}

impl AuditLog {
    /// Open the audit log at `path`, creating it if it doesn't
    /// exist. Subsequent calls to [`record`] append to it.
    ///
    /// # Errors
    ///
    /// Returns the underlying [`std::io::Error`] if the file can't
    /// be opened or its size can't be queried.
    pub fn open(
        path: PathBuf,
        max_bytes: u64,
        keep_rotated: u32,
        honeypot: bool,
    ) -> std::io::Result<Self> {
        // Ensure parent directory exists (best-effort; user may
        // pre-create with stricter perms).
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
        let bytes_written = f.seek(std::io::SeekFrom::End(0))?;
        Ok(Self {
            inner: Some(Inner {
                path,
                max_bytes: max_bytes.max(1),
                keep_rotated,
                honeypot,
                state: Mutex::new(WriterState {
                    file: f,
                    bytes_written,
                }),
                async_tx: std::sync::OnceLock::new(),
                async_dropped: AtomicU64::new(0),
            }),
        })
    }

    /// Construct a no-op audit log. Calls to [`record`] are dropped.
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    #[allow(dead_code)]
    pub fn honeypot_enabled(&self) -> bool {
        matches!(&self.inner, Some(i) if i.honeypot)
    }

    /// Record one event. Failure to write is logged via
    /// [`tracing::warn`] but never propagates — the daemon must
    /// remain available even if the audit log filesystem fills up.
    ///
    /// In v1.5 with [`AuditLog::start_async_writer`] enabled, this
    /// function never blocks on the file system: it formats the
    /// line and tries a bounded mpsc send to the dedicated writer.
    /// Overflowed events are counted and the writer emits a summary
    /// record after it next makes progress. Without
    /// `start_async_writer`, it falls back to the synchronous path.
    pub fn record(&self, event: AuditEvent<'_>) {
        let Some(inner) = &self.inner else { return };
        let line = format_line(&event, inner.honeypot, now_unix());

        // Async fast path.
        if let Some(tx) = inner.async_tx.get() {
            match tx.try_send(line) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    let _ = inner.async_dropped.fetch_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |count| Some(count.saturating_add(1)),
                    );
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    warn!("audit log async writer task is gone; line dropped");
                }
            }
            return;
        }

        // Sync fallback (tests, or pre-`start_async_writer` startup).
        Self::write_sync(inner, &line);
    }

    /// Helper that performs the v1.4-style synchronous append.
    /// Used by both the sync record() fallback and the async writer
    /// task.
    fn write_sync(inner: &Inner, line: &str) {
        let mut state = inner.state.lock();

        // Rotate first if this write would exceed max_bytes.
        if state.bytes_written.saturating_add(line.len() as u64) > inner.max_bytes {
            if let Err(e) = rotate(&inner.path, inner.keep_rotated) {
                warn!(error = %e, path = %inner.path.display(),
                    "audit log rotation failed");
            }
            // Re-open active file regardless — old handle now points
            // to the rotated-away inode.
            match OpenOptions::new()
                .create(true)
                .append(true)
                .open(&inner.path)
            {
                Ok(f) => {
                    state.file = f;
                    state.bytes_written = 0;
                }
                Err(e) => {
                    warn!(error = %e, path = %inner.path.display(),
                        "audit log re-open after rotation failed");
                }
            }
        }

        match state.file.write_all(line.as_bytes()) {
            Ok(()) => {
                state.bytes_written += line.len() as u64;
            }
            Err(e) => {
                warn!(error = %e, path = %inner.path.display(),
                    "audit log write failed");
            }
        }
    }

    /// Start the dedicated async writer task. After this returns,
    /// [`record`] becomes a non-blocking mpsc send; a single tokio
    /// task drains the channel and performs file I/O. New in v1.5.
    ///
    /// Idempotent — calling it twice is a no-op (the second call
    /// returns the previously-installed handle).
    ///
    /// Must be called from inside a tokio runtime context.
    pub fn start_async_writer(self: std::sync::Arc<Self>) -> std::sync::Arc<Self> {
        let Some(inner) = &self.inner else {
            return self;
        };
        if inner.async_tx.get().is_some() {
            return self; // already started
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(AUDIT_QUEUE_CAPACITY);
        // Try to install. If a concurrent thread beat us to it, drop
        // ours and use theirs.
        if inner.async_tx.set(tx).is_err() {
            return self;
        }

        // Spawn the writer task. We hold an Arc<Self> in the task so
        // the AuditLog state outlives the channel.
        let me = self.clone();
        tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                if let Some(inner) = &me.inner {
                    Self::write_sync(inner, &line);
                    let dropped = inner.async_dropped.swap(0, Ordering::AcqRel);
                    if dropped > 0 {
                        let message = format!("audit queue overflow: {dropped} events dropped");
                        let overflow = format_line(
                            &AuditEvent::Info { message: &message },
                            inner.honeypot,
                            now_unix(),
                        );
                        Self::write_sync(inner, &overflow);
                        warn!(dropped, "audit log queue overflow; events dropped");
                    }
                }
            }
        });
        self
    }
}

/// Now in unix seconds. Falls back to 0 on a clock that's pre-1970
/// (which would be a system bug, but we don't crash on it).
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format one event as a single line ending in `\n`.
fn format_line(event: &AuditEvent<'_>, honeypot: bool, ts: u64) -> String {
    let mut s = format!("ts={ts} ");
    match event {
        AuditEvent::Info { message } => {
            s.push_str("kind=info ");
            push_kv(&mut s, "msg", message);
        }
        AuditEvent::Accepted { peer } => {
            s.push_str("kind=accepted ");
            push_kv(&mut s, "peer", peer);
        }
        AuditEvent::RejectedCidr { peer, reason } => {
            s.push_str("kind=rejected_cidr ");
            push_kv(&mut s, "peer", peer);
            s.push(' ');
            push_kv(&mut s, "reason", reason);
        }
        AuditEvent::RejectedRate { peer } => {
            s.push_str("kind=rejected_rate ");
            push_kv(&mut s, "peer", peer);
        }
        AuditEvent::RejectedBanned {
            peer,
            seconds_remaining,
        } => {
            s.push_str("kind=rejected_banned ");
            push_kv(&mut s, "peer", peer);
            s.push(' ');
            s.push_str(&format!("seconds_remaining={seconds_remaining}"));
        }
        AuditEvent::RejectedGlobal { peer } => {
            s.push_str("kind=rejected_global ");
            push_kv(&mut s, "peer", peer);
        }
        AuditEvent::HandshakeOk { peer, fp } => {
            s.push_str("kind=handshake_ok ");
            push_kv(&mut s, "peer", peer);
            s.push(' ');
            push_kv(&mut s, "fp", fp);
        }
        AuditEvent::HandshakeFail {
            peer,
            error_class,
            fp,
        } => {
            s.push_str("kind=handshake_fail ");
            push_kv(&mut s, "peer", peer);
            s.push(' ');
            push_kv(&mut s, "error_class", error_class);
            s.push(' ');
            let fp_value = match (honeypot, fp) {
                (true, Some(f)) => f,
                _ => "redacted",
            };
            push_kv(&mut s, "fp", fp_value);
        }
        AuditEvent::HandshakeTimeout { peer, seconds } => {
            s.push_str("kind=handshake_timeout ");
            push_kv(&mut s, "peer", peer);
            s.push(' ');
            s.push_str(&format!("seconds={seconds}"));
        }
        AuditEvent::BanImposed {
            peer,
            duration_seconds,
        } => {
            s.push_str("kind=ban_imposed ");
            push_kv(&mut s, "peer", peer);
            s.push(' ');
            s.push_str(&format!("duration={duration_seconds}"));
        }
        AuditEvent::IdentityCap { peer, fp, cap } => {
            s.push_str("kind=identity_cap ");
            push_kv(&mut s, "peer", peer);
            s.push(' ');
            push_kv(&mut s, "fp", fp);
            s.push(' ');
            s.push_str(&format!("cap={cap}"));
        }
        AuditEvent::SessionRate { peer, fp, kind } => {
            s.push_str("kind=session_rate ");
            push_kv(&mut s, "peer", peer);
            s.push(' ');
            push_kv(&mut s, "fp", fp);
            s.push(' ');
            push_kv(&mut s, "req", kind);
        }
    }
    s.push('\n');
    s
}

/// Append `k=v` to `s`, quoting and escaping `v` as needed.
fn push_kv(s: &mut String, k: &str, v: &str) {
    s.push_str(k);
    s.push('=');
    if needs_quoting(v) {
        s.push('"');
        for c in v.chars() {
            match c {
                '"' => s.push_str("\\\""),
                '\\' => s.push_str("\\\\"),
                '\n' => s.push_str("\\n"),
                '\r' => s.push_str("\\r"),
                '\t' => s.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    // Other control characters: escape as \xNN.
                    s.push_str(&format!("\\x{:02x}", c as u32));
                }
                c => s.push(c),
            }
        }
        s.push('"');
    } else {
        s.push_str(v);
    }
}

fn needs_quoting(v: &str) -> bool {
    v.is_empty()
        || v.chars().any(|c| {
            c == ' '
                || c == '\t'
                || c == '\n'
                || c == '\r'
                || c == '"'
                || c == '\\'
                || c == '='
                || (c as u32) < 0x20
        })
}

/// Rotate `<path>.N → <path>.N+1` (capping at `keep`), then move
/// active `<path>` → `<path>.1`.
fn rotate(path: &Path, keep: u32) -> std::io::Result<()> {
    if keep == 0 {
        // No history requested — just truncate the active file.
        let _ = std::fs::remove_file(path);
        return Ok(());
    }
    // Drop oldest first.
    for n in (1..=keep).rev() {
        let from = numbered(path, n);
        if n == keep {
            let _ = std::fs::remove_file(&from);
        } else {
            let to = numbered(path, n + 1);
            if from.exists() {
                std::fs::rename(&from, &to)?;
            }
        }
    }
    // Move active to .1
    if path.exists() {
        std::fs::rename(path, numbered(path, 1))?;
    }
    Ok(())
}

fn numbered(path: &Path, n: u32) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    // Run confinement in an isolated subprocess: Landlock cannot be undone on
    // a shared test-runner thread, and Tokio workers have different scope.
    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_rotation_child() {
        use landlock::{
            ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
            path_beneath_rules,
        };
        let Some(mode) = std::env::var_os("EVELIN_TEST_AUDIT_RULE") else {
            return;
        };
        let directory = PathBuf::from(std::env::var_os("EVELIN_TEST_AUDIT_DIRECTORY").unwrap());
        let path = directory.join("audit/audit.log");
        let outside = directory.join("private");
        let executable = std::env::current_exe().unwrap();
        if mode == "append-only" {
            let status = Ruleset::default()
                .handle_access(AccessFs::from_all(ABI::V1))
                .unwrap()
                .create()
                .unwrap()
                .add_rules(path_beneath_rules(
                    [path.parent().unwrap()],
                    AccessFs::WriteFile,
                ))
                .unwrap()
                .restrict_self()
                .unwrap();
            if status.ruleset != RulesetStatus::FullyEnforced {
                std::process::exit(77);
            }
            OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(b"append\n")
                .unwrap();
            assert_eq!(
                rotate(&path, 2).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                std::fs::write(numbered(&path, 1), "create")
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
            return;
        }
        let policy = crate::sandbox::SandboxPolicy {
            log_paths: if mode == "complete" {
                vec![path.parent().unwrap().to_owned()]
            } else {
                vec![]
            },
            ..Default::default()
        };
        if crate::sandbox::install(&policy).unwrap()
            != crate::sandbox::SandboxEnforcement::FullyEnforced
        {
            std::process::exit(77);
        }
        if mode == "missing" {
            assert_eq!(
                AuditLog::open(path, 64, 2, false).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            return;
        }
        assert_eq!(mode, "complete");
        let audit = AuditLog::open(path.clone(), 64, 2, false).unwrap();
        for _ in 0..6 {
            audit.record(AuditEvent::Info {
                message: "forced rotation event",
            });
        }
        // Check rename directly too: the writer deliberately logs rotation
        // failures instead of returning them to a connection handler.
        rotate(&path, 2).unwrap();
        drop(audit);
        let audit = AuditLog::open(path.clone(), 64, 2, false).unwrap();
        audit.record(AuditEvent::Info {
            message: "after rotation",
        });
        drop(audit);
        assert_eq!(
            std::fs::read(&path).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            std::fs::write(&outside, "changed").unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            std::fs::create_dir(path.parent().unwrap().join("new-directory"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            std::process::Command::new(executable)
                .arg("--list")
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_audit_rotation_requires_exact_directory_rights() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        // Isolated builders can supply a private fixture root when /dev/shm
        // is absent. It must stay outside the ordinary /tmp write allowance
        // so every confinement assertion below still exercises the audit rule.
        let fixture_root = std::env::var_os("EVELIN_TEST_AUDIT_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| "/dev/shm".into());
        let fixture_root = fixture_root.canonicalize().unwrap();
        assert!(!fixture_root.starts_with("/tmp"));
        for mode in ["missing", "append-only", "complete"] {
            let directory = tempfile::tempdir_in(&fixture_root).unwrap();
            let audit_directory = directory.path().join("audit");
            std::fs::create_dir(&audit_directory).unwrap();
            let path = audit_directory.join("audit.log");
            std::fs::write(&path, "original\n").unwrap();
            std::fs::write(directory.path().join("private"), "unchanged").unwrap();
            let diagnostics = directory.path().join("child.log");
            let output = File::create(&diagnostics).unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "audit::tests::landlock_rotation_child",
                    "--nocapture",
                ])
                .env("EVELIN_TEST_AUDIT_RULE", mode)
                .env("EVELIN_TEST_AUDIT_DIRECTORY", directory.path())
                .stdin(Stdio::null())
                .stdout(output.try_clone().unwrap())
                .stderr(output)
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("audit Landlock child {mode} exceeded its deadline");
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            if status.code() == Some(77) {
                eprintln!(
                    "SKIP: audit rotation confinement requires fully enforced Landlock ABI v1"
                );
                return;
            }
            assert!(
                status.success(),
                "audit rule {mode}: {}",
                std::fs::read_to_string(&diagnostics).unwrap()
            );
            assert_eq!(
                std::fs::read_to_string(directory.path().join("private")).unwrap(),
                "unchanged"
            );
            if mode == "complete" {
                assert!(
                    std::fs::read_to_string(&path)
                        .unwrap()
                        .contains("after rotation")
                );
                assert!(numbered(&path, 1).is_file());
                assert!(numbered(&path, 2).is_file());
            }
        }
    }

    fn read_lines(p: &Path) -> Vec<String> {
        std::fs::read_to_string(p)
            .map(|s| s.lines().map(String::from).collect())
            .unwrap_or_default()
    }

    #[test]
    fn formats_simple_event() {
        let s = format_line(&AuditEvent::Accepted { peer: "1.2.3.4:5" }, false, 42);
        assert!(s.starts_with("ts=42 kind=accepted peer="), "got: {s:?}");
        assert!(s.ends_with('\n'));
        // peer needs quoting because it contains '='? No: '=' inside
        // a value triggers quoting.
        assert!(s.contains("\"1.2.3.4:5\"") || s.contains("peer=1.2.3.4:5"));
    }

    #[test]
    fn quotes_value_with_space() {
        let s = format_line(
            &AuditEvent::Info {
                message: "hello world",
            },
            false,
            0,
        );
        assert!(s.contains("msg=\"hello world\""), "got: {s:?}");
    }

    #[test]
    fn handshake_fail_honeypot_off_redacts() {
        let s = format_line(
            &AuditEvent::HandshakeFail {
                peer: "1.2.3.4:5",
                error_class: "auth",
                fp: Some("abc123"),
            },
            false, // honeypot off
            0,
        );
        assert!(s.contains("fp=redacted"), "got: {s:?}");
        assert!(!s.contains("fp=abc123"));
    }

    #[test]
    fn handshake_fail_honeypot_on_includes_fp() {
        let s = format_line(
            &AuditEvent::HandshakeFail {
                peer: "1.2.3.4:5",
                error_class: "auth",
                fp: Some("abc123"),
            },
            true, // honeypot on
            0,
        );
        assert!(s.contains("fp=abc123"), "got: {s:?}");
        assert!(!s.contains("fp=redacted"));
    }

    #[test]
    fn handshake_fail_honeypot_on_no_fp_falls_back_to_redacted() {
        let s = format_line(
            &AuditEvent::HandshakeFail {
                peer: "1.2.3.4:5",
                error_class: "io",
                fp: None,
            },
            true,
            0,
        );
        assert!(s.contains("fp=redacted"));
    }

    #[test]
    fn writes_and_reads_back() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("a.log");
        let log = AuditLog::open(p.clone(), 1024 * 1024, 3, false).unwrap();
        log.record(AuditEvent::Accepted {
            peer: "127.0.0.1:9",
        });
        log.record(AuditEvent::HandshakeOk {
            peer: "127.0.0.1:9",
            fp: "deadbeef",
        });
        drop(log);
        let lines = read_lines(&p);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("kind=accepted"));
        assert!(lines[1].contains("kind=handshake_ok"));
        assert!(lines[1].contains("fp=deadbeef"));
    }

    #[test]
    fn rotation_after_max_bytes() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("rot.log");
        // Tiny limit forces rotation. Use a generous keep_rotated
        // so the test is about "rotation happens" not "retention
        // is lossy by design."
        let log = AuditLog::open(p.clone(), 80, 50, false).unwrap();
        for i in 0..20 {
            log.record(AuditEvent::Info {
                message: &format!("event-{i}"),
            });
        }
        drop(log);
        // The active file plus one or more rotated files exist.
        assert!(p.exists(), "active file");
        let r1 = numbered(&p, 1);
        assert!(r1.exists(), "expected {r1:?} to exist after rotation");
        // Total events across all (potentially many) rotated files.
        // With keep_rotated >> rotations needed, we should preserve
        // every event.
        let mut total = 0;
        for n in 0..=50 {
            let path = if n == 0 { p.clone() } else { numbered(&p, n) };
            total += read_lines(&path).len();
        }
        assert_eq!(total, 20, "events lost despite generous keep_rotated");
    }

    #[test]
    fn rotation_keeps_at_most_n_history() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("rot2.log");
        let log = AuditLog::open(p.clone(), 60, 2, false).unwrap();
        // Pump events until we're well past 2 rotations.
        for i in 0..200 {
            log.record(AuditEvent::Info {
                message: &format!("e{i:04}"),
            });
        }
        drop(log);
        // .1 and .2 may exist; .3 must not.
        assert!(!numbered(&p, 3).exists(), "rotation kept too many archives");
    }

    #[test]
    fn disabled_log_is_noop() {
        let log = AuditLog::disabled();
        assert!(!log.is_enabled());
        log.record(AuditEvent::Info { message: "x" }); // does not panic
    }

    // === Adversarial ===

    #[test]
    fn adversarial_field_with_quote_backslash_newline_equals_nul() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("adv.log");
        let log = AuditLog::open(p.clone(), 1024 * 1024, 1, false).unwrap();
        // Worst possible message.
        let nasty = "a=b \"c\\d\ne\rf\tg\x01h";
        log.record(AuditEvent::Info { message: nasty });
        drop(log);
        let raw = std::fs::read_to_string(&p).unwrap();
        // Exactly one newline at the end → exactly one line.
        assert_eq!(raw.lines().count(), 1, "got {raw:?}");
        // The literal newline inside the message must be escaped, not
        // emitted raw.
        let line = raw.lines().next().unwrap();
        assert!(line.contains("\\n"), "newline must be escaped: {line:?}");
        assert!(line.contains("\\\""), "quote must be escaped: {line:?}");
        assert!(line.contains("\\\\"), "backslash must be escaped");
        assert!(line.contains("\\t"), "tab must be escaped");
        assert!(line.contains("\\x01"), "ctrl-A must be escaped");
        // The k=v pair starts with msg=
        assert!(line.contains("msg="), "msg field present");
    }

    #[test]
    fn adversarial_empty_value_is_quoted() {
        let s = format_line(&AuditEvent::Info { message: "" }, false, 0);
        assert!(s.contains("msg=\"\""), "got {s:?}");
    }

    #[test]
    fn adversarial_value_with_equals_sign_is_quoted() {
        // "key=injected" inside a value must be quoted, otherwise
        // log parsers will treat it as a field.
        let s = format_line(
            &AuditEvent::Accepted {
                peer: "evil=injected",
            },
            false,
            0,
        );
        assert!(s.contains("peer=\"evil=injected\""), "got {s:?}");
    }

    #[test]
    fn adversarial_log_one_line_per_event_under_load() {
        // Write 1000 events of various kinds, ensure file has
        // exactly 1000 lines (i.e. no record split across lines).
        let dir = tempdir().unwrap();
        let p = dir.path().join("load.log");
        let log = AuditLog::open(p.clone(), 10 * 1024 * 1024, 1, false).unwrap();
        for i in 0..1000 {
            match i % 5 {
                0 => log.record(AuditEvent::Accepted { peer: "1.2.3.4:5" }),
                1 => log.record(AuditEvent::HandshakeOk {
                    peer: "1.2.3.4:5",
                    fp: "abc",
                }),
                2 => log.record(AuditEvent::Info {
                    message: "with \"quotes\" and\nnewlines",
                }),
                3 => log.record(AuditEvent::SessionRate {
                    peer: "1.2.3.4:5",
                    fp: "abc",
                    kind: "exec",
                }),
                _ => log.record(AuditEvent::IdentityCap {
                    peer: "1.2.3.4:5",
                    fp: "abc",
                    cap: 8,
                }),
            }
        }
        drop(log);
        let lines = read_lines(&p);
        assert_eq!(lines.len(), 1000);
        for l in lines.iter().take(20) {
            assert!(l.starts_with("ts="), "malformed line: {l:?}");
            assert!(l.contains(" kind="), "missing kind: {l:?}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn async_writer_bounds_queue_and_reports_dropped_events() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bounded.log");
        let log =
            std::sync::Arc::new(AuditLog::open(path.clone(), 10 * 1024 * 1024, 1, false).unwrap())
                .start_async_writer();

        // A current-thread runtime cannot poll the spawned writer until this
        // test yields, so this burst deterministically exceeds the queue.
        for _ in 0..(1024 + 32) {
            log.record(AuditEvent::Info { message: "burst" });
        }

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let contents = std::fs::read_to_string(&path).unwrap();
            if contents.contains("audit queue overflow: 32 events dropped") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "bounded writer did not report its dropped-event count"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}
