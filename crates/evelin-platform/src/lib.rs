// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.9 audit, 2026-05-10, v1.9.0-internal-review

//! # evelin-platform
//!
//! Platform-abstraction layer for Evelin's OS-specific primitives:
//! sandboxing, inter-process communication, path-restricted file
//! operations, and process lifecycle control.
//!
//! v1.5 through v1.8 hardcoded Linux primitives (Landlock, seccomp,
//! openat2 RESOLVE_BENEATH, Unix domain sockets) throughout the
//! server and session crates. v1.9 introduces this crate as the
//! abstraction boundary so v1.10+ can land Windows / macOS / BSD
//! ports without rewriting half the codebase.
//!
//! ## What's implemented in v1.9
//!
//! - **Linux** (`linux.rs`) — full implementation, extracted from
//!   the existing `evelin-server::sandbox` and
//!   `evelin-session::safe_open` modules.
//! - **Windows** (`windows.rs`) — skeleton with the trait surface
//!   filled in using `windows-rs` API calls. Compiles on
//!   `x86_64-pc-windows-msvc`; runtime tests pending a Windows
//!   host (carries to v1.10).
//! - **macOS** (`darwin.rs`) — stub returning `Unimplemented`
//!   from every call. The ports list is named so future
//!   maintainers know the surface area; integration is v1.10+.
//! - **FreeBSD** (`freebsd.rs`) — stub. Capsicum integration is
//!   the planned approach (the closest BSD analogue of
//!   Landlock).
//! - **OpenBSD** (`openbsd.rs`) — stub. `pledge` / `unveil`
//!   integration is the planned approach.
//!
//! ## Trait contract
//!
//! Each trait has a Linux implementation that's the audit
//! reference. New platforms must achieve **functionally equivalent
//! security guarantees**, not necessarily identical syscall paths.
//! For example, Windows `Sandbox` uses Job Objects + restricted
//! tokens; the test suite verifies the same threat model is
//! defended against (a compromised process can't escape the cwd,
//! exec arbitrary binaries, or open new files outside the
//! pre-registered set).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

/// Sandbox-restriction abstraction. Equivalent of
/// Landlock+seccomp on Linux, Job Object+restricted token on
/// Windows, App Sandbox on macOS, Capsicum on FreeBSD,
/// pledge/unveil on OpenBSD.
pub trait Sandbox: Send + Sync {
    /// Apply the configured restrictions to the calling process.
    /// MUST be called after privilege drop and BEFORE the first
    /// session is accepted. Returns `Unimplemented` on platforms
    /// without a backing implementation.
    fn apply(&self) -> Result<(), PlatformError>;

    /// Diagnostic: what level of restriction is actually
    /// enforced? Operators inspect this in the startup log and
    /// in `/metrics`.
    fn enforcement_level(&self) -> EnforcementLevel;
}

/// IPC-socket abstraction. Equivalent of Unix domain socket on
/// Linux/macOS/BSD, named pipe on Windows.
pub trait IpcSocket: Send + Sync {
    /// Bind to `path` (unix path or `\\.\pipe\name` on Windows).
    /// `mode` is the file mode on Unix; ignored on Windows
    /// (where ACL semantics replace it — see the platform impl).
    fn bind(&self, path: &Path, mode: u32) -> Result<(), PlatformError>;

    /// Accept the next inbound connection. Returns a platform-
    /// specific I/O handle wrapped in a trait object.
    fn accept(&self) -> Result<Box<dyn IpcStream>, PlatformError>;
}

/// IPC-stream abstraction. Implements `std::io::Read + Write` on
/// the underlying transport.
pub trait IpcStream: std::io::Read + std::io::Write + Send {}

/// Path-restricted file open. Equivalent of `openat2` with
/// `RESOLVE_BENEATH` on Linux, `GetFinalPathNameByHandle` plus
/// canonical prefix-check on Windows.
///
/// Linux Implementation note: `openat2(RESOLVE_BENEATH)` is
/// kernel-enforced; the trait's `open_beneath_read()` returns
/// success iff the kernel verified the path resolves under the
/// directory FD without traversal.
///
/// Windows implementation note: `GetFinalPathNameByHandle` after
/// the open + a normalized-prefix string check. Weaker than the
/// Linux kernel-enforced path because a TOCTOU between the open
/// and the prefix check is possible. Documented as such; the
/// Windows impl emits a DEBUG log on every call so operators
/// auditing access patterns can correlate.
pub trait OpenBeneath: Send + Sync {
    fn open_beneath_read(
        &self,
        dir_fd: &Path,
        relpath: &Path,
    ) -> Result<std::fs::File, PlatformError>;
}

/// Process / job lifecycle control. Equivalent of cgroups +
/// rlimit on Linux, Job Object on Windows.
pub trait JobControl: Send + Sync {
    /// Place the calling process under a new job. Limits apply
    /// to children too.
    fn new_job(&self, limits: JobLimits) -> Result<(), PlatformError>;
}

/// Limits enforced via `JobControl::new_job`. Default values
/// are reasonable for a single SSH-replacement server instance.
#[derive(Debug, Clone)]
pub struct JobLimits {
    /// CPU-time limit per child (seconds). 0 = unlimited.
    pub cpu_seconds: u64,
    /// Memory limit per child (bytes). 0 = unlimited.
    pub memory_bytes: u64,
    /// Maximum process count in the job (including the parent).
    /// 0 = unlimited.
    pub process_count: u32,
}

impl Default for JobLimits {
    fn default() -> Self {
        Self {
            cpu_seconds: 0,
            memory_bytes: 0,
            process_count: 256,
        }
    }
}

/// What level of enforcement is the sandbox actually applying?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementLevel {
    /// No sandbox active (operator policy or unsupported
    /// platform).
    None,
    /// Some restrictions active but not full coverage. E.g.
    /// Linux with seccomp.mode = "log" but no Landlock; Windows
    /// with Job Object but no restricted token.
    Partial,
    /// Full sandbox active per operator policy.
    Full,
}

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("platform feature not implemented on this build target")]
    Unimplemented,
    #[error("kernel feature missing: {0}")]
    KernelFeatureMissing(&'static str),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("platform-specific error: {0}")]
    Platform(String),
}

// ============================================================
// Per-platform module selection
// ============================================================

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub use linux as platform;

#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
pub use windows as platform;

#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(target_os = "macos")]
pub use darwin as platform;

#[cfg(target_os = "freebsd")]
pub mod freebsd;
#[cfg(target_os = "freebsd")]
pub use freebsd as platform;

#[cfg(target_os = "openbsd")]
pub mod openbsd;
#[cfg(target_os = "openbsd")]
pub use openbsd as platform;

#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd"
)))]
pub mod fallback;
#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd"
)))]
pub use fallback as platform;

/// Platform name for diagnostics and logs.
pub fn name() -> &'static str {
    #[cfg(target_os = "linux")]
    return "linux";
    #[cfg(target_os = "windows")]
    return "windows";
    #[cfg(target_os = "macos")]
    return "macos";
    #[cfg(target_os = "freebsd")]
    return "freebsd";
    #[cfg(target_os = "openbsd")]
    return "openbsd";
    #[cfg(not(any(
        target_os = "linux",
        target_os = "windows",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd"
    )))]
    return "unknown";
}

/// Construct a default sandbox for the current platform.
/// Returns a no-op sandbox on unsupported platforms; operator
/// must check `enforcement_level()` and decide whether to abort.
pub fn default_sandbox() -> Box<dyn Sandbox> {
    Box::new(platform::DefaultSandbox::new())
}

// Make PathBuf usable in the trait.
#[allow(dead_code)]
fn _ensure_pathbuf_used() -> PathBuf {
    PathBuf::new()
}
