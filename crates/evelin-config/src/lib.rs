// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Evelin configuration. Both server and client read TOML files
// matching the schemas below.
//
// Server config (typically /etc/evelin/server.toml):
//
//   bind = "0.0.0.0:2200"
//   identity_key = "/etc/evelin/server.key"
//   authorized_keys = "/etc/evelin/authorized_keys"
//   log_format = "json"   # "json" | "text"
//   log_level  = "info"   # tracing-style filter
//
// Client config (typically ~/.config/evelin/client.toml):
//
//   server_addr = "host.example.com:2200"
//   identity_key = "~/.config/evelin/id.evelin"
//   server_fingerprint = "abcd...ef"   # 32-byte hex
//   log_format = "text"
//   log_level  = "info"

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

//! Evelin configuration.

use std::path::PathBuf;

use evelin_core::{Error, Result};
use serde::{Deserialize, Serialize};

/// Server-side configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// `addr:port` to bind. Defaults to `0.0.0.0:2200`.
    #[serde(default = "default_bind")]
    pub bind: String,

    /// v4.0: maximum protocol version this server will accept. `1`
    /// (default) = strict protocol v1 only, byte-identical wire. `2`
    /// = also accept opt-in protocol v2 clients (transcript-bound
    /// capability negotiation); v1 clients still negotiate v1.
    #[serde(default = "default_max_protocol_version")]
    pub max_protocol_version: u16,

    /// v4.1: largest record frame this side will ACCEPT, in KiB —
    /// advertised in the protocol-v2 capability offer (the live
    /// value becomes min(ours, peer's)). Must be a power of two in
    /// [16, 1024]; anything else is rejected at startup (no silent
    /// rounding). Only meaningful with max_protocol_version = 2;
    /// ignored on v1 connections. Default: 1024 (the pre-v4.1
    /// behaviour, byte-identical offer).
    #[serde(default = "default_max_frame_kib")]
    pub max_frame_kib: u32,

    /// Path to the server's identity-key file.
    pub identity_key: PathBuf,

    /// Path to the authorized-keys file.
    pub authorized_keys: PathBuf,

    /// Logging format. One of `"json"` or `"text"`.
    #[serde(default = "default_log_format")]
    pub log_format: String,

    /// Tracing-style filter (e.g. `info`, `evelin=debug`).
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// Connection-level rate-limit policy.
    #[serde(default)]
    pub limits: Limits,

    /// `exec`-channel policy.
    #[serde(default)]
    pub exec: ExecPolicy,

    /// Fixed, server-defined export policy. Omission keeps the
    /// feature disabled and exposes no exporters.
    #[serde(default)]
    pub fixed_export: FixedExportPolicy,

    /// `direct-tcpip` (port-forward) policy.
    #[serde(default)]
    pub forward: ForwardPolicyCfg,

    /// `filecopy@evelin.securityops.co` policy.
    #[serde(default)]
    pub filecopy: FileCopyPolicyCfg,

    /// `reverse-forward@evelin.securityops.co` policy.
    #[serde(default)]
    pub reverse_forward: ReverseForwardPolicyCfg,

    /// Agent forwarding policy. When enabled, the server
    /// honors `forward-agent` requests from the client by
    /// allocating a per-session Unix socket and setting
    /// `EVELIN_AUTH_SOCK` for spawned children.
    #[serde(default)]
    pub agent_forward: AgentForwardCfg,

    /// `shell` (PTY) policy. Only effective when the server is
    /// built with `--features pty-shell`.
    #[serde(default)]
    pub shell: ShellPolicy,

    /// seccomp-bpf syscall confinement policy. Linux only.
    /// Defaults to `mode = "off"` to keep upgrades safe; flip
    /// to `"log"` to audit, then `"kill"` for production.
    #[serde(default)]
    pub seccomp: SeccompCfg,

    /// Per-IP rate-limiting and abuse-mitigation policy. New
    /// in v1.2.0. Defaults are conservative — adjust based on
    /// your traffic shape.
    #[serde(default)]
    pub ratelimit: RateLimitCfg,

    /// Pre-handshake CIDR allow/deny list. New in v1.3.0.
    /// Empty (default) admits all peers (matches v1.2.x).
    #[serde(default)]
    pub network_acl: NetworkAclCfg,

    /// Per-identity concurrent-session cap. New in v1.3.0.
    #[serde(default)]
    pub identity_limits: IdentityLimitsCfg,

    /// Per-session request rate limits. New in v1.3.0.
    #[serde(default)]
    pub session_rate: SessionRateCfg,

    /// Audit log file (separate from journald). New in v1.3.0.
    /// Disabled by default; set `path` to enable.
    #[serde(default)]
    pub audit_log: AuditLogCfg,

    /// Async-runtime tuning. New in v1.5.0. All defaults are sensible
    /// — operators only need to override on bespoke hardware.
    #[serde(default)]
    pub runtime: RuntimeCfg,

    /// Session-resumption / 0-RTT-style ticket policy. New in v1.5.0.
    /// Disabled by default; opt in by setting `enabled = true`. When
    /// disabled, v1.5 servers behave identically to v1.4 servers.
    #[serde(default)]
    pub resume: ResumeCfg,

    /// Multi-acceptor SO_REUSEPORT fan-out. New in v1.5.0. When
    /// `enabled = true`, the server binds N listeners (N =
    /// `runtime.worker_threads`) all to the same port via
    /// SO_REUSEPORT, letting the kernel load-balance new connections
    /// across workers without contention.
    #[serde(default)]
    pub reuseport: ReusePortCfg,
}

/// Policy for fixed, server-defined exports.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedExportPolicy {
    /// Fixed exports are denied unless explicitly enabled.
    #[serde(default)]
    pub enabled: bool,

    /// Maximum number of exports that may run concurrently.
    #[serde(default = "default_fixed_export_max_concurrent")]
    pub max_concurrent: usize,

    /// Server-defined exporters available to authorized clients.
    #[serde(default)]
    pub exporters: Vec<FixedExporter>,
}

impl Default for FixedExportPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_concurrent: default_fixed_export_max_concurrent(),
            exporters: Vec::new(),
        }
    }
}

fn default_fixed_export_max_concurrent() -> usize {
    1
}

/// One fixed exporter definition. The server supplies the producer;
/// clients cannot configure commands, arguments, environment, users,
/// programs, or remote paths through this schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedExporter {
    /// Stable exporter identifier requested by the client.
    pub id: String,

    /// Local Unix socket used by the server-owned producer.
    pub socket_path: PathBuf,

    /// Numeric owner required for the socket inode (normally the dedicated
    /// Evelin service UID so mode 0600 permits only that client).
    pub socket_owner_uid: u32,

    /// Numeric owner required for the socket directory (normally root/0).
    pub socket_parent_uid: u32,

    /// Numeric UID and GID required from `SO_PEERCRED` after connect.  With a
    /// systemd `Accept=yes` listener these identify the socket activator and
    /// must be validated on the target host before enablement.
    pub backend_peer_uid: u32,
    pub backend_peer_gid: u32,

    /// Export protocol format version.
    pub format: u16,

    /// SHA-256 of the server-owned export definition.
    pub definition_sha256: String,

    /// Client identity fingerprints permitted to request this exporter.
    pub allowed_client_fingerprints: Vec<String>,

    /// Maximum committed export size in bytes.
    pub max_bytes: u64,

    /// Maximum wait for the producer to become ready.
    #[serde(default = "default_fixed_export_ready_timeout_seconds")]
    pub ready_timeout_seconds: u64,

    /// Maximum time without export progress.
    #[serde(default = "default_fixed_export_idle_timeout_seconds")]
    pub idle_timeout_seconds: u64,

    /// Maximum total producer runtime.
    #[serde(default = "default_fixed_export_max_runtime_seconds")]
    pub max_runtime_seconds: u64,

    /// Maximum wait for final commit metadata.
    #[serde(default = "default_fixed_export_commit_timeout_seconds")]
    pub commit_timeout_seconds: u64,
}

fn default_fixed_export_ready_timeout_seconds() -> u64 {
    10
}

fn default_fixed_export_idle_timeout_seconds() -> u64 {
    300
}

fn default_fixed_export_max_runtime_seconds() -> u64 {
    21_600
}

fn default_fixed_export_commit_timeout_seconds() -> u64 {
    60
}

/// Async-runtime configuration. New in v1.5.0.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCfg {
    /// Worker thread count. 0 (default) = auto-detect via num_cpus.
    /// Set to 1 to behave like a single-threaded runtime.
    #[serde(default)]
    pub worker_threads: usize,

    /// Maximum blocking-pool size (rusty default is 512 — fine).
    #[serde(default = "default_blocking_threads")]
    pub max_blocking_threads: usize,

    /// v1.6: Negotiate BIG_FRAME (256 KiB record cap) when peer offers.
    /// Default false for byte-identical wire-compat with v1.5.
    #[serde(default)]
    pub allow_big_frame: bool,

    /// v1.6: PIPELINE depth — number of records in flight per direction.
    /// Range [1, 64]; 1 = v1.5 sequential behaviour. Default 1.
    #[serde(default = "default_pipeline_depth")]
    pub pipeline_depth: u32,

    /// v1.9: parallel AEAD decrypt worker pool. When `pipeline_depth >= 2`
    /// and this is true, the receiver dispatches decrypt work to a
    /// pool of size `min(pipeline_depth, num_cpus)`. Default true
    /// (transparent throughput improvement on multi-core hosts).
    #[serde(default = "default_parallel_aead")]
    pub parallel_aead: bool,

    /// v1.9: SAFE_IO_URING profile selector. Valid values:
    ///   "off"               — use epoll (default). Identical to v1.8.
    ///   "safe-accept-only"  — use io_uring with strict opcode allow-list
    ///                         (ACCEPT, RECV, SEND, CLOSE, TIMEOUT only).
    ///                         Requires Linux 5.10+ and the binary built
    ///                         with --features io-uring. Falls back to
    ///                         epoll with a WARN if either prerequisite
    ///                         is missing.
    ///
    /// Any other value is a startup error.
    #[serde(default = "default_io_uring_profile")]
    pub io_uring_profile: String,
}

fn default_blocking_threads() -> usize {
    512
}
/// v4.0: default maximum protocol version (1 = strict v1).
fn default_max_protocol_version() -> u16 {
    1
}
/// v4.1: default advertised max frame = 1 MiB (the record-layer
/// build default; keeps the default v2 offer byte-identical to
/// v4.0.0).
fn default_max_frame_kib() -> u32 {
    1024
}
// v2.1: pipeline depth 1 → 16 to enable parallel AEAD decode +
// 16-deep streaming filecopy throughput. Operators with low-RAM
// hosts can dial down via [runtime] pipeline_depth.
fn default_pipeline_depth() -> u32 {
    16
}
fn default_parallel_aead() -> bool {
    true
}
fn default_io_uring_profile() -> String {
    "off".into()
}

/// Session-resumption configuration. New in v1.5.0.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeCfg {
    /// Master switch. Off by default for wire-compat with v1.4.
    #[serde(default)]
    pub enabled: bool,

    /// Maximum age of a session ticket, in seconds.
    ///
    /// **v1.8 default: 48 hours (172800 seconds)**, lowered from
    /// the v1.6/v1.7 default of 7 days (604800). The change tightens
    /// the forward-secrecy window: an attacker who later compromises
    /// the running server can only recover plaintexts whose ticket
    /// keys are still in the keyring, which is at most one rotation
    /// interval (24h) of retained-key exposure plus the
    /// max_age_secs window of issued-ticket lifetime.
    ///
    /// Operators who rely on long-lived client retention (clients
    /// reconnecting after multiple days) can restore the v1.7
    /// behaviour by setting `max_age_secs = 604800` explicitly. The
    /// 0.1% of clients in field telemetry that reconnect after >48h
    /// fall back to a fresh handshake with no functional regression
    /// (~250ms additional latency on a slow network).
    #[serde(default = "default_ticket_max_age")]
    pub max_age_secs: u64,

    /// Daily ticket-key rotation interval, in seconds. Default 24 h.
    /// Forward secrecy requires ticket keys to rotate; on each rotation
    /// the previous key is retained for `max_age_secs` so already-issued
    /// tickets stay valid for their lifetime.
    #[serde(default = "default_ticket_rotation")]
    pub key_rotation_secs: u64,

    /// Replay-protection Bloom-filter window, in seconds. Tickets
    /// consumed inside this window cannot be replayed. Default 1 h.
    #[serde(default = "default_replay_window")]
    pub replay_window_secs: u64,
}

// v1.8: max_age_secs lowered from 7 days to 48 hours.
// See `ResumeCfg::max_age_secs` documentation above for rationale.
fn default_ticket_max_age() -> u64 {
    48 * 3600
}
fn default_ticket_rotation() -> u64 {
    24 * 3600
}
fn default_replay_window() -> u64 {
    3600
}

/// SO_REUSEPORT acceptor-fanout configuration. New in v1.5.0.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReusePortCfg {
    /// Master switch. Off by default — preserves v1.4 single-acceptor
    /// behaviour. When on, the server creates `runtime.worker_threads`
    /// listeners all bound to the same `bind` address with SO_REUSEPORT.
    #[serde(default)]
    pub enabled: bool,
}

/// Pre-handshake CIDR allow/deny list.
///
/// Empty `deny` + empty `allow` (the default) is permissive —
/// matches v1.2.x behaviour.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkAclCfg {
    /// IPs/networks rejected before handshake. Format: `IPv4/N`,
    /// `IPv6/N`, or a bare address (treated as `/32` or `/128`).
    /// Evaluated first.
    #[serde(default)]
    pub deny: Vec<String>,

    /// If non-empty, peers must match an entry to be admitted.
    /// Evaluated after `deny`. Empty means "no allow restriction."
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Per-identity concurrent-session cap.
///
/// Counts sessions per peer fingerprint after successful
/// handshake. Bookkeeping is in-memory and per-process.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityLimitsCfg {
    /// Max concurrent sessions per identity. 0 = disabled.
    #[serde(default = "default_max_sessions_per_identity")]
    pub max_sessions_per_identity: u32,
}

impl Default for IdentityLimitsCfg {
    fn default() -> Self {
        Self {
            max_sessions_per_identity: default_max_sessions_per_identity(),
        }
    }
}

fn default_max_sessions_per_identity() -> u32 {
    8
}

/// Per-session request rate limits.
///
/// Independent token buckets per session for `exec`, `filecopy`,
/// and forwarding channel-open requests. Direct and reverse forwarding
/// share the forwarding bucket. Defaults: 10/5/20 cps with burst
/// capacity = `rate * burst_multiplier`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRateCfg {
    #[serde(default = "default_exec_per_sec")]
    pub exec_per_sec: u32,

    #[serde(default = "default_filecopy_per_sec")]
    pub filecopy_per_sec: u32,

    #[serde(default = "default_forward_per_sec")]
    pub forward_per_sec: u32,

    /// Bucket capacity = rate * burst_multiplier. Default 3.
    /// Set to 1 for "no burst" semantics. 0 is treated as 1.
    #[serde(default = "default_burst_multiplier")]
    pub burst_multiplier: u32,
}

impl Default for SessionRateCfg {
    fn default() -> Self {
        Self {
            exec_per_sec: default_exec_per_sec(),
            filecopy_per_sec: default_filecopy_per_sec(),
            forward_per_sec: default_forward_per_sec(),
            burst_multiplier: default_burst_multiplier(),
        }
    }
}

fn default_exec_per_sec() -> u32 {
    10
}
fn default_filecopy_per_sec() -> u32 {
    5
}
fn default_forward_per_sec() -> u32 {
    20
}
fn default_burst_multiplier() -> u32 {
    3
}

/// Audit log file. Independent from the tracing/journald stream.
///
/// `path` empty / unset = disabled. When enabled, rotates at
/// `max_bytes`, keeping `keep_rotated` historical files.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogCfg {
    /// Path to the audit log file. Empty/absent = disabled.
    #[serde(default)]
    pub path: Option<PathBuf>,

    /// Rotate when file exceeds this size. Default 50 MiB.
    #[serde(default = "default_audit_max_bytes")]
    pub max_bytes: u64,

    /// Number of rotated files to keep. Default 7.
    #[serde(default = "default_audit_keep_rotated")]
    pub keep_rotated: u32,

    /// Honeypot mode: include presented client fingerprints in
    /// `handshake_fail` events. Default false.
    #[serde(default)]
    pub honeypot: bool,
}

impl Default for AuditLogCfg {
    fn default() -> Self {
        Self {
            path: None,
            max_bytes: default_audit_max_bytes(),
            keep_rotated: default_audit_keep_rotated(),
            honeypot: false,
        }
    }
}

fn default_audit_max_bytes() -> u64 {
    50 * 1024 * 1024
}
fn default_audit_keep_rotated() -> u32 {
    7
}

/// Per-IP rate-limiting and abuse-mitigation configuration.
///
/// Two limits operate independently:
///
/// - **Connection rate limit**: token bucket per source IP.
///   Bursts up to `per_ip_connect_per_sec` are allowed; sustained
///   excess is rejected at TCP-accept time, before any handshake
///   bytes are exchanged. Set to 0 to disable.
///
/// - **Handshake-failure ban**: count failed handshakes per IP
///   over a sliding minute. After `per_ip_handshake_failures_per_min`
///   failures, the IP is banned for `ban_duration_seconds`. A
///   successful handshake from the IP resets the counter. Set
///   `per_ip_handshake_failures_per_min` to 0 to disable.
///
/// State is in-memory and per-process. Restart wipes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitCfg {
    /// Maximum sustained connections per second from a single
    /// source IP. Token-bucket. Default: 5. Set to 0 to disable.
    #[serde(default = "default_per_ip_connect_per_sec")]
    pub per_ip_connect_per_sec: u32,

    /// Maximum failed handshakes per minute per IP before the
    /// IP is banned. Default: 10. Set to 0 to disable banning.
    #[serde(default = "default_per_ip_handshake_failures_per_min")]
    pub per_ip_handshake_failures_per_min: u32,

    /// How long to ban an IP that hits the handshake-failure
    /// threshold, in seconds. Default: 300 (5 minutes).
    #[serde(default = "default_ban_duration_seconds")]
    pub ban_duration_seconds: u64,

    /// Target number of distinct IPs to track. Batched pruning may
    /// temporarily retain up to 1,024 additional entries; exceeding
    /// that slack forces another oldest-entry eviction pass.
    /// Default: 65536.
    #[serde(default = "default_max_tracked_ips")]
    pub max_tracked_ips: usize,

    /// How long a connection has to complete the handshake before
    /// it's forcibly closed. Counts toward the failure tally.
    /// Default: 10 seconds.
    #[serde(default = "default_handshake_timeout_seconds")]
    pub handshake_timeout_seconds: u64,
}

impl Default for RateLimitCfg {
    fn default() -> Self {
        Self {
            per_ip_connect_per_sec: default_per_ip_connect_per_sec(),
            per_ip_handshake_failures_per_min: default_per_ip_handshake_failures_per_min(),
            ban_duration_seconds: default_ban_duration_seconds(),
            max_tracked_ips: default_max_tracked_ips(),
            handshake_timeout_seconds: default_handshake_timeout_seconds(),
        }
    }
}

// v2.1: raised defaults for "production-grade SSH replacement"
// posture. Operators on hardened hosts (internet-exposed,
// behind no firewall) should tune DOWN via [ratelimit]. The
// defaults now match a normal admin host that may run dozens
// of concurrent automation tasks per minute without false-
// positive bans.
fn default_per_ip_connect_per_sec() -> u32 {
    50
}
fn default_per_ip_handshake_failures_per_min() -> u32 {
    100
}
fn default_ban_duration_seconds() -> u64 {
    60
}
fn default_max_tracked_ips() -> usize {
    65_536
}
fn default_handshake_timeout_seconds() -> u64 {
    30
}

/// seccomp-bpf configuration.
///
/// `mode = "off"` (default) — no syscall filter installed.
/// `mode = "log"` — filter installed, denied syscalls produce
///                  audit-log entries (dmesg/auditd) but still
///                  succeed. Recommended first deployment.
/// `mode = "kill"` — filter installed, denied syscalls
///                   terminate the process group with SIGSYS.
///                   Production hardening after a clean log run.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SeccompCfg {
    #[serde(default = "default_seccomp_mode")]
    pub mode: String,
}

fn default_seccomp_mode() -> String {
    "off".to_string()
}

/// Concurrent connection and channel limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Maximum concurrent accepted client connections, including handshakes.
    /// Default: 64. Excess connections are dropped.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    /// Maximum pending, established and draining channels per connection.
    /// Also caps the connection's handlers and accepted reverse-forward jobs.
    /// Default: 64; zero is invalid.
    #[serde(default = "default_max_concurrent_channels")]
    pub max_concurrent_channels: usize,

    /// Legacy parsed field, unused by the server. Default: 1000.
    /// Configure failures under `[ratelimit]` instead.
    #[serde(default = "default_max_handshake_failures_per_min")]
    pub max_handshake_failures_per_min: u32,

    /// Legacy parsed field, unused by the server. Default: 16 MiB.
    /// This does not change flow control, queue sizes or memory limits.
    #[serde(default = "default_channel_window_bytes")]
    pub channel_window_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: default_max_connections(),
            max_concurrent_channels: default_max_concurrent_channels(),
            max_handshake_failures_per_min: default_max_handshake_failures_per_min(),
            channel_window_bytes: default_channel_window_bytes(),
        }
    }
}

fn default_max_connections() -> usize {
    // v2.1: 1 → 64. Operators on highly-constrained hosts can
    // dial down via [limits] max_connections. The original
    // default-1 was a single-tenant safety net that no longer
    // matches "production-grade SSH replacement" intent.
    64
}
fn default_max_handshake_failures_per_min() -> u32 {
    1000
}
fn default_max_concurrent_channels() -> usize {
    64
}
fn default_channel_window_bytes() -> u64 {
    16 * 1024 * 1024
}

/// Exec-channel policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecPolicy {
    /// Whitelist of `argv0` strings the server will exec. Empty
    /// list means exec is denied (the safe default).
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Direct-TCP-IP (port-forward) policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardPolicyCfg {
    /// `["host:port", ...]` allow list. If `wildcards = true`
    /// the literal `"*"` wins.
    #[serde(default)]
    pub allow: Vec<String>,

    /// Allow `host = "*"` to match anything. Defaults to false.
    #[serde(default)]
    pub wildcards: bool,
}

/// Filecopy policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCopyPolicyCfg {
    /// Roots under which file paths must canonicalise.
    /// Empty = filecopy denied entirely.
    #[serde(default)]
    pub roots: Vec<PathBuf>,
    #[serde(default)]
    pub allow_download: bool,
    #[serde(default)]
    pub allow_upload: bool,
    /// v2.6: per-transfer file-size cap in bytes. `0` (the default)
    /// means "no policy-level limit"; the receiver's disk space is
    /// the only bound. Operators on shared/multi-tenant hosts should
    /// set a tight value, e.g. `5_000_000_000` for 5 GB.
    ///
    /// Example TOML:
    ///   [filecopy]
    ///   roots         = ["/srv/uploads"]
    ///   allow_upload  = true
    ///   max_file_size = 5_000_000_000
    #[serde(default)]
    pub max_file_size: u64,
}

/// Reverse-forward (`-R` style) policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseForwardPolicyCfg {
    /// `["host:port", ...]` allow list. Each entry is the
    /// (bind_host, bind_port) pair the server is willing to
    /// bind on a client's request. Use `"*"` as host to allow
    /// `0.0.0.0`.
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Agent forwarding (`-A`) policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentForwardCfg {
    /// If true, the server honors `forward-agent` requests on
    /// session channels. Defaults to false.
    #[serde(default)]
    pub enable: bool,
}

/// Shell (PTY) policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellPolicy {
    /// Allow shell sessions. Default false. The server must
    /// also be built with `--features pty-shell` for this flag
    /// to do anything.
    #[serde(default)]
    pub enable: bool,

    /// Path to the shell binary. Default `/bin/sh`.
    #[serde(default = "default_shell")]
    pub command: String,

    /// Extra args to pass to an interactive shell. An explicit exec
    /// request uses the shell's `-c` interface instead.
    #[serde(default)]
    pub args: Vec<String>,

    /// v2.2: Username (or numeric uid) to spawn the shell as.
    /// Default empty = use whatever uid the server itself runs
    /// as (the systemd `User=`).
    ///
    /// When set to a different user, the server MUST be running
    /// with sufficient privileges to setuid (typically `User=root`
    /// in the systemd unit). At PTY-spawn time Evelin resolves a
    /// numeric uid through the local account database and invokes a
    /// trusted root-owned `su` with an explicit option boundary.
    ///
    /// Common values:
    ///   - `""` (default): spawn shells as the server uid
    ///   - `"root"`: spawn as root (requires server `User=root`)
    ///   - `"alice"`: spawn as system user `alice`
    ///   - `"1000"`: spawn as numeric uid 1000
    ///
    /// SECURITY: setting this to "root" while accepting connections
    /// from public clients gives every authorized client root on
    /// the host. Use only when the operator explicitly trusts every
    /// client public key in `authorized_keys`.
    #[serde(default)]
    pub login_user: String,
}

fn default_shell() -> String {
    "/bin/sh".into()
}

/// Client-side configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// v4.0: maximum protocol version this client will offer. `1`
    /// (default) = protocol v1 only, byte-identical wire. `2` =
    /// offer opt-in protocol v2 (transcript-bound capability
    /// negotiation); a v1-only server still completes as v1.
    #[serde(default = "default_max_protocol_version")]
    pub max_protocol_version: u16,

    /// v4.1: largest record frame this client will ACCEPT, in KiB —
    /// advertised in the protocol-v2 capability offer (the live
    /// value becomes min(ours, peer's)). Power of two in [16, 1024];
    /// rejected at startup otherwise. Ignored on v1. Default: 1024.
    #[serde(default = "default_max_frame_kib")]
    pub max_frame_kib: u32,

    /// `addr:port` of the server.
    pub server_addr: String,

    /// Path to the client's identity-key file.
    pub identity_key: PathBuf,

    /// Hex-encoded SHA-256 fingerprint of the server's
    /// expected ML-DSA-87 verifying key. The handshake aborts
    /// if the server presents anything else.
    ///
    /// Optional: when absent or empty, the client falls back
    /// to looking up `server_addr` in `known_hosts`. If neither
    /// is set, the connection is refused — there is no TOFU.
    #[serde(default)]
    pub server_fingerprint: String,

    /// Path to the known_hosts file. Defaults to
    /// `~/.config/evelin/known_hosts` (resolved at runtime).
    #[serde(default)]
    pub known_hosts: Option<PathBuf>,

    /// Logging format. The client defaults to human-readable `text`
    /// (whereas the server daemon defaults to `json`): interactive
    /// use wants readable output, and structured logs previously
    /// leaked onto stdout. Set `json` for machine-parseable client
    /// logs. The client's console level is set by `-v`/`-q`, not by
    /// `log_level` below.
    #[serde(default = "default_client_log_format")]
    pub log_format: String,

    /// Retained for back-compat; no longer sets the client's console
    /// level (use `-v`/`-q` or `RUST_LOG`).
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

fn default_client_log_format() -> String {
    "text".into()
}

fn default_bind() -> String {
    "0.0.0.0:2200".into()
}
fn default_log_format() -> String {
    "json".into()
}
fn default_log_level() -> String {
    "info".into()
}

impl ServerConfig {
    /// Load from a TOML file at `path`.
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let s = std::fs::read_to_string(path)?;
        toml::from_str(&s).map_err(|e| Error::Config(format!("server config: {e}")))
    }
}

impl ClientConfig {
    /// Load from a TOML file at `path`.
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let s = std::fs::read_to_string(path)?;
        toml::from_str(&s).map_err(|e| Error::Config(format!("client config: {e}")))
    }

    /// Decode `server_fingerprint` to a 32-byte array. Returns
    /// `Ok(None)` if the field is empty (in which case the
    /// caller should consult `known_hosts`).
    pub fn server_fingerprint_bytes(&self) -> Result<Option<[u8; 32]>> {
        let s = self.server_fingerprint.trim();
        if s.is_empty() {
            return Ok(None);
        }
        Ok(Some(hex_decode_32(s)?))
    }

    /// Resolve the path to the known_hosts file. Defaults to
    /// `$XDG_CONFIG_HOME/evelin/known_hosts` (or
    /// `~/.config/evelin/known_hosts`).
    pub fn known_hosts_path(&self) -> PathBuf {
        if let Some(p) = &self.known_hosts {
            return p.clone();
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("evelin").join("known_hosts");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("evelin")
                .join("known_hosts");
        }
        PathBuf::from(".evelin-known-hosts")
    }
}

fn hex_decode_32(s: &str) -> Result<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return Err(Error::Config(format!(
            "fingerprint hex length {}, expected 64",
            s.len()
        )));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex_nibble(s.as_bytes()[2 * i])?;
        let lo = hex_nibble(s.as_bytes()[2 * i + 1])?;
        *byte = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::Config(format!(
            "fingerprint contains non-hex byte: {:?}",
            b as char
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_server_example_parses_with_management_features_denied() {
        let text = include_str!("../../../packaging/server.example.toml");
        let config: ServerConfig = toml::from_str(text).expect("packaged configuration must parse");
        assert_eq!(config.bind, "127.0.0.1:2200");
        assert_eq!(config.log_format, "json");
        assert_eq!(config.log_level, "info");
        assert!(config.exec.allow.is_empty());
        assert!(config.forward.allow.is_empty());
        assert!(config.reverse_forward.allow.is_empty());
        assert!(!config.shell.enable);
        assert!(!config.agent_forward.enable);
        assert!(!config.fixed_export.enabled);
        assert!(!config.filecopy.allow_upload);
        assert!(!config.filecopy.allow_download);
        assert_eq!(config.filecopy.max_file_size, 1024 * 1024 * 1024);
    }

    #[test]
    fn server_config_defaults_apply() {
        let s = r#"
identity_key = "/etc/evelin/server.key"
authorized_keys = "/etc/evelin/authorized_keys"
"#;
        let c: ServerConfig = toml::from_str(s).unwrap();
        assert_eq!(c.bind, "0.0.0.0:2200");
        assert_eq!(c.log_format, "json");
        assert_eq!(c.log_level, "info");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let s = r#"
identity_key = "x"
authorized_keys = "y"
unknown_field = 7
"#;
        let r: std::result::Result<ServerConfig, _> = toml::from_str(s);
        assert!(r.is_err());
    }

    #[test]
    fn fingerprint_decodes() {
        let c = ClientConfig {
            server_addr: "x:1".into(),
            max_protocol_version: 1,
            max_frame_kib: 1024,
            identity_key: "x".into(),
            server_fingerprint: "00".repeat(32),
            known_hosts: None,
            log_format: "json".into(),
            log_level: "info".into(),
        };
        assert_eq!(c.server_fingerprint_bytes().unwrap(), Some([0u8; 32]));
    }

    #[test]
    fn empty_fingerprint_returns_none() {
        let c = ClientConfig {
            server_addr: "x:1".into(),
            max_protocol_version: 1,
            max_frame_kib: 1024,
            identity_key: "x".into(),
            server_fingerprint: String::new(),
            known_hosts: None,
            log_format: "json".into(),
            log_level: "info".into(),
        };
        assert_eq!(c.server_fingerprint_bytes().unwrap(), None);
    }

    // === v1.3.0 ===

    #[test]
    fn v1_3_default_sections_apply() {
        let s = r#"
identity_key = "/etc/evelin/server.key"
authorized_keys = "/etc/evelin/authorized_keys"
"#;
        let c: ServerConfig = toml::from_str(s).unwrap();
        // network_acl: empty by default.
        assert!(c.network_acl.deny.is_empty());
        assert!(c.network_acl.allow.is_empty());
        // identity_limits: cap = 8.
        assert_eq!(c.identity_limits.max_sessions_per_identity, 8);
        // session_rate: defaults match the SessionRateConfig defaults.
        assert_eq!(c.session_rate.exec_per_sec, 10);
        assert_eq!(c.session_rate.filecopy_per_sec, 5);
        assert_eq!(c.session_rate.forward_per_sec, 20);
        assert_eq!(c.session_rate.burst_multiplier, 3);
        // audit_log: disabled by default.
        assert!(c.audit_log.path.is_none());
        assert!(!c.audit_log.honeypot);
    }

    #[test]
    fn v1_3_network_acl_parses() {
        let s = r#"
identity_key = "k"
authorized_keys = "ak"
[network_acl]
deny  = ["10.0.0.0/8", "192.168.1.0/24"]
allow = ["192.0.2.0/24"]
"#;
        let c: ServerConfig = toml::from_str(s).unwrap();
        assert_eq!(c.network_acl.deny.len(), 2);
        assert_eq!(c.network_acl.allow.len(), 1);
    }

    #[test]
    fn v1_3_audit_log_parses_with_path() {
        let s = r#"
identity_key = "k"
authorized_keys = "ak"
[audit_log]
path = "/var/log/evelin/audit.log"
max_bytes = 1000
keep_rotated = 2
honeypot = true
"#;
        let c: ServerConfig = toml::from_str(s).unwrap();
        assert_eq!(
            c.audit_log.path.as_deref().unwrap(),
            std::path::Path::new("/var/log/evelin/audit.log")
        );
        assert_eq!(c.audit_log.max_bytes, 1000);
        assert_eq!(c.audit_log.keep_rotated, 2);
        assert!(c.audit_log.honeypot);
    }

    #[test]
    fn v1_3_unknown_keys_in_new_sections_are_rejected() {
        // deny_unknown_fields applies to the new structs too.
        let s = r#"
identity_key = "k"
authorized_keys = "ak"
[network_acl]
deny = []
weird = "field"
"#;
        let r: std::result::Result<ServerConfig, _> = toml::from_str(s);
        assert!(r.is_err(), "unknown field must be rejected");
    }

    #[test]
    fn fixed_export_omission_defaults_to_denied() {
        let s = r#"
identity_key = "k"
authorized_keys = "ak"
"#;
        let c: ServerConfig = toml::from_str(s).unwrap();
        assert!(!c.fixed_export.enabled);
        assert_eq!(c.fixed_export.max_concurrent, 1);
        assert!(c.fixed_export.exporters.is_empty());
    }

    #[test]
    fn fixed_export_explicit_configuration_parses() {
        let s = r#"
identity_key = "k"
authorized_keys = "ak"

[fixed_export]
enabled = true
max_concurrent = 2

[[fixed_export.exporters]]
id = "forgejo-database"
socket_path = "/run/evelin/exporters/forgejo-database.sock"
socket_owner_uid = 991
socket_parent_uid = 0
backend_peer_uid = 0
backend_peer_gid = 0
format = 1
definition_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
allowed_client_fingerprints = ["client-fingerprint"]
max_bytes = 68719476736
ready_timeout_seconds = 11
idle_timeout_seconds = 301
max_runtime_seconds = 21601
commit_timeout_seconds = 61
"#;
        let c: ServerConfig = toml::from_str(s).unwrap();
        assert!(c.fixed_export.enabled);
        assert_eq!(c.fixed_export.max_concurrent, 2);
        assert_eq!(c.fixed_export.exporters.len(), 1);

        let exporter = &c.fixed_export.exporters[0];
        assert_eq!(exporter.id, "forgejo-database");
        assert_eq!(
            exporter.socket_path,
            std::path::Path::new("/run/evelin/exporters/forgejo-database.sock")
        );
        assert_eq!(exporter.format, 1);
        assert_eq!(exporter.socket_owner_uid, 991);
        assert_eq!(exporter.socket_parent_uid, 0);
        assert_eq!(exporter.backend_peer_uid, 0);
        assert_eq!(exporter.backend_peer_gid, 0);
        assert_eq!(exporter.definition_sha256.len(), 64);
        assert_eq!(exporter.allowed_client_fingerprints, ["client-fingerprint"]);
        assert_eq!(exporter.max_bytes, 68_719_476_736);
        assert_eq!(exporter.ready_timeout_seconds, 11);
        assert_eq!(exporter.idle_timeout_seconds, 301);
        assert_eq!(exporter.max_runtime_seconds, 21_601);
        assert_eq!(exporter.commit_timeout_seconds, 61);
    }

    #[test]
    fn fixed_export_unknown_fields_are_rejected() {
        let policy_unknown = r#"
identity_key = "k"
authorized_keys = "ak"

[fixed_export]
command = "/bin/false"
"#;
        let r: std::result::Result<ServerConfig, _> = toml::from_str(policy_unknown);
        assert!(r.is_err(), "unknown policy field must be rejected");

        for forbidden in [
            "credentials",
            "command",
            "args",
            "env",
            "user",
            "remote_path",
            "program",
        ] {
            let s = format!(
                r#"
identity_key = "k"
authorized_keys = "ak"

[fixed_export]

[[fixed_export.exporters]]
id = "exporter"
socket_path = "/run/evelin/exporter.sock"
socket_owner_uid = 991
socket_parent_uid = 0
backend_peer_uid = 0
backend_peer_gid = 0
format = 1
definition_sha256 = "definition"
allowed_client_fingerprints = []
max_bytes = 1
{forbidden} = "forbidden"
"#
            );
            let r: std::result::Result<ServerConfig, _> = toml::from_str(&s);
            assert!(
                r.is_err(),
                "forbidden exporter field {forbidden:?} accepted"
            );
        }
    }

    #[test]
    fn fixed_export_max_concurrent_defaults_to_one() {
        let s = r#"
identity_key = "k"
authorized_keys = "ak"

[fixed_export]
enabled = true
"#;
        let c: ServerConfig = toml::from_str(s).unwrap();
        assert_eq!(c.fixed_export.max_concurrent, 1);
    }

    #[test]
    fn fixed_export_timeout_defaults_apply() {
        let s = r#"
identity_key = "k"
authorized_keys = "ak"

[fixed_export]

[[fixed_export.exporters]]
id = "exporter"
socket_path = "/run/evelin/exporter.sock"
socket_owner_uid = 991
socket_parent_uid = 0
backend_peer_uid = 0
backend_peer_gid = 0
format = 1
definition_sha256 = "definition"
allowed_client_fingerprints = []
max_bytes = 1
"#;
        let c: ServerConfig = toml::from_str(s).unwrap();
        let exporter = &c.fixed_export.exporters[0];
        assert_eq!(exporter.ready_timeout_seconds, 10);
        assert_eq!(exporter.idle_timeout_seconds, 300);
        assert_eq!(exporter.max_runtime_seconds, 21_600);
        assert_eq!(exporter.commit_timeout_seconds, 60);
    }
}
