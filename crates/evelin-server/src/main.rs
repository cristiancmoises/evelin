// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Evelin server.
//
// What this v0.1 binary does:
//   1. Reads its identity-key seed from the file in the
//      config (or generates one if missing and `--init` is set).
//   2. Loads the authorized-keys file. Empty → no client
//      accepted.
//   3. Listens on `bind` and serves each accepted TCP
//      connection by:
//        a. running the Evelin handshake;
//        b. on success, multiplexing channels over the
//           encrypted record layer:
//             - "session"     → exec / shell (under
//                               --features pty-shell)
//             - "direct-tcpip" → TCP port forwarding
//             - filecopy@…    → minimal SCP-style transfer
//
// Operational notes:
//   - rate limiting: max_connections (semaphore-bounded
//     concurrent connections) is honored; per-IP brute-force
//     throttling is config-only in v0.1, enforced by the
//     operator's network firewall.
//   - graceful reload: SIGHUP is currently ignored.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

mod audit;
#[cfg(target_os = "linux")]
mod audit_path;
mod cidr;
mod extensions;
#[cfg(unix)]
mod fixed_export_policy;
mod identity_cap;
mod ratelimit;
mod resume;
mod reuseport;
#[cfg(target_os = "linux")]
mod sandbox;
mod seccomp;
mod session_rate;

use clap::Parser;
use evelin_channel::{InboundOpen, Mux};
use evelin_config::ServerConfig;
use evelin_core::{Error, Result};
use evelin_handshake::{
    Capabilities, FINISH_LEN, HandshakeOutput, ServerHandshake, cap, log2_for_kib,
};

/// Build the server's protocol-v2 capability offer from config, or
/// `None` for strict protocol v1 (the byte-identical default). The
/// server only accepts v2 clients when it has an offer.
///
/// Build the server's protocol-v2 capability offer from config.
/// v4.1: the advertised max accept frame comes from `max_frame_kib`
/// (validated at startup); the negotiated `min` gates the record
/// layer on both ends (since v4.0.0/dev.4).
fn build_server_offer(max_protocol_version: u16, max_frame_kib: u32) -> Option<Capabilities> {
    if max_protocol_version < 2 {
        return None;
    }
    // run_check validated max_frame_kib (power of two in [16,1024]);
    // a failure here is a programming error, not an input error.
    let log2 = log2_for_kib(max_frame_kib).expect("max_frame_kib validated at startup");
    let mut s = Capabilities::new();
    s.set_u8(cap::MAX_FRAME_LOG2, log2)
        .expect("two-entry offer is within capability limits");
    s.set_flag(cap::REKEY)
        .expect("two-entry offer is within capability limits");
    Some(s)
}
use evelin_keys::{AuthorizedKeys, generate_identity_file, load_identity_file};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::exec::{AllowList, SessionConfig, handle_session_server};
use evelin_session::filecopy::{FILECOPY_CHANNEL_TYPE, FileCopyPolicy, dispatch_filecopy};
#[cfg(unix)]
use evelin_session::fixed_export::{
    FIXED_EXPORT_CHANNEL_TYPE, decode_fixed_export_open,
    server::{FixedExportServerSpec, serve_fixed_export},
};
use evelin_session::forward::{ForwardPolicy, handle_direct_tcpip_server};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "evelin-server",
    about = "Evelin server (post-quantum)",
    version
)]
struct Args {
    /// Path to the server config TOML. Required for normal
    /// startup; optional when --install-systemd-override is used.
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// On startup, generate a new identity key if the
    /// configured path does not exist.
    #[arg(long)]
    init: bool,

    /// Validate the config and exit. Loads and parses the
    /// TOML, checks the identity-key path is present (unless
    /// --init is also given), checks the bind address parses,
    /// and verifies the authorized_keys file is loadable.
    /// Exits 0 on valid, 1 on invalid. Does NOT bind, listen,
    /// or accept connections. Suitable for systemd
    /// ExecStartPre, CI smoke tests, or verifying a config
    /// edit before reloading the service.
    #[arg(long)]
    check: bool,

    /// v2.5: Install or update the systemd override.conf to
    /// permit shell-as-root with `[shell] login_user = "root"`.
    ///
    /// Writes /etc/systemd/system/evelin-server.service.d/override.conf
    /// with all the directives needed to undo systemd's default
    /// NoNewPrivileges=true (which the shipped unit sets, and
    /// which is implicitly required by RestrictSUIDSGID, etc.).
    ///
    /// After running this, run `sudo systemctl daemon-reload &&
    /// sudo systemctl restart evelin-server` to pick up the
    /// override.
    #[arg(long)]
    install_systemd_override: bool,
}

fn install_logging(format: &str, filter: &str) {
    use tracing_subscriber::EnvFilter;
    let env = EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(env);
    match format {
        "json" => {
            builder.json().init();
        }
        _ => {
            builder.init();
        }
    }
}

fn validate_fixed_export_security_configuration(config: &ServerConfig) -> Result<()> {
    if !config.fixed_export.enabled {
        return Ok(());
    }
    if config.shell.enable {
        return Err(Error::Config(
            "fixed-export requires shell.enable=false so Landlock cannot be skipped".into(),
        ));
    }
    if config
        .audit_log
        .path
        .as_ref()
        .is_some_and(|path| !path.as_os_str().is_empty())
    {
        return Err(Error::Config(
            "fixed-export requires audit_log.path to be empty; use its tracing output".into(),
        ));
    }
    if !config.exec.allow.is_empty()
        || !config.forward.allow.is_empty()
        || config.forward.wildcards
        || !config.filecopy.roots.is_empty()
        || config.filecopy.allow_download
        || config.filecopy.allow_upload
        || config.filecopy.max_file_size != 0
        || !config.reverse_forward.allow.is_empty()
        || config.agent_forward.enable
    {
        return Err(Error::Config(
            "fixed-export dedicated instances must disable exec, forwarding, filecopy, reverse-forward, and agent-forward channels"
                .into(),
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        return Err(Error::Config(
            "fixed-export requires fully enforced Landlock on Linux".into(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        match seccomp::parse_mode(&config.seccomp.mode) {
            Ok(seccomp::SeccompMode::Off) => Ok(()),
            Ok(seccomp::SeccompMode::Log | seccomp::SeccompMode::Kill) => Err(Error::Config(
                "fixed-export requires seccomp.mode=off until every Tokio worker can be verifiably filtered"
                    .into(),
            )),
            Err(error) => Err(Error::Config(error)),
        }
    }
}

fn validate_fixed_export_startup_mode(config: &ServerConfig, init: bool) -> Result<()> {
    if config.fixed_export.enabled && init {
        return Err(Error::Config(
            "fixed-export forbids --init; provision its identity before starting the dedicated service"
                .into(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sandbox_policy_from_config(cfg: &ServerConfig) -> sandbox::SandboxPolicy {
    sandbox::SandboxPolicy {
        identity_key: Some(cfg.identity_key.clone()),
        authorized_keys: Some(cfg.authorized_keys.clone()),
        filecopy_roots: cfg.filecopy.roots.clone(),
        log_paths: cfg
            .audit_log
            .path
            .as_deref()
            .filter(|path| !path.as_os_str().is_empty())
            .and_then(std::path::Path::parent)
            .map(PathBuf::from)
            .into_iter()
            .collect(),
        fixed_export_sockets: if cfg.fixed_export.enabled {
            cfg.fixed_export
                .exporters
                .iter()
                .map(|exporter| exporter.socket_path.clone())
                .collect()
        } else {
            Vec::new()
        },
        shell_command: if cfg.shell.enable {
            Some(std::path::PathBuf::from(&cfg.shell.command))
        } else {
            None
        },
    }
}

fn prepare_audit_configuration(
    cfg: ServerConfig,
    config_path: &std::path::Path,
) -> Result<ServerConfig> {
    validate_connection_limits(&cfg)?;
    validate_fixed_export_security_configuration(&cfg)?;
    #[cfg(target_os = "linux")]
    {
        let mut cfg = cfg;
        if !cfg.shell.enable {
            if let Some(path) = cfg
                .audit_log
                .path
                .as_ref()
                .filter(|path| !path.as_os_str().is_empty())
            {
                cfg.audit_log.path = Some(
                    audit_path::prepare_confined_path(
                        path,
                        &[&cfg.identity_key, &cfg.authorized_keys, config_path],
                    )
                    .map_err(|error| {
                        Error::Config(format!("invalid dedicated audit directory: {error}"))
                    })?,
                );
            }
        }
        Ok(cfg)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config_path;
        Ok(cfg)
    }
}

fn validate_connection_limits(cfg: &ServerConfig) -> Result<()> {
    for (name, limit) in [
        ("max_connections", cfg.limits.max_connections),
        (
            "max_concurrent_channels",
            cfg.limits.max_concurrent_channels,
        ),
    ] {
        if limit == 0 || limit > Semaphore::MAX_PERMITS {
            return Err(Error::Config(format!(
                "limits.{name} must be nonzero and at most {}",
                Semaphore::MAX_PERMITS
            )));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct PreparedFixedExportConfig {
    config: ServerConfig,
    sandbox: sandbox::FixedExportPreRuntimeSandbox,
}

enum PreparedStartupConfig {
    /// Existing non-fixed-export behavior. This variant makes no claim that
    /// Landlock or seccomp covers the runtime's already-created workers.
    Compatibility(ServerConfig),
    #[cfg(target_os = "linux")]
    FixedExport(PreparedFixedExportConfig),
}

struct PreparedRuntime {
    config: ServerConfig,
    runtime: tokio::runtime::Runtime,
}

fn prepare_startup_config(config: ServerConfig) -> Result<PreparedStartupConfig> {
    validate_fixed_export_security_configuration(&config)?;

    #[cfg(target_os = "linux")]
    {
        if !config.fixed_export.enabled {
            return Ok(PreparedStartupConfig::Compatibility(config));
        }

        let policy = sandbox_policy_from_config(&config);
        let sandbox = sandbox::install_fixed_export_pre_runtime(&policy).map_err(|error| {
            Error::Config(format!(
                "fixed-export requires fully enforced pre-runtime Landlock: {error}"
            ))
        })?;
        Ok(PreparedStartupConfig::FixedExport(
            PreparedFixedExportConfig { config, sandbox },
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        // The validator above rejects every enabled fixed-export config.
        Ok(PreparedStartupConfig::Compatibility(config))
    }
}

impl PreparedStartupConfig {
    fn build_runtime(self) -> Result<PreparedRuntime> {
        let build = |config: &ServerConfig| {
            let mut builder = tokio::runtime::Builder::new_multi_thread();
            builder.enable_all();
            if config.runtime.worker_threads > 0 {
                builder.worker_threads(config.runtime.worker_threads);
            }
            if config.runtime.max_blocking_threads > 0 {
                builder.max_blocking_threads(config.runtime.max_blocking_threads);
            }
            builder.build().map_err(Error::Io)
        };

        match self {
            Self::Compatibility(config) => {
                let runtime = build(&config)?;
                Ok(PreparedRuntime { config, runtime })
            }
            #[cfg(target_os = "linux")]
            Self::FixedExport(prepared) => {
                let PreparedFixedExportConfig { config, sandbox } = prepared;
                let runtime = build(&config)?;
                // Keep the sealed proof alive until all Tokio workers have
                // been created from the already-confined parent thread.
                drop(sandbox);
                Ok(PreparedRuntime { config, runtime })
            }
        }
    }
}

/// Validate the parsed config without binding the network.
///
/// Returns Ok(()) iff every check passes; otherwise an `Error`
/// with a one-line message naming what failed. On success, prints
/// `OK` plus the resolved bind, identity-key fingerprint, and
/// authorized-key count to stdout. On failure, the caller (main)
/// will print the error and the process exits non-zero.
///
/// Validations performed:
///   1. Bind address parses (host:port).
///   2. Identity key file exists (unless `--init` was also given,
///      in which case absence is acceptable; the file would be
///      created on real start).
///   3. If the identity key exists, it loads cleanly (catches
///      passphrase-wrap mismatches, on-disk corruption).
///   4. Authorized-keys file is loadable.
///   5. Seccomp mode is one of the recognised values.
///
/// Designed to be cheap (no syscalls beyond file reads). Suitable
/// for `systemd ExecStartPre` or CI smoke tests.
fn run_check(cfg: &ServerConfig, init_will_create: bool) -> Result<()> {
    use std::net::SocketAddr;

    validate_fixed_export_startup_mode(cfg, init_will_create)?;
    validate_fixed_export_security_configuration(cfg)?;

    // 1. Bind address.
    let _: SocketAddr = cfg
        .bind
        .parse()
        .map_err(|e| Error::Config(format!("bind address {:?} does not parse: {e}", cfg.bind)))?;

    // v4.0: protocol version must be 1 (v1 only) or 2 (also accept
    // opt-in v2 clients). Reject anything else rather than silently
    // treating it as v1.
    if cfg.max_protocol_version == 0 || cfg.max_protocol_version > 2 {
        return Err(Error::Config(format!(
            "max_protocol_version must be 1 or 2, got {}",
            cfg.max_protocol_version
        )));
    }

    // v4.1: the advertised max frame must be exactly representable
    // on the wire and honourable by the record layer — a power of
    // two in [16, 1024] KiB. No silent rounding.
    if log2_for_kib(cfg.max_frame_kib).is_none() {
        return Err(Error::Config(format!(
            "max_frame_kib must be a power of two in [16, 1024], got {}",
            cfg.max_frame_kib
        )));
    }
    if cfg.max_frame_kib != 1024 && cfg.max_protocol_version < 2 {
        warn!(
            max_frame_kib = cfg.max_frame_kib,
            "max_frame_kib is only used by protocol v2; set max_protocol_version = 2 for it to take effect"
        );
    }

    // 2 + 3. Identity key.
    let id_fp = if cfg.identity_key.exists() {
        let key = load_identity_file(&cfg.identity_key).map_err(|e| {
            Error::Config(format!(
                "identity key {:?} exists but failed to load: {e}",
                cfg.identity_key
            ))
        })?;
        Some(hex::encode(key.public_key().fingerprint()))
    } else if init_will_create {
        None
    } else {
        return Err(Error::Config(format!(
            "identity key {:?} does not exist (pass --init to create, or fix the path)",
            cfg.identity_key
        )));
    };

    // 4. Authorized-keys file.
    let ak = AuthorizedKeys::load(&cfg.authorized_keys).map_err(|e| {
        Error::Config(format!(
            "authorized_keys {:?} did not load: {e}",
            cfg.authorized_keys
        ))
    })?;

    #[cfg(unix)]
    fixed_export_policy::ValidatedFixedExportRegistry::from_config(&cfg.fixed_export, &ak)
        .map_err(|error| Error::Config(error.to_string()))?;

    // 5. Seccomp mode.
    if seccomp::parse_mode(&cfg.seccomp.mode).is_err() {
        return Err(Error::Config(format!(
            "seccomp.mode {:?} is not one of: off, log, kill",
            cfg.seccomp.mode
        )));
    }

    // Output.
    println!("OK");
    println!("  bind:              {}", cfg.bind);
    match id_fp {
        Some(fp) => println!(
            "  identity_key:      {} ({})",
            cfg.identity_key.display(),
            fp
        ),
        None => println!(
            "  identity_key:      {} (will be generated on start)",
            cfg.identity_key.display()
        ),
    }
    println!(
        "  authorized_keys:   {} ({} key(s))",
        cfg.authorized_keys.display(),
        ak.len()
    );
    println!(
        "  seccomp.mode:      {}",
        if cfg.seccomp.mode.is_empty() {
            "off (default)"
        } else {
            cfg.seccomp.mode.as_str()
        }
    );
    println!("  log_format:        {}", cfg.log_format);
    println!("  log_level:         {}", cfg.log_level);
    println!("  max_connections:   {}", cfg.limits.max_connections);
    println!(
        "  max_concurrent_channels: {}",
        cfg.limits.max_concurrent_channels
    );
    Ok(())
}

/// v2.1: Read the calling process's PR_SET_NO_NEW_PRIVS flag
/// via /proc/self/status. Returns:
///   - Some(0) if NNP is clear (sudo will work)
///   - Some(1) if NNP is set (sudo will fail)
///   - None if /proc isn't readable (non-Linux, or sandbox)
/// v2.2: simple "now" formatter for the startup banner. We
/// don't pull chrono just for this; std::time + a dirt-simple
/// formatter is fine.
fn chrono_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs} unix-seconds")
}

fn read_no_new_privs_flag() -> Option<u8> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            let v = rest.trim();
            return v.parse::<u8>().ok();
        }
    }
    None
}

/// v2.5: Write the systemd override.conf needed to permit
/// shell-as-root via [shell] login_user = "root".
///
/// systemd's default for our shipped unit sets NoNewPrivileges=true
/// AND a battery of directives that *implicitly* require NNP=1
/// (RestrictSUIDSGID, LockPersonality, RestrictNamespaces,
/// ProtectKernel*, etc). To run sudo from a spawned shell, ALL of
/// those need to be undone. Operators who tried setting just
/// `NoNewPrivileges=false` ran into stuck NNP=1 because the
/// implicit-NNP directives kept it on.
///
/// This function writes a known-good override.conf that disables
/// every implicit-NNP directive plus NoNewPrivileges itself. The
/// file is idempotent — writing it multiple times produces the
/// same result.
fn install_systemd_override() -> Result<()> {
    use std::io::Write;
    let override_dir = std::path::Path::new("/etc/systemd/system/evelin-server.service.d");
    if let Err(e) = std::fs::create_dir_all(override_dir) {
        eprintln!("error: cannot create {}: {e}", override_dir.display());
        eprintln!("(this command must be run as root, e.g. via sudo)");
        std::process::exit(1);
    }
    let override_path = override_dir.join("override.conf");

    // The directive list comes from `man systemd.exec`. Each one
    // either explicitly enables NNP or is documented as implying it.
    // Setting all to false / ~ removes the implicit-NNP cascade.
    let body = r#"# Auto-generated by `evelin-server --install-systemd-override`
# Permits [shell] login_user = "root" + sudo from shell sessions.
# DO NOT EDIT — re-run the subcommand to regenerate.

[Service]
User=root
Group=root

# Explicit NoNewPrivileges=false. The shipped unit sets =true.
NoNewPrivileges=false

# Each of these, when set, IMPLIES NoNewPrivileges=true in systemd.
# Setting all to false removes the implicit cascade.
RestrictSUIDSGID=false
RestrictNamespaces=false
RestrictRealtime=false
LockPersonality=false
ProtectKernelTunables=false
ProtectKernelModules=false
ProtectKernelLogs=false
ProtectClock=false
ProtectControlGroups=false
ProtectHostname=false
ProtectSystem=false
ProtectHome=false
PrivateTmp=false
PrivateDevices=false

# Strip the systemd capability bound; let the binary keep all
# capabilities root has, so su -> root works inside the shell.
CapabilityBoundingSet=~
AmbientCapabilities=~

# RestrictAddressFamilies and SystemCallArchitectures don't imply
# NNP on their own but are restrictive; clear them too for
# completeness.
RestrictAddressFamilies=
SystemCallArchitectures=
"#;

    let mut f = match std::fs::File::create(&override_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: cannot write {}: {e}", override_path.display());
            std::process::exit(1);
        }
    };
    f.write_all(body.as_bytes())?;
    f.sync_all()?;

    println!("Wrote {}", override_path.display());
    println!();
    println!("Next steps:");
    println!("  sudo systemctl daemon-reload");
    println!("  sudo systemctl restart evelin-server");
    println!();
    println!("Then verify:");
    println!(
        "  sudo grep NoNewPrivs /proc/$(systemctl show -p MainPID --value evelin-server)/status"
    );
    println!("  # Expect: NoNewPrivs:  0");
    println!();
    println!("Also ensure your /etc/evelin/server.toml has:");
    println!("  [shell]");
    println!("  enable     = true");
    println!("  command    = \"/usr/bin/bash\"");
    println!("  args       = [\"-l\"]");
    println!("  login_user = \"root\"");
    println!();
    println!("WARNING: this configuration grants root shell to ANY client");
    println!("with a key in /etc/evelin/authorized_keys. Use only when you");
    println!("trust every authorized key equally.");
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();

    // v2.5: --install-systemd-override is a self-contained
    // operator subcommand; it doesn't need a server config.
    if args.install_systemd_override {
        return install_systemd_override();
    }

    let cfg_path = match args.config.as_ref() {
        Some(p) => p,
        None => {
            eprintln!("error: --config <PATH> is required for normal startup");
            std::process::exit(1);
        }
    };
    let cfg = prepare_audit_configuration(ServerConfig::load(cfg_path)?, cfg_path)?;
    // The mandatory path is never allowed to mutate the identity before its
    // gate. Fixed-export deployments provision the key separately.
    validate_fixed_export_startup_mode(&cfg, args.init)?;

    if args.check {
        // --check mode: validate the loaded config without
        // touching the network. Skips logging install since
        // we want stderr to be only the validation outcome.
        return run_check(&cfg, args.init);
    }

    // v2.2: prominent startup banner. Operators were upgrading
    // .debs but ending up with stale running processes (e.g.
    // dpkg installed but systemctl restart skipped). The banner
    // is impossible to miss in `journalctl -u evelin-server`.
    eprintln!("==========================================================");
    eprintln!("  Evelin server v{}", env!("CARGO_PKG_VERSION"));
    eprintln!(
        "  Build: {}-{}; PTY support: {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg!(feature = "pty-shell")
    );
    eprintln!("  Boot: {}", chrono_now());
    eprintln!("==========================================================");

    install_logging(&cfg.log_format, &cfg.log_level);

    if args.init && !cfg.identity_key.exists() {
        let pk = generate_identity_file(&cfg.identity_key)?;
        info!(
            fingerprint = %hex::encode(pk.fingerprint()),
            path = %cfg.identity_key.display(),
            "generated server identity"
        );
    }

    // Landlock restriction is per-thread.  The fixed-export gate must run on
    // this original thread before Tokio creates any worker.  Every worker then
    // inherits the already-enforced restriction.
    let prepared = prepare_startup_config(cfg)?;
    let PreparedRuntime {
        config: cfg,
        runtime: rt,
    } = prepared.build_runtime()?;

    rt.block_on(async move {
        match run(cfg).await {
            Ok(()) => Ok(()),
            Err(e) => {
                error!(error = %e, "server exiting on error");
                Err(e)
            }
        }
    })
}

/// Bundle of operator-facing policies. A single Arc gets
/// cloned per accepted connection.
#[derive(Debug)]
#[allow(dead_code)] // shell_* fields are only read under --features pty-shell
struct ServerPolicies {
    /// Immutable dedicated-instance gate. When true, every channel except the
    /// fixed-export protocol is rejected before rate buckets, task creation,
    /// or a generic handler can observe it.
    fixed_export_only: bool,
    exec: AllowList,
    forward: ForwardPolicy,
    filecopy: FileCopyPolicy,
    #[cfg(unix)]
    fixed_export: Arc<fixed_export_policy::ValidatedFixedExportRegistry>,
    reverse_forward: evelin_session::reverse_forward::ReverseForwardPolicy,
    /// If true, the server honors `forward-agent` requests on
    /// session channels. Off by default.
    allow_agent_forward: bool,
    shell_enabled: bool,
    shell_command: String,
    shell_args: Vec<String>,
    shell_login_user: String,
    /// v1.3.0: per-session request rate buckets are constructed
    /// per-connection from this config.
    session_rate: session_rate::SessionRateConfig,
    /// v4.0: maximum protocol version this server accepts (1 = v1
    /// only, byte-identical; 2 = also accept opt-in v2 clients).
    max_protocol_version: u16,
    /// v4.1: largest record frame this server will ACCEPT, in KiB
    /// (validated at startup: power of two in [16, 1024]).
    /// Advertised in the v2 offer; the negotiated `min` becomes the
    /// live record frame size.
    max_frame_kib: u32,
    max_concurrent_channels: usize,
}

impl ServerPolicies {
    fn from_cfg(
        cfg: &ServerConfig,
        #[cfg(unix)] fixed_export: Arc<fixed_export_policy::ValidatedFixedExportRegistry>,
    ) -> Self {
        let exec = AllowList {
            commands: cfg.exec.allow.clone(),
        };
        let mut allow_pairs: Vec<(String, u16)> = Vec::new();
        for entry in &cfg.forward.allow {
            if let Some((host, port)) = entry.rsplit_once(':') {
                if let Ok(p) = port.parse::<u16>() {
                    allow_pairs.push((host.to_string(), p));
                }
            }
        }
        let forward = ForwardPolicy {
            allow: allow_pairs,
            allow_wildcards: cfg.forward.wildcards,
        };
        let filecopy = FileCopyPolicy {
            allow_roots: cfg.filecopy.roots.clone(),
            allow_download: cfg.filecopy.allow_download,
            allow_upload: cfg.filecopy.allow_upload,
            // v2.6: operator-configurable per-transfer cap.
            max_file_size: cfg.filecopy.max_file_size,
        };
        let mut rev_pairs: Vec<(String, u16)> = Vec::new();
        for entry in &cfg.reverse_forward.allow {
            if let Some((host, port)) = entry.rsplit_once(':') {
                if let Ok(p) = port.parse::<u16>() {
                    rev_pairs.push((host.to_string(), p));
                }
            }
        }
        let reverse_forward =
            evelin_session::reverse_forward::ReverseForwardPolicy { allow: rev_pairs };
        Self {
            fixed_export_only: cfg.fixed_export.enabled,
            exec,
            forward,
            filecopy,
            #[cfg(unix)]
            fixed_export,
            reverse_forward,
            allow_agent_forward: cfg.agent_forward.enable,
            shell_enabled: cfg.shell.enable,
            shell_command: cfg.shell.command.clone(),
            shell_args: cfg.shell.args.clone(),
            shell_login_user: cfg.shell.login_user.clone(),
            session_rate: session_rate::SessionRateConfig {
                exec_per_sec: cfg.session_rate.exec_per_sec,
                filecopy_per_sec: cfg.session_rate.filecopy_per_sec,
                forward_per_sec: cfg.session_rate.forward_per_sec,
                burst_multiplier: cfg.session_rate.burst_multiplier,
            },
            max_protocol_version: cfg.max_protocol_version,
            max_frame_kib: cfg.max_frame_kib,
            max_concurrent_channels: cfg.limits.max_concurrent_channels,
        }
    }
}

async fn run(cfg: ServerConfig) -> Result<()> {
    let identity = load_identity_file(&cfg.identity_key)?;
    let server_fp = identity.public_key().fingerprint();
    let authorized = AuthorizedKeys::load(&cfg.authorized_keys)?;
    if authorized.is_empty() {
        warn!(
            "authorized-keys file {} is empty or missing — no clients will be accepted",
            cfg.authorized_keys.display()
        );
    } else {
        info!(
            authorized_count = authorized.len(),
            authorized_keys_path = %cfg.authorized_keys.display(),
            "loaded authorized keys"
        );
    }

    #[cfg(unix)]
    let fixed_export = Arc::new(
        fixed_export_policy::ValidatedFixedExportRegistry::from_config(
            &cfg.fixed_export,
            &authorized,
        )
        .map_err(|error| Error::Config(error.to_string()))?,
    );

    // v1.5.0: optional SO_REUSEPORT multi-acceptor fan-out. When
    // disabled (default), use a single listener identical to v1.4.
    // When enabled, bind N listeners — one per worker — all to the
    // same address with SO_REUSEPORT and let the kernel load-balance.
    let listeners: Vec<TcpListener> = if cfg.reuseport.enabled {
        let n = if cfg.runtime.worker_threads > 0 {
            cfg.runtime.worker_threads
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        };
        let bind_addr: std::net::SocketAddr = cfg
            .bind
            .parse()
            .map_err(|e| Error::Config(format!("bind address {:?}: {e}", cfg.bind)))?;
        let ls = reuseport::bind_n_reuseport(bind_addr, n).map_err(Error::Io)?;
        info!(
            bind = %cfg.bind,
            listeners = ls.len(),
            server_fingerprint = %hex::encode(server_fp),
            max_connections = cfg.limits.max_connections,
            "evelin server listening (SO_REUSEPORT, {} acceptors)",
            ls.len()
        );
        ls
    } else {
        let l = TcpListener::bind(&cfg.bind).await?;
        info!(
            bind = %cfg.bind,
            server_fingerprint = %hex::encode(server_fp),
            max_connections = cfg.limits.max_connections,
            "evelin server listening"
        );
        vec![l]
    };

    // Install the Landlock filesystem sandbox before accepting
    // any connections. Once installed it can never be loosened
    // for this process or its children. See
    // `crates/evelin-server/src/sandbox.rs` for the allow-list
    // and the design.
    // v2.0.2: Landlock's `restrict_self()` calls
    // `prctl(PR_SET_NO_NEW_PRIVS, 1)` as a kernel prerequisite
    // for unprivileged ruleset installation. Once set, every
    // child process inherits NNP=1, which blocks setuid binaries
    // like `sudo` from elevating privilege.
    //
    // For an interactive-shell server this is incompatible with
    // standard Unix admin workflows (login as `evelin`, sudo to
    // root). When `[shell] enable = true` we therefore SKIP the
    // Landlock install and rely on:
    //   - seccomp filter (now optional via [seccomp] mode = "off"
    //     to avoid the same NNP issue from seccompiler)
    //   - systemd unit hardening (ProtectKernel*, RestrictAddress
    //     Families, etc. — NOT Restrict{SUIDSGID,Namespaces,
    //     Realtime}/LockPersonality which also imply NNP)
    //   - filesystem permissions on /etc/evelin
    //   - per-IP rate limiter and per-command exec allow-list
    //
    // For ordinary non-shell instances this remains compatibility mode:
    // Landlock is attempted on this calling thread and partial/unavailable
    // enforcement is warned about but tolerated. The post-runtime seccomp
    // path below is likewise not process-wide. Only fixed-export uses the
    // mandatory pre-runtime gate.
    if !cfg.fixed_export.enabled {
        if cfg.shell.enable {
            info!(
                "Landlock sandbox: skipped (incompatible with [shell] enable=true; PR_SET_NO_NEW_PRIVS would block sudo)"
            );
        } else {
            #[cfg(target_os = "linux")]
            if let Err(e) = sandbox::install(&sandbox_policy_from_config(&cfg)) {
                warn!(error = %e, "Landlock sandbox failed to install — running without it");
            }
            #[cfg(not(target_os = "linux"))]
            warn!("Landlock sandbox is Linux-only; running without filesystem confinement");
        }
    }

    // seccomp-bpf syscall filter. Linux only, default-off so
    // upgrades from v0.2 don't surprise operators. Operator
    // opts in via `[seccomp] mode = "log"` (audit-only) to
    // observe any spurious hits in dmesg, then `"kill"` for
    // production hardening. This legacy post-runtime call filters
    // only its calling thread and future descendants, not Tokio
    // workers that already exist; it is not process-wide enforcement.
    // Fixed-export rejects every non-Off mode above. Must come AFTER
    // any setup syscalls that the filter would deny. See
    // `crates/evelin-server/src/seccomp.rs` for the deny-list.
    match seccomp::parse_mode(&cfg.seccomp.mode) {
        Ok(mode) => {
            if let Err(e) = seccomp::install(mode) {
                warn!(error = %e, mode = ?mode,
                    "seccomp filter failed to install — running without it");
            }
        }
        Err(e) => {
            warn!(error = %e, mode = %cfg.seccomp.mode,
                "invalid [seccomp] mode in config — running without filter");
        }
    }

    let identity_seed = identity.to_seed();
    drop(identity);
    let authorized = Arc::new(authorized);
    let policies = Arc::new(ServerPolicies::from_cfg(
        &cfg,
        #[cfg(unix)]
        fixed_export,
    ));
    let semaphore = Arc::new(Semaphore::new(cfg.limits.max_connections));

    // v1.2.0: per-IP rate limiter. Always present; disabled
    // behaviour is controlled by zeroing the limit values in
    // server.toml.
    let ratelimiter = Arc::new(ratelimit::RateLimiter::new(ratelimit::RateLimitConfig {
        per_ip_connect_per_sec: cfg.ratelimit.per_ip_connect_per_sec,
        per_ip_handshake_failures_per_min: cfg.ratelimit.per_ip_handshake_failures_per_min,
        ban_duration: std::time::Duration::from_secs(cfg.ratelimit.ban_duration_seconds),
        max_tracked_ips: cfg.ratelimit.max_tracked_ips,
        handshake_timeout: std::time::Duration::from_secs(cfg.ratelimit.handshake_timeout_seconds),
    }));
    let handshake_timeout = std::time::Duration::from_secs(cfg.ratelimit.handshake_timeout_seconds);

    info!(
        per_ip_cps = cfg.ratelimit.per_ip_connect_per_sec,
        per_ip_max_failures_per_min = cfg.ratelimit.per_ip_handshake_failures_per_min,
        ban_duration_s = cfg.ratelimit.ban_duration_seconds,
        handshake_timeout_s = cfg.ratelimit.handshake_timeout_seconds,
        "rate limiter installed"
    );

    // v1.3.0: CIDR allow/deny. Built once at startup; any parse
    // error is fatal at config-load time, not at first connection.
    let network_acl = match cidr::CidrPolicy::build(&cfg.network_acl.deny, &cfg.network_acl.allow) {
        Ok(p) => Arc::new(p),
        Err((idx, raw, e)) => {
            return Err(Error::Config(format!(
                "network_acl entry {raw} (index {idx}) did not parse: {e}"
            )));
        }
    };
    if !network_acl.is_empty() {
        info!(
            deny_count = network_acl.deny_count(),
            allow_count = network_acl.allow_count(),
            "network ACL loaded"
        );
    }

    // v1.3.0: per-identity concurrency tracker.
    let identities = Arc::new(identity_cap::IdentityRegistry::new(
        cfg.identity_limits.max_sessions_per_identity,
    ));
    info!(
        cap_per_identity = cfg.identity_limits.max_sessions_per_identity,
        "identity registry installed"
    );

    // v2.1: SECURITY POSTURE block. Operators see at a glance
    // exactly what defenses are active and — critically —
    // whether sudo from a shell session will work. The
    // NoNewPrivs check reads the actual kernel state, not
    // the operator's intent, so it catches every code path
    // that might have set the flag (transitive deps, systemd
    // implications, prior init).
    {
        let nnp = read_no_new_privs_flag();
        let landlock_state = if cfg.shell.enable {
            "DISABLED (shell.enable=true incompatible with NNP)"
        } else {
            "ENABLED (shell.enable=false)"
        };
        let seccomp_state = match cfg.seccomp.mode.as_str() {
            "off" | "" => "DISABLED (seccomp.mode=off)",
            "log" => "ENABLED log-only (seccomp.mode=log)",
            "kill" => "ENABLED enforcing (seccomp.mode=kill)",
            other => {
                warn!(mode = other, "unknown seccomp mode");
                "UNKNOWN"
            }
        };
        let sudo_will_work = nnp == Some(0) && cfg.shell.enable;
        info!(
            landlock = %landlock_state,
            seccomp = %seccomp_state,
            no_new_privs = ?nnp,
            shell_enable = cfg.shell.enable,
            sudo_from_shell = sudo_will_work,
            "SECURITY POSTURE"
        );
        if cfg.shell.enable && nnp == Some(1) {
            warn!(
                "[shell] enable=true but NoNewPrivs=1 → sudo from \
                 shell sessions WILL FAIL. Likely cause: seccomp \
                 was installed despite seccomp.mode=off, or a \
                 transitive dep called prctl(PR_SET_NO_NEW_PRIVS, \
                 1). Check that your config has [seccomp] mode = \
                 \"off\" and the binary is v2.1.0+."
            );
        }
        if cfg.shell.enable && nnp == Some(0) {
            info!("sudo from shell sessions: EXPECTED-WORK (NoNewPrivs=0)");
        }
    }

    // v1.3.0: audit log file. Separate from the tracing stream.
    let audit_log = Arc::new(match &cfg.audit_log.path {
        Some(p) if !p.as_os_str().is_empty() => audit::AuditLog::open(
            p.clone(),
            cfg.audit_log.max_bytes,
            cfg.audit_log.keep_rotated,
            cfg.audit_log.honeypot,
        )
        .map_err(|e| Error::Config(format!("failed to open audit log {:?}: {e}", p)))?,
        _ => audit::AuditLog::disabled(),
    });
    // v1.5.0: spawn the dedicated audit-log writer task. record()
    // now becomes a non-blocking mpsc send on the connection-accept
    // fast path; one tokio task drains the channel and performs
    // file I/O. This eliminates the cross-task file mutex on every
    // audit event.
    let audit_log = if audit_log.is_enabled() {
        audit_log.start_async_writer()
    } else {
        audit_log
    };
    if audit_log.is_enabled() {
        info!(
            path = ?cfg.audit_log.path,
            max_bytes = cfg.audit_log.max_bytes,
            keep_rotated = cfg.audit_log.keep_rotated,
            honeypot = cfg.audit_log.honeypot,
            "audit log enabled (async writer task running)"
        );
        audit_log.record(audit::AuditEvent::Info {
            message: concat!("evelin-server v", env!("CARGO_PKG_VERSION"), " started"),
        });
    }

    // Common per-accept state shared across listener tasks.
    let n_listeners = listeners.len();
    let accept_tasks: Vec<_> = listeners
        .into_iter()
        .enumerate()
        .map(|(idx, listener)| {
            let authorized = Arc::clone(&authorized);
            let policies = Arc::clone(&policies);
            let semaphore = Arc::clone(&semaphore);
            let ratelimiter = Arc::clone(&ratelimiter);
            let network_acl = Arc::clone(&network_acl);
            let audit_log = Arc::clone(&audit_log);
            let identities = Arc::clone(&identities);
            let seed = identity_seed;
            tokio::spawn(async move {
                accept_loop(
                    idx,
                    n_listeners,
                    listener,
                    authorized,
                    policies,
                    semaphore,
                    ratelimiter,
                    network_acl,
                    audit_log,
                    identities,
                    seed,
                    handshake_timeout,
                )
                .await
            })
        })
        .collect();

    // Wait for any acceptor to return (normally indicates fatal
    // error). Use a JoinSet so we don't need futures_util.
    let mut set = tokio::task::JoinSet::new();
    for task in accept_tasks {
        set.spawn(task);
    }
    match set.join_next().await {
        Some(Ok(Ok(Ok(())))) => Ok(()),
        Some(Ok(Ok(Err(e)))) => Err(e),
        Some(Ok(Err(join_err))) => {
            Err(Error::Config(format!("acceptor task panicked: {join_err}")))
        }
        Some(Err(outer)) => Err(Error::Config(format!("JoinSet error: {outer}"))),
        None => Ok(()),
    }
}

/// Run a single accept loop. There are N of these when SO_REUSEPORT
/// is enabled (one per worker), or 1 otherwise. All share the same
/// authorization, ratelimit, and audit state via Arc.
#[allow(clippy::too_many_arguments)]
async fn accept_loop(
    idx: usize,
    n_listeners: usize,
    listener: TcpListener,
    authorized: Arc<AuthorizedKeys>,
    policies: Arc<ServerPolicies>,
    semaphore: Arc<Semaphore>,
    ratelimiter: Arc<ratelimit::RateLimiter>,
    network_acl: Arc<cidr::CidrPolicy>,
    audit_log: Arc<audit::AuditLog>,
    identities: Arc<identity_cap::IdentityRegistry>,
    identity_seed: [u8; 32],
    handshake_timeout: std::time::Duration,
) -> Result<()> {
    if n_listeners > 1 {
        tracing::debug!(acceptor_idx = idx, "acceptor #{idx} starting");
    }

    loop {
        let (sock, peer) = listener.accept().await?;
        let auth = Arc::clone(&authorized);
        let pol = Arc::clone(&policies);
        let sem = Arc::clone(&semaphore);
        let rl = Arc::clone(&ratelimiter);
        let acl = Arc::clone(&network_acl);
        let alog = Arc::clone(&audit_log);
        let idents = Arc::clone(&identities);
        let seed = identity_seed;

        // v1.3.0: pre-handshake CIDR gate. Runs *before* the rate
        // limiter so a deny-listed peer doesn't even consume a token.
        if let Some(reason) = acl.check(peer.ip()) {
            warn!(
                peer = %peer,
                reason = reason,
                event = "network_acl_reject",
                "rejected: network ACL"
            );
            let peer_str = peer.to_string();
            alog.record(audit::AuditEvent::RejectedCidr {
                peer: &peer_str,
                reason,
            });
            drop(sock);
            continue;
        }

        // v1.2.0: per-IP rate-limit gate. Runs BEFORE the global
        // semaphore so a single attacker can't exhaust max_connections.
        match rl.admit(peer.ip()) {
            ratelimit::Decision::Allow => {}
            ratelimit::Decision::Banned { until } => {
                let secs_left = until
                    .saturating_duration_since(std::time::Instant::now())
                    .as_secs();
                warn!(
                    peer = %peer,
                    ban_seconds_remaining = secs_left,
                    event = "ratelimit_banned",
                    "rejected: IP is banned"
                );
                let peer_str = peer.to_string();
                alog.record(audit::AuditEvent::RejectedBanned {
                    peer: &peer_str,
                    seconds_remaining: secs_left,
                });
                drop(sock);
                continue;
            }
            ratelimit::Decision::RateLimited => {
                warn!(
                    peer = %peer,
                    event = "ratelimit_rate",
                    "rejected: per-IP connect rate exceeded"
                );
                let peer_str = peer.to_string();
                alog.record(audit::AuditEvent::RejectedRate { peer: &peer_str });
                drop(sock);
                continue;
            }
        }

        let permit = match sem.try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(
                    peer = %peer,
                    event = "ratelimit_global",
                    "rejected: max_connections reached"
                );
                let peer_str = peer.to_string();
                alog.record(audit::AuditEvent::RejectedGlobal { peer: &peer_str });
                drop(sock);
                continue;
            }
        };
        // Audit: TCP accept admitted (pre-handshake).
        {
            let peer_str = peer.to_string();
            alog.record(audit::AuditEvent::Accepted { peer: &peer_str });
        }
        tokio::spawn(async move {
            let peer_str = peer.to_string();
            let mut sock = sock;
            // Authentication has a deadline; an authenticated management
            // session does not. Keep this task's global permit until the
            // subsequent session loop has actually ended.
            let outcome = tokio::time::timeout(
                handshake_timeout,
                authenticate_conn(&mut sock, seed, auth, &pol),
            )
            .await;
            match outcome {
                Ok(Ok(output)) => {
                    // Reset failures when authentication succeeds, rather
                    // than waiting for a potentially long-lived session.
                    rl.record_success(peer.ip());
                    if let Err(error) = handle_conn(
                        sock,
                        output,
                        pol,
                        idents,
                        Arc::clone(&alog),
                        peer_str.clone(),
                    )
                    .await
                    {
                        warn!(
                            peer = %peer,
                            error = %error,
                            "authenticated session ended with error"
                        );
                    }
                }
                Ok(Err(e)) => {
                    let just_banned = rl.record_failure(peer.ip());
                    if just_banned {
                        warn!(
                            peer = %peer,
                            event = "ratelimit_ban_imposed",
                            "IP banned after repeated handshake failures"
                        );
                        alog.record(audit::AuditEvent::BanImposed {
                            peer: &peer_str,
                            duration_seconds: cfg_ban_duration_seconds_static(),
                        });
                    }
                    let class = error_class(&e);
                    alog.record(audit::AuditEvent::HandshakeFail {
                        peer: &peer_str,
                        error_class: class,
                        fp: None, // we don't have it on failure path
                    });
                    warn!(peer = %peer, error = %e, "connection closed with error");
                }
                Err(_elapsed) => {
                    let just_banned = rl.record_failure(peer.ip());
                    if just_banned {
                        warn!(
                            peer = %peer,
                            event = "ratelimit_ban_imposed",
                            "IP banned after repeated handshake timeouts"
                        );
                        alog.record(audit::AuditEvent::BanImposed {
                            peer: &peer_str,
                            duration_seconds: cfg_ban_duration_seconds_static(),
                        });
                    }
                    warn!(
                        peer = %peer,
                        timeout_s = handshake_timeout.as_secs(),
                        event = "handshake_timeout",
                        "handshake did not complete in time"
                    );
                    alog.record(audit::AuditEvent::HandshakeTimeout {
                        peer: &peer_str,
                        seconds: handshake_timeout.as_secs(),
                    });
                }
            }
            drop(permit);
        });
    }
}

/// Helper: classify an `Error` for the audit log. We deliberately
/// emit a small, stable set of classes — the audit consumer parses
/// these.
fn error_class(e: &Error) -> &'static str {
    match e {
        Error::Unauthorized => "unauthorized",
        Error::Config(_) => "config",
        Error::Io(_) => "io",
        _ => "other",
    }
}

/// We need the configured ban duration in the spawn closure but
/// don't want to clone the whole config in. Stash via thread-local
/// at the top of run() — but for now, hardcode the lookup via
/// the same default the limiter uses. Wired through ratelimit
/// during refactor in v1.4.
fn cfg_ban_duration_seconds_static() -> u64 {
    // Mirrors the default in evelin_config; the audit value is
    // informational, not authoritative.
    300
}

async fn authenticate_conn(
    sock: &mut TcpStream,
    identity_seed: [u8; 32],
    authorized: Arc<AuthorizedKeys>,
    policies: &ServerPolicies,
) -> Result<HandshakeOutput> {
    sock.set_nodelay(true)?;

    // v4.0: build the server's v2 capability offer from config.
    // `None` (max_protocol_version == 1) ⇒ strict v1, byte-identical.
    let server_offer = build_server_offer(policies.max_protocol_version, policies.max_frame_kib);
    let accept_v2 = server_offer.is_some();
    let hc_buf = evelin_handshake::framing::read_hello_client(sock, accept_v2).await?;

    let identity = evelin_crypto::SigSecretKey::from_seed(&identity_seed);

    // A plain (unboxed) closure coerces to the `&dyn Fn` the
    // handshake API takes (`ClientAuthorizer`), so no per-connection
    // Box allocation is needed. `authorized` is unused afterwards, so
    // move it in directly instead of cloning the Arc.
    let authorize = move |fp: &[u8; 32]| {
        if authorized.contains(fp) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    };

    let (server_st, hs_bytes) =
        ServerHandshake::respond(identity, &hc_buf, &authorize, server_offer)?;

    use tokio::io::AsyncWriteExt;
    sock.write_all(&hs_bytes).await?;
    sock.flush().await?;

    let mut fin_buf = vec![0u8; FINISH_LEN];
    sock.read_exact(&mut fin_buf).await?;
    server_st.finalize(&fin_buf)
}

async fn handle_conn(
    sock: TcpStream,
    out: HandshakeOutput,
    policies: Arc<ServerPolicies>,
    identities: Arc<identity_cap::IdentityRegistry>,
    audit_log: Arc<audit::AuditLog>,
    peer_str: String,
) -> Result<()> {
    let peer_addr = sock.peer_addr()?;
    let peer_fp = out.peer_identity.fingerprint();
    let peer_fp_hex = hex::encode(peer_fp);
    info!(
        peer = %peer_addr,
        client_fingerprint = %peer_fp_hex,
        "handshake complete"
    );
    audit_log.record(audit::AuditEvent::HandshakeOk {
        peer: &peer_str,
        fp: &peer_fp_hex,
    });

    // v1.3.0: per-identity concurrency cap. Held for the lifetime
    // of this session task; drops on return.
    let _identity_slot = match identities.try_acquire(peer_fp) {
        Some(slot) => slot,
        None => {
            warn!(
                peer = %peer_addr,
                fp = %peer_fp_hex,
                cap = identities.cap(),
                event = "identity_cap_exceeded",
                "rejected: identity has reached concurrent-session cap"
            );
            audit_log.record(audit::AuditEvent::IdentityCap {
                peer: &peer_str,
                fp: &peer_fp_hex,
                cap: identities.cap(),
            });
            return Ok(()); // clean shutdown — not a handshake failure
        }
    };

    let (read_half, write_half) = sock.into_split();
    let mut sender = RecordSender::new(write_half, out.outbound);
    let mut receiver = RecordReceiver::new(read_half, out.inbound);
    // v4.0 (Sprint 4): apply the negotiated MAX_FRAME_LOG2. Both
    // peers derived the same value from their transcript-bound
    // offers; v1 connections negotiate nothing and keep the default.
    if let Some(bytes) = out.negotiated.max_frame_bytes() {
        sender.set_max_frame_len(bytes);
        receiver.set_max_frame_len(bytes);
    }

    // Start the multiplexer. This spawns the reader/writer
    // tasks; we just need to drain inbound channel-opens.
    let (mux, mut inbound, _tasks) =
        Mux::spawn_with_channel_limit(sender, receiver, policies.max_concurrent_channels)
            .map_err(|error| Error::Config(format!("channel limits: {error}")))?;
    // A mux slot bounds its queues, while this shared budget also bounds
    // handlers before acceptance and reverse sockets waiting for OpenOk.
    let task_budget = Arc::new(Semaphore::new(policies.max_concurrent_channels));

    // v1.3.0: per-session rate buckets. Owned here, mutated
    // through &mut as channel-opens arrive. Local to this session;
    // drops with it.
    let mut session_buckets = session_rate::SessionRateBuckets::new(policies.session_rate);

    while let Some(open) = inbound.recv().await {
        if !fixed_export_channel_allowed(policies.fixed_export_only, &open.channel_type) {
            warn!(
                channel_type = %open.channel_type,
                "rejecting non-export channel on dedicated fixed-export server"
            );
            let _ = mux.reject_inbound(open.peer_id, 1, "channel denied").await;
            drop(open.reply);
            continue;
        }

        // Classify the request kind for rate-limiting purposes.
        let req_kind = classify_request_kind(&open.channel_type);
        if let Some(kind) = req_kind {
            if !session_buckets.take(kind) {
                warn!(
                    peer = %peer_addr,
                    fp = %peer_fp_hex,
                    request = %kind.as_str(),
                    event = "session_rate_limit",
                    "rejected channel-open: per-session rate limit"
                );
                audit_log.record(audit::AuditEvent::SessionRate {
                    peer: &peer_str,
                    fp: &peer_fp_hex,
                    kind: kind.as_str(),
                });
                let _ = mux
                    .reject_inbound(open.peer_id, 4, "per-session rate limit")
                    .await;
                drop(open.reply);
                continue;
            }
        }

        let task_slot = match task_budget.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                let _ = mux
                    .reject_inbound(open.peer_id, 4, "concurrent channel task limit")
                    .await;
                drop(open.reply);
                continue;
            }
        };
        let mux2 = mux.clone();
        let pol = Arc::clone(&policies);
        let reverse_budget = task_budget.clone();
        tokio::spawn(async move {
            let _task_slot = task_slot;
            dispatch_inbound(mux2, open, pol, peer_fp, reverse_budget).await;
        });
    }

    info!(peer = %peer_addr, "client disconnected");
    Ok(())
}

/// Map a channel type string to its rate-limited kind. Returns
/// `None` for channel types that aren't rate-limited.
fn classify_request_kind(channel_type: &str) -> Option<session_rate::RequestKind> {
    match channel_type {
        "session" => Some(session_rate::RequestKind::Exec),
        "direct-tcpip" => Some(session_rate::RequestKind::Forward),
        t if t == evelin_session::reverse_forward::REVERSE_FORWARD_CHANNEL_TYPE => {
            Some(session_rate::RequestKind::Forward)
        }
        t if t == FILECOPY_CHANNEL_TYPE => Some(session_rate::RequestKind::Filecopy),
        #[cfg(unix)]
        t if t == FIXED_EXPORT_CHANNEL_TYPE => Some(session_rate::RequestKind::Filecopy),
        _ => None,
    }
}

fn fixed_export_channel_allowed(fixed_export_only: bool, channel_type: &str) -> bool {
    if !fixed_export_only {
        return true;
    }
    #[cfg(unix)]
    {
        channel_type == FIXED_EXPORT_CHANNEL_TYPE
    }
    #[cfg(not(unix))]
    {
        let _ = channel_type;
        false
    }
}

async fn dispatch_inbound(
    mux: Mux,
    open: InboundOpen,
    policies: Arc<ServerPolicies>,
    peer_fingerprint: [u8; 32],
    task_budget: Arc<Semaphore>,
) {
    #[cfg(not(unix))]
    let _ = peer_fingerprint;
    let ch_type = open.channel_type.clone();
    if !fixed_export_channel_allowed(policies.fixed_export_only, &ch_type) {
        let _ = mux.reject_inbound(open.peer_id, 1, "channel denied").await;
        drop(open.reply);
        return;
    }
    match ch_type.as_str() {
        "session" => serve_session(mux, open, policies).await,
        "direct-tcpip" => serve_direct_tcpip(mux, open, &policies.forward).await,
        t if t == FILECOPY_CHANNEL_TYPE => {
            if let Err(e) = dispatch_filecopy(&mux, open, &policies.filecopy).await {
                warn!(error = %e, "filecopy channel ended with error");
            }
        }
        #[cfg(unix)]
        t if t == FIXED_EXPORT_CHANNEL_TYPE => {
            let request = match decode_fixed_export_open(&open.params) {
                Ok(request) => request,
                Err(_) => {
                    let _ = mux
                        .reject_inbound(open.peer_id, 1, "fixed export denied")
                        .await;
                    drop(open.reply);
                    return;
                }
            };
            let (exporter, _permit) = match policies.fixed_export.admit(&request, &peer_fingerprint)
            {
                Ok(admission) => admission,
                Err(fixed_export_policy::FixedExportAdmissionError::PolicyDenied) => {
                    let _ = mux
                        .reject_inbound(open.peer_id, 1, "fixed export denied")
                        .await;
                    drop(open.reply);
                    return;
                }
                Err(fixed_export_policy::FixedExportAdmissionError::Busy) => {
                    let _ = mux
                        .reject_inbound(open.peer_id, 4, "fixed export busy")
                        .await;
                    drop(open.reply);
                    return;
                }
            };
            let spec = FixedExportServerSpec {
                socket_path: exporter.socket_path.clone(),
                backend_identity: exporter
                    .backend_identity
                    .expect("enabled fixed exporter has pinned backend identity"),
                format: exporter.format,
                definition_sha256: exporter.definition_sha256,
                max_bytes: exporter.max_bytes,
                ready_timeout: exporter.ready_timeout,
                idle_timeout: exporter.idle_timeout,
                max_runtime: exporter.max_runtime,
                commit_timeout: exporter.commit_timeout,
            };
            if let Err(error) = serve_fixed_export(mux, open, request, spec).await {
                warn!(error = %error, "fixed-export channel ended with error");
            }
        }
        t if t == evelin_session::reverse_forward::REVERSE_FORWARD_CHANNEL_TYPE => {
            serve_reverse_forward(mux, open, &policies.reverse_forward, task_budget).await;
        }
        other => {
            warn!(channel_type = %other, "rejecting unknown channel type");
            let _ = mux
                .reject_inbound(open.peer_id, 3, "unknown channel type")
                .await;
            drop(open.reply);
        }
    }
}

async fn serve_reverse_forward(
    mux: Mux,
    open: InboundOpen,
    policy: &evelin_session::reverse_forward::ReverseForwardPolicy,
    task_budget: Arc<Semaphore>,
) {
    use evelin_session::reverse_forward::decode_bind;
    let (bind_host, bind_port) = match decode_bind(&open.params) {
        Ok(b) => b,
        Err(_) => {
            let _ = mux
                .reject_inbound(open.peer_id, 7, "malformed reverse-forward params")
                .await;
            drop(open.reply);
            return;
        }
    };
    if !policy.permits(&bind_host, bind_port) {
        let _ = mux
            .reject_inbound(open.peer_id, 1, "reverse-forward not on allow list")
            .await;
        drop(open.reply);
        return;
    }
    let handle = match mux.accept_inbound(open.peer_id, vec![]).await {
        Ok(h) => h,
        Err(e) => {
            warn!(error = %e, "failed to accept reverse-forward");
            drop(open.reply);
            return;
        }
    };
    drop(open.reply);
    if let Err(e) = evelin_session::reverse_forward::run_reverse_forward_server_with_budget(
        mux,
        handle,
        bind_host,
        bind_port,
        policy,
        task_budget,
    )
    .await
    {
        warn!(error = %e, "reverse-forward ended with error");
    }
}

async fn serve_session(mux: Mux, open: InboundOpen, policies: Arc<ServerPolicies>) {
    let handle = match mux.accept_inbound(open.peer_id, vec![]).await {
        Ok(h) => h,
        Err(e) => {
            warn!(error = %e, "failed to accept session");
            drop(open.reply);
            return;
        }
    };
    drop(open.reply);

    // The session dispatcher owns the first request so exec, agent
    // forwarding, and PTY policy all take the same path. In
    // particular, keep shell_login_user attached to the PTY handoff;
    // bypassing this dispatcher would spawn the configured shell as
    // the Evelin server uid instead of the requested login user.
    let allow = policies.exec.clone();
    let scfg = SessionConfig {
        allow_agent_forward: policies.allow_agent_forward,
        allow_shell: policies.shell_enabled,
        shell_command: policies.shell_command.clone(),
        shell_args: policies.shell_args.clone(),
        shell_login_user: policies.shell_login_user.clone(),
    };
    if let Err(e) = handle_session_server(mux, handle, allow, scfg).await {
        warn!(error = %e, "session ended with error");
    }
}

async fn serve_direct_tcpip(mux: Mux, open: InboundOpen, policy: &ForwardPolicy) {
    use evelin_channel::params::DirectTcpip;
    let target = match DirectTcpip::decode(&open.params) {
        Ok(t) => t,
        Err(_) => {
            let _ = mux
                .reject_inbound(open.peer_id, 7, "malformed direct-tcpip params")
                .await;
            drop(open.reply);
            return;
        }
    };
    let handle = match mux.accept_inbound(open.peer_id, vec![]).await {
        Ok(h) => h,
        Err(e) => {
            warn!(error = %e, "failed to accept direct-tcpip");
            drop(open.reply);
            return;
        }
    };
    drop(open.reply);
    if let Err(e) = handle_direct_tcpip_server(mux, handle, target, policy).await {
        warn!(error = %e, "direct-tcpip ended with error");
    }
}

#[cfg(test)]
mod tests_check {
    #[test]
    fn concurrency_limits_preserve_omitted_default_and_reject_invalid_counts() {
        let mut cfg = make_minimal_cfg(Path::new("identity.key"), Path::new("authorized_keys"));
        assert_eq!(
            cfg.limits.max_concurrent_channels,
            evelin_channel::mux::DEFAULT_MAX_CONCURRENT_CHANNELS
        );
        assert!(validate_connection_limits(&cfg).is_ok());
        for invalid in [0, Semaphore::MAX_PERMITS + 1] {
            cfg.limits.max_concurrent_channels = invalid;
            assert!(validate_connection_limits(&cfg).is_err());
            cfg.limits.max_concurrent_channels = 2;
            cfg.limits.max_connections = invalid;
            assert!(validate_connection_limits(&cfg).is_err());
            cfg.limits.max_connections = 64;
        }
        assert!(validate_connection_limits(&cfg).is_ok());
    }

    use super::*;
    use std::io::Write;
    use std::path::Path;

    fn write_temp(name: &str, contents: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::Builder::new()
            .prefix(name)
            .tempfile()
            .expect("temp");
        f.write_all(contents.as_bytes()).expect("write");
        f
    }

    fn make_minimal_cfg(identity_key: &Path, authorized_keys: &Path) -> ServerConfig {
        let toml = format!(
            r#"
bind = "0.0.0.0:7222"
identity_key = "{}"
authorized_keys = "{}"
log_format = "text"
log_level = "info"
"#,
            identity_key.display(),
            authorized_keys.display()
        );
        let f = write_temp("evelin-srvcfg-", &toml);
        ServerConfig::load(f.path()).expect("load")
    }

    fn fixed_export_security_cfg() -> ServerConfig {
        let mut cfg = make_minimal_cfg(
            Path::new("/nonexistent/id.key"),
            Path::new("/nonexistent/authorized_keys"),
        );
        cfg.fixed_export.enabled = true;
        cfg.seccomp.mode = "off".into();
        cfg
    }

    fn assert_fixed_export_security_rejected(cfg: &ServerConfig) {
        assert!(
            validate_fixed_export_security_configuration(cfg).is_err(),
            "unsafe generic channel configuration must fail closed"
        );
    }

    #[test]
    fn fixed_export_rejects_shell_mode_that_skips_landlock() {
        let mut cfg = fixed_export_security_cfg();
        cfg.shell.enable = true;
        let result = validate_fixed_export_security_configuration(&cfg);
        assert!(result.is_err());
        assert!(format!("{}", result.unwrap_err()).contains("Landlock"));
    }

    #[test]
    fn fixed_export_rejects_init_before_identity_creation() {
        let cfg = fixed_export_security_cfg();
        let error = validate_fixed_export_startup_mode(&cfg, true)
            .expect_err("fixed-export --init must fail closed");
        assert!(error.to_string().contains("forbids --init"));
        assert!(validate_fixed_export_startup_mode(&cfg, false).is_ok());

        let mut ordinary = cfg;
        ordinary.fixed_export.enabled = false;
        assert!(validate_fixed_export_startup_mode(&ordinary, true).is_ok());
    }

    #[test]
    fn fixed_export_rejects_writable_audit_directory() {
        let mut cfg = fixed_export_security_cfg();
        cfg.audit_log.path = Some("/var/log/evelin/audit.log".into());
        let error = validate_fixed_export_security_configuration(&cfg).unwrap_err();
        assert!(error.to_string().contains("audit_log.path"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn audit_configuration_rejects_shared_identity_directory_without_creating_files() {
        let directory = tempfile::tempdir().unwrap();
        let mut cfg = fixed_export_security_cfg();
        cfg.fixed_export.enabled = false;
        cfg.identity_key = directory.path().join("identity.key");
        cfg.authorized_keys = directory.path().join("authorized_keys");
        cfg.audit_log.path = Some(directory.path().join("audit.log"));
        assert!(prepare_audit_configuration(cfg, &directory.path().join("server.toml")).is_err());
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn ordinary_instances_preserve_shell_compatibility() {
        let mut cfg = fixed_export_security_cfg();
        cfg.fixed_export.enabled = false;
        cfg.shell.enable = true;
        cfg.exec.allow.push("/bin/true".into());
        cfg.forward.allow.push("127.0.0.1:1".into());
        cfg.filecopy.allow_download = true;
        cfg.reverse_forward.allow.push("127.0.0.1:1".into());
        cfg.agent_forward.enable = true;
        cfg.seccomp.mode = "kill".into();
        assert!(validate_fixed_export_security_configuration(&cfg).is_ok());
    }

    #[test]
    fn fixed_export_rejects_every_generic_channel() {
        let baseline = fixed_export_security_cfg();

        let mut cfg = baseline.clone();
        cfg.exec.allow.push("/bin/true".into());
        assert_fixed_export_security_rejected(&cfg);

        let mut cfg = baseline.clone();
        cfg.forward.allow.push("127.0.0.1:1".into());
        assert_fixed_export_security_rejected(&cfg);

        let mut cfg = baseline.clone();
        cfg.forward.wildcards = true;
        assert_fixed_export_security_rejected(&cfg);

        let mut cfg = baseline.clone();
        cfg.filecopy.roots.push("/srv/export".into());
        assert_fixed_export_security_rejected(&cfg);

        let mut cfg = baseline.clone();
        cfg.filecopy.allow_download = true;
        assert_fixed_export_security_rejected(&cfg);

        let mut cfg = baseline.clone();
        cfg.filecopy.allow_upload = true;
        assert_fixed_export_security_rejected(&cfg);

        let mut cfg = baseline.clone();
        cfg.filecopy.max_file_size = 1;
        assert_fixed_export_security_rejected(&cfg);

        let mut cfg = baseline.clone();
        cfg.reverse_forward.allow.push("127.0.0.1:1".into());
        assert_fixed_export_security_rejected(&cfg);

        let mut cfg = baseline;
        cfg.agent_forward.enable = true;
        assert_fixed_export_security_rejected(&cfg);
    }

    #[cfg(unix)]
    #[test]
    fn fixed_export_runtime_gate_rejects_all_non_export_channel_types() {
        for channel_type in [
            "session",
            "direct-tcpip",
            FILECOPY_CHANNEL_TYPE,
            evelin_session::reverse_forward::REVERSE_FORWARD_CHANNEL_TYPE,
            evelin_session::agent::AGENT_CHANNEL_TYPE,
            "unknown-extension@invalid",
        ] {
            assert!(
                !fixed_export_channel_allowed(true, channel_type),
                "dedicated fixed-export gate admitted {channel_type}"
            );
            assert!(fixed_export_channel_allowed(false, channel_type));
        }
        assert!(fixed_export_channel_allowed(
            true,
            FIXED_EXPORT_CHANNEL_TYPE
        ));
    }

    #[test]
    fn fixed_export_runtime_gate_precedes_rate_and_task_dispatch() {
        let source = include_str!("main.rs");
        let loop_start = source
            .find("while let Some(open) = inbound.recv().await")
            .expect("channel receive loop");
        let loop_end = source[loop_start..]
            .find("info!(peer = %peer_addr, \"client disconnected\")")
            .map(|offset| loop_start + offset)
            .expect("channel receive loop end");
        let receive_loop = &source[loop_start..loop_end];
        let dedicated_gate = receive_loop
            .find("fixed_export_channel_allowed")
            .expect("dedicated fixed-export gate");
        let rate_classification = receive_loop
            .find("classify_request_kind")
            .expect("rate classification");
        let task_spawn = receive_loop.find("tokio::spawn").expect("task dispatch");
        assert!(dedicated_gate < rate_classification);
        assert!(dedicated_gate < task_spawn);
    }

    #[test]
    fn reverse_forward_uses_the_forwarding_rate_bucket() {
        assert_eq!(
            classify_request_kind(evelin_session::reverse_forward::REVERSE_FORWARD_CHANNEL_TYPE),
            Some(session_rate::RequestKind::Forward)
        );
    }

    #[test]
    fn production_runtime_build_remains_after_pre_runtime_gate() {
        let source = include_str!("main.rs");
        let main_start = source
            .find("fn main() -> Result<()>")
            .expect("main function");
        let main_end = source[main_start..]
            .find("/// Bundle of operator-facing policies")
            .map(|offset| main_start + offset)
            .expect("end of main function");
        let production_main = &source[main_start..main_end];
        let preparation = production_main
            .find("prepare_startup_config(cfg)?")
            .expect("startup configuration preparation");
        let runtime = production_main
            .find("prepared.build_runtime()?")
            .expect("runtime builder consuming prepared configuration");
        assert!(
            preparation < runtime,
            "Tokio runtime must be created after startup preparation"
        );
        let forbidden_literal = ["FixedExportPreRuntimeSandbox", " {"].concat();
        assert!(
            !source.contains(&forbidden_literal),
            "main must not construct the sandbox module's sealed proof"
        );
    }

    #[test]
    fn ordinary_config_uses_explicit_compatibility_variant() {
        let ak = write_temp("evelin-ak-", "");
        let cfg = make_minimal_cfg(Path::new("/nonexistent/id.key"), ak.path());
        assert!(matches!(
            prepare_startup_config(cfg).expect("ordinary startup preparation"),
            PreparedStartupConfig::Compatibility(_)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fixed_export_linux_configuration_requires_runtime_probe() {
        let baseline = fixed_export_security_cfg();
        assert!(validate_fixed_export_security_configuration(&baseline).is_ok());

        let mut cfg = baseline.clone();
        cfg.seccomp.mode = "log".into();
        assert_fixed_export_security_rejected(&cfg);

        let mut cfg = baseline;
        cfg.seccomp.mode = "kill".into();
        assert_fixed_export_security_rejected(&cfg);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn fixed_export_is_rejected_off_linux() {
        assert_fixed_export_security_rejected(&fixed_export_security_cfg());
    }

    #[test]
    fn check_rejects_unparseable_bind() {
        let id_dir = tempfile::tempdir().unwrap();
        let id = id_dir.path().join("id.key");
        let _ = generate_identity_file(&id);
        let ak = write_temp("evelin-ak-", "");
        let mut cfg = make_minimal_cfg(&id, ak.path());
        cfg.bind = "not-a-bind".into();
        let r = run_check(&cfg, false);
        assert!(r.is_err(), "expected Err, got {r:?}");
        let msg = format!("{}", r.unwrap_err());
        assert!(msg.contains("does not parse"), "unexpected msg: {msg}");
    }

    #[test]
    fn check_rejects_missing_identity_when_no_init() {
        let ak = write_temp("evelin-ak-", "");
        let cfg = make_minimal_cfg(Path::new("/nonexistent/id.key"), ak.path());
        let r = run_check(&cfg, false);
        assert!(r.is_err(), "expected Err");
        let msg = format!("{}", r.unwrap_err());
        assert!(msg.contains("does not exist"), "unexpected msg: {msg}");
    }

    #[test]
    fn check_accepts_missing_identity_when_init() {
        let ak = write_temp("evelin-ak-", "");
        let cfg = make_minimal_cfg(Path::new("/nonexistent/id.key"), ak.path());
        let r = run_check(&cfg, true);
        assert!(r.is_ok(), "expected Ok with --init, got {r:?}");
    }

    #[test]
    fn check_accepts_valid_config() {
        let id_dir = tempfile::tempdir().unwrap();
        let id = id_dir.path().join("id.key");
        let _ = generate_identity_file(&id).expect("generate");
        let ak = write_temp("evelin-ak-", "");
        let cfg = make_minimal_cfg(&id, ak.path());
        let r = run_check(&cfg, false);
        assert!(r.is_ok(), "expected Ok, got {r:?}");
    }

    #[test]
    fn check_rejects_bad_seccomp_mode() {
        let id_dir = tempfile::tempdir().unwrap();
        let id = id_dir.path().join("id.key");
        let _ = generate_identity_file(&id);
        let ak = write_temp("evelin-ak-", "");
        let mut cfg = make_minimal_cfg(&id, ak.path());
        cfg.seccomp.mode = "panic".into();
        let r = run_check(&cfg, false);
        assert!(r.is_err(), "expected Err");
        let msg = format!("{}", r.unwrap_err());
        assert!(msg.contains("seccomp"), "unexpected msg: {msg}");
    }
}
