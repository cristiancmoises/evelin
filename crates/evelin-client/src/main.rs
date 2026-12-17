// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Evelin client.
//
// Subcommands (each opens a fresh handshake-multiplexed session):
//
//   evelin-client pipe                 — bridge stdin/stdout
//                                         through a "session" + exec.
//                                         Backwards-compat default
//                                         when no subcommand is given.
//   evelin-client exec <cmd...>        — run a single command on
//                                         the server, stream stdout
//                                         back, propagate exit code.
//   evelin-client shell                — interactive shell with
//                                         PTY (server must be built
//                                         and configured for shell).
//   evelin-client cp <src> <dst>       — file copy. Either src or
//                                         dst may be `remote:/path`;
//                                         the other is local.
//   evelin-client forward -L lp:rh:rp  — local TCP port forward.
//                                         Binds 127.0.0.1:lp,
//                                         each accept opens a
//                                         direct-tcpip channel
//                                         to rh:rp on the server.
//
// Common flags: --config, --addr, --connect-timeout.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(target_os = "linux")]
mod fixed_export_sandbox;
#[cfg(test)]
mod handshake_tests;
mod progress;
mod raw_term;

#[cfg(target_os = "linux")]
use clap::ValueEnum;
use clap::{Parser, Subcommand};
use evelin_channel::params::{DirectTcpip, ExecRequest, ExitStatus, ForwardedTcpip, PtyRequest};
use evelin_channel::{InboundOpen, Mux};
use evelin_config::ClientConfig;
use evelin_core::{Error, Result};
use evelin_handshake::{Capabilities, ClientHandshake, cap, log2_for_kib};

/// Build the client's protocol-v2 capability offer from config, or
/// `None` for protocol v1 (the byte-identical default).
///
/// v4.0 Sprint 3: the negotiated capabilities are computed and
/// exposed by the handshake, but do not yet gate record-layer
/// behaviour — `MAX_FRAME_LOG2` actually clamping the record layer
/// is the next sprint. The client still advertises a frame
/// preference so the negotiation is meaningful end-to-end and so
/// servers see a real offer.
/// Build the client's protocol-v2 capability offer from config.
/// v4.1: the advertised max accept frame comes from `max_frame_kib`
/// (validated before connecting); the negotiated `min` gates the
/// record layer on both ends (since v4.0.0/dev.4).
fn build_client_offer(max_protocol_version: u16, max_frame_kib: u32) -> Option<Capabilities> {
    if max_protocol_version < 2 {
        return None;
    }
    // validate_protocol_settings ran before any connection; a
    // failure here is a programming error, not an input error.
    let log2 = log2_for_kib(max_frame_kib).expect("max_frame_kib validated at startup");
    let mut c = Capabilities::new();
    c.set_u8(cap::MAX_FRAME_LOG2, log2)
        .expect("two-entry offer is within capability limits");
    c.set_flag(cap::REKEY)
        .expect("two-entry offer is within capability limits");
    Some(c)
}

/// v4.1: validate the protocol-negotiation settings once, before
/// any connection. Mirrors the server's `run_check` (which the
/// client binary does not have): `max_protocol_version` must be 1
/// or 2 (closes dev.3 R-2 — previously any value ≥ 2 silently
/// offered v2), and `max_frame_kib` must be a power of two in
/// [16, 1024] (no silent rounding).
fn validate_protocol_settings(max_protocol_version: u16, max_frame_kib: u32) -> Result<()> {
    if max_protocol_version == 0 || max_protocol_version > 2 {
        return Err(Error::Config(format!(
            "max_protocol_version must be 1 or 2, got {max_protocol_version}"
        )));
    }
    if log2_for_kib(max_frame_kib).is_none() {
        return Err(Error::Config(format!(
            "max_frame_kib must be a power of two in [16, 1024], got {max_frame_kib}"
        )));
    }
    Ok(())
}
use evelin_keys::load_identity_file;
use evelin_record::{RecordReceiver, RecordSender};
// v2.5: client_upload / client_download accessed via fully-qualified
// path through the _with_progress wrappers; bare imports unused.
use evelin_session::reverse_forward::{
    REVERSE_FORWARD_CHANNEL_TYPE, encode_bind, handle_inbound_forwarded_tcpip_client,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "evelin-client",
    about = "Evelin client (post-quantum)",
    version
)]
struct Args {
    /// Path to the client config TOML.
    #[arg(short, long)]
    config: PathBuf,

    /// Increase verbosity (repeatable), like `ssh -v`. By default the
    /// client is quiet — only warnings and errors are shown, so an
    /// interactive shell looks like `ssh user@host`. `-v` shows the
    /// connection lifecycle (handshake, negotiated frame size, shell
    /// open) at INFO, `-vv` adds DEBUG, `-vvv` adds TRACE. Overridden
    /// by the `RUST_LOG` environment variable when set.
    #[arg(short = 'v', long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Quiet: show errors only, and silence the `cp` progress bar and
    /// summary. Like `ssh -q` / `scp -q`. Mutually exclusive with -v.
    #[arg(short = 'q', long, global = true, conflicts_with = "verbose")]
    quiet: bool,

    /// Override server_addr from config.
    #[arg(long)]
    addr: Option<String>,

    /// Connection timeout, in seconds.
    #[arg(long, default_value_t = 10)]
    connect_timeout: u64,

    /// Jump-host address (`host:port`) — equivalent of
    /// `ssh -J`. The client opens an Evelin tunnel to this
    /// jump host first, then nests a second Evelin handshake
    /// over a `direct-tcpip` channel to the configured
    /// `server_addr`. Both endpoints' fingerprints come from
    /// the configured `known_hosts` file (or `client.toml`
    /// `server_fingerprint` for the final destination).
    ///
    /// The jump host's expected fingerprint is looked up by
    /// `--jump` value in `known_hosts`. There is no separate
    /// trust store for jump hosts.
    #[arg(short = 'J', long)]
    jump: Option<String>,

    /// External proxy command — equivalent of OpenSSH's
    /// `ProxyCommand`. The given shell command is launched
    /// and its stdin/stdout become the transport for the
    /// Evelin handshake. Use this for HTTP CONNECT proxies,
    /// jumphosts via SSH, corporate-network tunneling tools,
    /// or anything else that gives you a byte-pipe to the
    /// server.
    ///
    /// The command runs through `/bin/sh -c`, with these
    /// environment variables substituted *by the shell* (not
    /// by Evelin):
    ///   $EVELIN_HOST → the host portion of server_addr
    ///   $EVELIN_PORT → the port portion of server_addr
    ///
    /// Example: --proxy-command 'corkscrew proxy.example 8080 $EVELIN_HOST $EVELIN_PORT'
    ///
    /// Mutually exclusive with --jump. The transport is the
    /// command's stdio; if the command exits, the connection
    /// drops. The command's stderr is forwarded to the
    /// client's stderr unchanged for debugging.
    #[arg(long, conflicts_with = "jump")]
    proxy_command: Option<String>,

    /// Forward the local Evelin agent. SSH `-A` analog. When
    /// set, after the session opens (for `exec` or `shell`)
    /// the client sends `forward-agent@evelin.securityops.co`
    /// on the session and accepts inbound
    /// `auth-agent@evelin.securityops.co` channels, routing
    /// each to the local agent's Unix socket.
    ///
    /// The local agent socket path is taken from the
    /// `EVELIN_AUTH_SOCK` environment variable. If that's
    /// unset the flag is rejected with a clear error.
    #[arg(short = 'A', long)]
    forward_agent: bool,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Bridge stdin/stdout through an exec channel.
    Pipe {
        /// What to run on the server.
        #[arg(long)]
        command: Option<String>,
    },

    /// Run one command on the server, stream output, propagate
    /// the remote exit code.
    Exec {
        /// Command line. Must be on the server's exec allow list.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 1..)]
        argv: Vec<String>,
    },

    /// Interactive shell with PTY.
    Shell {
        /// Override TERM environment.
        #[arg(long, default_value = "xterm-256color")]
        term: String,
        #[arg(long, default_value_t = 80)]
        cols: u16,
        #[arg(long, default_value_t = 24)]
        rows: u16,
    },

    /// Copy a file. Either src or dst must be `remote:/abs/path`.
    Cp {
        src: String,
        dst: String,
        /// File mode (octal) for uploads. 0 = let the server use 0644.
        #[arg(long, default_value_t = 0)]
        mode: u32,

        /// Resume an interrupted upload. The server must
        /// already have a `.evelin.partial` file for this
        /// destination from a previous attempt; the local
        /// source's first `--resume-from-bytes` bytes are
        /// hashed and compared to the server's prefix
        /// constant-time. On match, the upload continues from
        /// that offset.
        #[arg(long)]
        resume: bool,

        /// Byte offset to resume from. Required with --resume;
        /// must be at most the local file's size. The operator
        /// is responsible for knowing this value (typically:
        /// the size of the partial file the server has).
        #[arg(long, default_value_t = 0)]
        resume_from_bytes: u64,
    },

    /// Receive one server-defined export into a new local file.
    ///
    /// Linux only. The server chooses the producer; this command cannot send a
    /// remote command, path, argument, environment value, or credential.
    #[cfg(target_os = "linux")]
    FixedExport {
        /// Server-owned exporter identifier.
        #[arg(long)]
        producer_id: String,

        /// New local destination. Existing files and symlinks are refused.
        #[arg(long)]
        destination: PathBuf,

        /// SHA-256 of the exact server-side exporter definition.
        #[arg(long)]
        definition_sha256: String,

        /// Hard maximum accepted output size.
        #[arg(long)]
        max_bytes: u64,

        /// Exact expected output format. This also fixes the local validator's
        /// argument vector; no validator arguments are accepted from the CLI.
        #[arg(long, value_enum, default_value_t = FixedExportCliFormat::PostgresqlCustom)]
        format: FixedExportCliFormat,

        /// Local root-owned PostgreSQL validator. Required for
        /// postgresql-custom and forbidden for forgejo-tar-pax.
        #[arg(long)]
        validator_program: Option<PathBuf>,

        #[arg(long, default_value_t = 10)]
        open_timeout_seconds: u64,

        #[arg(long, default_value_t = 300)]
        idle_timeout_seconds: u64,

        #[arg(long, default_value_t = 21_600)]
        max_runtime_seconds: u64,

        #[arg(long, default_value_t = 240)]
        validator_timeout_seconds: u64,

        #[arg(long, default_value_t = 30)]
        commit_timeout_seconds: u64,
    },

    /// Local TCP port forward (-L style).
    Forward {
        /// `local_port:remote_host:remote_port`.
        #[arg(short = 'L', long)]
        local: String,
    },

    /// Reverse TCP port forward (SSH `-R`).
    ///
    /// Asks the server to bind a port and tunnel incoming
    /// connections back to a local destination of the client's
    /// choice.
    ReverseForward {
        /// `remote_bind_port:local_host:local_port` (default
        /// remote bind interface is 127.0.0.1).
        #[arg(short = 'R', long)]
        remote: String,

        /// Override the remote bind interface. Defaults to
        /// 127.0.0.1.
        #[arg(long, default_value = "127.0.0.1")]
        bind_host: String,
    },

    /// Dynamic SOCKS5 proxy (SSH `-D`).
    ///
    /// Binds a local port that speaks SOCKS5; every accepted
    /// connection opens a `direct-tcpip` channel to the server
    /// for whichever destination the SOCKS client requested.
    /// Equivalent to `ssh -D <port>`.
    Socks {
        /// Local port to bind for SOCKS5.
        #[arg(short = 'D', long)]
        port: u16,

        /// Local bind host. Defaults to 127.0.0.1 — the v0.1
        /// client refuses other binds for safety.
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
    },

    /// Add a host fingerprint to the known_hosts file.
    /// Equivalent of editing `~/.ssh/known_hosts` manually.
    /// Does NOT connect to the server.
    Trust {
        /// `host:port` to register.
        #[arg(long)]
        addr: String,

        /// 64-char hex fingerprint to associate. Get it via
        /// `evelin-keyscan`, then verify out of band before
        /// running this command.
        #[arg(long)]
        fingerprint: String,

        /// Optional human comment.
        #[arg(long, default_value = "")]
        comment: String,
    },

    /// List entries in the known_hosts file.
    KnownHosts,

    /// Send your client's public-key fingerprint to a remote
    /// admin so they can add it to the server's authorized_keys.
    /// Equivalent of `ssh-copy-id`, but since the server has
    /// no setuid mechanism we just emit the line you'd paste —
    /// safe to share by chat or email.
    PrintAuthLine {
        /// Optional comment to attach.
        #[arg(long, default_value = "")]
        comment: String,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FixedExportCliFormat {
    PostgresqlCustom,
    ForgejoTarPax,
}

/// Map the CLI verbosity flags to a tracing filter, SSH-style.
/// Default (no flags) is `warn` so a successful connection prints
/// nothing but the remote session itself.
fn verbosity_level(verbose: u8, quiet: bool) -> &'static str {
    if quiet {
        "error"
    } else {
        match verbose {
            0 => "warn",
            1 => "info",
            2 => "debug",
            _ => "trace",
        }
    }
}

fn install_logging(format: &str, filter: &str) {
    use tracing_subscriber::EnvFilter;
    // A non-empty `RUST_LOG` wins, so power users keep full control;
    // otherwise use the level derived from -v/-q. (We must check the
    // var explicitly: `try_from_default_env` returns an empty filter
    // that suppresses everything when `RUST_LOG` is unset, which would
    // swallow the -v output.)
    let env = match std::env::var("RUST_LOG") {
        Ok(v) if !v.trim().is_empty() => {
            EnvFilter::try_new(&v).unwrap_or_else(|_| EnvFilter::new(filter))
        }
        _ => EnvFilter::new(filter),
    };
    // Always write to stderr so subcommand stdout (piped command
    // output, `cp` data) stays clean — this applies to json too,
    // which previously leaked structured logs onto stdout.
    let builder = tracing_subscriber::fmt()
        .with_env_filter(env)
        .with_writer(std::io::stderr);
    match format {
        "json" => {
            builder.json().init();
        }
        _ => {
            builder.init();
        }
    }
}

enum PreparedClientStartup {
    /// Existing behavior for every command except fixed-export. No sandbox
    /// enforcement claim is attached to this variant.
    Compatibility { args: Args, config: ClientConfig },
    #[cfg(target_os = "linux")]
    FixedExport {
        args: Args,
        config: ClientConfig,
        connection: Box<PreparedConnectionSecurity>,
        sandbox: fixed_export_sandbox::FixedExportPreRuntimeSandbox,
    },
}

struct PreparedJumpSecurity {
    identity: evelin_crypto::SigSecretKey,
    expected_fingerprint: [u8; 32],
}

struct PreparedConnectionSecurity {
    identity: evelin_crypto::SigSecretKey,
    expected_fingerprint: [u8; 32],
    jump: Option<PreparedJumpSecurity>,
}

struct PreparedClientRuntime {
    args: Args,
    config: ClientConfig,
    connection: Option<Box<PreparedConnectionSecurity>>,
    runtime: tokio::runtime::Runtime,
}

impl PreparedClientStartup {
    fn build_runtime(self) -> Result<PreparedClientRuntime> {
        let build = || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(Error::Io)
        };
        match self {
            Self::Compatibility { args, config } => Ok(PreparedClientRuntime {
                args,
                config,
                connection: None,
                runtime: build()?,
            }),
            #[cfg(target_os = "linux")]
            Self::FixedExport {
                args,
                config,
                connection,
                sandbox,
            } => {
                let runtime = build()?;
                // The sealed proof remains live until every Tokio worker has
                // inherited Landlock from the original startup thread.
                drop(sandbox);
                Ok(PreparedClientRuntime {
                    args,
                    config,
                    connection: Some(connection),
                    runtime,
                })
            }
        }
    }
}

fn prepare_client_startup(args: Args, config: ClientConfig) -> Result<PreparedClientStartup> {
    #[cfg(target_os = "linux")]
    let (mut args, mut config) = (args, config);
    #[cfg(target_os = "linux")]
    if matches!(args.cmd, Some(Cmd::FixedExport { .. })) {
        if args.addr.is_some() {
            return Err(Error::Config(
                "fixed-export forbids --addr; the endpoint must come from the pinned config".into(),
            ));
        }
        if args.jump.is_some() {
            return Err(Error::Config(
                "fixed-export forbids --jump and requires a direct connection".into(),
            ));
        }
        if args.proxy_command.is_some() {
            return Err(Error::Config(
                "fixed-export forbids --proxy-command because its shell is outside the sealed policy"
                    .into(),
            ));
        }
        if args.forward_agent {
            return Err(Error::Config(
                "fixed-export forbids agent forwarding".into(),
            ));
        }

        let connection = Box::new(prepare_fixed_export_connection_security(&mut config)?);

        let (destination_parent, validator_program) = match args.cmd.as_mut() {
            Some(Cmd::FixedExport {
                destination,
                format,
                validator_program,
                max_bytes,
                open_timeout_seconds,
                idle_timeout_seconds,
                max_runtime_seconds,
                validator_timeout_seconds,
                commit_timeout_seconds,
                ..
            }) => {
                if *max_bytes == 0
                    || *open_timeout_seconds == 0
                    || *idle_timeout_seconds == 0
                    || *max_runtime_seconds == 0
                    || *validator_timeout_seconds == 0
                    || *commit_timeout_seconds == 0
                {
                    return Err(Error::Config(
                        "fixed-export sizes and timeouts must be non-zero".into(),
                    ));
                }
                let parent = prepare_destination_path(destination)?;
                let validator = match format {
                    FixedExportCliFormat::PostgresqlCustom => {
                        let path = validator_program.as_ref().ok_or_else(|| {
                            Error::Config(
                                "postgresql-custom fixed-export requires --validator-program"
                                    .into(),
                            )
                        })?;
                        let canonical = validate_validator_program(path)?;
                        *validator_program = Some(canonical.clone());
                        Some(canonical)
                    }
                    FixedExportCliFormat::ForgejoTarPax if validator_program.is_none() => None,
                    FixedExportCliFormat::ForgejoTarPax => {
                        return Err(Error::Config(
                            "forgejo-tar-pax forbids an external validator".into(),
                        ));
                    }
                };
                (parent, validator)
            }
            _ => unreachable!("fixed-export variant checked above"),
        };
        reject_sensitive_inputs_beneath_destination(&destination_parent, &args.config, &config)?;
        reject_validator_beneath_destination(&destination_parent, validator_program.as_deref())?;

        let policy = fixed_export_sandbox::FixedExportSandboxPolicy {
            destination_parent,
            validator_program,
        };
        let sandbox =
            fixed_export_sandbox::install_fixed_export_pre_runtime(&policy).map_err(|error| {
                Error::Config(format!(
                    "fixed-export requires fully enforced pre-runtime Landlock: {error}"
                ))
            })?;
        return Ok(PreparedClientStartup::FixedExport {
            args,
            config,
            connection,
            sandbox,
        });
    }

    Ok(PreparedClientStartup::Compatibility { args, config })
}

#[cfg(target_os = "linux")]
struct PinnedPrivateInput {
    canonical_path: PathBuf,
    file: std::fs::File,
}

#[cfg(target_os = "linux")]
impl PinnedPrivateInput {
    fn proc_path(&self) -> PathBuf {
        use std::os::fd::AsRawFd;

        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }
}

#[cfg(target_os = "linux")]
fn open_pinned_private_input(path: &Path, label: &str) -> Result<PinnedPrivateInput> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !path.is_absolute() {
        return Err(Error::Config(format!(
            "fixed-export {label} path must be absolute"
        )));
    }
    let canonical_path = std::fs::canonicalize(path)
        .map_err(|error| Error::Config(format!("fixed-export {label} preflight: {error}")))?;
    if canonical_path != path {
        return Err(Error::Config(format!(
            "fixed-export {label} path must already be canonical and symlink-free"
        )));
    }
    validate_private_input_ancestry(&canonical_path, label)?;

    let path_metadata = std::fs::symlink_metadata(&canonical_path)
        .map_err(|error| Error::Config(format!("fixed-export {label} metadata: {error}")))?;
    let file = std::fs::File::open(&canonical_path)
        .map_err(|error| Error::Config(format!("fixed-export {label} open: {error}")))?;
    let metadata = file
        .metadata()
        .map_err(|error| Error::Config(format!("fixed-export {label} fd metadata: {error}")))?;
    let effective_uid = rustix::process::geteuid().as_raw();
    if !metadata.is_file()
        || metadata.dev() != path_metadata.dev()
        || metadata.ino() != path_metadata.ino()
        || metadata.nlink() != 1
        || metadata.uid() != effective_uid
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Config(format!(
            "fixed-export {label} must be a single-link private regular file owned by the client uid"
        )));
    }
    Ok(PinnedPrivateInput {
        canonical_path,
        file,
    })
}

#[cfg(target_os = "linux")]
fn validate_private_input_ancestry(path: &Path, label: &str) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let effective_uid = rustix::process::geteuid().as_raw();
    let mut ancestor = path
        .parent()
        .ok_or_else(|| Error::Config(format!("fixed-export {label} has no parent")))?;
    loop {
        let metadata = std::fs::symlink_metadata(ancestor)
            .map_err(|error| Error::Config(format!("fixed-export {label} ancestry: {error}")))?;
        let mode = metadata.permissions().mode();
        let owner_is_trusted = metadata.uid() == 0 || metadata.uid() == effective_uid;
        let writable_is_root_sticky =
            metadata.uid() == 0 && mode & 0o022 != 0 && mode & 0o1000 != 0;
        if !metadata.is_dir()
            || !owner_is_trusted
            || (mode & 0o022 != 0 && !writable_is_root_sticky)
        {
            return Err(Error::Config(format!(
                "fixed-export {label} ancestry is not root/client controlled"
            )));
        }
        let Some(parent) = ancestor.parent() else {
            break;
        };
        if parent == ancestor {
            break;
        }
        ancestor = parent;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn load_pinned_fixed_export_config(path: &Path) -> Result<ClientConfig> {
    let input = open_pinned_private_input(path, "client config")?;
    ClientConfig::load(&input.proc_path())
}

#[cfg(target_os = "linux")]
fn prepare_fixed_export_connection_security(
    config: &mut ClientConfig,
) -> Result<PreparedConnectionSecurity> {
    let identity_input = open_pinned_private_input(&config.identity_key, "identity")?;
    config.identity_key = identity_input.canonical_path.clone();
    let identity = load_identity_file(&identity_input.proc_path())?;

    let configured_fingerprint = config.server_fingerprint_bytes()?;
    let known_hosts_path = config.known_hosts_path();
    let known_hosts_input = if known_hosts_path
        .try_exists()
        .map_err(|error| Error::Config(format!("fixed-export known_hosts preflight: {error}")))?
    {
        let input = open_pinned_private_input(&known_hosts_path, "known_hosts")?;
        config.known_hosts = Some(input.canonical_path.clone());
        Some(input)
    } else {
        None
    };
    let expected_fingerprint = match configured_fingerprint {
        Some(fingerprint) => fingerprint,
        None => {
            let known_hosts_input = known_hosts_input.as_ref().ok_or_else(|| {
                Error::Config("fixed-export requires pinned trust in config or known_hosts".into())
            })?;
            let known_hosts = evelin_keys::KnownHosts::load(&known_hosts_input.proc_path())
                .map_err(|error| Error::Config(format!("known_hosts load: {error}")))?;
            known_hosts
                .lookup(&config.server_addr)
                .ok_or_else(|| {
                    Error::Config(format!(
                        "fixed-export server {} is absent from pinned known_hosts",
                        config.server_addr
                    ))
                })?
                .fingerprint
        }
    };

    Ok(PreparedConnectionSecurity {
        identity,
        expected_fingerprint,
        jump: None,
    })
}

#[cfg(target_os = "linux")]
fn reject_sensitive_inputs_beneath_destination(
    destination_parent: &Path,
    config_path: &Path,
    config: &ClientConfig,
) -> Result<()> {
    let mut protected_paths = vec![config_path.to_path_buf(), config.identity_key.clone()];
    if let Some(path) = config.known_hosts.as_ref() {
        protected_paths.push(path.clone());
    }
    if protected_paths
        .iter()
        .any(|path| path.starts_with(destination_parent))
    {
        return Err(Error::Config(
            "fixed-export destination parent must not contain client config, identity, or trust files"
                .into(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn reject_validator_beneath_destination(
    destination_parent: &Path,
    validator_program: Option<&Path>,
) -> Result<()> {
    if validator_program.is_some_and(|validator| validator.starts_with(destination_parent)) {
        return Err(Error::Config(
            "fixed-export validator must be outside the writable destination directory".into(),
        ));
    }
    Ok(())
}

fn prepare_compatibility_connection_security(
    args: &Args,
    config: &ClientConfig,
) -> Result<PreparedConnectionSecurity> {
    let identity = load_identity_file(&config.identity_key)?;
    let server_addr = args.addr.as_ref().unwrap_or(&config.server_addr);
    let configured_fingerprint = config.server_fingerprint_bytes()?;
    let known_hosts_path = config.known_hosts_path();
    let known_hosts = if configured_fingerprint.is_none() || args.jump.is_some() {
        Some(
            evelin_keys::KnownHosts::load(&known_hosts_path)
                .map_err(|error| Error::Config(format!("known_hosts load: {error}")))?,
        )
    } else {
        None
    };
    let expected_fingerprint = match configured_fingerprint {
        Some(fingerprint) => fingerprint,
        None => {
            known_hosts
                .as_ref()
                .and_then(|hosts| hosts.lookup(server_addr))
                .ok_or_else(|| {
                    Error::Config(format!(
                        "no fingerprint pinned and {server_addr} not in {}.\n  \
                     Discover the server's fingerprint with:\n    \
                     evelin-keyscan {server_addr}\n  \
                     Then add it with:\n    \
                     evelin-client trust --addr {server_addr} \
                     --fingerprint <hex>\n  \
                     Always verify the fingerprint via a second \
                     channel before trusting it.",
                        known_hosts_path.display()
                    ))
                })?
                .fingerprint
        }
    };
    let jump = match args.jump.as_ref() {
        Some(jump_addr) => {
            let expected_fingerprint = known_hosts
                .as_ref()
                .and_then(|hosts| hosts.lookup(jump_addr))
                .ok_or_else(|| {
                    Error::Config(format!(
                        "jump host {jump_addr} not in {}.\n  \
                         Discover its fingerprint with `evelin-keyscan` and \
                         trust it first.",
                        known_hosts_path.display()
                    ))
                })?
                .fingerprint;
            Some(PreparedJumpSecurity {
                identity: load_identity_file(&config.identity_key)?,
                expected_fingerprint,
            })
        }
        None => None,
    };

    Ok(PreparedConnectionSecurity {
        identity,
        expected_fingerprint,
        jump,
    })
}

#[cfg(target_os = "linux")]
fn prepare_destination_path(destination: &mut PathBuf) -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !destination.is_absolute() {
        return Err(Error::Config(
            "fixed-export destination must be absolute".into(),
        ));
    }
    let name = destination
        .file_name()
        .ok_or_else(|| Error::Config("fixed-export destination has no file name".into()))?
        .to_os_string();
    let parent = destination
        .parent()
        .ok_or_else(|| Error::Config("fixed-export destination has no parent".into()))?;
    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|error| Error::Config(format!("fixed-export destination parent: {error}")))?;
    if canonical_parent != parent {
        return Err(Error::Config(
            "fixed-export destination parent must already be canonical and symlink-free".into(),
        ));
    }
    let metadata = std::fs::metadata(&canonical_parent)
        .map_err(|error| Error::Config(format!("fixed-export destination metadata: {error}")))?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Config(
            "fixed-export destination parent must be private and owned by the client uid".into(),
        ));
    }
    match std::fs::symlink_metadata(&*destination) {
        Ok(_) => {
            return Err(Error::Config(
                "fixed-export destination already exists".into(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Error::Config(format!(
                "fixed-export destination preflight: {error}"
            )));
        }
    }
    *destination = canonical_parent.join(name);
    Ok(canonical_parent)
}

#[cfg(target_os = "linux")]
fn validate_validator_program(path: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !path.is_absolute() {
        return Err(Error::Config(
            "fixed-export validator must be absolute".into(),
        ));
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|error| Error::Config(format!("fixed-export validator preflight: {error}")))?;
    if canonical != path {
        return Err(Error::Config(
            "fixed-export validator path must already be canonical".into(),
        ));
    }
    let metadata = std::fs::metadata(&canonical)
        .map_err(|error| Error::Config(format!("fixed-export validator metadata: {error}")))?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.permissions().mode() & 0o111 == 0
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(Error::Config(
            "fixed-export validator must be root-owned, executable, and non-writable by group/other"
                .into(),
        ));
    }
    let mut ancestor = canonical
        .parent()
        .ok_or_else(|| Error::Config("fixed-export validator has no parent".into()))?;
    loop {
        let metadata = std::fs::symlink_metadata(ancestor)
            .map_err(|error| Error::Config(format!("fixed-export validator ancestry: {error}")))?;
        let mode = metadata.permissions().mode();
        let writable_is_sticky = mode & 0o022 != 0 && mode & 0o1000 != 0;
        if !metadata.is_dir() || metadata.uid() != 0 || (mode & 0o022 != 0 && !writable_is_sticky) {
            return Err(Error::Config(
                "fixed-export validator ancestry is not root-controlled".into(),
            ));
        }
        let Some(parent) = ancestor.parent() else {
            break;
        };
        if parent == ancestor {
            break;
        }
        ancestor = parent;
    }
    Ok(canonical)
}

fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(target_os = "linux")]
    let cfg = if matches!(&args.cmd, Some(Cmd::FixedExport { .. })) {
        load_pinned_fixed_export_config(&args.config)?
    } else {
        ClientConfig::load(&args.config)?
    };
    #[cfg(not(target_os = "linux"))]
    let cfg = ClientConfig::load(&args.config)?;
    // Install logging first so warnings below are captured. The
    // console level comes from -v/-q (quiet by default, SSH-style);
    // `log_format` still selects text vs. json. The config's
    // `log_level` is retained for back-compat but no longer sets the
    // client's console level — use -v/-q or `RUST_LOG` instead.
    install_logging(&cfg.log_format, verbosity_level(args.verbose, args.quiet));
    // v4.1: validate protocol-negotiation settings once, before any
    // connection (incl. ProxyJump hops, which reuse this cfg).
    validate_protocol_settings(cfg.max_protocol_version, cfg.max_frame_kib)?;
    if cfg.max_frame_kib != 1024 && cfg.max_protocol_version < 2 {
        warn!(
            max_frame_kib = cfg.max_frame_kib,
            "max_frame_kib is only used by protocol v2; set max_protocol_version = 2 for it to take effect"
        );
    }

    // These subcommands don't open a connection — handle them
    // up front and return.
    match &args.cmd {
        Some(Cmd::Trust {
            addr,
            fingerprint,
            comment,
        }) => {
            return run_trust(&cfg, addr, fingerprint, comment);
        }
        Some(Cmd::KnownHosts) => {
            return run_known_hosts_list(&cfg);
        }
        Some(Cmd::PrintAuthLine { comment }) => {
            return run_print_auth_line(&cfg, comment);
        }
        _ => {}
    }

    // Fixed-export installs and verifies Landlock synchronously on this
    // original thread. Its sealed preparation is consumed only after Tokio
    // creates workers that inherit the restriction. Other commands retain
    // their existing unsandboxed compatibility path.
    let prepared = prepare_client_startup(args, cfg)?;
    let PreparedClientRuntime {
        args,
        config: cfg,
        connection,
        runtime: rt,
    } = prepared.build_runtime()?;

    let exit = rt.block_on(async move {
        match run(args, cfg, connection).await {
            Ok(code) => Ok(code),
            Err(e) => {
                error!(error = %e, "client exiting on error");
                Err(e)
            }
        }
    })?;

    if exit != 0 {
        std::process::exit(exit);
    }
    Ok(())
}

fn run_trust(cfg: &ClientConfig, addr: &str, fp_hex: &str, comment: &str) -> Result<()> {
    let fp_hex = fp_hex.trim();
    if fp_hex.len() != 64 {
        return Err(Error::Config(format!(
            "fingerprint must be 64 hex chars, got {}",
            fp_hex.len()
        )));
    }
    let bytes = hex::decode(fp_hex).map_err(|e| Error::Config(format!("hex decode: {e}")))?;
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&bytes);
    let path = cfg.known_hosts_path();
    evelin_keys::KnownHosts::append(&path, addr, &fp, comment)
        .map_err(|e| Error::Config(format!("append known_hosts: {e}")))?;
    println!("trusted {addr} → {fp_hex}");
    println!("        in {}", path.display());
    Ok(())
}

fn run_known_hosts_list(cfg: &ClientConfig) -> Result<()> {
    let path = cfg.known_hosts_path();
    let kh = evelin_keys::KnownHosts::load(&path)
        .map_err(|e| Error::Config(format!("known_hosts load: {e}")))?;
    if kh.entries.is_empty() {
        println!("# {} is empty", path.display());
        return Ok(());
    }
    println!("# {}", path.display());
    for e in &kh.entries {
        if e.comment.is_empty() {
            println!("{}  evelin-pk  {}", e.host, hex::encode(e.fingerprint));
        } else {
            println!(
                "{}  evelin-pk  {}  {}",
                e.host,
                hex::encode(e.fingerprint),
                e.comment
            );
        }
    }
    Ok(())
}

fn run_print_auth_line(cfg: &ClientConfig, comment: &str) -> Result<()> {
    let identity = load_identity_file(&cfg.identity_key)?;
    let fp = identity.public_key().fingerprint();
    let comment = if comment.is_empty() {
        match std::env::var("USER") {
            Ok(u) => u,
            Err(_) => "evelin-client".into(),
        }
    } else {
        comment.to_string()
    };
    println!("# Paste this line into the server's authorized_keys file:");
    println!("{}  {}", hex::encode(fp), comment);
    Ok(())
}

async fn run(
    args: Args,
    cfg: ClientConfig,
    prepared_connection: Option<Box<PreparedConnectionSecurity>>,
) -> Result<i32> {
    #[cfg(target_os = "linux")]
    let is_fixed_export = matches!(&args.cmd, Some(Cmd::FixedExport { .. }));
    #[cfg(not(target_os = "linux"))]
    let is_fixed_export = false;
    if prepared_connection.is_some()
        && (!is_fixed_export
            || args.addr.is_some()
            || args.jump.is_some()
            || args.proxy_command.is_some()
            || args.forward_agent)
    {
        return Err(Error::Config(
            "invalid fixed-export prepared connection state".into(),
        ));
    }
    let PreparedConnectionSecurity {
        identity,
        expected_fingerprint: expected_fp,
        mut jump,
    } = match prepared_connection {
        Some(connection) => *connection,
        None => prepare_compatibility_connection_security(&args, &cfg)?,
    };
    let server_addr = args.addr.clone().unwrap_or_else(|| cfg.server_addr.clone());

    // ---- Open transport: either a direct TCP connection, a
    //      ChannelStream nested inside an Evelin tunnel to the
    //      jump host, or the stdio of an external proxy command.
    let (mux, state) = match (args.jump.as_ref(), args.proxy_command.as_ref()) {
        (None, None) => {
            let sock = open_tcp_with_timeout(&server_addr, args.connect_timeout).await?;
            handshake_over::<TcpStream>(
                sock,
                identity,
                expected_fp,
                &server_addr,
                cfg.max_protocol_version,
                cfg.max_frame_kib,
            )
            .await?
        }
        (None, Some(cmd)) => {
            // ProxyCommand path: spawn /bin/sh -c, attach stdin
            // & stdout, run the handshake over the duplex.
            let (host, port) = parse_host_port(&server_addr)?;
            info!(proxy_command = %cmd, "spawning proxy command");
            let transport = open_proxy_command(cmd, &host, port).await?;
            handshake_over::<ProxyTransport>(
                transport,
                identity,
                expected_fp,
                &server_addr,
                cfg.max_protocol_version,
                cfg.max_frame_kib,
            )
            .await?
        }
        (Some(jump_addr), None) => {
            let jump_security = jump.take().ok_or_else(|| {
                Error::Config("jump host trust was not prepared before connecting".into())
            })?;

            info!(jump = %jump_addr, "opening jump-host tunnel");
            let jump_sock = open_tcp_with_timeout(jump_addr, args.connect_timeout).await?;
            let (jump_mux, _jump_state) = handshake_over::<TcpStream>(
                jump_sock,
                jump_security.identity,
                jump_security.expected_fingerprint,
                jump_addr,
                cfg.max_protocol_version,
                cfg.max_frame_kib,
            )
            .await?;

            let (host, port) = parse_host_port(&server_addr)?;
            let target = DirectTcpip {
                dst_host: host,
                dst_port: port,
                orig_host: "127.0.0.1".into(),
                orig_port: 0,
            };
            let handle = jump_mux
                .open("direct-tcpip", target.encode())
                .await
                .map_err(|e| Error::Config(format!("open direct-tcpip via jump: {e}")))?;
            let stream = evelin_channel::ChannelStream::new(handle, jump_mux.clone());
            info!(via = %jump_addr, target = %server_addr, "running nested handshake over jump");
            handshake_over::<evelin_channel::ChannelStream>(
                stream,
                identity,
                expected_fp,
                &server_addr,
                cfg.max_protocol_version,
                cfg.max_frame_kib,
            )
            .await?
        }
        (Some(_), Some(_)) => {
            // clap's conflicts_with should prevent reaching here.
            return Err(Error::Config(
                "--jump and --proxy-command are mutually exclusive".into(),
            ));
        }
    };

    // If `--forward-agent` was set, locate the local agent
    // socket and register it with the inbound dispatcher so
    // `auth-agent@…` channels from the server route here.
    if args.forward_agent {
        let path = std::env::var("EVELIN_AUTH_SOCK").map_err(|_| {
            Error::Config(
                "--forward-agent requires the EVELIN_AUTH_SOCK env var \
                 to point at a running evelin-agent's Unix socket"
                    .into(),
            )
        })?;
        info!(agent_sock = %path, "agent forwarding enabled");
        state.set_agent_sock(std::path::PathBuf::from(path));
    }

    match args.cmd {
        None => run_pipe(&mux, None).await,
        Some(Cmd::Pipe { command }) => run_pipe(&mux, command).await,
        Some(Cmd::Exec { argv }) => run_exec_with_agent(&mux, argv, args.forward_agent).await,
        Some(Cmd::Shell { term, cols, rows }) => run_shell(&mux, term, cols, rows).await,
        Some(Cmd::Cp {
            src,
            dst,
            mode,
            resume,
            resume_from_bytes,
        }) => {
            let verbosity = progress::Verbosity::from_flags(args.verbose, args.quiet);
            run_cp(&mux, &src, &dst, mode, resume, resume_from_bytes, verbosity).await
        }
        #[cfg(target_os = "linux")]
        Some(Cmd::FixedExport {
            producer_id,
            destination,
            definition_sha256,
            max_bytes,
            format,
            validator_program,
            open_timeout_seconds,
            idle_timeout_seconds,
            max_runtime_seconds,
            validator_timeout_seconds,
            commit_timeout_seconds,
        }) => {
            run_fixed_export(
                &mux,
                producer_id,
                destination,
                definition_sha256,
                max_bytes,
                format,
                validator_program,
                open_timeout_seconds,
                idle_timeout_seconds,
                max_runtime_seconds,
                validator_timeout_seconds,
                commit_timeout_seconds,
            )
            .await
        }
        Some(Cmd::Forward { local }) => run_forward(mux, &local).await,
        Some(Cmd::ReverseForward { remote, bind_host }) => {
            run_reverse_forward(mux, &bind_host, &remote, state.routes).await
        }
        Some(Cmd::Socks { port, bind }) => run_socks(mux, &bind, port).await,
        Some(Cmd::Trust { .. }) | Some(Cmd::KnownHosts) | Some(Cmd::PrintAuthLine { .. }) => {
            unreachable!()
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_fixed_export(
    mux: &Mux,
    producer_id: String,
    destination: PathBuf,
    definition_sha256: String,
    max_bytes: u64,
    format: FixedExportCliFormat,
    validator_program: Option<PathBuf>,
    open_timeout_seconds: u64,
    idle_timeout_seconds: u64,
    max_runtime_seconds: u64,
    validator_timeout_seconds: u64,
    commit_timeout_seconds: u64,
) -> Result<i32> {
    use evelin_session::fixed_export::FixedExportFormat;
    use evelin_session::fixed_export::client::{
        FixedExportClientError, FixedExportClientSpec, receive_fixed_export,
    };

    let definition_sha256 = decode_fixed_export_definition(&definition_sha256)?;
    let expected_format = match format {
        FixedExportCliFormat::PostgresqlCustom => FixedExportFormat::PostgreSqlCustom,
        FixedExportCliFormat::ForgejoTarPax => FixedExportFormat::ForgejoTarPax,
    };
    let spec = FixedExportClientSpec {
        request: evelin_session::fixed_export::FixedExportOpen {
            producer_id,
            expected_format,
            client_max_bytes: max_bytes,
            expected_definition_sha256: definition_sha256,
        },
        destination_path: destination,
        validator_program,
        open_timeout: Duration::from_secs(open_timeout_seconds),
        idle_timeout: Duration::from_secs(idle_timeout_seconds),
        max_runtime: Duration::from_secs(max_runtime_seconds),
        validator_timeout: Duration::from_secs(validator_timeout_seconds),
        commit_timeout: Duration::from_secs(commit_timeout_seconds),
    };
    let receipt = receive_fixed_export(mux, &spec).await.map_err(|error| {
        let recovery_path = match &error {
            FixedExportClientError::PostCommitRecoveryRequired { partial_path, .. }
            | FixedExportClientError::PostCommitProtocolRecoveryRequired { partial_path } => {
                Some(partial_path)
            }
            _ => None,
        };
        if let Some(path) = recovery_path {
            Error::Config(format!(
                "fixed export failed after commit; retained recovery archive at {}",
                path.display()
            ))
        } else {
            Error::Config(format!("fixed export failed: {error}"))
        }
    })?;
    info!(
        total_bytes = receipt.total_bytes,
        "fixed export durably committed"
    );
    Ok(0)
}

#[cfg(target_os = "linux")]
fn decode_fixed_export_definition(encoded: &str) -> Result<[u8; 32]> {
    if encoded.len() != 64 {
        return Err(Error::Config(
            "fixed-export definition SHA-256 must be exactly 64 hexadecimal characters".into(),
        ));
    }
    let decoded = hex::decode(encoded).map_err(|_| {
        Error::Config("fixed-export definition SHA-256 is not valid hexadecimal".into())
    })?;
    decoded
        .try_into()
        .map_err(|_| Error::Config("fixed-export definition SHA-256 has an invalid length".into()))
}

async fn open_tcp_with_timeout(addr: &str, timeout_s: u64) -> Result<TcpStream> {
    let sock = tokio::time::timeout(Duration::from_secs(timeout_s), TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Config(format!("connect timeout after {timeout_s}s to {addr}")))??;
    sock.set_nodelay(true)?;
    Ok(sock)
}

/// Duplex transport built from a child process's stdin (write
/// half) and stdout (read half). The child's stderr is inherited
/// from the parent so proxy-command diagnostics show up in the
/// terminal.
///
/// The `Child` handle is kept alive for the transport's lifetime
/// so the proxy stays running. When the transport is dropped,
/// the child receives SIGKILL (Tokio's default for a `Child`
/// without `kill_on_drop(false)`).
pub struct ProxyTransport {
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    // Held for lifetime; not read after spawn.
    _child: tokio::process::Child,
}

impl tokio::io::AsyncRead for ProxyTransport {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ProxyTransport {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// Spawn a proxy command via `/bin/sh -c`, with $EVELIN_HOST and
/// $EVELIN_PORT exported into its environment so it can substitute
/// them in shell-quoted form.
async fn open_proxy_command(cmd: &str, host: &str, port: u16) -> Result<ProxyTransport> {
    use std::process::Stdio;
    use tokio::process::Command;

    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(cmd)
        .env("EVELIN_HOST", host)
        .env("EVELIN_PORT", port.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // Keep stderr inherited so the user sees diagnostics.
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| Error::Config(format!("spawn proxy command: {e}")))?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::Config("proxy command missing stdin".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Config("proxy command missing stdout".into()))?;

    Ok(ProxyTransport {
        stdin,
        stdout,
        _child: child,
    })
}

fn parse_host_port(addr: &str) -> Result<(String, u16)> {
    // Last colon to support IPv6 in brackets in the future
    // (v0.1 just supports plain host:port).
    let (h, p) = addr
        .rsplit_once(':')
        .ok_or_else(|| Error::Config(format!("expected host:port, got {addr:?}")))?;
    let port: u16 = p
        .parse()
        .map_err(|_| Error::Config(format!("bad port in {addr:?}")))?;
    Ok((h.to_string(), port))
}

/// Per-session client state shared with the inbound dispatcher.
#[derive(Debug, Clone, Default)]
pub struct ClientSessionState {
    /// Bind_port → (local_host, local_port) for `-R` reverse forwards.
    pub routes: Arc<Mutex<HashMap<u16, (String, u16)>>>,
    /// Path to the local agent socket if `--forward-agent`.
    /// `None` means inbound `auth-agent@…` channels are rejected.
    pub agent_sock: Arc<Mutex<Option<std::path::PathBuf>>>,
}

impl ClientSessionState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_agent_sock(&self, p: std::path::PathBuf) {
        *self.agent_sock.lock().expect("agent_sock") = Some(p);
    }
}

/// Run the Evelin handshake over an arbitrary AsyncRead+Write
/// transport (a TcpStream, or a ChannelStream nested in a
/// jump-host tunnel) and return a Mux ready to multiplex.
/// Also spawns an inbound dispatcher that routes
/// `forwarded-tcpip` opens to local destinations registered in
/// the returned `routes` map, and `auth-agent@…` to the local
/// agent socket if set.
async fn handshake_over<T>(
    transport: T,
    identity: evelin_crypto::SigSecretKey,
    expected_fp: [u8; 32],
    descriptive_name: &str,
    max_protocol_version: u16,
    max_frame_kib: u32,
) -> Result<(Mux, ClientSessionState)>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
{
    use tokio::io::AsyncWriteExt;

    let (read_half, write_half) = tokio::io::split(transport);
    let mut read_half = read_half;
    let mut write_half = write_half;

    let allow = move |fp: &[u8; 32]| -> Result<()> {
        if fp == &expected_fp {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    };

    // v4.0: offer protocol v2 capabilities only when configured.
    // Default (max_protocol_version == 1) sends a v1 HelloClient,
    // byte-identical to pre-v4.0.
    let offer = build_client_offer(max_protocol_version, max_frame_kib);
    let accept_v2 = offer.is_some();
    let (client_st, hc_bytes) = ClientHandshake::start(identity, &allow, offer)?;
    write_half.write_all(&hc_bytes).await?;
    write_half.flush().await?;

    let hs_buf = evelin_handshake::framing::read_hello_server(&mut read_half, accept_v2).await?;
    let (mut out, fin_bytes) = client_st.finish(&hs_buf)?;
    write_half.write_all(&fin_bytes).await?;
    write_half.flush().await?;

    info!(
        endpoint = %descriptive_name,
        server_fingerprint = %hex::encode(out.peer_identity.fingerprint()),
        "server authenticated, client Finish sent"
    );

    let mut sender = RecordSender::new(
        write_half,
        std::mem::replace(
            &mut out.outbound,
            evelin_crypto::Aead::new(
                &evelin_crypto::AeadKey::from_bytes([0u8; 32]),
                evelin_core::Direction::ClientToServer,
            ),
        ),
    );
    let mut receiver = RecordReceiver::new(
        read_half,
        std::mem::replace(
            &mut out.inbound,
            evelin_crypto::Aead::new(
                &evelin_crypto::AeadKey::from_bytes([0u8; 32]),
                evelin_core::Direction::ServerToClient,
            ),
        ),
    );
    // v4.0 (Sprint 4): apply the negotiated MAX_FRAME_LOG2 to the
    // record layer. Both peers computed the same `min` from their
    // transcript-bound offers, so both clamp to the same value;
    // `set_max_frame_len` further clamps into the record layer's
    // supported [16 KiB, 1 MiB] range. v1 connections negotiate
    // nothing (`None`) and keep the build default.
    if let Some(bytes) = out.negotiated.max_frame_bytes() {
        sender.set_max_frame_len(bytes);
        receiver.set_max_frame_len(bytes);
        info!(
            max_frame_len = sender.max_frame_len(),
            "v2 negotiated frame size applied"
        );
    }
    let session = tracing::info_span!("session", endpoint = %descriptive_name);
    let (mux, inbound, _tasks) = Mux::spawn_with_first_record(sender, receiver, move || {
        info!(parent: &session, "first authenticated server record received");
    });

    let state = ClientSessionState::new();
    let mux_for_inbound = mux.clone();
    let routes_for_inbound = Arc::clone(&state.routes);
    #[cfg(unix)]
    let agent_sock_for_inbound = Arc::clone(&state.agent_sock);
    tokio::spawn(async move {
        let mut inbound = inbound;
        while let Some(open) = inbound.recv().await {
            match open.channel_type.as_str() {
                "forwarded-tcpip" => {
                    let mux2 = mux_for_inbound.clone();
                    let routes2 = Arc::clone(&routes_for_inbound);
                    tokio::spawn(async move {
                        dispatch_forwarded_tcpip(mux2, open, routes2).await;
                    });
                }
                // Agent forwarding is unix-only (per-session Unix
                // sockets); on other targets the arm doesn't exist and
                // an inbound auth-agent channel falls through to the
                // default reject arm below.
                #[cfg(unix)]
                t if t == evelin_session::agent::AGENT_CHANNEL_TYPE => {
                    let path = agent_sock_for_inbound.lock().expect("agent_sock").clone();
                    match path {
                        None => {
                            warn!(
                                "rejecting auth-agent channel: agent forwarding not enabled \
                                 (use --forward-agent and set EVELIN_AUTH_SOCK)"
                            );
                            let _ = mux_for_inbound
                                .reject_inbound(
                                    open.peer_id,
                                    1,
                                    "agent forwarding not enabled on this client",
                                )
                                .await;
                            drop(open.reply);
                        }
                        Some(p) => {
                            let mux2 = mux_for_inbound.clone();
                            tokio::spawn(async move {
                                let handle = match mux2.accept_inbound(open.peer_id, vec![]).await {
                                    Ok(h) => h,
                                    Err(e) => {
                                        warn!(error = %e, "accept auth-agent failed");
                                        drop(open.reply);
                                        return;
                                    }
                                };
                                drop(open.reply);
                                if let Err(e) =
                                    evelin_session::agent::handle_inbound_agent_channel_client(
                                        mux2, handle, p,
                                    )
                                    .await
                                {
                                    warn!(error = %e, "auth-agent bridge ended");
                                }
                            });
                        }
                    }
                }
                other => {
                    warn!(channel_type = %other, "client rejecting unknown inbound channel");
                    let _ = mux_for_inbound
                        .reject_inbound(open.peer_id, 3, "unknown channel type")
                        .await;
                    drop(open.reply);
                }
            }
        }
    });

    Ok((mux, state))
}

// ---------- pipe (default / backward-compat) ----------

async fn run_pipe(mux: &Mux, command: Option<String>) -> Result<i32> {
    let argv = command.unwrap_or_else(|| "cat".into());
    run_exec(mux, vec![argv]).await
}

// ---------- exec ----------

async fn run_exec(mux: &Mux, argv: Vec<String>) -> Result<i32> {
    run_exec_with_agent(mux, argv, false).await
}

struct AbortClientChannelOnDrop {
    mux: Mux,
    local_id: u32,
}

impl AbortClientChannelOnDrop {
    fn new(mux: &Mux, local_id: u32) -> Self {
        Self {
            mux: mux.clone(),
            local_id,
        }
    }
}

impl Drop for AbortClientChannelOnDrop {
    fn drop(&mut self) {
        self.mux.abort_channel(self.local_id);
    }
}

struct AbortClientTaskOnDrop(tokio::task::AbortHandle);

impl Drop for AbortClientTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Open a session, optionally request agent forwarding, then
/// send `exec` and stream stdout/exit-status back. The
/// `forward_agent` flag triggers a `forward-agent@…` channel
/// request *before* the `exec` request — the server sets
/// `EVELIN_AUTH_SOCK` on the spawned child if its policy
/// permits agent forwarding.
async fn run_exec_with_agent(mux: &Mux, argv: Vec<String>, forward_agent: bool) -> Result<i32> {
    if argv.is_empty() {
        return Err(Error::Config("exec: no command given".into()));
    }
    let line = argv.join(" ");
    let mut handle = mux
        .open("session", vec![])
        .await
        .map_err(|e| Error::Config(format!("open session: {e}")))?;
    let _channel_guard = AbortClientChannelOnDrop::new(mux, handle.local_id);

    if forward_agent {
        mux.send_request(
            handle.local_id,
            "forward-agent@evelin.securityops.co",
            true,
            vec![],
        )
        .await
        .map_err(|e| Error::Config(format!("send forward-agent: {e}")))?;
        match handle.reply_rx.recv().await {
            Some(true) => {
                info!("server accepted forward-agent");
            }
            Some(false) => {
                warn!(
                    "server refused forward-agent (operator policy disabled it); \
                     continuing without agent forwarding"
                );
            }
            None => {
                warn!("session closed before forward-agent reply");
                return Ok(125);
            }
        }
    }

    let req = ExecRequest { command: line };
    mux.send_request(handle.local_id, "exec", true, req.encode())
        .await
        .map_err(|e| Error::Config(format!("send exec: {e}")))?;

    match handle.reply_rx.recv().await {
        Some(true) => {}
        Some(false) => {
            warn!("server refused exec (not on allow-list?)");
            return Ok(126);
        }
        None => {
            warn!("session closed before reply");
            return Ok(125);
        }
    }

    Ok(drain_session_output(handle).await)
}

async fn drain_session_output(mut handle: evelin_channel::ChannelHandle) -> i32 {
    let mut stdout = tokio::io::stdout();
    let mut exit_code: i32 = 0;
    let mut data_open = true;
    let mut requests_open = true;
    while data_open || requests_open {
        tokio::select! {
            data = handle.data_rx.recv(), if data_open => {
                match data {
                    Some(chunk) => {
                        let _ = stdout.write_all(&chunk).await;
                        // Coalesce any already-queued chunks into a
                        // single flush. Latency is unchanged: we flush
                        // as soon as nothing more is immediately ready.
                        while let Ok(chunk) = handle.data_rx.try_recv() {
                            let _ = stdout.write_all(&chunk).await;
                        }
                        let _ = stdout.flush().await;
                    }
                    None => data_open = false,
                }
            }
            req = handle.request_rx.recv(), if requests_open => {
                match req {
                    Some(req) if req.request_type == "exit-status" => {
                        if let Ok(status) = ExitStatus::decode(&req.params) {
                            exit_code = status.code;
                        }
                    }
                    Some(_) => {}
                    None => requests_open = false,
                }
            }
        }
    }
    let _ = stdout.flush().await;
    exit_code
}

// ---------- shell ----------

async fn run_shell(mux: &Mux, term: String, cols: u16, rows: u16) -> Result<i32> {
    let mut handle = mux
        .open("session", vec![])
        .await
        .map_err(|e| Error::Config(format!("open session: {e}")))?;
    let _channel_guard = AbortClientChannelOnDrop::new(mux, handle.local_id);

    // Try to detect actual terminal size at startup; fall back
    // to the user-supplied defaults if stdin isn't a tty.
    let (eff_cols, eff_rows) = match raw_term::window_size() {
        Ok((c, r)) => (c, r),
        Err(_) => (cols, rows),
    };

    let pty_req = PtyRequest {
        term,
        cols: eff_cols,
        rows: eff_rows,
        pixel_w: 0,
        pixel_h: 0,
    };
    mux.send_request(handle.local_id, "pty-req", true, pty_req.encode())
        .await
        .map_err(|e| Error::Config(format!("send pty-req: {e}")))?;
    match handle.reply_rx.recv().await {
        Some(true) => {}
        _ => {
            warn!("server refused pty-req (server not built or configured for shell)");
            return Ok(126);
        }
    }

    mux.send_request(handle.local_id, "shell", true, vec![])
        .await
        .map_err(|e| Error::Config(format!("send shell: {e}")))?;
    match handle.reply_rx.recv().await {
        Some(true) => {}
        _ => {
            warn!("server refused shell");
            return Ok(126);
        }
    }

    // Enter raw mode now. The guard restores cooked mode on
    // Drop, including the panic path. If stdin isn't a tty
    // (e.g. running inside `cargo test`), fall back to cooked
    // mode and warn — the shell still works for paste-style
    // input but Ctrl-C goes to the local process.
    let _raw_guard = match raw_term::RawTerminal::enter() {
        Ok(g) => Some(g),
        Err(e) => {
            warn!(error = %e, "could not put stdin in raw mode (running non-interactively?)");
            None
        }
    };
    info!(
        cols = eff_cols,
        rows = eff_rows,
        "interactive shell open (raw mode); Ctrl-D or `exit` to close"
    );

    let local_id = handle.local_id;
    let mux_for_in = mux.clone();
    // Tokio's stdin uses an uncancellable read in its blocking pool. Even
    // after aborting the async task, dropping the runtime would wait for
    // another keystroke after the remote shell exits. This standalone CLI
    // instead owns one dedicated input thread, outside that pool. It holds
    // no transport/key state; a bounded queue limits queued input to 32 KiB.
    // If stdin stays blocked after the receiver closes, process exit ends
    // that thread without preventing terminal restoration or runtime cleanup.
    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
    std::thread::Builder::new()
        .name("evelin-stdin".into())
        .spawn(move || {
            use std::io::Read;
            let input = std::io::stdin();
            let mut input = input.lock();
            loop {
                let mut buf = vec![0u8; 8192];
                match input.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.truncate(n);
                        if stdin_tx.blocking_send(buf).is_err() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })?;
    let stdin_task = tokio::spawn(async move {
        while let Some(buf) = stdin_rx.recv().await {
            if mux_for_in.send_data(local_id, &buf).await.is_err() {
                break;
            }
        }
        let _ = mux_for_in.send_eof(local_id).await;
    });

    // SIGWINCH handler: on terminal resize, send a
    // `window-change` channel-Request with the new dimensions.
    #[cfg(unix)]
    let mux_for_winch = mux.clone();
    #[cfg(unix)]
    let winch_task = tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sig = match signal(SignalKind::window_change()) {
            Ok(s) => s,
            Err(_) => return,
        };
        while sig.recv().await.is_some() {
            if let Ok((c, r)) = raw_term::window_size() {
                let wc = evelin_channel::params::WindowChange {
                    cols: c,
                    rows: r,
                    pixel_w: 0,
                    pixel_h: 0,
                };
                let _ = mux_for_winch
                    .send_request(local_id, "window-change", false, wc.encode())
                    .await;
            }
        }
    });
    #[cfg(not(unix))]
    let winch_task: tokio::task::JoinHandle<()> = tokio::spawn(async {});
    let _stdin_task_guard = AbortClientTaskOnDrop(stdin_task.abort_handle());
    let _winch_task_guard = AbortClientTaskOnDrop(winch_task.abort_handle());

    let exit_code = drain_session_output(handle).await;
    stdin_task.abort();
    winch_task.abort();
    // _raw_guard drops here — terminal restored.
    Ok(exit_code)
}

// ---------- cp ----------

fn parse_remote(spec: &str) -> Option<&str> {
    spec.strip_prefix("remote:")
}

async fn run_cp(
    mux: &Mux,
    src: &str,
    dst: &str,
    mode: u32,
    resume: bool,
    resume_from_bytes: u64,
    verbosity: progress::Verbosity,
) -> Result<i32> {
    let cfg = progress::ProgressConfig { verbosity };
    match (parse_remote(src), parse_remote(dst)) {
        (None, Some(remote_dst)) => {
            let local = Path::new(src);
            let bytes_before = std::fs::metadata(local)?.len();
            let pb = progress::ProgressBarHandle::new_upload(src, dst, bytes_before, cfg);
            // We don't currently get progress callbacks from the underlying
            // filecopy implementation; for v1.4 we report start/finish.
            // v1.5 will plumb a streaming progress callback through
            // evelin-session::filecopy so the bar advances chunk-by-chunk.
            pb.set_position(resume_from_bytes);
            if resume {
                if resume_from_bytes == 0 {
                    pb.finish_aborted(0, "missing --resume-from-bytes");
                    return Err(Error::Config(
                        "cp --resume: must also pass --resume-from-bytes <N>; \
                         N is the number of bytes the server already has \
                         (i.e. the size of the .evelin.partial file)"
                            .into(),
                    ));
                }
                if resume_from_bytes > bytes_before {
                    pb.finish_aborted(resume_from_bytes, "resume offset > local size");
                    return Err(Error::Config(format!(
                        "cp --resume: resume_from_bytes ({}) exceeds local file size ({})",
                        resume_from_bytes, bytes_before
                    )));
                }
                if let Err(e) = evelin_session::filecopy::client_upload_resume(
                    mux,
                    local,
                    remote_dst,
                    mode,
                    resume_from_bytes,
                )
                .await
                {
                    pb.finish_aborted(resume_from_bytes, &format!("{e}"));
                    return Err(Error::Config(format!("resume upload: {e}")));
                }
                pb.finish_success(bytes_before);
                info!(
                    local = %src,
                    remote = %remote_dst,
                    total_bytes = bytes_before,
                    resumed_from = resume_from_bytes,
                    "resume upload ok"
                );
            } else {
                // v2.5: pass progress callback so the indicatif bar
                // updates live as bytes are transferred (was 0 B
                // throughout in v2.4.x because no callback was wired).
                let cb = pb.progress_cb();
                if let Err(e) = evelin_session::filecopy::client_upload_with_progress(
                    mux,
                    local,
                    remote_dst,
                    mode,
                    Some(cb),
                )
                .await
                {
                    pb.finish_aborted(0, &format!("{e}"));
                    return Err(Error::Config(format!("upload: {e}")));
                }
                pb.finish_success(bytes_before);
                info!(
                    local = %src,
                    remote = %remote_dst,
                    bytes = bytes_before,
                    "upload ok"
                );
            }
            Ok(0)
        }
        (Some(remote_src), None) => {
            if resume {
                return Err(Error::Config(
                    "cp --resume: only supported for uploads (not downloads) in v0.2".into(),
                ));
            }
            let local = Path::new(dst);
            let pb = progress::ProgressBarHandle::new_download(src, dst, cfg);
            let cb = pb.progress_cb();
            let n = match evelin_session::filecopy::client_download_with_progress(
                mux,
                remote_src,
                local,
                Some(cb),
            )
            .await
            {
                Ok(n) => n,
                Err(e) => {
                    pb.finish_aborted(0, &format!("{e}"));
                    return Err(Error::Config(format!("download: {e}")));
                }
            };
            pb.finish_success(n);
            info!(
                remote = %remote_src,
                local = %dst,
                bytes = n,
                "download ok"
            );
            Ok(0)
        }
        (None, None) => Err(Error::Config(
            "cp: at least one of src/dst must be remote:/path".into(),
        )),
        (Some(_), Some(_)) => Err(Error::Config(
            "cp: server-to-server transfers are not supported".into(),
        )),
    }
}

// ---------- forward (-L) ----------

async fn run_forward(mux: Mux, spec: &str) -> Result<i32> {
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    if parts.len() != 3 {
        return Err(Error::Config(
            "forward: expected lport:remote_host:remote_port".into(),
        ));
    }
    let lport: u16 = parts[0]
        .parse()
        .map_err(|_| Error::Config(format!("bad local port: {:?}", parts[0])))?;
    let rhost = parts[1].to_string();
    let rport: u16 = parts[2]
        .parse()
        .map_err(|_| Error::Config(format!("bad remote port: {:?}", parts[2])))?;

    let listener = TcpListener::bind(("127.0.0.1", lport)).await?;
    info!(
        local = %format!("127.0.0.1:{lport}"),
        remote = %format!("{rhost}:{rport}"),
        "local-forward listening (-L); Ctrl-C to stop"
    );

    loop {
        let (sock, peer) = listener.accept().await?;
        let mux2 = mux.clone();
        let rh = rhost.clone();
        tokio::spawn(async move {
            if let Err(e) = bridge_local_to_channel(mux2, sock, &rh, rport).await {
                warn!(peer = %peer, error = %e, "forward bridge ended");
            }
        });
    }
}

async fn bridge_local_to_channel(
    mux: Mux,
    mut local: TcpStream,
    rhost: &str,
    rport: u16,
) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let target = DirectTcpip {
        dst_host: rhost.to_string(),
        dst_port: rport,
        orig_host: "127.0.0.1".into(),
        orig_port: 0,
    };
    let mut handle = mux.open("direct-tcpip", target.encode()).await?;
    let (mut lr, mut lw) = local.split();
    let mut buf = vec![0u8; 8192];

    loop {
        tokio::select! {
            n = lr.read(&mut buf) => {
                let n = n?;
                if n == 0 {
                    let _ = mux.send_eof(handle.local_id).await;
                    break;
                }
                mux.send_data(handle.local_id, &buf[..n]).await?;
            }
            chunk = handle.data_rx.recv() => {
                match chunk {
                    Some(c) => {
                        lw.write_all(&c).await?;
                        lw.flush().await?;
                    }
                    None => break,
                }
            }
        }
    }
    let _ = mux.send_close(handle.local_id).await;
    Ok(())
}

// ---------- reverse forward (-R) ----------

/// Parse `rport:lhost:lport` into the three pieces.
fn parse_reverse_spec(spec: &str) -> Result<(u16, String, u16)> {
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    if parts.len() != 3 {
        return Err(Error::Config(
            "reverse-forward: expected remote_port:local_host:local_port".into(),
        ));
    }
    let rport: u16 = parts[0]
        .parse()
        .map_err(|_| Error::Config(format!("bad remote port: {:?}", parts[0])))?;
    let lhost = parts[1].to_string();
    let lport: u16 = parts[2]
        .parse()
        .map_err(|_| Error::Config(format!("bad local port: {:?}", parts[2])))?;
    Ok((rport, lhost, lport))
}

async fn run_reverse_forward(
    mux: Mux,
    bind_host: &str,
    spec: &str,
    routes: Arc<Mutex<HashMap<u16, (String, u16)>>>,
) -> Result<i32> {
    let (rport, lhost, lport) = parse_reverse_spec(spec)?;

    // Register the route *before* opening the channel so that
    // any inbound `forwarded-tcpip` arriving immediately after
    // the server replies OpenOk can be matched.
    {
        let mut r = routes.lock().expect("routes mutex");
        r.insert(rport, (lhost.clone(), lport));
    }

    let params = encode_bind(bind_host, rport);
    let mut handle = mux
        .open(REVERSE_FORWARD_CHANNEL_TYPE, params)
        .await
        .map_err(|e| Error::Config(format!("open reverse-forward: {e}")))?;

    info!(
        bind = %format!("{bind_host}:{rport}"),
        local = %format!("{lhost}:{lport}"),
        "reverse-forward control channel open; Ctrl-C to stop"
    );

    // Block until the control channel closes (Ctrl-C, server
    // shutdown, etc).
    let _ = (&mut handle.closed_rx).await;
    Ok(0)
}

async fn dispatch_forwarded_tcpip(
    mux: Mux,
    open: InboundOpen,
    routes: Arc<Mutex<HashMap<u16, (String, u16)>>>,
) {
    let target = match ForwardedTcpip::decode(&open.params) {
        Ok(t) => t,
        Err(_) => {
            let _ = mux
                .reject_inbound(open.peer_id, 7, "malformed forwarded-tcpip params")
                .await;
            drop(open.reply);
            return;
        }
    };

    // Look up which local destination this bound_port is for.
    let dest = {
        let r = routes.lock().expect("routes mutex");
        r.get(&target.bound_port).cloned()
    };
    let Some((local_host, local_port)) = dest else {
        warn!(
            bound_port = target.bound_port,
            "no route registered for inbound forwarded-tcpip"
        );
        let _ = mux
            .reject_inbound(open.peer_id, 1, "no route for this bound port")
            .await;
        drop(open.reply);
        return;
    };

    let handle = match mux.accept_inbound(open.peer_id, vec![]).await {
        Ok(h) => h,
        Err(e) => {
            warn!(error = %e, "failed to accept forwarded-tcpip");
            drop(open.reply);
            return;
        }
    };
    drop(open.reply);
    if let Err(e) = handle_inbound_forwarded_tcpip_client(mux, handle, local_host, local_port).await
    {
        warn!(error = %e, "forwarded-tcpip bridge ended");
    }
}

// ---------- SOCKS5 dynamic proxy (-D) ----------
//
// Implements just enough of RFC 1928 to be useful:
//   - method negotiation: only NO_AUTH (0x00) accepted
//   - CONNECT command (0x01) — the dynamic-forward use case
//   - address types: IPv4 (0x01), domain name (0x03), IPv6 (0x04)
//   - reply codes: 0x00 success, 0x05 connection refused,
//                   0x07 command not supported, 0x08 address
//                   type not supported
//
// We deliberately do NOT support BIND or UDP ASSOCIATE — those
// require a separate listener and their use cases (FTP active
// mode, traceroute) don't fit a tunnel.

async fn run_socks(mux: Mux, bind: &str, port: u16) -> Result<i32> {
    if bind != "127.0.0.1" && bind != "::1" {
        warn!(
            bind = %bind,
            "SOCKS bind on non-loopback interface is allowed but exposes the proxy to the network"
        );
    }
    let listener = TcpListener::bind((bind, port)).await?;
    info!(
        socks = %format!("{bind}:{port}"),
        "SOCKS5 dynamic proxy listening; Ctrl-C to stop"
    );
    loop {
        let (sock, peer) = listener.accept().await?;
        let mux2 = mux.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_socks_conn(mux2, sock).await {
                warn!(peer = %peer, error = %e, "socks conn ended");
            }
        });
    }
}

async fn handle_socks_conn(
    mux: Mux,
    mut sock: TcpStream,
) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    sock.set_nodelay(true).ok();

    // ---- 1. method negotiation
    // Client sends:  VER(1) | NMETHODS(1) | METHODS(NMETHODS)
    let mut hdr = [0u8; 2];
    sock.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err("not SOCKS5".into());
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    sock.read_exact(&mut methods).await?;
    let supports_no_auth = methods.contains(&0x00);
    // Reply: VER | METHOD (0x00 = no auth, 0xFF = no acceptable)
    sock.write_all(&[0x05, if supports_no_auth { 0x00 } else { 0xff }])
        .await?;
    if !supports_no_auth {
        return Err("client requires auth method we don't offer".into());
    }

    // ---- 2. request: VER(1) | CMD(1) | RSV(1) | ATYP(1) | ADDR | PORT(2)
    let mut req = [0u8; 4];
    sock.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err("bad SOCKS5 version on request".into());
    }
    let cmd = req[1];
    let atyp = req[3];
    if cmd != 0x01 {
        // Reply: command-not-supported (0x07).
        socks_reply(&mut sock, 0x07).await?;
        return Err(format!("SOCKS5 cmd {cmd} not supported").into());
    }

    let host: String = match atyp {
        0x01 => {
            // IPv4
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await?;
            format!("{}.{}.{}.{}", buf[0], buf[1], buf[2], buf[3])
        }
        0x03 => {
            // domain
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            sock.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| "non-UTF-8 SOCKS5 hostname")?
        }
        0x04 => {
            // IPv6
            let mut buf = [0u8; 16];
            sock.read_exact(&mut buf).await?;
            std::net::Ipv6Addr::from(buf).to_string()
        }
        _ => {
            socks_reply(&mut sock, 0x08).await?;
            return Err(format!("SOCKS5 atyp {atyp} not supported").into());
        }
    };
    let mut port_bytes = [0u8; 2];
    sock.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    // ---- 3. open the direct-tcpip channel
    let target = DirectTcpip {
        dst_host: host.clone(),
        dst_port: port,
        orig_host: "127.0.0.1".into(),
        orig_port: 0,
    };
    let mut handle = match mux.open("direct-tcpip", target.encode()).await {
        Ok(h) => h,
        Err(e) => {
            socks_reply(&mut sock, 0x05).await?; // connection refused
            return Err(format!("open direct-tcpip: {e}").into());
        }
    };

    // SOCKS reply: success (0x00) with bound addr 0.0.0.0:0
    // (we don't bother to expose the actual server-side bound
    // addr — the client doesn't need it).
    socks_reply(&mut sock, 0x00).await?;

    // ---- 4. bridge: TCP ↔ channel
    let (mut sr, mut sw) = sock.split();
    let mut buf = vec![0u8; 8192];
    loop {
        tokio::select! {
            n = sr.read(&mut buf) => {
                let n = n?;
                if n == 0 {
                    let _ = mux.send_eof(handle.local_id).await;
                    break;
                }
                mux.send_data(handle.local_id, &buf[..n]).await?;
            }
            chunk = handle.data_rx.recv() => {
                match chunk {
                    Some(c) => { sw.write_all(&c).await?; sw.flush().await?; }
                    None => break,
                }
            }
        }
    }
    let _ = mux.send_close(handle.local_id).await;
    Ok(())
}

async fn socks_reply(sock: &mut TcpStream, rep: u8) -> std::io::Result<()> {
    // VER | REP | RSV | ATYP=0x01 | BND.ADDR=0.0.0.0 | BND.PORT=0
    let r = [0x05u8, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    sock.write_all(&r).await?;
    sock.flush().await
}

#[cfg(all(test, target_os = "linux"))]
mod fixed_export_cli_tests {
    use super::*;

    fn test_config() -> ClientConfig {
        ClientConfig {
            max_protocol_version: 1,
            max_frame_kib: 1024,
            server_addr: "127.0.0.1:2200".into(),
            identity_key: "/nonexistent/identity".into(),
            server_fingerprint: "11".repeat(32),
            known_hosts: None,
            log_format: "text".into(),
            log_level: "warn".into(),
        }
    }

    fn fixed_export_args() -> Args {
        Args::try_parse_from([
            "ev",
            "--config",
            "/nonexistent/client.toml",
            "fixed-export",
            "--producer-id",
            "forgejo-files-v1",
            "--destination",
            "/nonexistent/export.tar",
            "--definition-sha256",
            &"42".repeat(32),
            "--max-bytes",
            "1048576",
            "--format",
            "forgejo-tar-pax",
        ])
        .expect("fixed-export command parses")
    }

    #[test]
    fn definition_digest_is_exact_and_hexadecimal() {
        assert_eq!(
            decode_fixed_export_definition(&"a5".repeat(32)).unwrap(),
            [0xa5; 32]
        );
        assert!(decode_fixed_export_definition(&"00".repeat(31)).is_err());
        assert!(decode_fixed_export_definition(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn fixed_export_cli_has_fail_closed_defaults() {
        let args = Args::try_parse_from([
            "ev",
            "--config",
            "/tmp/client.toml",
            "fixed-export",
            "--producer-id",
            "forgejo-postgresql-v1",
            "--destination",
            "/tmp/forgejo.dump",
            "--definition-sha256",
            &"24".repeat(32),
            "--max-bytes",
            "1048576",
            "--validator-program",
            "/gnu/store/test-postgresql/bin/pg_restore",
        ])
        .unwrap();
        let Some(Cmd::FixedExport {
            max_bytes,
            format,
            validator_program,
            open_timeout_seconds,
            idle_timeout_seconds,
            max_runtime_seconds,
            validator_timeout_seconds,
            commit_timeout_seconds,
            ..
        }) = args.cmd
        else {
            panic!("fixed-export command did not parse");
        };
        assert_eq!(max_bytes, 1_048_576);
        assert_eq!(format, FixedExportCliFormat::PostgresqlCustom);
        assert_eq!(
            validator_program,
            Some(PathBuf::from("/gnu/store/test-postgresql/bin/pg_restore"))
        );
        assert_eq!(open_timeout_seconds, 10);
        assert_eq!(idle_timeout_seconds, 300);
        assert_eq!(max_runtime_seconds, 21_600);
        assert_eq!(validator_timeout_seconds, 240);
        assert_eq!(commit_timeout_seconds, 30);
    }

    #[test]
    fn fixed_export_cli_selects_distinct_forgejo_tar_format() {
        let args = Args::try_parse_from([
            "ev",
            "--config",
            "/tmp/client.toml",
            "fixed-export",
            "--producer-id",
            "forgejo-files-v1",
            "--destination",
            "/tmp/forgejo.tar",
            "--definition-sha256",
            &"42".repeat(32),
            "--max-bytes",
            "1048576",
            "--format",
            "forgejo-tar-pax",
        ])
        .unwrap();
        let Some(Cmd::FixedExport { format, .. }) = args.cmd else {
            panic!("fixed-export command did not parse");
        };
        assert_eq!(format, FixedExportCliFormat::ForgejoTarPax);
    }

    #[test]
    fn ordinary_command_uses_explicit_compatibility_path() {
        let args = Args::try_parse_from(["ev", "--config", "/tmp/client.toml", "pipe"])
            .expect("ordinary command parses");
        assert!(matches!(
            prepare_client_startup(args, test_config()).expect("compatibility preparation"),
            PreparedClientStartup::Compatibility { .. }
        ));
    }

    #[test]
    fn fixed_export_rejects_proxy_shell_before_filesystem_preflight() {
        let args = Args::try_parse_from([
            "ev",
            "--config",
            "/nonexistent/client.toml",
            "--proxy-command",
            "unsafe helper",
            "fixed-export",
            "--producer-id",
            "forgejo-files-v1",
            "--destination",
            "/nonexistent/export.tar",
            "--definition-sha256",
            &"42".repeat(32),
            "--max-bytes",
            "1048576",
            "--format",
            "forgejo-tar-pax",
        ])
        .expect("fixed-export command parses");
        let error = prepare_client_startup(args, test_config())
            .err()
            .expect("proxy command must fail closed");
        assert!(error.to_string().contains("proxy-command"));
    }

    #[test]
    fn fixed_export_rejects_endpoint_overrides_before_sensitive_preflight() {
        let mut args = fixed_export_args();
        args.addr = Some("127.0.0.1:1".into());
        let error = prepare_client_startup(args, test_config())
            .err()
            .expect("address override must fail closed");
        assert!(error.to_string().contains("--addr"));

        let mut args = fixed_export_args();
        args.jump = Some("127.0.0.1:2".into());
        let error = prepare_client_startup(args, test_config())
            .err()
            .expect("jump host must fail closed");
        assert!(error.to_string().contains("--jump"));
    }

    #[test]
    fn fixed_export_landlock_does_not_allowlist_client_secret_paths() {
        let source = include_str!("fixed_export_sandbox.rs");
        for forbidden in ["config_path", "identity_path", "known_hosts_path"] {
            assert!(
                !source.contains(forbidden),
                "Landlock policy must not expose {forbidden} to validator children"
            );
        }
    }

    #[test]
    fn fixed_export_destination_cannot_cover_sensitive_inputs() {
        let mut config = test_config();
        config.identity_key = "/private/exports/identity".into();
        let error = reject_sensitive_inputs_beneath_destination(
            Path::new("/private/exports"),
            Path::new("/private/config/client.toml"),
            &config,
        )
        .expect_err("identity beneath writable destination must fail closed");
        assert!(error.to_string().contains("must not contain"));
    }

    #[test]
    fn fixed_export_destination_cannot_cover_validator() {
        let error = reject_validator_beneath_destination(
            Path::new("/private/exports"),
            Some(Path::new("/private/exports/pg_restore")),
        )
        .expect_err("validator beneath writable destination must fail closed");
        assert!(error.to_string().contains("validator must be outside"));
        assert!(
            reject_validator_beneath_destination(
                Path::new("/private/exports"),
                Some(Path::new("/usr/bin/pg_restore")),
            )
            .is_ok()
        );
    }

    #[test]
    fn pinned_inputs_reject_multiple_links() {
        use std::os::unix::fs::PermissionsExt;

        let suffix = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let directory = std::env::temp_dir().join(format!("evelin-pinned-input-{suffix}"));
        std::fs::create_dir(&directory).expect("create input test directory");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .expect("secure input test directory");
        let input = directory.join("client.toml");
        std::fs::write(&input, b"pinned input").expect("write input");
        std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o600))
            .expect("secure input");
        assert!(open_pinned_private_input(&input, "test input").is_ok());

        let alias = directory.join("alias");
        std::fs::hard_link(&input, &alias).expect("create hard link");
        assert!(open_pinned_private_input(&input, "test input").is_err());
        std::fs::remove_dir_all(&directory).expect("clean input test directory");
    }

    #[test]
    fn fixed_export_preparation_precedes_runtime_build() {
        let source = include_str!("main.rs");
        let main_start = source
            .find("fn main() -> Result<()>")
            .expect("main function");
        let main_source = &source[main_start..];
        let prepare = main_source
            .find("prepare_client_startup(args, cfg)?")
            .expect("client startup preparation");
        let runtime = main_source
            .find("prepared.build_runtime()?")
            .expect("prepared runtime build");
        assert!(prepare < runtime, "Landlock preparation must precede Tokio");
        let forbidden_literal = ["FixedExportPreRuntimeSandbox", " {"].concat();
        assert!(
            !source.contains(&forbidden_literal),
            "main must not construct the sandbox module's sealed proof"
        );

        let preparation_start = source
            .find("fn prepare_client_startup(")
            .expect("startup preparation function");
        let preparation_source = &source[preparation_start..main_start];
        let pinned_inputs = preparation_source
            .find("prepare_fixed_export_connection_security")
            .expect("pinned identity and trust preparation");
        let sandbox_install = preparation_source
            .find("install_fixed_export_pre_runtime")
            .expect("mandatory Landlock installation");
        assert!(
            pinned_inputs < sandbox_install,
            "identity and trust must be pinned before Landlock and runtime creation"
        );
    }
}
