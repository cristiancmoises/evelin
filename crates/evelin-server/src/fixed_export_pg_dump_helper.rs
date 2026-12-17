// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Purpose-specific local fixed-export backend for a `PostgreSQL` custom dump.
//!
//! This helper is deliberately not a generic command runner.  Its producer
//! path and every producer option except the strictly validated local database
//! name are compiled in.  The Evelin peer cannot provide a command, arguments,
//! environment variables, a database endpoint, or credentials.
//! The canonical target of `/usr/bin/pg_dump` must be an ELF executable.
//! Debian's `pg_wrapper` script is rejected rather than guessing a versioned
//! client path; deployment must first inventory and compile in the actual
//! versioned `pg_dump` ELF when that wrapper is present.
//!
//! Production deployment must use an `Accept=yes` `AF_UNIX` socket unit and a
//! per-connection service with `StandardInput=socket`,
//! `StandardOutput=socket`, `StandardError=null`, `KillMode=control-group`,
//! and the default `ExitType=main`.  Prefer a dedicated peer-authenticated OS/DB dump
//! identity with read-only access to the one database; using the `PostgreSQL`
//! superuser is a deployment risk, not a requirement of this helper.  The
//! socket path and service argv must be root-owned and not writable by the
//! Evelin service account.  The service should additionally use `UMask=0077`,
//! `NoNewPrivileges=true`,
//! `PrivateNetwork=true`, `ProtectSystem=strict`, `ProtectHome=true`,
//! `PrivateDevices=true`, an empty `CapabilityBoundingSet=`, and
//! `RestrictAddressFamilies=AF_UNIX`.  The cgroup boundary is required to reap
//! descendants even if a future `pg_dump` implementation escapes its process
//! group.  `RuntimeMaxSec` must equal the helper wall timeout plus a short
//! fixed margin; `TimeoutStopSec` must be finite and `SendSIGKILL=yes`.
//! Deployment validation must prove that main-process exit empties the
//! per-connection cgroup.

use clap::Parser;
use evelin_session::fixed_export::backend::{
    FIXED_EXPORT_BACKEND_MAX_DATA_LEN, FixedExportBackendFormat, FixedExportBackendHeader,
    FixedExportBackendStatus, FixedExportBackendTerminal, encode_fixed_export_backend_data_frame,
    encode_fixed_export_backend_header, encode_fixed_export_backend_terminal,
};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{self, Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

#[path = "fixed_export_peer.rs"]
mod fixed_export_peer;

const PG_DUMP_PATH: &str = "/usr/bin/pg_dump";
const PG_SOCKET_DIRECTORY: &str = "/var/run/postgresql";
const FIXED_EXPORT_SOCKET_ROOT: &str = "/run/evelin-fixed-export";
const PG_DUMP_LOCK_WAIT_TIMEOUT: &str = "10s";
const PG_OPTIONS: &str = "-c default_transaction_read_only=on -c temp_file_limit=0";
const PG_CUSTOM_MAGIC: &[u8; 5] = b"PGDMP";
const OUTPUT_CHUNK_LEN: usize = 64 * 1024;
const OUTPUT_QUEUE_DEPTH: usize = 2;
// Cooperative peer checks during quiet output. This does not impose a hard
// deadline on blocked writes, process reaping, or supervisor shutdown.
const PEER_CHECK_INTERVAL: Duration = Duration::from_millis(50);
const TERMINATE_GRACE: Duration = Duration::from_secs(2);
const TERMINAL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_VERSION_BYTES: usize = 256;
const MAX_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024;
const MIN_MAX_BYTES: u64 = 5;
const MAX_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
const MIN_TIMEOUT_SECONDS: u64 = 1;
const MAX_IDLE_SECONDS: u64 = 60 * 60;
const MAX_WALL_SECONDS: u64 = 7 * 24 * 60 * 60;
const STDOUT_FILENO: RawFd = 1;
const SOL_SOCKET: i32 = 1;
#[cfg(any(target_arch = "mips", target_arch = "mips64"))]
const SO_PEERCRED: i32 = 18;
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const SO_PEERCRED: i32 = 21;
#[cfg(target_arch = "sparc64")]
const SO_PEERCRED: i32 = 64;
#[cfg(not(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "sparc64",
)))]
const SO_PEERCRED: i32 = 17;
const SIGTERM: i32 = 15;
const SIGKILL: i32 = 9;

#[derive(Debug, Parser)]
#[command(name = "evelin-fixed-export-pg-dump", disable_help_subcommand = true)]
struct Cli {
    /// Local `PostgreSQL` database name.  Connection strings are rejected.
    #[arg(long)]
    database: String,

    /// Peer-authenticated local `PostgreSQL` role used by `pg_dump`.
    #[arg(long)]
    database_role: String,

    /// Numeric UID of the only Evelin server process allowed to request dumps.
    #[arg(long)]
    allowed_peer_uid: u32,

    /// Exact root-controlled filesystem socket passed by systemd.
    #[arg(long)]
    expected_socket_path: PathBuf,

    /// Hard upper bound for bytes emitted by `pg_dump`.
    #[arg(long, default_value_t = 64 * 1024 * 1024 * 1024)]
    max_bytes: u64,

    /// Abort when no complete output frame is delivered for this interval.
    #[arg(long, default_value_t = 300)]
    idle_timeout_seconds: u64,

    /// Hard wall-clock bound for the complete producer run.
    #[arg(long, default_value_t = 21_600)]
    wall_timeout_seconds: u64,

    /// Print the non-secret canonical definition hash and do not run `pg_dump`.
    #[arg(long)]
    print_definition_sha256: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunResult {
    Success,
    ProducerFailed,
    HelperIoFailure,
    Cancelled,
    PeerDisconnected,
}

impl RunResult {
    const fn exit_code(self) -> i32 {
        match self {
            Self::Success => 0,
            Self::ProducerFailed => 65,
            Self::HelperIoFailure => 74,
            Self::Cancelled => 75,
            Self::PeerDisconnected => 76,
        }
    }

    const fn backend_status(self) -> Option<FixedExportBackendStatus> {
        match self {
            Self::Success => Some(FixedExportBackendStatus::Success),
            Self::ProducerFailed => Some(FixedExportBackendStatus::ProducerFailed),
            Self::HelperIoFailure => Some(FixedExportBackendStatus::HelperIoFailure),
            Self::Cancelled => Some(FixedExportBackendStatus::Cancelled),
            Self::PeerDisconnected => None,
        }
    }
}

#[derive(Debug)]
enum OutputEvent {
    Data(Vec<u8>),
    Eof,
    ReadFailure,
}

struct Deadlines {
    wall: Instant,
    idle: Duration,
    last_progress: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExecutableIdentity {
    device: u64,
    inode: u64,
    length: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExecutableDefinition {
    requested_path: PathBuf,
    canonical_path: PathBuf,
    sha256: [u8; 32],
    identity: ExecutableIdentity,
}

struct PinnedExecutable {
    file: File,
    definition: ExecutableDefinition,
}

impl PinnedExecutable {
    fn proc_fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    fn verify_unchanged(&self) -> io::Result<()> {
        let resolved = fs::canonicalize(&self.definition.requested_path)?;
        if resolved != self.definition.canonical_path {
            return Err(permission_denied("fixed executable resolution changed"));
        }

        let path_metadata = fs::symlink_metadata(&self.definition.canonical_path)?;
        if path_metadata.file_type().is_symlink()
            || executable_identity(&path_metadata) != self.definition.identity
            || executable_identity(&self.file.metadata()?) != self.definition.identity
        {
            return Err(permission_denied("fixed executable identity changed"));
        }
        if hash_file(&self.file, self.definition.identity.length)? != self.definition.sha256 {
            return Err(permission_denied("fixed executable content changed"));
        }
        if executable_identity(&self.file.metadata()?) != self.definition.identity {
            return Err(permission_denied("fixed executable changed while hashing"));
        }
        Ok(())
    }
}

struct RuntimeBinding {
    helper: PinnedExecutable,
    producer: PinnedExecutable,
    producer_version: Vec<u8>,
}

impl RuntimeBinding {
    fn verify_unchanged(&self) -> io::Result<()> {
        self.helper.verify_unchanged()?;
        self.producer.verify_unchanged()
    }
}

impl Deadlines {
    fn new(idle: Duration, wall: Duration) -> Self {
        let now = Instant::now();
        Self {
            wall: now + wall,
            idle,
            last_progress: now,
        }
    }

    fn remaining(&self) -> Option<Duration> {
        let now = Instant::now();
        let wall = self.wall.checked_duration_since(now)?;
        let idle_deadline = self.last_progress + self.idle;
        let idle = idle_deadline.checked_duration_since(now)?;
        let remaining = wall.min(idle);
        if remaining.is_zero() {
            None
        } else {
            Some(remaining)
        }
    }

    fn note_progress(&mut self) {
        self.last_progress = Instant::now();
    }
}

struct SupervisedChild {
    child: Child,
    process_group: u32,
    reaped: bool,
}

impl SupervisedChild {
    fn spawn(producer: &PinnedExecutable, database: &str, database_role: &str) -> io::Result<Self> {
        producer.verify_unchanged()?;
        let mut command = Command::new(producer.proc_fd_path());
        command
            .arg("--format=custom")
            .arg("--no-owner")
            .arg("--no-privileges")
            .arg("--no-password")
            .arg(format!("--lock-wait-timeout={PG_DUMP_LOCK_WAIT_TIMEOUT}"))
            .arg("--host")
            .arg(PG_SOCKET_DIRECTORY)
            .arg("--username")
            .arg(database_role)
            .arg("--dbname")
            .arg(database)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PGPASSFILE", "/dev/null")
            .env("PGOPTIONS", PG_OPTIONS)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);

        let child = command.spawn()?;
        let process_group = child.id();
        Ok(Self {
            child,
            process_group,
            reaped: false,
        })
    }

    fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.reaped = true;
        }
        Ok(status)
    }

    fn terminate_and_reap(&mut self) {
        if self.reaped {
            return;
        }

        signal_process_group(self.process_group, SIGTERM);
        // Do not reap the group leader during the grace interval: retaining
        // its PID prevents reuse before the group-wide SIGKILL below.  This
        // also kills descendants that outlive a promptly exiting pg_dump.
        thread::sleep(TERMINATE_GRACE);
        signal_process_group(self.process_group, SIGKILL);
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reaped = true;
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        self.terminate_and_reap();
    }
}

unsafe extern "C" {
    #[link_name = "kill"]
    fn libc_kill(pid: i32, signal: i32) -> i32;
    #[link_name = "getsockopt"]
    fn libc_getsockopt(
        socket: i32,
        level: i32,
        option: i32,
        value: *mut c_void,
        value_len: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
struct LinuxUCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn signal_process_group(process_group: u32, signal: i32) {
    let Ok(process_group) = i32::try_from(process_group) else {
        return;
    };
    // SAFETY: `kill(2)` receives plain integer values.  A negative PID targets
    // the process group created for the child by `CommandExt::process_group`.
    let _ = unsafe { libc_kill(-process_group, signal) };
}

pub(crate) fn main() {
    if set_and_verify_non_dumpable().is_err() {
        eprintln!("fixed PostgreSQL producer could not disable process dumps");
        process::exit(74);
    }
    let Ok(cli) = Cli::try_parse() else {
        process::exit(64);
    };
    if validate_cli(&cli).is_err() {
        process::exit(64);
    }

    let runtime = match bind_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("fixed PostgreSQL producer binding failed: {error}");
            process::exit(74);
        }
    };
    let definition_sha256 = definition_sha256(
        &cli,
        &runtime.helper.definition,
        &runtime.producer.definition,
        &runtime.producer_version,
    );
    if cli.print_definition_sha256 {
        println!("{}", hex::encode(definition_sha256));
        return;
    }

    let result = run_backend(&cli, definition_sha256, &runtime);
    process::exit(result.exit_code());
}

fn set_and_verify_non_dumpable() -> io::Result<()> {
    use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};

    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(io::Error::from)?;
    if dumpable_behavior().map_err(io::Error::from)? != DumpableBehavior::NotDumpable {
        return Err(io::Error::other(
            "fixed PostgreSQL producer remained dumpable",
        ));
    }
    Ok(())
}

fn validate_cli(cli: &Cli) -> Result<(), ()> {
    validate_database_name(&cli.database)?;
    validate_database_name(&cli.database_role)?;
    if cli.allowed_peer_uid == 0 {
        return Err(());
    }
    validate_expected_socket_path(&cli.expected_socket_path)?;
    if !(MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&cli.max_bytes) {
        return Err(());
    }
    if !(MIN_TIMEOUT_SECONDS..=MAX_IDLE_SECONDS).contains(&cli.idle_timeout_seconds) {
        return Err(());
    }
    if !(MIN_TIMEOUT_SECONDS..=MAX_WALL_SECONDS).contains(&cli.wall_timeout_seconds) {
        return Err(());
    }
    if cli.wall_timeout_seconds < cli.idle_timeout_seconds {
        return Err(());
    }
    Ok(())
}

fn validate_database_name(database: &str) -> Result<(), ()> {
    if database.is_empty() || database.len() > 63 {
        return Err(());
    }
    let mut bytes = database.bytes();
    let Some(first) = bytes.next() else {
        return Err(());
    };
    if !first.is_ascii_alphabetic() && first != b'_' {
        return Err(());
    }
    if bytes.any(|byte| !byte.is_ascii_alphanumeric() && byte != b'_') {
        return Err(());
    }
    Ok(())
}

fn validate_expected_socket_path(path: &Path) -> Result<(), ()> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || !path.starts_with(FIXED_EXPORT_SOCKET_ROOT)
        || path.as_os_str().as_encoded_bytes().len() > 107
    {
        return Err(());
    }
    let mut normal_components = 0usize;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(_) => {
                normal_components = normal_components.checked_add(1).ok_or(())?;
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return Err(()),
        }
    }
    if normal_components < 2 {
        return Err(());
    }
    Ok(())
}

fn bind_runtime() -> io::Result<RuntimeBinding> {
    let helper = pin_executable_at(Path::new("/proc/self/exe"), 0, Path::new("/"))
        .map_err(|error| binding_error("helper executable", &error))?;
    let producer = pin_executable_at(Path::new(PG_DUMP_PATH), 0, Path::new("/")).map_err(
        |error| {
            binding_error(
                "pg_dump executable (a Debian pg_wrapper script is not accepted; inventory and compile in the canonical versioned pg_dump ELF path)",
                &error,
            )
        },
    )?;
    let producer_version = effective_pg_dump_version(&producer)?;
    helper.verify_unchanged()?;
    producer.verify_unchanged()?;
    Ok(RuntimeBinding {
        helper,
        producer,
        producer_version,
    })
}

fn binding_error(subject: &str, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{subject} rejected: {error}"))
}

fn permission_denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn pin_executable_at(
    requested_path: &Path,
    expected_owner_uid: u32,
    trusted_ancestor: &Path,
) -> io::Result<PinnedExecutable> {
    if !requested_path.is_absolute() {
        return Err(permission_denied("fixed executable path is not absolute"));
    }
    let canonical_ancestor = fs::canonicalize(trusted_ancestor)?;
    if canonical_ancestor != trusted_ancestor {
        return Err(permission_denied("fixed executable trust root rejected"));
    }
    let canonical_path = fs::canonicalize(requested_path)?;
    if !canonical_path.is_absolute() || !canonical_path.starts_with(&canonical_ancestor) {
        return Err(permission_denied(
            "fixed executable canonical path rejected",
        ));
    }
    verify_executable_ancestry(&canonical_path, &canonical_ancestor, expected_owner_uid)?;

    let path_metadata = fs::symlink_metadata(&canonical_path)?;
    if !path_metadata.file_type().is_file()
        || path_metadata.file_type().is_symlink()
        || path_metadata.uid() != expected_owner_uid
        || path_metadata.mode() & 0o022 != 0
        || path_metadata.mode() & 0o111 == 0
        || path_metadata.mode() & 0o6000 != 0
        || path_metadata.nlink() != 1
        || path_metadata.len() < 4
        || path_metadata.len() > MAX_EXECUTABLE_BYTES
    {
        return Err(permission_denied("fixed executable inode rejected"));
    }

    // Open the requested name itself.  This matters for `/proc/self/exe`:
    // opening the canonical pathname could pin a replacement at that name
    // rather than the inode that is actually executing this helper.
    let file = File::open(requested_path)?;
    let identity = executable_identity(&path_metadata);
    if executable_identity(&file.metadata()?) != identity {
        return Err(permission_denied("fixed executable changed while opening"));
    }
    let mut magic = [0u8; 4];
    if file.read_at(&mut magic, 0)? != magic.len() || magic != *b"\x7fELF" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fixed executable canonical target is not ELF",
        ));
    }
    let sha256 = hash_file(&file, identity.length)?;
    if executable_identity(&file.metadata()?) != identity
        || fs::canonicalize(requested_path)? != canonical_path
        || executable_identity(&fs::symlink_metadata(&canonical_path)?) != identity
    {
        return Err(permission_denied("fixed executable changed while hashing"));
    }

    Ok(PinnedExecutable {
        file,
        definition: ExecutableDefinition {
            requested_path: requested_path.to_owned(),
            canonical_path,
            sha256,
            identity,
        },
    })
}

fn verify_executable_ancestry(
    canonical_path: &Path,
    trusted_ancestor: &Path,
    expected_owner_uid: u32,
) -> io::Result<()> {
    let mut current = canonical_path
        .parent()
        .ok_or_else(|| permission_denied("fixed executable has no trusted parent directory"))?;
    loop {
        let metadata = fs::symlink_metadata(current)?;
        if !metadata.file_type().is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != expected_owner_uid
            || metadata.mode() & 0o022 != 0
        {
            return Err(permission_denied("fixed executable ancestry rejected"));
        }
        if current == trusted_ancestor {
            return Ok(());
        }
        current = current
            .parent()
            .ok_or_else(|| permission_denied("fixed executable escaped trust root"))?;
    }
}

fn executable_identity(metadata: &fs::Metadata) -> ExecutableIdentity {
    ExecutableIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        length: metadata.len(),
        mode: metadata.mode(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        links: metadata.nlink(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
    }
}

fn hash_file(file: &File, expected_length: u64) -> io::Result<[u8; 32]> {
    let mut digest = Sha256::new();
    let mut offset = 0u64;
    let mut buffer = vec![0u8; 1024 * 1024].into_boxed_slice();
    while offset < expected_length {
        let remaining = expected_length - offset;
        let requested = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let read = file.read_at(&mut buffer[..requested], offset)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fixed executable truncated while hashing",
            ));
        }
        digest.update(&buffer[..read]);
        offset = offset
            .checked_add(
                u64::try_from(read).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
            )
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    }
    let mut extra = [0u8; 1];
    if file.read_at(&mut extra, expected_length)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fixed executable grew while hashing",
        ));
    }
    Ok(digest.finalize().into())
}

fn effective_pg_dump_version(producer: &PinnedExecutable) -> io::Result<Vec<u8>> {
    let output =
        capture_bounded_stdout(producer, &["--version"], MAX_VERSION_BYTES, VERSION_TIMEOUT)?;
    let output = validate_pg_dump_version_output(&output)?;
    producer.verify_unchanged()?;
    Ok(output)
}

fn validate_pg_dump_version_output(output: &[u8]) -> io::Result<Vec<u8>> {
    let output = output.strip_suffix(b"\n").unwrap_or(output);
    let output = output.strip_suffix(b"\r").unwrap_or(output);
    if output.is_empty()
        || output.len() > MAX_VERSION_BYTES
        || !output.starts_with(b"pg_dump ")
        || output.iter().any(|byte| !(b' '..=b'~').contains(byte))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bounded pg_dump version output rejected",
        ));
    }
    Ok(output.to_vec())
}

fn capture_bounded_stdout(
    executable: &PinnedExecutable,
    arguments: &[&str],
    max_bytes: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    executable.verify_unchanged()?;
    let mut command = Command::new(executable.proc_fd_path());
    command
        .args(arguments)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let mut child = command.spawn()?;
    let process_group = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
    let (sender, receiver) = mpsc::sync_channel(1);
    drop(thread::spawn(move || {
        let mut output = Vec::new();
        let limit = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let result = stdout.take(limit).read_to_end(&mut output).map(|_| output);
        let _ = sender.send(result);
    }));

    let deadline = Instant::now() + timeout;
    let output = match receiver.recv_timeout(timeout) {
        Ok(Ok(output)) if output.len() <= max_bytes => output,
        Ok(Ok(_)) => {
            terminate_child_immediately(&mut child, process_group);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixed executable output exceeded bound",
            ));
        }
        Ok(Err(error)) => {
            terminate_child_immediately(&mut child, process_group);
            return Err(error);
        }
        Err(_) => {
            terminate_child_immediately(&mut child, process_group);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "fixed executable version timed out",
            ));
        }
    };

    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            terminate_child_immediately(&mut child, process_group);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "fixed executable version timed out",
            ));
        };
        thread::sleep(remaining.min(Duration::from_millis(10)));
    };
    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fixed executable version command failed",
        ));
    }
    executable.verify_unchanged()?;
    Ok(output)
}

fn terminate_child_immediately(child: &mut Child, process_group: u32) {
    signal_process_group(process_group, SIGKILL);
    let _ = child.kill();
    let _ = child.wait();
}

fn update_executable_definition(
    digest: &mut Sha256,
    label: &[u8],
    executable: &ExecutableDefinition,
) {
    update_definition_bytes(
        digest,
        label,
        b"requested-path",
        executable.requested_path.as_os_str().as_bytes(),
    );
    update_definition_bytes(
        digest,
        label,
        b"canonical-path",
        executable.canonical_path.as_os_str().as_bytes(),
    );
    update_definition_bytes(digest, label, b"sha256", &executable.sha256);
    let identity = executable.identity;
    for (field, value) in [
        (b"device".as_slice(), identity.device),
        (b"inode".as_slice(), identity.inode),
        (b"length".as_slice(), identity.length),
        (b"mode".as_slice(), u64::from(identity.mode)),
        (b"uid".as_slice(), u64::from(identity.uid)),
        (b"gid".as_slice(), u64::from(identity.gid)),
        (b"links".as_slice(), identity.links),
    ] {
        update_definition_bytes(digest, label, field, &value.to_be_bytes());
    }
    for (field, value) in [
        (b"mtime-seconds".as_slice(), identity.modified_seconds),
        (
            b"mtime-nanoseconds".as_slice(),
            identity.modified_nanoseconds,
        ),
        (b"ctime-seconds".as_slice(), identity.changed_seconds),
        (
            b"ctime-nanoseconds".as_slice(),
            identity.changed_nanoseconds,
        ),
    ] {
        update_definition_bytes(digest, label, field, &value.to_be_bytes());
    }
}

fn update_definition_bytes(digest: &mut Sha256, label: &[u8], field: &[u8], value: &[u8]) {
    digest.update(b"\0executable\0");
    digest.update(label);
    digest.update(b"\0");
    digest.update(field);
    digest.update(b"\0");
    digest.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
    digest.update(value);
}

fn definition_sha256(
    cli: &Cli,
    helper: &ExecutableDefinition,
    producer: &ExecutableDefinition,
    producer_version: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"evelin-fixed-export-pg-dump\0v2\0");
    update_executable_definition(&mut digest, b"helper", helper);
    digest.update(b"\0helper-package-version\0");
    digest.update(env!("CARGO_PKG_VERSION").as_bytes());
    update_executable_definition(&mut digest, b"producer", producer);
    digest.update(b"\0producer-effective-version\0");
    digest.update(producer_version);
    digest.update(b"\0producer-requested-path\0");
    digest.update(PG_DUMP_PATH.as_bytes());
    digest.update(b"\0--format=custom\0--no-owner\0--no-privileges\0");
    digest.update(b"--no-password\0--lock-wait-timeout=");
    digest.update(PG_DUMP_LOCK_WAIT_TIMEOUT.as_bytes());
    digest.update(b"\0--host\0");
    digest.update(PG_SOCKET_DIRECTORY.as_bytes());
    digest.update(b"\0--username\0");
    digest.update(cli.database_role.as_bytes());
    digest.update(b"\0--dbname\0");
    digest.update(cli.database.as_bytes());
    digest.update(b"\0LC_ALL\0C\0PGPASSFILE\0/dev/null\0PGOPTIONS\0");
    digest.update(PG_OPTIONS.as_bytes());
    digest.update(b"\0max-bytes\0");
    digest.update(cli.max_bytes.to_be_bytes());
    digest.update(b"\0idle-timeout-seconds\0");
    digest.update(cli.idle_timeout_seconds.to_be_bytes());
    digest.update(b"\0wall-timeout-seconds\0");
    digest.update(cli.wall_timeout_seconds.to_be_bytes());
    digest.update(b"\0allowed-peer-uid\0");
    digest.update(cli.allowed_peer_uid.to_be_bytes());
    digest.update(b"\0expected-socket-path\0");
    digest.update(cli.expected_socket_path.as_os_str().as_encoded_bytes());
    digest.finalize().into()
}

fn run_backend(cli: &Cli, definition_sha256: [u8; 32], runtime: &RuntimeBinding) -> RunResult {
    if runtime.verify_unchanged().is_err() {
        return RunResult::HelperIoFailure;
    }
    let Ok(mut socket) = take_backend_socket(&cli.expected_socket_path, cli.allowed_peer_uid)
    else {
        return RunResult::HelperIoFailure;
    };
    let idle = Duration::from_secs(cli.idle_timeout_seconds);
    let wall = Duration::from_secs(cli.wall_timeout_seconds);
    let mut deadlines = Deadlines::new(idle, wall);

    let header = encode_fixed_export_backend_header(&FixedExportBackendHeader {
        format: FixedExportBackendFormat::PostgreSqlCustom,
        definition_sha256,
    });
    if write_with_deadline(&mut socket, &header, &deadlines).is_err() {
        return RunResult::PeerDisconnected;
    }

    if fixed_export_peer::check_peer_connected(&socket).is_err() {
        return RunResult::PeerDisconnected;
    }
    if runtime.verify_unchanged().is_err() {
        return if write_terminal(&mut socket, RunResult::HelperIoFailure, 0, empty_sha256()) {
            RunResult::HelperIoFailure
        } else {
            RunResult::PeerDisconnected
        };
    }

    let Ok(mut child) =
        SupervisedChild::spawn(&runtime.producer, &cli.database, &cli.database_role)
    else {
        let result = RunResult::HelperIoFailure;
        return if write_terminal(&mut socket, result, 0, empty_sha256()) {
            result
        } else {
            RunResult::PeerDisconnected
        };
    };
    let Some(stdout) = child.take_stdout() else {
        child.terminate_and_reap();
        let result = RunResult::HelperIoFailure;
        return if write_terminal(&mut socket, result, 0, empty_sha256()) {
            result
        } else {
            RunResult::PeerDisconnected
        };
    };
    let output_rx = spawn_output_pump(stdout);
    let mut total_bytes = 0u64;
    let mut stdout_sha256 = Sha256::new();

    let mut result = stream_output(
        &output_rx,
        &mut socket,
        &mut deadlines,
        cli.max_bytes,
        &mut total_bytes,
        &mut stdout_sha256,
    );

    if result == RunResult::Success {
        result = wait_for_producer(&mut child, &socket, &deadlines);
        if matches!(
            result,
            RunResult::HelperIoFailure | RunResult::Cancelled | RunResult::PeerDisconnected
        ) {
            child.terminate_and_reap();
        }
    } else {
        child.terminate_and_reap();
    }

    drop(output_rx);
    if runtime.verify_unchanged().is_err() && result != RunResult::PeerDisconnected {
        result = RunResult::HelperIoFailure;
    }
    let stdout_sha256: [u8; 32] = stdout_sha256.finalize().into();
    if result != RunResult::PeerDisconnected
        && !write_terminal(&mut socket, result, total_bytes, stdout_sha256)
    {
        result = RunResult::PeerDisconnected;
    }
    result
}

fn take_backend_socket(expected_path: &Path, allowed_peer_uid: u32) -> io::Result<UnixStream> {
    // SAFETY: production invocation reserves fd 1 for the connected AF_UNIX
    // stream via systemd `StandardOutput=socket`.  This function immediately
    // validates the descriptor as a connected Unix stream and owns it exactly
    // once for the remainder of the process.
    let socket = unsafe { UnixStream::from_raw_fd(STDOUT_FILENO) };
    socket.set_nonblocking(false)?;
    verify_backend_socket_identity(&socket, expected_path, allowed_peer_uid, Path::new("/"), 0)?;
    Ok(socket)
}

fn verify_backend_socket_identity(
    socket: &UnixStream,
    expected_path: &Path,
    allowed_peer_uid: u32,
    trusted_ancestor: &Path,
    expected_parent_uid: u32,
) -> io::Result<()> {
    let local_address = socket.local_addr()?;
    if local_address.as_pathname() != Some(expected_path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "fixed-export socket identity rejected",
        ));
    }
    if unix_peer_uid(socket)? != allowed_peer_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "fixed-export peer identity rejected",
        ));
    }

    let parent = expected_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "fixed-export socket rejected",
        )
    })?;
    if fs::canonicalize(parent)? != parent {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "fixed-export socket parent rejected",
        ));
    }
    verify_socket_ancestor_chain(parent, trusted_ancestor, expected_parent_uid)?;

    let socket_metadata = fs::symlink_metadata(expected_path)?;
    if !socket_metadata.file_type().is_socket()
        || socket_metadata.uid() != allowed_peer_uid
        || socket_metadata.mode() & 0o7777 != 0o600
        || socket_metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "fixed-export socket inode rejected",
        ));
    }
    Ok(())
}

fn verify_socket_ancestor_chain(
    parent: &Path,
    trusted_ancestor: &Path,
    expected_parent_uid: u32,
) -> io::Result<()> {
    let mut current = parent;
    let mut expected_uid = expected_parent_uid;
    loop {
        let metadata = fs::symlink_metadata(current)?;
        if !metadata.file_type().is_dir()
            || metadata.uid() != expected_uid
            || metadata.mode() & 0o022 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixed-export socket ancestor rejected",
            ));
        }
        if current == trusted_ancestor {
            return Ok(());
        }
        current = current.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixed-export socket ancestor rejected",
            )
        })?;
        expected_uid = 0;
    }
}

fn unix_peer_uid(socket: &UnixStream) -> io::Result<u32> {
    let mut credentials = LinuxUCred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut credentials_len = u32::try_from(std::mem::size_of::<LinuxUCred>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // SAFETY: `credentials` is writable for exactly `credentials_len` bytes,
    // the length pointer is valid, and `socket` owns a live Unix stream fd.
    let result = unsafe {
        libc_getsockopt(
            socket.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            std::ptr::addr_of_mut!(credentials).cast::<c_void>(),
            std::ptr::addr_of_mut!(credentials_len),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    let expected_len = u32::try_from(std::mem::size_of::<LinuxUCred>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    if credentials_len != expected_len || credentials.pid <= 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(credentials.uid)
}

fn spawn_output_pump(mut stdout: ChildStdout) -> Receiver<OutputEvent> {
    let (sender, receiver) = mpsc::sync_channel(OUTPUT_QUEUE_DEPTH);
    // Detached intentionally: every protocol path is bounded independently,
    // and `main` uses `process::exit` after the terminal frame.  Joining here
    // would let an escaped descendant retain a pipe and defeat the wall bound.
    drop(thread::spawn(move || pump_output(&mut stdout, &sender)));
    receiver
}

fn pump_output(stdout: &mut ChildStdout, sender: &SyncSender<OutputEvent>) {
    let mut buffer = vec![0u8; OUTPUT_CHUNK_LEN.min(FIXED_EXPORT_BACKEND_MAX_DATA_LEN)];
    loop {
        match stdout.read(&mut buffer) {
            Ok(0) => {
                let _ = sender.send(OutputEvent::Eof);
                return;
            }
            Ok(read) => {
                if sender
                    .send(OutputEvent::Data(buffer[..read].to_vec()))
                    .is_err()
                {
                    return;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                let _ = sender.send(OutputEvent::ReadFailure);
                return;
            }
        }
    }
}

fn stream_output(
    receiver: &Receiver<OutputEvent>,
    socket: &mut UnixStream,
    deadlines: &mut Deadlines,
    max_bytes: u64,
    total_bytes: &mut u64,
    stdout_sha256: &mut Sha256,
) -> RunResult {
    let mut preamble = Vec::new();
    let mut preamble_validated = false;
    loop {
        if fixed_export_peer::check_peer_connected(socket).is_err() {
            return RunResult::PeerDisconnected;
        }
        let Some(remaining) = deadlines.remaining() else {
            return RunResult::Cancelled;
        };
        match receiver.recv_timeout(remaining.min(PEER_CHECK_INTERVAL)) {
            Ok(OutputEvent::Data(data)) => {
                let data = if preamble_validated {
                    data
                } else {
                    preamble.extend_from_slice(&data);
                    if preamble.len() < PG_CUSTOM_MAGIC.len() {
                        continue;
                    }
                    if preamble.get(..PG_CUSTOM_MAGIC.len()) != Some(PG_CUSTOM_MAGIC) {
                        return RunResult::ProducerFailed;
                    }
                    preamble_validated = true;
                    std::mem::take(&mut preamble)
                };
                let Ok(data_len) = u64::try_from(data.len()) else {
                    return RunResult::HelperIoFailure;
                };
                let Some(next_total) = total_bytes.checked_add(data_len) else {
                    return RunResult::Cancelled;
                };
                if next_total > max_bytes {
                    return RunResult::Cancelled;
                }
                let Ok(frame) = encode_fixed_export_backend_data_frame(&data) else {
                    return RunResult::HelperIoFailure;
                };
                if write_with_deadline(socket, &frame, deadlines).is_err() {
                    return RunResult::PeerDisconnected;
                }
                stdout_sha256.update(&data);
                *total_bytes = next_total;
                deadlines.note_progress();
            }
            Ok(OutputEvent::Eof) if preamble_validated => return RunResult::Success,
            Ok(OutputEvent::Eof) => return RunResult::ProducerFailed,
            Ok(OutputEvent::ReadFailure) | Err(RecvTimeoutError::Disconnected) => {
                return RunResult::HelperIoFailure;
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

fn wait_for_producer(
    child: &mut SupervisedChild,
    socket: &UnixStream,
    deadlines: &Deadlines,
) -> RunResult {
    loop {
        if fixed_export_peer::check_peer_connected(socket).is_err() {
            return RunResult::PeerDisconnected;
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return RunResult::Success,
            Ok(Some(_)) => return RunResult::ProducerFailed,
            Ok(None) => {}
            Err(_) => return RunResult::HelperIoFailure,
        }
        let Some(remaining) = deadlines.remaining() else {
            child.terminate_and_reap();
            return RunResult::Cancelled;
        };
        thread::sleep(remaining.min(Duration::from_millis(20)));
    }
}

fn write_with_deadline(
    socket: &mut UnixStream,
    mut bytes: &[u8],
    deadlines: &Deadlines,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadlines
            .remaining()
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "fixed-export timeout"))?;
        socket.set_write_timeout(Some(remaining))?;
        match socket.write(bytes) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(written) => {
                bytes = bytes
                    .get(written..)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_with_absolute_timeout(
    socket: &mut UnixStream,
    mut bytes: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "fixed-export timeout"))?;
        socket.set_write_timeout(Some(remaining))?;
        match socket.write(bytes) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(written) => {
                bytes = bytes
                    .get(written..)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_terminal(
    socket: &mut UnixStream,
    result: RunResult,
    total_bytes: u64,
    stdout_sha256: [u8; 32],
) -> bool {
    let Some(status) = result.backend_status() else {
        let _ = socket.shutdown(Shutdown::Write);
        return false;
    };
    let terminal = encode_fixed_export_backend_terminal(&FixedExportBackendTerminal {
        status,
        total_bytes,
        stdout_sha256,
    });
    if write_with_absolute_timeout(socket, &terminal, TERMINAL_WRITE_TIMEOUT).is_err() {
        let _ = socket.shutdown(Shutdown::Write);
        return false;
    }
    socket.shutdown(Shutdown::Write).is_ok()
}

fn empty_sha256() -> [u8; 32] {
    Sha256::digest([]).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use evelin_session::fixed_export::backend::{
        FixedExportBackendFrame, decode_fixed_export_backend_frame,
        decode_fixed_export_backend_header,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    #[test]
    fn helper_can_disable_and_verify_process_dumps() {
        set_and_verify_non_dumpable().expect("disable process dumps");
        assert_eq!(
            rustix::process::dumpable_behavior().expect("read dumpable state"),
            rustix::process::DumpableBehavior::NotDumpable
        );
    }

    fn valid_cli() -> Cli {
        Cli {
            database: "forgejo".to_owned(),
            database_role: "forgejo_export".to_owned(),
            allowed_peer_uid: 1000,
            expected_socket_path: PathBuf::from("/run/evelin-fixed-export/forgejo.sock"),
            max_bytes: 1024,
            idle_timeout_seconds: 10,
            wall_timeout_seconds: 20,
            print_definition_sha256: false,
        }
    }

    fn executable_definition(name: &str, digest_byte: u8) -> ExecutableDefinition {
        ExecutableDefinition {
            requested_path: PathBuf::from(format!("/fixed/{name}")),
            canonical_path: PathBuf::from(format!("/fixed/canonical/{name}")),
            sha256: [digest_byte; 32],
            identity: ExecutableIdentity {
                device: 1,
                inode: u64::from(digest_byte),
                length: 4096,
                mode: 0o100755,
                uid: 0,
                gid: 0,
                links: 1,
                modified_seconds: 100,
                modified_nanoseconds: 200,
                changed_seconds: 300,
                changed_nanoseconds: 400,
            },
        }
    }

    fn definition_for(cli: &Cli) -> [u8; 32] {
        definition_sha256(
            cli,
            &executable_definition("helper", 0x11),
            &executable_definition("pg_dump", 0x22),
            b"pg_dump (PostgreSQL) 17.5",
        )
    }

    #[test]
    fn database_name_rejects_connection_and_shell_surfaces() {
        for invalid in [
            "",
            "9forgejo",
            "postgresql://local/forgejo",
            "host=local",
            "forgejo-prod",
            "forgejo db",
            "forgejo;id",
            "forgejo/db",
            "forgejo\\db",
            "forgejo\nother",
        ] {
            assert_eq!(validate_database_name(invalid), Err(()));
        }
        assert_eq!(validate_database_name("forgejo"), Ok(()));
        assert_eq!(validate_database_name("_forgejo_2"), Ok(()));
    }

    #[test]
    fn definition_hash_is_deterministic_and_database_bound() {
        let cli = valid_cli();
        let first = definition_for(&cli);
        assert_eq!(first, definition_for(&cli));
        let mut changed = valid_cli();
        changed.database = "forgejo_test".to_owned();
        assert_ne!(first, definition_for(&changed));
        changed = valid_cli();
        changed.database_role = "forgejo_export_2".to_owned();
        assert_ne!(first, definition_for(&changed));
        changed = valid_cli();
        changed.max_bytes += 1;
        assert_ne!(first, definition_for(&changed));
        changed = valid_cli();
        changed.idle_timeout_seconds += 1;
        assert_ne!(first, definition_for(&changed));
        changed = valid_cli();
        changed.wall_timeout_seconds += 1;
        assert_ne!(first, definition_for(&changed));
        changed = valid_cli();
        changed.allowed_peer_uid += 1;
        assert_ne!(first, definition_for(&changed));
        changed = valid_cli();
        changed.expected_socket_path = PathBuf::from("/run/evelin-fixed-export/other.sock");
        assert_ne!(first, definition_for(&changed));
        assert_ne!(
            first,
            definition_sha256(
                &cli,
                &executable_definition("helper", 0x31),
                &executable_definition("pg_dump", 0x22),
                b"pg_dump (PostgreSQL) 17.5",
            )
        );
        assert_ne!(
            first,
            definition_sha256(
                &cli,
                &executable_definition("helper", 0x11),
                &executable_definition("pg_dump", 0x32),
                b"pg_dump (PostgreSQL) 17.5",
            )
        );
        assert_ne!(
            first,
            definition_sha256(
                &cli,
                &executable_definition("helper", 0x11),
                &executable_definition("pg_dump", 0x22),
                b"pg_dump (PostgreSQL) 17.6",
            )
        );
        assert_ne!(first, [0u8; 32]);
    }

    fn copy_test_executable(directory: &Path, name: &str) -> PathBuf {
        let destination = directory.join(name);
        fs::copy(
            std::env::current_exe().expect("current test ELF"),
            &destination,
        )
        .expect("copy test ELF");
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o500))
            .expect("lock test ELF mode");
        destination
    }

    #[test]
    fn executable_binding_accepts_expected_uid_and_detects_drift() {
        let directory = tempfile::tempdir().expect("temporary trust root");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("private trust root");
        let path = copy_test_executable(directory.path(), "producer");
        let expected_uid = fs::symlink_metadata(&path).expect("metadata").uid();
        let pinned = pin_executable_at(&path, expected_uid, directory.path())
            .expect("synthetic owner is accepted");
        assert_eq!(pinned.definition.canonical_path, path);
        pinned.verify_unchanged().expect("unchanged binding");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("alter executable identity");
        assert!(pinned.verify_unchanged().is_err());
    }

    #[test]
    fn executable_binding_rejects_scripts_hardlinks_and_writable_ancestry() {
        let directory = tempfile::tempdir().expect("temporary trust root");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("private trust root");
        let uid = fs::symlink_metadata(directory.path())
            .expect("metadata")
            .uid();

        let script = directory.path().join("wrapper");
        fs::write(&script, b"#!/bin/sh\nexit 0\n").expect("write script");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o500)).expect("script mode");
        assert!(matches!(
            pin_executable_at(&script, uid, directory.path()),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));

        let executable = copy_test_executable(directory.path(), "hardlinked");
        fs::hard_link(&executable, directory.path().join("alias")).expect("create hardlink");
        assert!(pin_executable_at(&executable, uid, directory.path()).is_err());

        fs::remove_file(directory.path().join("alias")).expect("remove hardlink alias");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o770))
            .expect("weaken ancestry");
        assert!(pin_executable_at(&executable, uid, directory.path()).is_err());
    }

    #[test]
    fn executable_binding_pins_symlink_target_and_rejects_retargeting() {
        let directory = tempfile::tempdir().expect("temporary trust root");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("private trust root");
        let first = copy_test_executable(directory.path(), "first");
        let second = copy_test_executable(directory.path(), "second");
        let requested = directory.path().join("pg_dump");
        std::os::unix::fs::symlink(&first, &requested).expect("first producer link");
        let uid = fs::symlink_metadata(directory.path())
            .expect("metadata")
            .uid();
        let pinned =
            pin_executable_at(&requested, uid, directory.path()).expect("pin canonical target");
        assert_eq!(pinned.definition.canonical_path, first);

        fs::remove_file(&requested).expect("remove first producer link");
        std::os::unix::fs::symlink(&second, &requested).expect("second producer link");
        assert!(pinned.verify_unchanged().is_err());
    }

    #[test]
    fn pinned_elf_executes_through_descriptor_with_bounded_output() {
        let directory = tempfile::tempdir().expect("temporary trust root");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("private trust root");
        let path = copy_test_executable(directory.path(), "test-harness");
        let uid = fs::symlink_metadata(&path).expect("metadata").uid();
        let pinned = pin_executable_at(&path, uid, directory.path()).expect("pin test ELF");
        let output =
            capture_bounded_stdout(&pinned, &["--list"], 256 * 1024, Duration::from_secs(10))
                .expect("execute pinned test ELF");
        assert!(
            String::from_utf8(output)
                .expect("test list is UTF-8")
                .contains("pinned_elf_executes_through_descriptor_with_bounded_output")
        );
    }

    #[test]
    fn pg_dump_version_is_single_line_ascii_and_bounded() {
        assert_eq!(
            validate_pg_dump_version_output(b"pg_dump (PostgreSQL) 17.5\n").unwrap(),
            b"pg_dump (PostgreSQL) 17.5"
        );
        for rejected in [
            b"".as_slice(),
            b"postgres 17.5\n".as_slice(),
            b"pg_dump 17.5\nextra".as_slice(),
            b"pg_dump \0secret".as_slice(),
        ] {
            assert!(validate_pg_dump_version_output(rejected).is_err());
        }
        assert!(validate_pg_dump_version_output(&vec![b'x'; MAX_VERSION_BYTES + 1]).is_err());
    }

    #[test]
    fn cli_bounds_fail_closed() {
        let mut cli = valid_cli();
        assert_eq!(validate_cli(&cli), Ok(()));

        cli.max_bytes = MIN_MAX_BYTES - 1;
        assert_eq!(validate_cli(&cli), Err(()));
        cli = valid_cli();
        cli.database_role = "role-name".to_owned();
        assert_eq!(validate_cli(&cli), Err(()));
        cli = valid_cli();
        cli.allowed_peer_uid = 0;
        assert_eq!(validate_cli(&cli), Err(()));
        cli = valid_cli();
        cli.expected_socket_path = PathBuf::from("relative.sock");
        assert_eq!(validate_cli(&cli), Err(()));
        cli = valid_cli();
        cli.expected_socket_path = PathBuf::from("/tmp/forgejo.sock");
        assert_eq!(validate_cli(&cli), Err(()));
        cli = valid_cli();
        cli.idle_timeout_seconds = 0;
        assert_eq!(validate_cli(&cli), Err(()));
        cli = valid_cli();
        cli.wall_timeout_seconds = cli.idle_timeout_seconds - 1;
        assert_eq!(validate_cli(&cli), Err(()));
    }

    #[test]
    fn cli_has_no_command_endpoint_or_credential_surface() {
        for forbidden in [
            "--program",
            "--arg",
            "--host",
            "--port",
            "--user",
            "--username",
            "--password",
            "--endpoint",
        ] {
            assert!(
                Cli::try_parse_from([
                    "helper",
                    "--database",
                    "forgejo",
                    "--database-role",
                    "forgejo_export",
                    "--allowed-peer-uid",
                    "1000",
                    "--expected-socket-path",
                    "/run/evelin-fixed-export/forgejo.sock",
                    forbidden,
                    "peer-value",
                ])
                .is_err()
            );
        }
    }

    #[test]
    fn emitted_header_uses_canonical_definition_hash() {
        let expected = definition_for(&valid_cli());
        let encoded = encode_fixed_export_backend_header(&FixedExportBackendHeader {
            format: FixedExportBackendFormat::PostgreSqlCustom,
            definition_sha256: expected,
        });
        let decoded = decode_fixed_export_backend_header(&encoded).expect("valid header");
        assert_eq!(decoded.definition_sha256, expected);
    }

    #[test]
    fn result_statuses_map_to_payload_free_backend_registry() {
        let digest = Sha256::digest(b"PGDMP-test").into();
        for (result, status) in [
            (RunResult::Success, FixedExportBackendStatus::Success),
            (
                RunResult::ProducerFailed,
                FixedExportBackendStatus::ProducerFailed,
            ),
            (
                RunResult::HelperIoFailure,
                FixedExportBackendStatus::HelperIoFailure,
            ),
            (RunResult::Cancelled, FixedExportBackendStatus::Cancelled),
        ] {
            let encoded = encode_fixed_export_backend_terminal(&FixedExportBackendTerminal {
                status: result.backend_status().expect("wire status"),
                total_bytes: 10,
                stdout_sha256: digest,
            });
            let decoded = decode_fixed_export_backend_frame(&encoded).expect("valid terminal");
            assert_eq!(
                decoded,
                FixedExportBackendFrame::Terminal(FixedExportBackendTerminal {
                    status,
                    total_bytes: 10,
                    stdout_sha256: digest,
                })
            );
        }
        assert_eq!(RunResult::PeerDisconnected.backend_status(), None);
    }

    #[test]
    fn stream_output_frames_data_and_enforces_hash_and_count() {
        let (mut writer, mut reader) = UnixStream::pair().expect("socket pair");
        let (sender, receiver) = mpsc::sync_channel(2);
        sender
            .send(OutputEvent::Data(b"PGDMP-test".to_vec()))
            .expect("queue data");
        sender.send(OutputEvent::Eof).expect("queue eof");
        let mut deadlines = Deadlines::new(Duration::from_secs(1), Duration::from_secs(2));
        let mut total = 0;
        let mut digest = Sha256::new();

        assert_eq!(
            stream_output(
                &receiver,
                &mut writer,
                &mut deadlines,
                1024,
                &mut total,
                &mut digest,
            ),
            RunResult::Success
        );
        assert_eq!(total, 10);
        let expected_digest: [u8; 32] = Sha256::digest(b"PGDMP-test").into();
        assert_eq!(<[u8; 32]>::from(digest.finalize()), expected_digest);

        let mut encoded = vec![0u8; 4 + 10];
        reader.read_exact(&mut encoded).expect("framed data");
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded).expect("valid data frame"),
            FixedExportBackendFrame::Data(b"PGDMP-test")
        );
    }

    #[test]
    fn stream_output_rejects_over_limit_before_emitting_frame() {
        let (mut writer, mut reader) = UnixStream::pair().expect("socket pair");
        let (sender, receiver) = mpsc::sync_channel(2);
        sender
            .send(OutputEvent::Data(b"PGDMP-test".to_vec()))
            .expect("queue data");
        let mut deadlines = Deadlines::new(Duration::from_secs(1), Duration::from_secs(2));
        let mut total = 0;
        let mut digest = Sha256::new();

        assert_eq!(
            stream_output(
                &receiver,
                &mut writer,
                &mut deadlines,
                9,
                &mut total,
                &mut digest,
            ),
            RunResult::Cancelled
        );
        assert_eq!(total, 0);
        reader
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("read timeout");
        let mut byte = [0u8; 1];
        assert!(reader.read(&mut byte).is_err());
    }

    #[test]
    fn stream_output_validates_fragmented_pg_custom_magic() {
        let (mut writer, mut reader) = UnixStream::pair().expect("socket pair");
        let (sender, receiver) = mpsc::sync_channel(4);
        for fragment in [b"P".as_slice(), b"GD".as_slice(), b"MP-test".as_slice()] {
            sender
                .send(OutputEvent::Data(fragment.to_vec()))
                .expect("queue fragment");
        }
        sender.send(OutputEvent::Eof).expect("queue eof");
        let mut deadlines = Deadlines::new(Duration::from_secs(1), Duration::from_secs(2));
        let mut total = 0;
        let mut digest = Sha256::new();

        assert_eq!(
            stream_output(
                &receiver,
                &mut writer,
                &mut deadlines,
                1024,
                &mut total,
                &mut digest,
            ),
            RunResult::Success
        );
        let mut encoded = vec![0u8; 4 + 10];
        reader.read_exact(&mut encoded).expect("framed data");
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded).expect("valid data frame"),
            FixedExportBackendFrame::Data(b"PGDMP-test")
        );
    }

    #[test]
    fn stream_output_rejects_non_pg_custom_output_without_emitting_it() {
        let (mut writer, mut reader) = UnixStream::pair().expect("socket pair");
        let (sender, receiver) = mpsc::sync_channel(1);
        sender
            .send(OutputEvent::Data(b"not-a-dump".to_vec()))
            .expect("queue data");
        let mut deadlines = Deadlines::new(Duration::from_secs(1), Duration::from_secs(2));
        let mut total = 0;
        let mut digest = Sha256::new();

        assert_eq!(
            stream_output(
                &receiver,
                &mut writer,
                &mut deadlines,
                1024,
                &mut total,
                &mut digest,
            ),
            RunResult::ProducerFailed
        );
        assert_eq!(total, 0);
        reader
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("read timeout");
        let mut byte = [0u8; 1];
        assert!(reader.read(&mut byte).is_err());
    }

    #[test]
    fn stream_output_honors_idle_timeout() {
        let (mut writer, _reader) = UnixStream::pair().expect("socket pair");
        let (_sender, receiver) = mpsc::sync_channel(1);
        let mut deadlines = Deadlines::new(Duration::from_millis(20), Duration::from_secs(1));
        let mut total = 0;
        let mut digest = Sha256::new();

        assert_eq!(
            stream_output(
                &receiver,
                &mut writer,
                &mut deadlines,
                1024,
                &mut total,
                &mut digest,
            ),
            RunResult::Cancelled
        );
    }

    #[test]
    fn quiet_output_detects_full_peer_close_before_the_idle_deadline() {
        let (mut socket, peer) = UnixStream::pair().expect("owned backend pair");
        let (_events, receiver) = mpsc::sync_channel(1);
        let mut deadlines = Deadlines::new(Duration::from_millis(500), Duration::from_secs(1));
        let mut total = 0;
        let mut digest = Sha256::new();
        drop(peer);
        let result = stream_output(
            &receiver,
            &mut socket,
            &mut deadlines,
            1024,
            &mut total,
            &mut digest,
        );
        drop(receiver);
        drop(socket);
        assert_eq!(total, 0, "quiet producer emitted data");
        assert_eq!(<[u8; 32]>::from(digest.finalize()), empty_sha256());
        assert_eq!(result, RunResult::PeerDisconnected);
    }

    #[test]
    fn quiet_output_preserves_peer_half_close_and_unread_input() {
        let (mut socket, mut peer) = UnixStream::pair().expect("owned backend pair");
        peer.write_all(b"unread-fixture-input")
            .expect("owned input");
        peer.shutdown(Shutdown::Write)
            .expect("peer write half-close");
        let (_events, receiver) = mpsc::sync_channel(1);
        let mut deadlines = Deadlines::new(Duration::from_millis(20), Duration::from_secs(1));
        let mut total = 0;
        let mut digest = Sha256::new();
        let result = stream_output(
            &receiver,
            &mut socket,
            &mut deadlines,
            1024,
            &mut total,
            &mut digest,
        );
        let mut input = [0u8; 20];
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        socket
            .read_exact(&mut input)
            .expect("input was not consumed");
        socket
            .write_all(b"read-side-live")
            .expect("peer still reads");
        let mut delivered = [0u8; 14];
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        peer.read_exact(&mut delivered)
            .expect("read half stays live");
        drop(receiver);
        drop(socket);
        drop(peer);
        assert_eq!(&input, b"unread-fixture-input");
        assert_eq!(&delivered, b"read-side-live");
        assert_eq!(total, 0);
        assert_eq!(result, RunResult::Cancelled, "half-close became disconnect");
    }

    const QUIET_CHILD_FLAG: &str = "EVELIN_TEST_QUIET_PRODUCER_CHILD";

    #[test]
    fn quiet_owned_producer_child_fixture() {
        if std::env::var_os(QUIET_CHILD_FLAG).is_none() {
            return;
        }
        // This runs only in a separately selected libtest child. Redirecting
        // its stdout makes the parent's pipe reach real EOF while the child
        // remains alive, without changing the parent test process's stdio.
        let null = File::options().write(true).open("/dev/null").unwrap();
        std::io::stdout().write_all(b"quiet-child-ready\n").unwrap();
        std::io::stdout().flush().unwrap();
        rustix::stdio::dup2_stdout(&null).expect("close owned stdout pipe");
        thread::sleep(Duration::from_secs(3));
    }

    #[test]
    fn quiet_producer_wait_detects_full_peer_close_after_stdout_eof() {
        let (_, test_module) = module_path!().split_once("::").expect("test module");
        let mut command = Command::new(std::env::current_exe().expect("owned test executable"));
        command
            .args([
                "--exact",
                &format!("{test_module}::quiet_owned_producer_child_fixture"),
                "--nocapture",
            ])
            .env_clear()
            .env(QUIET_CHILD_FLAG, "1")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        // The controller supplies this single non-secret toolchain setting.
        if let Some(libraries) = std::env::var_os("LD_LIBRARY_PATH") {
            command.env("LD_LIBRARY_PATH", libraries);
        }
        let child = command
            .spawn()
            .expect("spawn bounded owned producer fixture");
        let mut child = SupervisedChild {
            process_group: child.id(),
            child,
            reaped: false,
        };
        let mut pipe_output = Vec::new();
        child
            .take_stdout()
            .expect("owned child stdout")
            .take(4096)
            .read_to_end(&mut pipe_output)
            .expect("real stdout EOF");
        assert!(
            pipe_output.len() < 4096,
            "output cap masqueraded as pipe EOF"
        );
        assert!(
            pipe_output
                .windows(b"quiet-child-ready\n".len())
                .any(|part| part == b"quiet-child-ready\n")
        );
        assert!(
            matches!(child.try_wait(), Ok(None)),
            "child ended with stdout"
        );
        let (socket, peer) = UnixStream::pair().expect("owned backend pair");
        drop(peer);
        let deadlines = Deadlines::new(Duration::from_millis(500), Duration::from_secs(1));
        let result = wait_for_producer(&mut child, &socket, &deadlines);
        // Preserve cleanup before the expected RED assertion. This test does
        // not start pg_dump, access a database, or claim service supervision.
        child.terminate_and_reap();
        let cleanup = child.try_wait();
        drop(socket);
        assert!(matches!(cleanup, Ok(Some(_))), "owned child was not reaped");
        assert_eq!(result, RunResult::PeerDisconnected);
    }

    #[test]
    fn terminal_is_exact_and_closes_write_half() {
        let (mut writer, mut reader) = UnixStream::pair().expect("socket pair");
        let digest: [u8; 32] = Sha256::digest(b"PGDMP-test").into();
        assert!(write_terminal(&mut writer, RunResult::Success, 10, digest,));

        let mut encoded = Vec::new();
        reader.read_to_end(&mut encoded).expect("terminal and eof");
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded).expect("valid terminal"),
            FixedExportBackendFrame::Terminal(FixedExportBackendTerminal {
                status: FixedExportBackendStatus::Success,
                total_bytes: 10,
                stdout_sha256: digest,
            })
        );
    }

    #[test]
    fn backend_socket_identity_binds_path_inode_mode_and_peer_uid() {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("private parent");
        let socket_path = directory.path().join("backend.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind listener");
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
            .expect("private socket");
        let client = UnixStream::connect(&socket_path).expect("connect client");
        let (accepted, _) = listener.accept().expect("accept client");
        let peer_uid = unix_peer_uid(&accepted).expect("peer uid");
        let parent_uid = fs::symlink_metadata(directory.path())
            .expect("parent metadata")
            .uid();

        verify_backend_socket_identity(
            &accepted,
            &socket_path,
            peer_uid,
            directory.path(),
            parent_uid,
        )
        .expect("valid identity");
        let wrong_uid = if peer_uid == u32::MAX {
            peer_uid - 1
        } else {
            peer_uid + 1
        };
        assert!(
            verify_backend_socket_identity(
                &accepted,
                &socket_path,
                wrong_uid,
                directory.path(),
                parent_uid,
            )
            .is_err()
        );

        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))
            .expect("weaken socket mode");
        assert!(
            verify_backend_socket_identity(
                &accepted,
                &socket_path,
                peer_uid,
                directory.path(),
                parent_uid,
            )
            .is_err()
        );
        drop(client);
    }
}
