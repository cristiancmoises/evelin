// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Purpose-specific fixed-export backend for a deterministic Forgejo pax archive.
//!
//! No shell, external tar process, user-selected path, argument, environment,
//! or credential reaches this helper.  It inventories and revalidates the
//! complete source tree using fd-relative Linux APIs, then emits only the
//! compiled-in archive policy.
//!
//! The process becomes non-dumpable before opening the source root, preventing
//! the same Forgejo UID from attaching through ptrace or `/proc/<pid>/fd`.
//! Initial inventory performs metadata and directory-membership reads only.
//! Before the first archive byte, the helper installs fully enforced Landlock:
//! the root has `ReadDir`, and each permitted regular inode has its own
//! descriptor-bound `ReadFile` rule. Excluded configuration and key material
//! therefore never gain content-read permission.

use crate::{forgejo_archive, forgejo_export_sandbox};

use clap::Parser;
use evelin_session::fixed_export::backend::{
    FIXED_EXPORT_BACKEND_MAX_DATA_LEN, FixedExportBackendFormat, FixedExportBackendHeader,
    FixedExportBackendStatus, FixedExportBackendTerminal, encode_fixed_export_backend_data_frame,
    encode_fixed_export_backend_header, encode_fixed_export_backend_terminal,
};
use evelin_session::fixed_export::forgejo_policy::canonical_policy_sha256;
use forgejo_archive::{ArchiveLimits, ArchiveOutput};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process;
use std::time::{Duration, Instant};

#[path = "fixed_export_peer.rs"]
mod fixed_export_peer;

const FIXED_EXPORT_SOCKET_ROOT: &str = "/run/evelin-fixed-export";
const SELF_EXE_PATH: &str = "/proc/self/exe";
const TERMINAL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_MAX_BYTES: u64 = 1024;
const MAX_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
const MIN_TIMEOUT_SECONDS: u64 = 1;
const MAX_IDLE_SECONDS: u64 = 60 * 60;
const MAX_WALL_SECONDS: u64 = 7 * 24 * 60 * 60;
/// The implementation retains only a constant descriptor set plus one lazily
/// opened content `O_PATH` fd, but still requires basic process headroom.
const MIN_NOFILE_SOFT_LIMIT: u64 = 32;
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

#[derive(Debug, Parser)]
#[command(
    name = "evelin-fixed-export-forgejo-tar",
    disable_help_subcommand = true
)]
struct Cli {
    /// Numeric owner required for every emitted Forgejo object.
    #[arg(long)]
    source_owner_uid: u32,

    /// Numeric UID of the only Evelin server allowed to request the export.
    #[arg(long)]
    allowed_peer_uid: u32,

    /// Exact root-controlled AF_UNIX socket passed by systemd.
    #[arg(long)]
    expected_socket_path: PathBuf,

    /// Hard upper bound for archive bytes.
    #[arg(long, default_value_t = 40 * 1024 * 1024 * 1024)]
    max_bytes: u64,

    /// Abort when no complete output frame is delivered for this interval.
    #[arg(long, default_value_t = 300)]
    idle_timeout_seconds: u64,

    /// Hard wall-clock bound for the complete producer run.
    #[arg(long, default_value_t = 21_600)]
    wall_timeout_seconds: u64,

    /// Print the non-secret canonical definition hash without reading Forgejo data.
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

struct Deadlines {
    wall: Instant,
    idle: Duration,
    last_progress: Instant,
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
        let idle = (self.last_progress + self.idle).checked_duration_since(now)?;
        let remaining = wall.min(idle);
        (!remaining.is_zero()).then_some(remaining)
    }

    fn note_progress(&mut self) {
        self.last_progress = Instant::now();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExecutableIdentity {
    device: u64,
    inode: u64,
    length: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

impl ExecutableIdentity {
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
            links: metadata.nlink(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        }
    }
}

struct PinnedExecutable {
    file: File,
    sha256: [u8; 32],
    identity: ExecutableIdentity,
}

impl PinnedExecutable {
    fn verify_unchanged(&self) -> io::Result<()> {
        if ExecutableIdentity::from_metadata(&self.file.metadata()?) != self.identity {
            return Err(permission_denied("helper executable changed after pinning"));
        }
        Ok(())
    }
}

struct FramedSocketOutput<'a> {
    socket: &'a mut UnixStream,
    deadlines: &'a mut Deadlines,
    maximum: u64,
    total: u64,
    digest: Sha256,
}

impl<'a> FramedSocketOutput<'a> {
    fn new(socket: &'a mut UnixStream, deadlines: &'a mut Deadlines, maximum: u64) -> Self {
        Self {
            socket,
            deadlines,
            maximum,
            total: 0,
            digest: Sha256::new(),
        }
    }

    fn finish(self) -> (u64, [u8; 32]) {
        (self.total, self.digest.finalize().into())
    }
}

impl Write for FramedSocketOutput<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let length = bytes.len().min(FIXED_EXPORT_BACKEND_MAX_DATA_LEN);
        let chunk = bytes
            .get(..length)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        let chunk_len =
            u64::try_from(chunk.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let total = self
            .total
            .checked_add(chunk_len)
            .filter(|total| *total <= self.maximum)
            .ok_or_else(|| permission_denied("Forgejo archive output limit exceeded"))?;
        let frame = encode_fixed_export_backend_data_frame(chunk)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        write_with_deadline(self.socket, &frame, self.deadlines)?;
        self.digest.update(chunk);
        self.total = total;
        self.deadlines.note_progress();
        Ok(length)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl ArchiveOutput for FramedSocketOutput<'_> {
    fn checkpoint(&mut self) -> io::Result<()> {
        // Cooperative inventory, content and confinement-rule checkpoints.
        // A filesystem or kernel call already blocked cannot poll here.
        fixed_export_peer::check_peer_connected(self.socket)?;
        self.deadlines
            .remaining()
            .map(drop)
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "fixed-export timeout"))
    }
}

unsafe extern "C" {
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

pub(crate) fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(_) => process::exit(64),
    };
    if validate_cli(&cli).is_err() {
        process::exit(64);
    }
    if forgejo_export_sandbox::set_and_verify_non_dumpable().is_err()
        || verify_nofile_capacity().is_err()
    {
        process::exit(74);
    }
    let executable = match pin_self_executable(true) {
        Ok(executable) => executable,
        Err(_) => process::exit(74),
    };
    let definition_sha256 = definition_sha256(&cli, executable.sha256);
    if cli.print_definition_sha256 {
        println!("{}", hex::encode(definition_sha256));
        return;
    }
    process::exit(run_backend(&cli, definition_sha256, &executable).exit_code());
}

fn validate_cli(cli: &Cli) -> Result<(), ()> {
    if cli.allowed_peer_uid == 0 || cli.source_owner_uid == 0 {
        return Err(());
    }
    validate_expected_socket_path(&cli.expected_socket_path)?;
    if !(MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&cli.max_bytes)
        || !(MIN_TIMEOUT_SECONDS..=MAX_IDLE_SECONDS).contains(&cli.idle_timeout_seconds)
        || !(MIN_TIMEOUT_SECONDS..=MAX_WALL_SECONDS).contains(&cli.wall_timeout_seconds)
        || cli.wall_timeout_seconds < cli.idle_timeout_seconds
    {
        return Err(());
    }
    Ok(())
}

fn validate_expected_socket_path(path: &Path) -> Result<(), ()> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || !path.starts_with(FIXED_EXPORT_SOCKET_ROOT)
        || path.as_os_str().as_bytes().len() > 107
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
    (normal_components >= 2).then_some(()).ok_or(())
}

fn verify_nofile_capacity() -> io::Result<()> {
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    if limit
        .current
        .is_some_and(|current| current < MIN_NOFILE_SOFT_LIMIT)
    {
        return Err(permission_denied(
            "helper RLIMIT_NOFILE is below the fixed minimum",
        ));
    }
    Ok(())
}

fn definition_sha256(cli: &Cli, executable_sha256: [u8; 32]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"evelin-fixed-export-forgejo-tar\0v4\0");
    digest.update(b"self-executable-sha256\0");
    digest.update(executable_sha256);
    digest.update(b"\0canonical-path-policy-sha256\0");
    digest.update(canonical_policy_sha256());
    forgejo_archive::update_definition_hash(&mut digest);
    digest.update(b"\0root\0");
    digest.update(forgejo_archive::FORGEJO_ROOT.as_bytes());
    digest.update(b"\0max-bytes\0");
    digest.update(cli.max_bytes.to_be_bytes());
    digest.update(b"\0idle-timeout-seconds\0");
    digest.update(cli.idle_timeout_seconds.to_be_bytes());
    digest.update(b"\0wall-timeout-seconds\0");
    digest.update(cli.wall_timeout_seconds.to_be_bytes());
    digest.update(b"\0allowed-peer-uid\0");
    digest.update(cli.allowed_peer_uid.to_be_bytes());
    digest.update(b"\0source-owner-uid\0");
    digest.update(cli.source_owner_uid.to_be_bytes());
    digest.update(b"\0minimum-nofile-soft-limit\0");
    digest.update(MIN_NOFILE_SOFT_LIMIT.to_be_bytes());
    digest.update(b"\0expected-socket-path\0");
    digest.update(cli.expected_socket_path.as_os_str().as_bytes());
    digest.finalize().into()
}

fn pin_self_executable(require_root_owned: bool) -> io::Result<PinnedExecutable> {
    let canonical_path = fs::canonicalize(SELF_EXE_PATH)?;
    if require_root_owned {
        verify_root_owned_nonwritable_ancestry(&canonical_path)?;
    }
    let path_metadata = fs::symlink_metadata(&canonical_path)?;
    let mut file = File::open(SELF_EXE_PATH)?;
    let identity = ExecutableIdentity::from_metadata(&file.metadata()?);
    if identity != ExecutableIdentity::from_metadata(&path_metadata)
        || !path_metadata.is_file()
        || path_metadata.file_type().is_symlink()
        || identity.length == 0
        || identity.links == 0
        || identity.mode & 0o111 == 0
        || (require_root_owned && (identity.uid != 0 || identity.mode & 0o022 != 0))
    {
        return Err(permission_denied("helper executable identity rejected"));
    }
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    file.rewind()?;
    if ExecutableIdentity::from_metadata(&file.metadata()?) != identity
        || ExecutableIdentity::from_metadata(&fs::symlink_metadata(&canonical_path)?) != identity
    {
        return Err(permission_denied("helper executable changed while hashing"));
    }
    Ok(PinnedExecutable {
        file,
        sha256: digest.finalize().into(),
        identity,
    })
}

fn verify_root_owned_nonwritable_ancestry(path: &Path) -> io::Result<()> {
    let mut current = path
        .parent()
        .ok_or_else(|| permission_denied("helper executable parent rejected"))?;
    loop {
        let metadata = fs::symlink_metadata(current)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(permission_denied("helper executable ancestry rejected"));
        }
        if current == Path::new("/") {
            return Ok(());
        }
        current = current
            .parent()
            .ok_or_else(|| permission_denied("helper executable ancestry rejected"))?;
    }
}

fn run_backend(cli: &Cli, definition_sha256: [u8; 32], executable: &PinnedExecutable) -> RunResult {
    let mut socket = match take_backend_socket(&cli.expected_socket_path, cli.allowed_peer_uid) {
        Ok(socket) => socket,
        Err(_) => return RunResult::HelperIoFailure,
    };
    if executable.verify_unchanged().is_err() {
        let _ = socket.shutdown(Shutdown::Both);
        return RunResult::HelperIoFailure;
    }

    let mut deadlines = Deadlines::new(
        Duration::from_secs(cli.idle_timeout_seconds),
        Duration::from_secs(cli.wall_timeout_seconds),
    );
    let header = encode_fixed_export_backend_header(&FixedExportBackendHeader {
        format: FixedExportBackendFormat::ForgejoTarPax,
        definition_sha256,
    });
    if write_with_deadline(&mut socket, &header, &deadlines).is_err() {
        return RunResult::PeerDisconnected;
    }

    let mut output = FramedSocketOutput::new(&mut socket, &mut deadlines, cli.max_bytes);
    let mut confinement = forgejo_export_sandbox::ForgejoArchiveLandlock::default();
    let archive = forgejo_archive::export_archive(
        Path::new(forgejo_archive::FORGEJO_ROOT),
        cli.source_owner_uid,
        true,
        &mut output,
        &mut confinement,
        ArchiveLimits::for_archive_bytes(cli.max_bytes),
    );
    let (total_bytes, stdout_sha256) = output.finish();
    let mut result = match archive {
        Ok(receipt) if receipt.archive_bytes == total_bytes => RunResult::Success,
        Ok(_) => RunResult::HelperIoFailure,
        Err(error) => classify_archive_error(&error),
    };
    if result != RunResult::PeerDisconnected
        && !write_terminal(&mut socket, result, total_bytes, stdout_sha256)
    {
        result = RunResult::PeerDisconnected;
    }
    result
}

fn classify_archive_error(error: &io::Error) -> RunResult {
    match error.kind() {
        io::ErrorKind::TimedOut => RunResult::Cancelled,
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::NotConnected
        | io::ErrorKind::WriteZero => RunResult::PeerDisconnected,
        io::ErrorKind::InvalidData | io::ErrorKind::Other => RunResult::HelperIoFailure,
        _ => RunResult::ProducerFailed,
    }
}

fn take_backend_socket(expected_path: &Path, allowed_peer_uid: u32) -> io::Result<UnixStream> {
    // SAFETY: production invocation reserves fd 1 for the connected AF_UNIX
    // stream via systemd StandardOutput=socket.  Ownership transfers once.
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
    if socket.local_addr()?.as_pathname() != Some(expected_path)
        || unix_peer_uid(socket)? != allowed_peer_uid
    {
        return Err(permission_denied(
            "fixed-export socket or peer identity rejected",
        ));
    }
    let parent = expected_path
        .parent()
        .ok_or_else(|| permission_denied("fixed-export socket rejected"))?;
    if fs::canonicalize(parent)? != parent {
        return Err(permission_denied("fixed-export socket parent rejected"));
    }
    verify_socket_ancestor_chain(parent, trusted_ancestor, expected_parent_uid)?;
    let metadata = fs::symlink_metadata(expected_path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != allowed_peer_uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(permission_denied("fixed-export socket inode rejected"));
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
        if !metadata.is_dir() || metadata.uid() != expected_uid || metadata.mode() & 0o022 != 0 {
            return Err(permission_denied("fixed-export socket ancestor rejected"));
        }
        if current == trusted_ancestor {
            return Ok(());
        }
        current = current
            .parent()
            .ok_or_else(|| permission_denied("fixed-export socket ancestor rejected"))?;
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
    // SAFETY: the output object and its length are valid, and `socket` owns a
    // live AF_UNIX stream descriptor.
    let result = unsafe {
        libc_getsockopt(
            socket.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            std::ptr::addr_of_mut!(credentials).cast::<c_void>(),
            std::ptr::addr_of_mut!(credentials_len),
        )
    };
    let expected_len = u32::try_from(std::mem::size_of::<LinuxUCred>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    if result != 0 || credentials_len != expected_len || credentials.pid <= 0 {
        return Err(if result != 0 {
            io::Error::last_os_error()
        } else {
            io::Error::from(io::ErrorKind::InvalidData)
        });
    }
    Ok(credentials.uid)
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

fn permission_denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use evelin_session::fixed_export::backend::{
        FixedExportBackendFormat, FixedExportBackendFrame, decode_fixed_export_backend_frame,
        decode_fixed_export_backend_header,
    };
    use evelin_session::fixed_export::forgejo_policy::{
        IGNORED_DATA_CHILDREN, IGNORED_TOP_LEVEL, INCLUDED_DATA_CHILDREN, INCLUDED_TOP_LEVEL,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    #[derive(Default)]
    struct VecArchiveOutput(Vec<u8>);

    impl Write for VecArchiveOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl ArchiveOutput for VecArchiveOutput {}

    fn valid_cli() -> Cli {
        Cli {
            source_owner_uid: 1001,
            allowed_peer_uid: 1000,
            expected_socket_path: PathBuf::from("/run/evelin-fixed-export/forgejo-tar.sock"),
            max_bytes: 64 * 1024 * 1024,
            idle_timeout_seconds: 10,
            wall_timeout_seconds: 20,
            print_definition_sha256: false,
        }
    }

    #[test]
    fn cli_is_bounded_and_has_no_command_or_credential_surface() {
        assert_eq!(validate_cli(&valid_cli()), Ok(()));
        for forbidden in [
            "--program",
            "--arg",
            "--path",
            "--exclude",
            "--environment",
            "--password",
            "--token",
            "--key",
        ] {
            assert!(
                Cli::try_parse_from([
                    "helper",
                    "--source-owner-uid",
                    "1001",
                    "--allowed-peer-uid",
                    "1000",
                    "--expected-socket-path",
                    "/run/evelin-fixed-export/forgejo-tar.sock",
                    forbidden,
                    "peer-value",
                ])
                .is_err()
            );
        }
        let mut invalid = valid_cli();
        invalid.source_owner_uid = 0;
        assert_eq!(validate_cli(&invalid), Err(()));
        invalid = valid_cli();
        invalid.expected_socket_path = PathBuf::from("/tmp/socket");
        assert_eq!(validate_cli(&invalid), Err(()));
        invalid = valid_cli();
        invalid.wall_timeout_seconds = invalid.idle_timeout_seconds - 1;
        assert_eq!(validate_cli(&invalid), Err(()));
    }

    #[test]
    fn definition_hash_binds_exact_executable_policy_and_runtime_inputs() {
        let cli = valid_cli();
        let first = definition_sha256(&cli, [1; 32]);
        assert_eq!(first, definition_sha256(&cli, [1; 32]));
        assert_ne!(first, definition_sha256(&cli, [2; 32]));
        let mut changed = valid_cli();
        changed.max_bytes += 1;
        assert_ne!(first, definition_sha256(&changed, [1; 32]));
        changed = valid_cli();
        changed.source_owner_uid += 1;
        assert_ne!(first, definition_sha256(&changed, [1; 32]));
        changed = valid_cli();
        changed.allowed_peer_uid += 1;
        assert_ne!(first, definition_sha256(&changed, [1; 32]));
        changed = valid_cli();
        changed.expected_socket_path = PathBuf::from("/run/evelin-fixed-export/other-forgejo.sock");
        assert_ne!(first, definition_sha256(&changed, [1; 32]));
    }

    #[test]
    fn current_nofile_limit_has_constant_descriptor_headroom() {
        verify_nofile_capacity().expect("sufficient descriptor headroom");
    }

    #[test]
    fn running_test_executable_can_be_pinned_and_hashed_without_strict_ownership() {
        let executable = pin_self_executable(false).expect("pin test executable");
        executable
            .verify_unchanged()
            .expect("stable test executable");
        assert_ne!(executable.sha256, [0; 32]);
    }

    #[test]
    fn backend_header_is_unambiguously_forgejo_tar() {
        let definition = definition_sha256(&valid_cli(), [7; 32]);
        let encoded = encode_fixed_export_backend_header(&FixedExportBackendHeader {
            format: FixedExportBackendFormat::ForgejoTarPax,
            definition_sha256: definition,
        });
        let decoded = decode_fixed_export_backend_header(&encoded).expect("valid header");
        assert_eq!(decoded.format, FixedExportBackendFormat::ForgejoTarPax);
        assert_eq!(decoded.definition_sha256, definition);
    }

    #[test]
    fn framed_output_counts_and_hashes_only_payload_bytes() {
        let (mut writer, mut reader) = UnixStream::pair().expect("socket pair");
        let mut deadlines = Deadlines::new(Duration::from_secs(1), Duration::from_secs(2));
        let payload = b"archive bytes";
        let mut output = FramedSocketOutput::new(&mut writer, &mut deadlines, 1024);
        output.write_all(payload).expect("framed write");
        let (total, digest) = output.finish();
        assert_eq!(total, payload.len() as u64);
        assert_eq!(digest, Sha256::digest(payload).as_slice());
        let mut encoded = vec![0u8; payload.len() + 4];
        reader.read_exact(&mut encoded).expect("framed read");
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded).expect("valid frame"),
            FixedExportBackendFrame::Data(payload)
        );
    }

    #[test]
    fn archive_error_mapping_never_reports_success() {
        for (kind, expected) in [
            (io::ErrorKind::TimedOut, RunResult::Cancelled),
            (io::ErrorKind::BrokenPipe, RunResult::PeerDisconnected),
            (io::ErrorKind::InvalidData, RunResult::HelperIoFailure),
            (io::ErrorKind::PermissionDenied, RunResult::ProducerFailed),
        ] {
            assert_eq!(classify_archive_error(&io::Error::from(kind)), expected);
        }
    }

    #[test]
    fn quiet_checkpoint_detects_full_peer_close_before_the_idle_deadline() {
        let (mut socket, peer) = UnixStream::pair().expect("owned backend pair");
        let mut deadlines = Deadlines::new(Duration::from_secs(1), Duration::from_secs(2));
        drop(peer);
        let mut output = FramedSocketOutput::new(&mut socket, &mut deadlines, 1024);
        let result = output.checkpoint();
        let (total, digest) = output.finish();
        drop(socket);
        assert_eq!(total, 0, "checkpoint emitted archive bytes");
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest([])));
        assert!(
            matches!(result, Err(ref error) if error.kind() == io::ErrorKind::BrokenPipe),
            "quiet checkpoint retained a disconnected peer: {result:?}"
        );
    }

    #[test]
    fn quiet_checkpoint_preserves_peer_half_close_and_unread_input() {
        let (mut socket, mut peer) = UnixStream::pair().expect("owned backend pair");
        peer.write_all(b"unread-fixture-input")
            .expect("owned input");
        peer.shutdown(Shutdown::Write)
            .expect("peer write half-close");
        let mut deadlines = Deadlines::new(Duration::from_secs(1), Duration::from_secs(2));
        let mut output = FramedSocketOutput::new(&mut socket, &mut deadlines, 1024);
        let checkpoint = output.checkpoint();
        output
            .write_all(b"archive bytes")
            .expect("peer still reads");
        let (total, _) = output.finish();
        let mut input = [0u8; 20];
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        socket
            .read_exact(&mut input)
            .expect("input was not consumed");
        let mut frame = [0u8; 17];
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        peer.read_exact(&mut frame).expect("read half stays live");
        drop(socket);
        drop(peer);
        assert!(checkpoint.is_ok(), "half-close became disconnect");
        assert_eq!(&input, b"unread-fixture-input");
        assert_eq!(total, 13);
        assert_eq!(
            decode_fixed_export_backend_frame(&frame).expect("valid frame"),
            FixedExportBackendFrame::Data(b"archive bytes")
        );
    }

    #[test]
    fn quiet_checkpoint_still_honors_the_idle_deadline() {
        let (mut socket, peer) = UnixStream::pair().expect("owned backend pair");
        let mut deadlines = Deadlines::new(Duration::ZERO, Duration::from_secs(1));
        let mut output = FramedSocketOutput::new(&mut socket, &mut deadlines, 1024);
        let result = output.checkpoint();
        let (total, digest) = output.finish();
        drop(socket);
        drop(peer);
        assert_eq!(total, 0);
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest([])));
        assert!(matches!(result, Err(ref error) if error.kind() == io::ErrorKind::TimedOut));
    }

    #[test]
    fn socket_identity_uses_path_peer_owner_mode_and_ancestry() {
        let root = tempfile::tempdir().expect("socket root");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("root mode");
        let path = root.path().join("backend.sock");
        let listener = UnixListener::bind(&path).expect("bind socket");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("socket mode");
        let client = UnixStream::connect(&path).expect("connect socket");
        let (server, _) = listener.accept().expect("accept socket");
        let uid = fs::metadata(root.path()).expect("root metadata").uid();
        verify_backend_socket_identity(&server, &path, uid, root.path(), uid)
            .expect("valid socket identity");
        assert!(
            verify_backend_socket_identity(
                &server,
                &path,
                uid.saturating_add(1),
                root.path(),
                uid,
            )
            .is_err()
        );
        drop(client);
    }

    #[test]
    fn all_non_peer_results_have_terminal_statuses() {
        for result in [
            RunResult::Success,
            RunResult::ProducerFailed,
            RunResult::HelperIoFailure,
            RunResult::Cancelled,
        ] {
            assert!(result.backend_status().is_some());
        }
        assert_eq!(RunResult::PeerDisconnected.backend_status(), None);
    }

    #[test]
    fn landlock_child_can_archive_only_included_content() {
        const CHILD_ROOT: &str = "EVELIN_FORGEJO_LANDLOCK_TEST_ROOT";
        const CHILD_COMPLETE: &str = "EVELIN_FORGEJO_LANDLOCK_ASSERTIONS_COMPLETE";
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let root = PathBuf::from(root);
            forgejo_export_sandbox::set_and_verify_non_dumpable()
                .expect("disable dumpability in child");
            let uid = fs::metadata(&root).expect("root metadata").uid();
            if uid == 0 {
                process::exit(77);
            }
            let mut output = VecArchiveOutput::default();
            let mut confinement = forgejo_export_sandbox::ForgejoArchiveLandlock::default();
            let result = forgejo_archive::export_archive(
                &root,
                uid,
                false,
                &mut output,
                &mut confinement,
                ArchiveLimits::for_archive_bytes(64 * 1024 * 1024),
            );
            if result.is_err() && confinement.attempted() && !confinement.fully_enforced() {
                process::exit(77);
            }
            result.expect("archive beneath Landlock");
            assert!(confinement.fully_enforced());
            assert_eq!(
                fs::read(root.join("data/attachments/object"))
                    .expect("included content remains readable"),
                b"archive payload"
            );
            assert!(matches!(
                fs::read(root.join("custom/app.ini")),
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied
            ));
            assert_eq!(
                fs::read(
                    root.join("forgejo-repositories/account/repository.git/objects/aa/object")
                )
                .expect("included repository object remains readable"),
                b"repository object"
            );
            assert!(matches!(
                fs::read(root.join("forgejo-repositories/account/repository.git/config")),
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied
            ));
            evelin_session::fixed_export::forgejo_tar::validate_forgejo_tar(
                &mut std::io::Cursor::new(output.0),
                evelin_session::fixed_export::forgejo_tar::ForgejoTarLimits::default(),
            )
            .expect("validate Landlock archive");
            println!("{CHILD_COMPLETE}");
            return;
        }

        let root = tempfile::tempdir().expect("Landlock fixture");
        for name in INCLUDED_TOP_LEVEL {
            fs::create_dir(root.path().join(std::ffi::OsStr::from_bytes(name)))
                .expect("included top directory");
        }
        for name in IGNORED_TOP_LEVEL {
            let path = root.path().join(std::ffi::OsStr::from_bytes(name));
            if name.starts_with(b".") {
                fs::write(path, b"ignored").expect("ignored top file");
            } else {
                fs::create_dir(path).expect("ignored top directory");
            }
        }
        for name in INCLUDED_DATA_CHILDREN {
            fs::create_dir(
                root.path()
                    .join("data")
                    .join(std::ffi::OsStr::from_bytes(name)),
            )
            .expect("included data directory");
        }
        for name in IGNORED_DATA_CHILDREN {
            let path = root
                .path()
                .join("data")
                .join(std::ffi::OsStr::from_bytes(name));
            if name.starts_with(b"forgejo.db") {
                fs::write(path, b"ignored sqlite").expect("ignored data file");
            } else {
                fs::create_dir(path).expect("ignored data directory");
            }
        }
        fs::write(root.path().join("custom/app.ini"), b"must not be readable")
            .expect("excluded fixture");
        fs::write(
            root.path().join("data/attachments/object"),
            b"archive payload",
        )
        .expect("included fixture");
        let repository = root
            .path()
            .join("forgejo-repositories/account/repository.git");
        fs::create_dir_all(repository.join("objects/aa")).expect("repository object directory");
        fs::write(repository.join("objects/aa/object"), b"repository object")
            .expect("repository object fixture");
        fs::write(repository.join("config"), b"must not be readable")
            .expect("excluded repository config fixture");

        // libtest omits the crate prefix but retains enclosing source modules.
        // Derive the path so an implementation wrapper cannot select zero tests.
        let (_, test_module) = module_path!()
            .split_once("::")
            .expect("crate and test module path");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .arg("--exact")
            .arg(format!(
                "{test_module}::landlock_child_can_archive_only_included_content"
            ))
            .arg("--nocapture")
            .env(CHILD_ROOT, root.path())
            .output()
            .expect("spawn Landlock child");
        if output.status.code() == Some(77) {
            eprintln!("Landlock unavailable or test identity is root; skipped");
            return;
        }
        assert!(
            output.status.success(),
            "Landlock archive child failed: {}\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(CHILD_COMPLETE),
            "Landlock child did not complete its confinement/archive assertions: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}
