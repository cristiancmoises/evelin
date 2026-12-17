// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Fail-closed client for one fixed, server-defined export.
//!
//! The destination is staged locally before the channel is opened.  The
//! server is acknowledged only after the complete stream, its terminal
//! metadata, format-specific magic, durable local write, and a pinned local
//! purpose-specific validator have all succeeded. Atomic
//! promotion happens only after the server explicitly accepts that commit.

use std::fmt;
use std::fs::File;
use std::io::{Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use evelin_channel::{ChannelHandle, Mux, MuxError};
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

use super::staging::{FixedExportStaging, FixedExportStagingError};
use super::{
    FIXED_EXPORT_CHANNEL_TYPE, FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
    FIXED_EXPORT_COMMIT_REQUEST_TYPE, FIXED_EXPORT_RESULT_REQUEST_TYPE, FixedExportCommit,
    FixedExportCommitAck, FixedExportFormat, FixedExportOpen, FixedExportResult, FixedExportStatus,
    decode_fixed_export_commit_ack, decode_fixed_export_result, encode_fixed_export_commit,
    encode_fixed_export_open,
};

/// Complete local policy for one fixed-export receive operation.
///
/// For PostgreSQL, `validator_program` is a local absolute executable path. It
/// is never transmitted and is invoked directly through its pinned file
/// descriptor with the pinned archive descriptor as standard input. Forgejo
/// archives reject an external validator and use the compiled-in parser. No
/// shell or inherited environment is used. The destination parent must be
/// owned by the effective user and have no group or other permission bits.
#[derive(Debug, Clone)]
pub struct FixedExportClientSpec {
    pub request: FixedExportOpen,
    pub destination_path: PathBuf,
    /// Required only for PostgreSQL custom dumps. Forgejo pax archives use the
    /// compiled-in purpose-specific parser and reject an external validator.
    pub validator_program: Option<PathBuf>,
    pub open_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_runtime: Duration,
    pub validator_timeout: Duration,
    pub commit_timeout: Duration,
}

/// Metadata for a fixed export that was durably committed and promoted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedExportClientReceipt {
    pub final_path: PathBuf,
    pub total_bytes: u64,
    pub stdout_sha256: [u8; 32],
}

/// Failures deliberately omit peer-controlled strings and validator output.
#[derive(Debug)]
pub enum FixedExportClientError {
    InvalidPolicy,
    OpenTimeout,
    IdleTimeout,
    WallClockTimeout,
    CommitTimeout,
    PeerClosed,
    ProtocolViolation,
    PeerFailure(FixedExportStatus),
    OutputLimitExceeded,
    MetadataMismatch,
    ValidatorSpawn,
    ValidatorTimeout,
    ValidatorRejected,
    LocalVerificationFailure,
    EntropyFailure,
    PostCommitRecoveryRequired {
        partial_path: PathBuf,
        source: FixedExportStagingError,
    },
    PostCommitProtocolRecoveryRequired {
        partial_path: PathBuf,
    },
    TransportFailure,
    Staging(FixedExportStagingError),
}

impl fmt::Display for FixedExportClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy => f.write_str("invalid fixed-export client policy"),
            Self::OpenTimeout => f.write_str("fixed-export channel open timed out"),
            Self::IdleTimeout => f.write_str("fixed-export receive idle timeout"),
            Self::WallClockTimeout => f.write_str("fixed-export receive wall-clock timeout"),
            Self::CommitTimeout => f.write_str("fixed-export commit acknowledgement timed out"),
            Self::PeerClosed => f.write_str("fixed-export peer closed before durable commit"),
            Self::ProtocolViolation => f.write_str("fixed-export protocol violation"),
            Self::PeerFailure(status) => {
                write!(f, "fixed-export producer failed with status {status:?}")
            }
            Self::OutputLimitExceeded => f.write_str("fixed-export output limit exceeded"),
            Self::MetadataMismatch => f.write_str("fixed-export terminal metadata mismatch"),
            Self::ValidatorSpawn => f.write_str("fixed-export validator could not be started"),
            Self::ValidatorTimeout => f.write_str("fixed-export validator timed out"),
            Self::ValidatorRejected => f.write_str("fixed-export validator rejected the archive"),
            Self::LocalVerificationFailure => {
                f.write_str("fixed-export local archive verification failed")
            }
            Self::EntropyFailure => f.write_str("fixed-export challenge generation failed"),
            Self::PostCommitRecoveryRequired { .. } => {
                f.write_str("fixed-export post-commit promotion needs local recovery")
            }
            Self::PostCommitProtocolRecoveryRequired { .. } => {
                f.write_str("fixed-export post-commit protocol failure needs local recovery")
            }
            Self::TransportFailure => f.write_str("fixed-export transport failure"),
            Self::Staging(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for FixedExportClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Staging(error) => Some(error),
            Self::PostCommitRecoveryRequired { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<MuxError> for FixedExportClientError {
    fn from(_error: MuxError) -> Self {
        Self::TransportFailure
    }
}

impl From<FixedExportStagingError> for FixedExportClientError {
    fn from(error: FixedExportStagingError) -> Self {
        Self::Staging(error)
    }
}

struct AbortChannelOnDrop {
    mux: Mux,
    local_id: u32,
    armed: bool,
}

struct KillProcessGroupOnDrop {
    process_group: Option<rustix::process::Pid>,
}

impl KillProcessGroupOnDrop {
    fn disarm(&mut self) {
        self.process_group = None;
    }
}

impl Drop for KillProcessGroupOnDrop {
    fn drop(&mut self) {
        if let Some(process_group) = self.process_group {
            let _ =
                rustix::process::kill_process_group(process_group, rustix::process::Signal::Kill);
        }
    }
}

impl AbortChannelOnDrop {
    fn new(mux: Mux, local_id: u32) -> Self {
        Self {
            mux,
            local_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for AbortChannelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.mux.abort_channel(self.local_id);
        }
    }
}

/// Receive, validate, durably acknowledge, and atomically promote one export.
///
/// No existing destination is replaced.  Every error before promotion drops
/// the staging guard, which removes only the partial inode it created.
pub async fn receive_fixed_export(
    mux: &Mux,
    spec: &FixedExportClientSpec,
) -> Result<FixedExportClientReceipt, FixedExportClientError> {
    let validator = validate_policy(spec)?;
    let open_params = encode_fixed_export_open(&spec.request)
        .map_err(|_| FixedExportClientError::InvalidPolicy)?;

    // This must precede all peer-visible activity.  In particular, an existing
    // final path fails without opening a channel or asking the producer to run.
    let mut staging = FixedExportStaging::create(&spec.destination_path)?;

    let mut handle = timeout(
        spec.open_timeout,
        mux.open(FIXED_EXPORT_CHANNEL_TYPE, open_params),
    )
    .await
    .map_err(|_| FixedExportClientError::OpenTimeout)??;
    let mut channel_guard = AbortChannelOnDrop::new(mux.clone(), handle.local_id);

    timeout(spec.idle_timeout, mux.send_eof(handle.local_id))
        .await
        .map_err(|_| FixedExportClientError::IdleTimeout)??;

    let result = receive_stream(&mut handle, spec, &mut staging).await?;
    validate_terminal(spec, &result, &staging)?;
    staging.validate_format(spec.request.expected_format)?;
    staging.flush_and_sync()?;

    let verification_file = staging.verification_file()?;
    let validation_deadline = deadline_after(spec.validator_timeout)?;
    match spec.request.expected_format {
        FixedExportFormat::PostgreSqlCustom => {
            let validator = validator
                .as_ref()
                .ok_or(FixedExportClientError::InvalidPolicy)?;
            validate_archive(validator, &verification_file, validation_deadline).await?;
        }
        FixedExportFormat::ForgejoTarPax => {
            validate_forgejo_archive(&verification_file, validation_deadline).await?;
        }
    }
    verify_staged_archive(
        verification_file,
        result.total_bytes,
        result.stdout_sha256,
        validation_deadline,
    )
    .await?;
    staging.sync_parent_directory()?;

    ensure_clean_before_commit(&mut handle)?;

    // Generate this only after every local validation.  A peer cannot safely
    // preplay the terminal acknowledgement because the challenge was not on
    // the wire during Open, Data, Result, validation, or the cleanliness check.
    let mut challenge = [0u8; 32];
    let mut entropy =
        File::open("/dev/urandom").map_err(|_| FixedExportClientError::EntropyFailure)?;
    entropy
        .read_exact(&mut challenge)
        .map_err(|_| FixedExportClientError::EntropyFailure)?;
    let commit = FixedExportCommit {
        total_bytes: result.total_bytes,
        stdout_sha256: result.stdout_sha256,
        challenge,
    };
    if Instant::now() >= validation_deadline {
        return Err(FixedExportClientError::ValidatorTimeout);
    }
    let commit_deadline = deadline_after(spec.commit_timeout)?;
    timeout_at(
        commit_deadline,
        mux.send_request(
            handle.local_id,
            FIXED_EXPORT_COMMIT_REQUEST_TYPE,
            false,
            encode_fixed_export_commit(&commit),
        ),
    )
    .await
    .map_err(|_| FixedExportClientError::CommitTimeout)??;

    await_bound_commit_ack(
        &mut handle,
        commit_deadline,
        &FixedExportCommitAck {
            total_bytes: result.total_bytes,
            stdout_sha256: result.stdout_sha256,
            definition_sha256: spec.request.expected_definition_sha256,
            challenge,
        },
    )
    .await?;
    let recovery_path = staging.partial_path().to_path_buf();
    staging.retain_partial_on_failure();
    ensure_clean_after_commit(&mut handle).map_err(|_| {
        FixedExportClientError::PostCommitProtocolRecoveryRequired {
            partial_path: recovery_path.clone(),
        }
    })?;
    let final_path =
        staging.promote().map_err(
            |source| FixedExportClientError::PostCommitRecoveryRequired {
                partial_path: recovery_path,
                source,
            },
        )?;
    channel_guard.disarm();
    let _ = mux.send_close(handle.local_id).await;

    Ok(FixedExportClientReceipt {
        final_path,
        total_bytes: result.total_bytes,
        stdout_sha256: result.stdout_sha256,
    })
}

fn validate_policy(spec: &FixedExportClientSpec) -> Result<Option<File>, FixedExportClientError> {
    if spec.request.client_max_bytes == 0
        || spec.destination_path.file_name().is_none()
        || spec.open_timeout.is_zero()
        || spec.idle_timeout.is_zero()
        || spec.max_runtime.is_zero()
        || spec.validator_timeout.is_zero()
        || spec.commit_timeout.is_zero()
    {
        return Err(FixedExportClientError::InvalidPolicy);
    }
    match spec.request.expected_format {
        FixedExportFormat::PostgreSqlCustom => {
            let validator_program = spec
                .validator_program
                .as_ref()
                .ok_or(FixedExportClientError::InvalidPolicy)?;
            validate_external_validator(validator_program).map(Some)
        }
        FixedExportFormat::ForgejoTarPax if spec.validator_program.is_none() => Ok(None),
        FixedExportFormat::ForgejoTarPax => Err(FixedExportClientError::InvalidPolicy),
    }
}

fn validate_external_validator(path: &Path) -> Result<File, FixedExportClientError> {
    if !path.is_absolute() {
        return Err(FixedExportClientError::InvalidPolicy);
    }
    let validator_metadata =
        std::fs::symlink_metadata(path).map_err(|_| FixedExportClientError::InvalidPolicy)?;
    if std::fs::canonicalize(path).map_err(|_| FixedExportClientError::InvalidPolicy)? != path {
        return Err(FixedExportClientError::InvalidPolicy);
    }
    if !validator_metadata.is_file()
        || validator_metadata.permissions().mode() & 0o111 == 0
        || validator_metadata.permissions().mode() & 0o022 != 0
        || validator_metadata.uid() != 0
    {
        return Err(FixedExportClientError::InvalidPolicy);
    }
    validate_root_owned_ancestry(path)?;
    let validator = File::open(path).map_err(|_| FixedExportClientError::InvalidPolicy)?;
    let opened_metadata = validator
        .metadata()
        .map_err(|_| FixedExportClientError::InvalidPolicy)?;
    if opened_metadata.dev() != validator_metadata.dev()
        || opened_metadata.ino() != validator_metadata.ino()
        || opened_metadata.uid() != 0
        || opened_metadata.permissions().mode() & 0o022 != 0
    {
        return Err(FixedExportClientError::InvalidPolicy);
    }
    Ok(validator)
}

fn validate_root_owned_ancestry(path: &Path) -> Result<(), FixedExportClientError> {
    let mut current = path.parent().ok_or(FixedExportClientError::InvalidPolicy)?;
    loop {
        let metadata = std::fs::symlink_metadata(current)
            .map_err(|_| FixedExportClientError::InvalidPolicy)?;
        let mode = metadata.permissions().mode();
        let writable_is_sticky = mode & 0o022 != 0 && mode & 0o1000 != 0;
        if !metadata.is_dir() || metadata.uid() != 0 || (mode & 0o022 != 0 && !writable_is_sticky) {
            return Err(FixedExportClientError::InvalidPolicy);
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if parent == current {
            break;
        }
        current = parent;
    }
    Ok(())
}

async fn receive_stream(
    handle: &mut ChannelHandle,
    spec: &FixedExportClientSpec,
    staging: &mut FixedExportStaging,
) -> Result<FixedExportResult, FixedExportClientError> {
    let wall_deadline = deadline_after(spec.max_runtime)?;
    let mut idle_deadline = deadline_after(spec.idle_timeout)?;
    let mut data_done = false;
    let mut result = None;
    let mut total = 0u64;
    let mut hasher = Sha256::new();

    while !(data_done && result.is_some()) {
        tokio::select! {
            biased;
            // Enforce expired budgets before consuming already-queued data.
            // Otherwise a busy peer can keep the first branch ready and
            // refresh the idle deadline without ever polling either timer.
            _ = sleep_until(wall_deadline) => {
                return Err(FixedExportClientError::WallClockTimeout);
            }
            _ = sleep_until(idle_deadline) => {
                return Err(FixedExportClientError::IdleTimeout);
            }
            chunk = handle.data_rx.recv(), if !data_done => {
                match chunk {
                    Some(chunk) => {
                        let chunk_len = u64::try_from(chunk.len())
                            .map_err(|_| FixedExportClientError::OutputLimitExceeded)?;
                        total = total.checked_add(chunk_len)
                            .filter(|next| *next <= spec.request.client_max_bytes)
                            .ok_or(FixedExportClientError::OutputLimitExceeded)?;
                        staging.write_all(&chunk)?;
                        hasher.update(&chunk);
                        idle_deadline = deadline_after(spec.idle_timeout)?;
                    }
                    None => {
                        data_done = true;
                        idle_deadline = deadline_after(spec.idle_timeout)?;
                    }
                }
            }
            request = handle.request_rx.recv() => {
                let request = request.ok_or(FixedExportClientError::ProtocolViolation)?;
                if result.is_some()
                    || request.request_type != FIXED_EXPORT_RESULT_REQUEST_TYPE
                    || request.want_reply
                {
                    return Err(FixedExportClientError::ProtocolViolation);
                }
                result = Some(
                    decode_fixed_export_result(&request.params)
                        .map_err(|_| FixedExportClientError::ProtocolViolation)?,
                );
                idle_deadline = deadline_after(spec.idle_timeout)?;
            }
            _ = &mut handle.closed_rx => {
                return Err(FixedExportClientError::PeerClosed);
            }
        }
    }

    // The terminal digest is compared later, after finalizing our independent
    // hasher.  Retain no peer-provided stream bytes in memory.
    let local_digest: [u8; 32] = hasher.finalize().into();
    let result = result.ok_or(FixedExportClientError::ProtocolViolation)?;
    if result.total_bytes != total
        || staging.total_bytes() != total
        || !constant_time_eq_32(&result.stdout_sha256, &local_digest)
    {
        return Err(FixedExportClientError::MetadataMismatch);
    }
    Ok(result)
}

fn validate_terminal(
    spec: &FixedExportClientSpec,
    result: &FixedExportResult,
    staging: &FixedExportStaging,
) -> Result<(), FixedExportClientError> {
    if result.status != FixedExportStatus::Success {
        return Err(FixedExportClientError::PeerFailure(result.status));
    }
    if result.format != spec.request.expected_format
        || !constant_time_eq_32(
            &result.definition_sha256,
            &spec.request.expected_definition_sha256,
        )
        || result.total_bytes != staging.total_bytes()
    {
        return Err(FixedExportClientError::MetadataMismatch);
    }
    if result.total_bytes > spec.request.client_max_bytes {
        return Err(FixedExportClientError::OutputLimitExceeded);
    }
    Ok(())
}

fn ensure_clean_before_commit(handle: &mut ChannelHandle) -> Result<(), FixedExportClientError> {
    match handle.request_rx.try_recv() {
        Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
        Ok(_) | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
            return Err(FixedExportClientError::ProtocolViolation);
        }
    }
    match handle.reply_rx.try_recv() {
        Err(tokio::sync::mpsc::error::TryRecvError::Empty) => Ok(()),
        Ok(_) | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
            Err(FixedExportClientError::ProtocolViolation)
        }
    }
}

fn ensure_clean_after_commit(handle: &mut ChannelHandle) -> Result<(), FixedExportClientError> {
    match handle.request_rx.try_recv() {
        Ok(_) => return Err(FixedExportClientError::ProtocolViolation),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {}
    }
    match handle.reply_rx.try_recv() {
        Ok(_) => Err(FixedExportClientError::ProtocolViolation),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => Ok(()),
    }
}

async fn validate_archive(
    validator_program: &File,
    archive: &File,
    validator_deadline: Instant,
) -> Result<(), FixedExportClientError> {
    if Instant::now() >= validator_deadline {
        return Err(FixedExportClientError::ValidatorTimeout);
    }
    let validator_path = PathBuf::from(format!("/proc/self/fd/{}", validator_program.as_raw_fd()));
    let archive_path = PathBuf::from(format!("/proc/self/fd/{}", archive.as_raw_fd()));
    let archive_metadata = archive
        .metadata()
        .map_err(|_| FixedExportClientError::LocalVerificationFailure)?;
    let archive_stdin =
        File::open(archive_path).map_err(|_| FixedExportClientError::LocalVerificationFailure)?;
    let stdin_metadata = archive_stdin
        .metadata()
        .map_err(|_| FixedExportClientError::LocalVerificationFailure)?;
    if stdin_metadata.dev() != archive_metadata.dev()
        || stdin_metadata.ino() != archive_metadata.ino()
        || !stdin_metadata.is_file()
        || stdin_metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err(FixedExportClientError::LocalVerificationFailure);
    }
    let mut command = Command::new(validator_path);
    command
        .arg("--list")
        .env_clear()
        .stdin(Stdio::from(archive_stdin))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true);
    if Instant::now() >= validator_deadline {
        return Err(FixedExportClientError::ValidatorTimeout);
    }
    let mut child = command
        .spawn()
        .map_err(|_| FixedExportClientError::ValidatorSpawn)?;
    let process_group = child
        .id()
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(rustix::process::Pid::from_raw)
        .ok_or(FixedExportClientError::ValidatorSpawn)?;
    let mut group_guard = KillProcessGroupOnDrop {
        process_group: Some(process_group),
    };

    let status = match timeout_at(validator_deadline, child.wait()).await {
        Ok(result) => result.map_err(|_| FixedExportClientError::ValidatorRejected)?,
        Err(_) => {
            let _ =
                rustix::process::kill_process_group(process_group, rustix::process::Signal::Term);
            sleep(Duration::from_millis(100)).await;
            let _ =
                rustix::process::kill_process_group(process_group, rustix::process::Signal::Kill);
            let _ = child.kill().await;
            let _ = child.wait().await;
            group_guard.disarm();
            return Err(FixedExportClientError::ValidatorTimeout);
        }
    };
    if Instant::now() >= validator_deadline {
        return Err(FixedExportClientError::ValidatorTimeout);
    }
    if status.success() {
        Ok(())
    } else {
        Err(FixedExportClientError::ValidatorRejected)
    }
}

async fn validate_forgejo_archive(
    archive: &File,
    validator_deadline: Instant,
) -> Result<(), FixedExportClientError> {
    if Instant::now() >= validator_deadline {
        return Err(FixedExportClientError::ValidatorTimeout);
    }
    let archive = reopen_pinned_archive(archive)?;
    validate_forgejo_reader(archive, validator_deadline).await
}

async fn validate_forgejo_reader<R: Read + Seek + Send + 'static>(
    archive: R,
    validator_deadline: Instant,
) -> Result<(), FixedExportClientError> {
    run_archive_work(
        validator_deadline,
        FixedExportClientError::ValidatorRejected,
        move |control| {
            let mut archive = ControlledArchiveReader {
                reader: archive,
                control,
            };
            archive.rewind()?;
            super::forgejo_tar::validate_forgejo_tar(
                &mut archive,
                super::forgejo_tar::ForgejoTarLimits::default(),
            )
            .map_err(std::io::Error::other)
        },
    )
    .await
    .map(|_| ())
}

struct ArchiveWorkControl {
    cancelled: AtomicBool,
    deadline: Instant,
}

impl ArchiveWorkControl {
    fn check(&self) -> std::io::Result<()> {
        if self.cancelled.load(Ordering::Acquire) || Instant::now() >= self.deadline {
            // Interrupted would be retried by read_exact, defeating cancellation.
            Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
        } else {
            Ok(())
        }
    }
}

struct CancelArchiveWorkOnDrop {
    control: Arc<ArchiveWorkControl>,
    abort: tokio::task::AbortHandle,
}

impl CancelArchiveWorkOnDrop {
    fn cancel(&self) {
        self.control.cancelled.store(true, Ordering::Release);
        // Abort prevents queued blocking work from starting. Running work stops
        // cooperatively; Tokio cannot interrupt its current filesystem read.
        self.abort.abort();
    }
}

impl Drop for CancelArchiveWorkOnDrop {
    fn drop(&mut self) {
        self.cancel();
    }
}

struct ControlledArchiveReader<R> {
    reader: R,
    control: Arc<ArchiveWorkControl>,
}

impl<R: Read> Read for ControlledArchiveReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.control.check()?;
        let read = self.reader.read(buffer)?;
        self.control.check()?;
        Ok(read)
    }
}

impl<R: Seek> Seek for ControlledArchiveReader<R> {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        self.control.check()?;
        let position = self.reader.seek(position)?;
        self.control.check()?;
        Ok(position)
    }
}

async fn run_archive_work<T: Send + 'static>(
    work_deadline: Instant,
    failure: FixedExportClientError,
    operation: impl FnOnce(Arc<ArchiveWorkControl>) -> std::io::Result<T> + Send + 'static,
) -> Result<T, FixedExportClientError> {
    if Instant::now() >= work_deadline {
        return Err(FixedExportClientError::ValidatorTimeout);
    }
    let control = Arc::new(ArchiveWorkControl {
        cancelled: AtomicBool::new(false),
        deadline: work_deadline,
    });
    let worker_control = control.clone();
    let mut worker = tokio::task::spawn_blocking(move || operation(worker_control));
    let guard = CancelArchiveWorkOnDrop {
        control,
        abort: worker.abort_handle(),
    };
    let result = timeout_at(guard.control.deadline, &mut worker).await;
    if result.is_err() {
        guard.cancel();
        // Do not return while a timed-out worker still holds the staged inode.
        // A kernel read already in progress must finish before this join can.
        let _ = worker.await;
        return Err(FixedExportClientError::ValidatorTimeout);
    }
    if Instant::now() >= guard.control.deadline {
        return Err(FixedExportClientError::ValidatorTimeout);
    }
    match result {
        Ok(Ok(Ok(value))) => Ok(value),
        _ => Err(failure),
    }
}

fn reopen_pinned_archive(archive: &File) -> Result<File, FixedExportClientError> {
    let archive_path = PathBuf::from(format!("/proc/self/fd/{}", archive.as_raw_fd()));
    let archive_metadata = archive
        .metadata()
        .map_err(|_| FixedExportClientError::LocalVerificationFailure)?;
    let reopened =
        File::open(archive_path).map_err(|_| FixedExportClientError::LocalVerificationFailure)?;
    let reopened_metadata = reopened
        .metadata()
        .map_err(|_| FixedExportClientError::LocalVerificationFailure)?;
    if reopened_metadata.dev() != archive_metadata.dev()
        || reopened_metadata.ino() != archive_metadata.ino()
        || !reopened_metadata.is_file()
        || reopened_metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err(FixedExportClientError::LocalVerificationFailure);
    }
    Ok(reopened)
}

async fn verify_staged_archive(
    file: File,
    expected_total: u64,
    expected_digest: [u8; 32],
    verification_deadline: Instant,
) -> Result<(), FixedExportClientError> {
    verify_archive_reader(file, expected_total, expected_digest, verification_deadline).await
}

async fn verify_archive_reader<R: Read + Seek + Send + 'static>(
    file: R,
    expected_total: u64,
    expected_digest: [u8; 32],
    verification_deadline: Instant,
) -> Result<(), FixedExportClientError> {
    let verification = run_archive_work(
        verification_deadline,
        FixedExportClientError::LocalVerificationFailure,
        move |control| {
            let mut file = ControlledArchiveReader {
                reader: file,
                control,
            };
            file.rewind()?;
            let mut buffer = vec![0u8; 1024 * 1024];
            let mut total = 0u64;
            let mut hasher = Sha256::new();
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                total = total
                    .checked_add(u64::try_from(read).map_err(std::io::Error::other)?)
                    .ok_or_else(|| std::io::Error::other("fixed-export byte count overflow"))?;
                hasher.update(&buffer[..read]);
            }
            let digest: [u8; 32] = hasher.finalize().into();
            Ok::<_, std::io::Error>((total, digest))
        },
    )
    .await?;

    if verification.0 != expected_total || !constant_time_eq_32(&verification.1, &expected_digest) {
        return Err(FixedExportClientError::MetadataMismatch);
    }
    Ok(())
}

async fn await_bound_commit_ack(
    handle: &mut ChannelHandle,
    commit_deadline: Instant,
    expected: &FixedExportCommitAck,
) -> Result<(), FixedExportClientError> {
    let deadline = sleep_until(commit_deadline);
    tokio::pin!(deadline);
    tokio::select! {
        biased;
        request = handle.request_rx.recv() => match request {
            Some(request)
                if request.request_type == FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE
                    && !request.want_reply =>
            {
                let ack = decode_fixed_export_commit_ack(&request.params)
                    .map_err(|_| FixedExportClientError::ProtocolViolation)?;
                if ack.total_bytes == expected.total_bytes
                    && constant_time_eq_32(&ack.stdout_sha256, &expected.stdout_sha256)
                    && constant_time_eq_32(
                        &ack.definition_sha256,
                        &expected.definition_sha256,
                    )
                    && constant_time_eq_32(&ack.challenge, &expected.challenge)
                {
                    Ok(())
                } else {
                    Err(FixedExportClientError::ProtocolViolation)
                }
            }
            Some(_) | None => Err(FixedExportClientError::ProtocolViolation),
        },
        reply = handle.reply_rx.recv() => {
            let _ = reply;
            Err(FixedExportClientError::ProtocolViolation)
        }
        _ = &mut handle.closed_rx => Err(FixedExportClientError::PeerClosed),
        _ = &mut deadline => Err(FixedExportClientError::CommitTimeout),
    }
}

fn deadline_after(duration: Duration) -> Result<Instant, FixedExportClientError> {
    Instant::now()
        .checked_add(duration)
        .ok_or(FixedExportClientError::InvalidPolicy)
}

fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut different = 0u8;
    for index in 0..32 {
        different |= left[index] ^ right[index];
    }
    different == 0
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    struct GatedReader {
        bytes: std::io::Cursor<Vec<u8>>,
        entered: Option<tokio::sync::oneshot::Sender<()>>,
        release: std::sync::mpsc::Receiver<()>,
        dropped: Option<tokio::sync::oneshot::Sender<()>>,
        reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Read for GatedReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(entered) = self.entered.take() {
                let _ = entered.send(());
                self.release
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(std::io::Error::other)?;
            }
            self.bytes.read(buffer)
        }
    }

    impl Seek for GatedReader {
        fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
            self.bytes.seek(position)
        }
    }

    impl Drop for GatedReader {
        fn drop(&mut self) {
            if let Some(dropped) = self.dropped.take() {
                let _ = dropped.send(());
            }
        }
    }

    fn gated_reader() -> (
        GatedReader,
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        (
            GatedReader {
                bytes: std::io::Cursor::new(vec![0; 1024]),
                entered: Some(entered_tx),
                release: release_rx,
                dropped: Some(dropped_tx),
                reads: reads.clone(),
            },
            entered_rx,
            release_tx,
            dropped_rx,
            reads,
        )
    }

    #[tokio::test]
    async fn validation_timeout_releases_reader_before_return() {
        let (reader, entered, release, dropped, reads) = gated_reader();
        let job = tokio::spawn(validate_forgejo_reader(
            reader,
            deadline_after(Duration::from_millis(20)).unwrap(),
        ));
        timeout(Duration::from_secs(2), entered)
            .await
            .unwrap()
            .unwrap();
        sleep(Duration::from_millis(60)).await;
        let returned_while_reading = job.is_finished();
        release.send(()).unwrap();
        let result = timeout(Duration::from_secs(2), job).await.unwrap().unwrap();
        timeout(Duration::from_secs(2), dropped)
            .await
            .unwrap()
            .unwrap();
        let reads = reads.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            !returned_while_reading,
            "validation returned before its reader was released"
        );
        assert!(matches!(
            result,
            Err(FixedExportClientError::ValidatorTimeout)
        ));
        assert_eq!(reads, 1, "timed-out parser continued reading");
    }

    #[tokio::test]
    async fn cancelling_validation_stops_at_the_next_read_boundary() {
        let (reader, entered, release, dropped, reads) = gated_reader();
        let job = tokio::spawn(validate_forgejo_reader(
            reader,
            deadline_after(Duration::from_secs(1)).unwrap(),
        ));
        timeout(Duration::from_secs(2), entered)
            .await
            .unwrap()
            .unwrap();
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        timeout(Duration::from_secs(2), dropped)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "cancelled parser continued reading"
        );
    }

    #[tokio::test]
    async fn cancelling_hash_verification_stops_at_the_next_read_boundary() {
        let (reader, entered, release, dropped, reads) = gated_reader();
        let job = tokio::spawn(verify_archive_reader(
            reader,
            1024,
            Sha256::digest([0; 1024]).into(),
            deadline_after(Duration::from_secs(1)).unwrap(),
        ));
        timeout(Duration::from_secs(2), entered)
            .await
            .unwrap()
            .unwrap();
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        timeout(Duration::from_secs(2), dropped)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "cancelled hash worker continued reading"
        );
    }

    #[tokio::test]
    async fn hash_timeout_releases_reader_before_return() {
        let (reader, entered, release, dropped, reads) = gated_reader();
        let job = tokio::spawn(verify_archive_reader(
            reader,
            1024,
            Sha256::digest([0; 1024]).into(),
            deadline_after(Duration::from_millis(20)).unwrap(),
        ));
        timeout(Duration::from_secs(2), entered)
            .await
            .unwrap()
            .unwrap();
        sleep(Duration::from_millis(60)).await;
        let returned_while_reading = job.is_finished();
        release.send(()).unwrap();
        let result = timeout(Duration::from_secs(2), job).await.unwrap().unwrap();
        timeout(Duration::from_secs(2), dropped)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !returned_while_reading,
            "hash verification returned before its reader was released"
        );
        assert!(matches!(
            result,
            Err(FixedExportClientError::ValidatorTimeout)
        ));
        assert_eq!(
            reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "timed-out hash worker continued reading"
        );
    }

    #[tokio::test]
    async fn hash_verification_accepts_exact_metadata_and_rejects_mismatches() {
        let bytes = vec![0x53; 1024];
        let digest = Sha256::digest(&bytes).into();
        assert!(
            verify_archive_reader(
                std::io::Cursor::new(bytes.clone()),
                1024,
                digest,
                deadline_after(Duration::from_secs(1)).unwrap()
            )
            .await
            .is_ok()
        );
        for (total, digest) in [(1023, digest), (1024, [0; 32])] {
            assert!(matches!(
                verify_archive_reader(
                    std::io::Cursor::new(bytes.clone()),
                    total,
                    digest,
                    deadline_after(Duration::from_secs(1)).unwrap()
                )
                .await,
                Err(FixedExportClientError::MetadataMismatch)
            ));
        }
    }

    #[tokio::test]
    async fn expired_shared_deadline_does_not_start_another_worker() {
        let deadline = deadline_after(Duration::from_secs(1)).unwrap();
        run_archive_work(
            deadline,
            FixedExportClientError::LocalVerificationFailure,
            |_| Ok(()),
        )
        .await
        .unwrap();
        sleep_until(deadline).await;
        let started = Arc::new(AtomicBool::new(false));
        let worker_started = started.clone();
        let result = run_archive_work(
            deadline,
            FixedExportClientError::LocalVerificationFailure,
            move |_| {
                worker_started.store(true, Ordering::Release);
                Ok(())
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(FixedExportClientError::ValidatorTimeout)
        ));
        assert!(!started.load(Ordering::Acquire));
    }

    /// Start the receive phase, stop polling it until its budget has expired,
    /// then queue a complete stream. Ready data must not override the budget.
    async fn queued_stream_after_timeout(wall_timeout: bool) {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let spec = FixedExportClientSpec {
            request: FixedExportOpen {
                producer_id: "deadline-test".into(),
                expected_format: FixedExportFormat::ForgejoTarPax,
                client_max_bytes: 1024,
                expected_definition_sha256: [0x53; 32],
            },
            destination_path: directory.path().join("archive.tar"),
            validator_program: None,
            open_timeout: Duration::from_secs(1),
            idle_timeout: if wall_timeout {
                Duration::from_secs(1)
            } else {
                Duration::from_millis(10)
            },
            max_runtime: if wall_timeout {
                Duration::from_millis(10)
            } else {
                Duration::from_secs(1)
            },
            validator_timeout: Duration::from_secs(1),
            commit_timeout: Duration::from_secs(1),
        };
        let mut staging = FixedExportStaging::create(&spec.destination_path).unwrap();
        let (data_tx, data_rx) = tokio::sync::mpsc::channel(1);
        let (request_tx, request_rx) = tokio::sync::mpsc::channel(1);
        let (_reply_tx, reply_rx) = tokio::sync::mpsc::channel(1);
        let (_closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let mut handle = ChannelHandle {
            local_id: 0,
            remote_id: Some(0),
            data_rx,
            request_rx,
            reply_rx,
            closed_rx,
        };
        let receive = receive_stream(&mut handle, &spec, &mut staging);
        tokio::pin!(receive);
        poll_fn(|cx| {
            assert!(receive.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        sleep(Duration::from_millis(30)).await;

        let payload = b"queued after the receive deadline";
        data_tx.send(payload.to_vec()).await.unwrap();
        drop(data_tx);
        request_tx
            .send(evelin_channel::InboundRequest {
                request_type: FIXED_EXPORT_RESULT_REQUEST_TYPE.into(),
                want_reply: false,
                params: super::super::encode_fixed_export_result(&FixedExportResult {
                    status: FixedExportStatus::Success,
                    format: spec.request.expected_format,
                    total_bytes: payload.len() as u64,
                    stdout_sha256: Sha256::digest(payload).into(),
                    definition_sha256: spec.request.expected_definition_sha256,
                }),
            })
            .await
            .unwrap();

        let error = receive.await.expect_err("expired stream was accepted");
        if wall_timeout {
            assert!(matches!(error, FixedExportClientError::WallClockTimeout));
        } else {
            assert!(matches!(error, FixedExportClientError::IdleTimeout));
        }
    }

    #[tokio::test]
    async fn wall_deadline_precedes_queued_stream_completion() {
        queued_stream_after_timeout(true).await;
    }

    #[tokio::test]
    async fn idle_deadline_precedes_queued_stream_completion() {
        queued_stream_after_timeout(false).await;
    }
}
