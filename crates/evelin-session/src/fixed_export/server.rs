// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Server-side fixed-export state machine for a framed AF_UNIX backend.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
};

use evelin_channel::{ChannelHandle, InboundOpen, Mux};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::time::{Instant, sleep_until};

use super::backend::{
    FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN, FIXED_EXPORT_BACKEND_HEADER_LEN,
    FIXED_EXPORT_BACKEND_TERMINAL_LEN, FixedExportBackendFormat, FixedExportBackendFrame,
    FixedExportBackendFramePrefix, FixedExportBackendStatus, decode_fixed_export_backend_frame,
    decode_fixed_export_backend_frame_prefix, decode_fixed_export_backend_header,
};
use super::{
    FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE, FIXED_EXPORT_COMMIT_REQUEST_TYPE,
    FIXED_EXPORT_RESULT_REQUEST_TYPE, FixedExportCommit, FixedExportCommitAck, FixedExportFormat,
    FixedExportOpen, FixedExportResult, FixedExportStatus, decode_fixed_export_commit,
    encode_fixed_export_commit_ack, encode_fixed_export_result,
};

#[derive(Debug, Clone)]
pub struct FixedExportServerSpec {
    pub socket_path: PathBuf,
    pub backend_identity: FixedExportBackendIdentity,
    pub format: FixedExportFormat,
    pub definition_sha256: [u8; 32],
    pub max_bytes: u64,
    pub ready_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_runtime: Duration,
    pub commit_timeout: Duration,
}

/// Startup-pinned identity for the one authorized local backend endpoint.
/// Runtime checks compare every field before and after `connect(2)` and also
/// authenticate the listening peer with `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedExportBackendIdentity {
    pub socket_device: u64,
    pub socket_inode: u64,
    pub socket_owner_uid: u32,
    pub socket_owner_gid: u32,
    pub socket_mode: u32,
    pub socket_links: u64,
    pub socket_ctime: i64,
    pub socket_ctime_nsec: i64,
    pub parent_device: u64,
    pub parent_inode: u64,
    pub parent_owner_uid: u32,
    pub parent_owner_gid: u32,
    pub parent_mode: u32,
    pub expected_peer_uid: u32,
    pub expected_peer_gid: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum FixedExportServerError {
    #[error("fixed-export policy mismatch")]
    PolicyMismatch,
    #[error("fixed-export peer disconnected")]
    ClientGone,
    #[error("fixed-export protocol violation")]
    ProtocolViolation,
    #[error("fixed-export mux failure")]
    Mux(#[from] evelin_channel::MuxError),
}

struct AbortChannelOnDrop {
    mux: Mux,
    local_id: u32,
}

impl Drop for AbortChannelOnDrop {
    fn drop(&mut self) {
        self.mux.abort_channel(self.local_id);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamFailure {
    ClientGone,
    ProtocolViolation,
    BackendUnavailable,
    BackendInvalid,
    OutputLimit,
    IdleTimeout,
    WallTimeout,
}

/// Serve one already-authorized fixed-export channel. The caller retains the
/// global concurrency permit for this future's complete lifetime.
pub async fn serve_fixed_export(
    mux: Mux,
    open: InboundOpen,
    request: FixedExportOpen,
    spec: FixedExportServerSpec,
) -> Result<(), FixedExportServerError> {
    if request.expected_format != spec.format
        || !constant_time_eq_32(&request.expected_definition_sha256, &spec.definition_sha256)
        || request.client_max_bytes == 0
        || spec.max_bytes == 0
    {
        let _ = mux
            .reject_inbound(open.peer_id, 1, "fixed export denied")
            .await;
        drop(open.reply);
        return Err(FixedExportServerError::PolicyMismatch);
    }

    // Admission owns a global export permit already. Bound acceptance as well
    // as the later readiness wait, even when the normal output queue is full.
    // Canceling accept_inbound drops its pending-channel guard, which closes
    // the pending channel through reserved control capacity without blocking.
    let mut handle =
        tokio::time::timeout(spec.ready_timeout, mux.accept_inbound(open.peer_id, vec![]))
            .await
            .map_err(|_| FixedExportServerError::ClientGone)??;
    drop(open.reply);
    let _channel_guard = AbortChannelOnDrop {
        mux: mux.clone(),
        local_id: handle.local_id,
    };

    wait_for_client_eof(&mut handle, spec.ready_timeout).await?;
    let wall_deadline = Instant::now() + spec.max_runtime;

    let mut backend = match connect_backend(
        &spec.socket_path,
        &spec.backend_identity,
        &mut handle,
        spec.ready_timeout,
        wall_deadline,
    )
    .await
    {
        Ok(stream) => stream,
        Err(failure) => {
            return finish_stream_failure(&mux, &mut handle, &spec, failure, 0, [0; 32]).await;
        }
    };

    let mut header_bytes = [0u8; FIXED_EXPORT_BACKEND_HEADER_LEN];
    if let Err(failure) = read_exact_guarded(
        &mut backend,
        &mut header_bytes,
        &mut handle,
        spec.ready_timeout,
        wall_deadline,
    )
    .await
    {
        return finish_stream_failure(&mux, &mut handle, &spec, failure, 0, [0; 32]).await;
    }
    let header = match decode_fixed_export_backend_header(&header_bytes) {
        Ok(header) => header,
        Err(_) => {
            return finish_stream_failure(
                &mux,
                &mut handle,
                &spec,
                StreamFailure::BackendInvalid,
                0,
                [0; 32],
            )
            .await;
        }
    };
    let expected_backend_format = match spec.format {
        FixedExportFormat::PostgreSqlCustom => FixedExportBackendFormat::PostgreSqlCustom,
        FixedExportFormat::ForgejoTarPax => FixedExportBackendFormat::ForgejoTarPax,
    };
    if header.format != expected_backend_format
        || !constant_time_eq_32(&header.definition_sha256, &spec.definition_sha256)
    {
        return finish_stream_failure(
            &mux,
            &mut handle,
            &spec,
            StreamFailure::BackendInvalid,
            0,
            [0; 32],
        )
        .await;
    }

    let effective_limit = request.client_max_bytes.min(spec.max_bytes);
    let mut total = 0u64;
    let mut hasher = Sha256::new();
    let terminal = loop {
        let mut prefix = [0u8; FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN];
        if let Err(failure) = read_exact_guarded(
            &mut backend,
            &mut prefix,
            &mut handle,
            spec.idle_timeout,
            wall_deadline,
        )
        .await
        {
            let digest: [u8; 32] = hasher.clone().finalize().into();
            return finish_stream_failure(&mux, &mut handle, &spec, failure, total, digest).await;
        }

        let frame_prefix = match decode_fixed_export_backend_frame_prefix(&prefix) {
            Ok(prefix) => prefix,
            Err(_) => {
                let digest: [u8; 32] = hasher.clone().finalize().into();
                return finish_stream_failure(
                    &mux,
                    &mut handle,
                    &spec,
                    StreamFailure::BackendInvalid,
                    total,
                    digest,
                )
                .await;
            }
        };

        match frame_prefix {
            FixedExportBackendFramePrefix::Data { len } => {
                let next = match total.checked_add(len as u64) {
                    Some(next) if next <= effective_limit => next,
                    _ => {
                        let digest: [u8; 32] = hasher.clone().finalize().into();
                        return finish_stream_failure(
                            &mux,
                            &mut handle,
                            &spec,
                            StreamFailure::OutputLimit,
                            total,
                            digest,
                        )
                        .await;
                    }
                };
                let mut data = vec![0u8; len];
                if let Err(failure) = read_exact_guarded(
                    &mut backend,
                    &mut data,
                    &mut handle,
                    spec.idle_timeout,
                    wall_deadline,
                )
                .await
                {
                    let digest: [u8; 32] = hasher.clone().finalize().into();
                    return finish_stream_failure(&mux, &mut handle, &spec, failure, total, digest)
                        .await;
                }
                if let Err(failure) =
                    send_data_guarded(&mux, &mut handle, &data, spec.idle_timeout, wall_deadline)
                        .await
                {
                    let digest: [u8; 32] = hasher.clone().finalize().into();
                    return finish_stream_failure(&mux, &mut handle, &spec, failure, total, digest)
                        .await;
                }
                hasher.update(&data);
                total = next;
            }
            FixedExportBackendFramePrefix::Terminal => {
                let mut encoded = [0u8; FIXED_EXPORT_BACKEND_TERMINAL_LEN];
                encoded[..FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN].copy_from_slice(&prefix);
                if let Err(failure) = read_exact_guarded(
                    &mut backend,
                    &mut encoded[FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN..],
                    &mut handle,
                    spec.idle_timeout,
                    wall_deadline,
                )
                .await
                {
                    let digest: [u8; 32] = hasher.clone().finalize().into();
                    return finish_stream_failure(&mux, &mut handle, &spec, failure, total, digest)
                        .await;
                }
                match decode_fixed_export_backend_frame(&encoded) {
                    Ok(FixedExportBackendFrame::Terminal(terminal)) => break terminal,
                    _ => {
                        let digest: [u8; 32] = hasher.clone().finalize().into();
                        return finish_stream_failure(
                            &mux,
                            &mut handle,
                            &spec,
                            StreamFailure::BackendInvalid,
                            total,
                            digest,
                        )
                        .await;
                    }
                }
            }
        }
    };

    let digest: [u8; 32] = hasher.finalize().into();
    if terminal.total_bytes != total || !constant_time_eq_32(&terminal.stdout_sha256, &digest) {
        return finish_stream_failure(
            &mux,
            &mut handle,
            &spec,
            StreamFailure::BackendInvalid,
            total,
            digest,
        )
        .await;
    }

    if let Err(failure) =
        require_backend_eof(&mut backend, &mut handle, spec.idle_timeout, wall_deadline).await
    {
        return finish_stream_failure(&mux, &mut handle, &spec, failure, total, digest).await;
    }

    let status = match terminal.status {
        FixedExportBackendStatus::Success => FixedExportStatus::Success,
        FixedExportBackendStatus::ProducerFailed => FixedExportStatus::ProducerFailed,
        FixedExportBackendStatus::HelperIoFailure => FixedExportStatus::ServerIoFailure,
        FixedExportBackendStatus::Cancelled => FixedExportStatus::OperatorCancellation,
    };
    if status != FixedExportStatus::Success {
        return emit_result_and_close(&mux, &mut handle, &spec, status, total, digest).await;
    }

    let terminal_deadline = deadline_after(spec.idle_timeout)?;
    emit_result(
        &mux,
        &mut handle,
        &spec,
        FixedExportStatus::Success,
        total,
        digest,
        terminal_deadline,
    )
    .await?;
    send_eof_guarded(&mux, &mut handle, terminal_deadline).await?;
    await_commit(&mux, &mut handle, &spec, total, digest).await
}

async fn wait_for_client_eof(
    handle: &mut ChannelHandle,
    timeout: Duration,
) -> Result<(), FixedExportServerError> {
    let deadline = sleep_until(Instant::now() + timeout);
    tokio::pin!(deadline);
    tokio::select! {
        biased;
        _ = &mut handle.closed_rx => Err(FixedExportServerError::ClientGone),
        request = handle.request_rx.recv() => {
            let _ = request;
            Err(FixedExportServerError::ProtocolViolation)
        }
        data = handle.data_rx.recv() => match data {
            None => Ok(()),
            Some(_) => Err(FixedExportServerError::ProtocolViolation),
        },
        _ = &mut deadline => Err(FixedExportServerError::ProtocolViolation),
    }
}

async fn connect_backend(
    path: &std::path::Path,
    identity: &FixedExportBackendIdentity,
    handle: &mut ChannelHandle,
    ready_timeout: Duration,
    wall_deadline: Instant,
) -> Result<UnixStream, StreamFailure> {
    validate_backend_path(path, identity)?;
    let ready_deadline = Instant::now() + ready_timeout;
    let stream = tokio::select! {
        biased;
        _ = &mut handle.closed_rx => Err(StreamFailure::ClientGone),
        request = handle.request_rx.recv() => {
            let _ = request;
            Err(StreamFailure::ProtocolViolation)
        }
        _ = sleep_until(wall_deadline) => Err(StreamFailure::WallTimeout),
        _ = sleep_until(ready_deadline) => Err(StreamFailure::BackendUnavailable),
        result = UnixStream::connect(path) => result.map_err(|_| StreamFailure::BackendUnavailable),
    }?;
    validate_backend_path(path, identity)?;
    let credentials = stream
        .peer_cred()
        .map_err(|_| StreamFailure::BackendInvalid)?;
    if credentials.uid() != identity.expected_peer_uid
        || credentials.gid() != identity.expected_peer_gid
    {
        return Err(StreamFailure::BackendInvalid);
    }
    let peer_path_matches = stream
        .peer_addr()
        .ok()
        .and_then(|address| address.as_pathname().map(PathBuf::from))
        .is_some_and(|peer_path| peer_path == path);
    if !peer_path_matches {
        return Err(StreamFailure::BackendInvalid);
    }
    Ok(stream)
}

fn validate_backend_path(
    path: &std::path::Path,
    identity: &FixedExportBackendIdentity,
) -> Result<(), StreamFailure> {
    if fs::canonicalize(path).map_err(|_| StreamFailure::BackendInvalid)? != path {
        return Err(StreamFailure::BackendInvalid);
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| StreamFailure::BackendInvalid)?;
    if !metadata.file_type().is_socket()
        || metadata.dev() != identity.socket_device
        || metadata.ino() != identity.socket_inode
        || metadata.uid() != identity.socket_owner_uid
        || metadata.gid() != identity.socket_owner_gid
        || metadata.permissions().mode() & 0o7777 != identity.socket_mode
        || metadata.nlink() != identity.socket_links
        || metadata.ctime() != identity.socket_ctime
        || metadata.ctime_nsec() != identity.socket_ctime_nsec
    {
        return Err(StreamFailure::BackendInvalid);
    }
    let parent = path.parent().ok_or(StreamFailure::BackendInvalid)?;
    if fs::canonicalize(parent).map_err(|_| StreamFailure::BackendInvalid)? != parent {
        return Err(StreamFailure::BackendInvalid);
    }
    let parent_metadata =
        fs::symlink_metadata(parent).map_err(|_| StreamFailure::BackendInvalid)?;
    if !parent_metadata.file_type().is_dir()
        || parent_metadata.dev() != identity.parent_device
        || parent_metadata.ino() != identity.parent_inode
        || parent_metadata.uid() != identity.parent_owner_uid
        || parent_metadata.gid() != identity.parent_owner_gid
        || parent_metadata.permissions().mode() & 0o7777 != identity.parent_mode
    {
        return Err(StreamFailure::BackendInvalid);
    }
    Ok(())
}

async fn read_exact_guarded(
    backend: &mut UnixStream,
    destination: &mut [u8],
    handle: &mut ChannelHandle,
    idle_timeout: Duration,
    wall_deadline: Instant,
) -> Result<(), StreamFailure> {
    let mut offset = 0usize;
    let mut idle_deadline = Instant::now() + idle_timeout;
    while offset < destination.len() {
        let read = tokio::select! {
            biased;
            _ = &mut handle.closed_rx => return Err(StreamFailure::ClientGone),
            request = handle.request_rx.recv() => {
                let _ = request;
                return Err(StreamFailure::ProtocolViolation);
            }
            _ = sleep_until(wall_deadline) => return Err(StreamFailure::WallTimeout),
            _ = sleep_until(idle_deadline) => return Err(StreamFailure::IdleTimeout),
            result = backend.read(&mut destination[offset..]) => {
                result.map_err(|_| StreamFailure::BackendInvalid)?
            }
        };
        if read == 0 {
            return Err(StreamFailure::BackendInvalid);
        }
        offset = offset
            .checked_add(read)
            .ok_or(StreamFailure::BackendInvalid)?;
        idle_deadline = Instant::now() + idle_timeout;
    }
    Ok(())
}

async fn send_data_guarded(
    mux: &Mux,
    handle: &mut ChannelHandle,
    data: &[u8],
    idle_timeout: Duration,
    wall_deadline: Instant,
) -> Result<(), StreamFailure> {
    let idle_deadline = Instant::now() + idle_timeout;
    tokio::select! {
        biased;
        _ = &mut handle.closed_rx => Err(StreamFailure::ClientGone),
        request = handle.request_rx.recv() => {
            let _ = request;
            Err(StreamFailure::ProtocolViolation)
        }
        _ = sleep_until(wall_deadline) => Err(StreamFailure::WallTimeout),
        _ = sleep_until(idle_deadline) => Err(StreamFailure::IdleTimeout),
        result = mux.send_data(handle.local_id, data) => {
            result.map_err(|_| StreamFailure::ClientGone)
        }
    }
}

async fn require_backend_eof(
    backend: &mut UnixStream,
    handle: &mut ChannelHandle,
    idle_timeout: Duration,
    wall_deadline: Instant,
) -> Result<(), StreamFailure> {
    let mut extra = [0u8; 1];
    let idle_deadline = Instant::now() + idle_timeout;
    let read = tokio::select! {
        biased;
        _ = &mut handle.closed_rx => return Err(StreamFailure::ClientGone),
        request = handle.request_rx.recv() => {
            let _ = request;
            return Err(StreamFailure::ProtocolViolation);
        }
        _ = sleep_until(wall_deadline) => return Err(StreamFailure::WallTimeout),
        _ = sleep_until(idle_deadline) => return Err(StreamFailure::IdleTimeout),
        result = backend.read(&mut extra) => result.map_err(|_| StreamFailure::BackendInvalid)?,
    };
    if read == 0 {
        Ok(())
    } else {
        Err(StreamFailure::BackendInvalid)
    }
}

async fn finish_stream_failure(
    mux: &Mux,
    handle: &mut ChannelHandle,
    spec: &FixedExportServerSpec,
    failure: StreamFailure,
    total: u64,
    digest: [u8; 32],
) -> Result<(), FixedExportServerError> {
    match failure {
        StreamFailure::ClientGone => Err(FixedExportServerError::ClientGone),
        StreamFailure::ProtocolViolation => Err(FixedExportServerError::ProtocolViolation),
        StreamFailure::BackendUnavailable => {
            emit_result_and_close(
                mux,
                handle,
                spec,
                FixedExportStatus::BackendUnavailable,
                total,
                digest,
            )
            .await
        }
        StreamFailure::BackendInvalid => {
            emit_result_and_close(
                mux,
                handle,
                spec,
                FixedExportStatus::ServerIoFailure,
                total,
                digest,
            )
            .await
        }
        StreamFailure::OutputLimit => {
            emit_result_and_close(
                mux,
                handle,
                spec,
                FixedExportStatus::OutputLimitExceeded,
                total,
                digest,
            )
            .await
        }
        StreamFailure::IdleTimeout => {
            emit_result_and_close(
                mux,
                handle,
                spec,
                FixedExportStatus::IdleTimeout,
                total,
                digest,
            )
            .await
        }
        StreamFailure::WallTimeout => {
            emit_result_and_close(
                mux,
                handle,
                spec,
                FixedExportStatus::WallClockTimeout,
                total,
                digest,
            )
            .await
        }
    }
}

async fn emit_result_and_close(
    mux: &Mux,
    handle: &mut ChannelHandle,
    spec: &FixedExportServerSpec,
    status: FixedExportStatus,
    total: u64,
    digest: [u8; 32],
) -> Result<(), FixedExportServerError> {
    let deadline = deadline_after(spec.idle_timeout)?;
    emit_result(mux, handle, spec, status, total, digest, deadline).await?;
    send_eof_guarded(mux, handle, deadline).await?;
    send_close_guarded(mux, handle, deadline).await?;
    Ok(())
}

async fn emit_result(
    mux: &Mux,
    handle: &mut ChannelHandle,
    spec: &FixedExportServerSpec,
    status: FixedExportStatus,
    total: u64,
    digest: [u8; 32],
    deadline: Instant,
) -> Result<(), FixedExportServerError> {
    let result = FixedExportResult {
        status,
        format: spec.format,
        total_bytes: total,
        stdout_sha256: digest,
        definition_sha256: spec.definition_sha256,
    };
    tokio::select! {
        biased;
        _ = &mut handle.closed_rx => Err(FixedExportServerError::ClientGone),
        request = handle.request_rx.recv() => {
            let _ = request;
            Err(FixedExportServerError::ProtocolViolation)
        }
        _ = sleep_until(deadline) => Err(FixedExportServerError::ClientGone),
        result = mux.send_request(
            handle.local_id,
            FIXED_EXPORT_RESULT_REQUEST_TYPE,
            false,
            encode_fixed_export_result(&result),
        ) => result.map_err(FixedExportServerError::from),
    }
}

async fn await_commit(
    mux: &Mux,
    handle: &mut ChannelHandle,
    spec: &FixedExportServerSpec,
    total: u64,
    digest: [u8; 32],
) -> Result<(), FixedExportServerError> {
    let commit_deadline = deadline_after(spec.commit_timeout)?;
    let deadline = sleep_until(commit_deadline);
    tokio::pin!(deadline);
    let request = tokio::select! {
        biased;
        _ = &mut handle.closed_rx => return Err(FixedExportServerError::ClientGone),
        request = handle.request_rx.recv() => request,
        _ = &mut deadline => return Err(FixedExportServerError::ClientGone),
    };

    let commit = request
        .filter(|request| {
            request.request_type == FIXED_EXPORT_COMMIT_REQUEST_TYPE && !request.want_reply
        })
        .and_then(|request| decode_fixed_export_commit(&request.params).ok());

    if let Some(commit) = commit.filter(|commit: &FixedExportCommit| {
        commit.total_bytes == total && constant_time_eq_32(&commit.stdout_sha256, &digest)
    }) {
        let ack_deadline = deadline_after(spec.idle_timeout)?.min(commit_deadline);
        emit_commit_ack(
            mux,
            handle,
            spec,
            total,
            digest,
            commit.challenge,
            ack_deadline,
        )
        .await?;
        send_close_guarded(mux, handle, ack_deadline).await?;
        Ok(())
    } else {
        if let Ok(close_deadline) = deadline_after(spec.idle_timeout) {
            let _ = send_close_guarded(mux, handle, close_deadline.min(commit_deadline)).await;
        }
        Err(FixedExportServerError::ProtocolViolation)
    }
}

async fn emit_commit_ack(
    mux: &Mux,
    handle: &mut ChannelHandle,
    spec: &FixedExportServerSpec,
    total: u64,
    digest: [u8; 32],
    challenge: [u8; 32],
    deadline: Instant,
) -> Result<(), FixedExportServerError> {
    let ack = FixedExportCommitAck {
        total_bytes: total,
        stdout_sha256: digest,
        definition_sha256: spec.definition_sha256,
        challenge,
    };
    tokio::select! {
        biased;
        _ = &mut handle.closed_rx => Err(FixedExportServerError::ClientGone),
        request = handle.request_rx.recv() => {
            let _ = request;
            Err(FixedExportServerError::ProtocolViolation)
        }
        _ = sleep_until(deadline) => Err(FixedExportServerError::ClientGone),
        result = mux.send_request(
            handle.local_id,
            FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
            false,
            encode_fixed_export_commit_ack(&ack),
        ) => result.map_err(FixedExportServerError::from),
    }
}

async fn send_eof_guarded(
    mux: &Mux,
    handle: &mut ChannelHandle,
    deadline: Instant,
) -> Result<(), FixedExportServerError> {
    tokio::select! {
        biased;
        _ = &mut handle.closed_rx => Err(FixedExportServerError::ClientGone),
        request = handle.request_rx.recv() => {
            let _ = request;
            Err(FixedExportServerError::ProtocolViolation)
        }
        _ = sleep_until(deadline) => Err(FixedExportServerError::ClientGone),
        result = mux.send_eof(handle.local_id) => result.map_err(FixedExportServerError::from),
    }
}

async fn send_close_guarded(
    mux: &Mux,
    handle: &mut ChannelHandle,
    deadline: Instant,
) -> Result<(), FixedExportServerError> {
    tokio::select! {
        biased;
        _ = &mut handle.closed_rx => Err(FixedExportServerError::ClientGone),
        _ = sleep_until(deadline) => Err(FixedExportServerError::ClientGone),
        result = mux.send_close(handle.local_id) => result.map_err(FixedExportServerError::from),
    }
}

fn deadline_after(duration: Duration) -> Result<Instant, FixedExportServerError> {
    Instant::now()
        .checked_add(duration)
        .ok_or(FixedExportServerError::ProtocolViolation)
}

fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut different = 0u8;
    for index in 0..32 {
        different |= left[index] ^ right[index];
    }
    different == 0
}
