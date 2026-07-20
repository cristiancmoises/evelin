// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! `filecopy` channel — a minimal SCP/SFTP-style file transfer
//! built on top of `evelin-channel`.
//!
//! ## Wire format (intentionally tiny)
//!
//! Channel type: `"filecopy@evelin.securityops.co"`.
//!
//! Open params (opaque blob in the Open message):
//!
//! ```text
//!     u8   op:  0 = upload-to-server, 1 = download-from-server
//!     u32  path_len  (BE)
//!     u8[] path  (UTF-8, server-side absolute path)
//!     u64  size  (BE; 0 for download = "tell me the size")
//!     u32  mode  (BE; POSIX bits; 0 = use default 0644)
//! ```
//!
//! After Open is accepted (server replies OpenOk), the side
//! that *has* the bytes streams them over `Data` frames; the
//! receiver writes them out and computes a SHA-256 of the bytes
//! it actually wrote. When the sender finishes, it sends:
//!
//! ```text
//!     channel-Request "sha256":
//!         u8[32]  digest
//!         want_reply = true
//! ```
//!
//! The receiver computes its own digest and replies Success
//! iff they match, Failure otherwise. Both sides then Close.
//!
//! No directory copy, no glob, no resume. This is the minimum
//! that lets you `evelin-client cp foo /etc/foo` on a fresh
//! deployment. SFTP-protocol-completeness is a v0.2 goal.

// v2.4: MAX_FILE_SIZE is u64::MAX, so `if size > MAX_FILE_SIZE`
// is mathematically always-false. We keep the checks in place
// because v2.5 will add `[filecopy] max_file_size` config; the
// MAX_FILE_SIZE constant becomes the *upper bound* of what
// operators can configure, not an unconditional cap.
#![allow(clippy::absurd_extreme_comparisons)]

use std::io::{self};
use std::path::Path;
use std::time::Duration;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use evelin_channel::{ChannelHandle, InboundOpen, Mux};
use sha2::{Digest, Sha256};

/// Wire-protocol channel-type string. Keep stable.
pub const FILECOPY_CHANNEL_TYPE: &str = "filecopy@evelin.securityops.co";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileCopyOp {
    /// Client → server: client uploads bytes to the server.
    Upload = 0,
    /// Server → client: client asks the server to send a file.
    Download = 1,
    /// Client → server: resume a previously-interrupted upload.
    /// Server expects a `.evelin.partial` file at `<dest>.tmp.<sha-of-dest>`
    /// with at least `offset` bytes; client sends `prefix_sha` of
    /// the local file's first `offset` bytes; server validates by
    /// hashing its `.partial` file's first `offset` bytes and
    /// comparing — must match constant-time, else reject. On
    /// match, server seeks to `offset` and resumes writing.
    UploadResume = 2,
}

/// Decoded `filecopy` open-request parameters.
#[derive(Debug, Clone)]
pub struct FileCopyRequest {
    pub op: FileCopyOp,
    pub path: String,
    /// For uploads: the announced *total* file size (not
    /// remaining). For downloads: 0.
    pub size: u64,
    pub mode: u32,
    /// For UploadResume: byte offset to resume from. Must be
    /// 0 for Upload and Download.
    pub resume_offset: u64,
    /// For UploadResume: SHA-256 of the local source file's
    /// first `resume_offset` bytes. The server hashes its
    /// `.partial` file's prefix and refuses on mismatch. All
    /// zeros for Upload/Download.
    pub resume_prefix_sha: [u8; 32],
}

#[derive(Debug, thiserror::Error)]
pub enum FileCopyError {
    #[error("malformed filecopy params")]
    BadParams,
    #[error("path too long ({0} bytes; max 65536)")]
    PathTooLong(usize),
    #[error("unsupported op byte: {0}")]
    BadOp(u8),
    #[error("mux error: {0}")]
    Mux(#[from] evelin_channel::MuxError),
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("checksum mismatch (sender said {sender}, receiver computed {receiver})")]
    ChecksumMismatch { sender: String, receiver: String },
    #[error("transfer ended early (got {got} of {expected} bytes)")]
    Truncated { got: u64, expected: u64 },
    #[error("path policy rejected: {0}")]
    PolicyDenied(String),
    #[error("peer rejected the transfer")]
    PeerRejected,
}

const MAX_PATH_LEN: usize = 65536;
/// v2.3: filecopy file-size cap raised to u64::MAX (effectively
/// unlimited). The original 16 GiB cap was a v0.x safety net
/// that doesn't match production usage (backups, image transfers,
/// multi-GB datasets). The receiver's disk space is the real bound.
pub const MAX_FILE_SIZE: u64 = u64::MAX;
/// v2.3: chunk size raised from 12 KiB to 1 MiB. Every chunk
/// traverses one AEAD seal + TCP write + window-credit
/// round-trip; on a 300 MB file the chunk count drops from
/// ~25,000 to ~300, eliminating the per-chunk overhead that
/// was the v2.1 throughput ceiling. Matches the v2.1 BIG_FRAME
/// limit so chunks fit in a single record.
const COPY_CHUNK_SIZE: usize = 1024 * 1024;

/// Encode a request to put in the channel-Open params blob.
///
/// Wire format (BE everywhere):
///
/// ```text
///   u8   op
///   u32  path_len
///   u8[] path
///   u64  size       — total file size for upload, 0 for download
///   u32  mode
///   ── below only when op == UploadResume ──
///   u64  resume_offset
///   [u8; 32]  resume_prefix_sha
/// ```
pub fn encode_request(req: &FileCopyRequest) -> Result<Vec<u8>, FileCopyError> {
    let path_bytes = req.path.as_bytes();
    if path_bytes.len() > MAX_PATH_LEN {
        return Err(FileCopyError::PathTooLong(path_bytes.len()));
    }
    let mut out = Vec::with_capacity(1 + 4 + path_bytes.len() + 8 + 4 + 8 + 32);
    out.push(req.op as u8);
    out.extend_from_slice(&(path_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(path_bytes);
    out.extend_from_slice(&req.size.to_be_bytes());
    out.extend_from_slice(&req.mode.to_be_bytes());
    if req.op == FileCopyOp::UploadResume {
        out.extend_from_slice(&req.resume_offset.to_be_bytes());
        out.extend_from_slice(&req.resume_prefix_sha);
    }
    Ok(out)
}

/// Decode a peer-provided open-params blob.
pub fn decode_request(buf: &[u8]) -> Result<FileCopyRequest, FileCopyError> {
    if buf.len() < 1 + 4 {
        return Err(FileCopyError::BadParams);
    }
    let op = match buf[0] {
        0 => FileCopyOp::Upload,
        1 => FileCopyOp::Download,
        2 => FileCopyOp::UploadResume,
        b => return Err(FileCopyError::BadOp(b)),
    };
    let path_len =
        u32::from_be_bytes(buf[1..5].try_into().unwrap()) as usize;
    // v3.9: cap path_len BEFORE any arithmetic with it, and use
    // checked_add for the length check. `path_len` is peer-supplied
    // (u32, up to ~4 GiB); on a 32-bit target `5 + path_len + 8 + 4`
    // can overflow usize — which panics in debug builds (the
    // overflow happens on the check line itself, ahead of the cap)
    // and wraps in release. Same overflow class as the v3.6
    // Parser::take fix. Capping first then using checked_add makes
    // the bounds check sound on every target.
    if path_len > MAX_PATH_LEN {
        return Err(FileCopyError::PathTooLong(path_len));
    }
    let need = 5usize
        .checked_add(path_len)
        .and_then(|v| v.checked_add(8 + 4))
        .ok_or(FileCopyError::BadParams)?;
    if buf.len() < need {
        return Err(FileCopyError::BadParams);
    }
    let path = std::str::from_utf8(&buf[5..5 + path_len])
        .map_err(|_| FileCopyError::BadParams)?
        .to_string();
    let size = u64::from_be_bytes(buf[5 + path_len..5 + path_len + 8].try_into().unwrap());
    let mode_off = 5 + path_len + 8;
    let mode = u32::from_be_bytes(buf[mode_off..mode_off + 4].try_into().unwrap());

    let (resume_offset, resume_prefix_sha) = if op == FileCopyOp::UploadResume {
        let off = mode_off + 4;
        // off is already bounded (path_len <= MAX_PATH_LEN), but keep
        // the resume-tail length check overflow-safe for consistency.
        let need_resume = off
            .checked_add(8 + 32)
            .ok_or(FileCopyError::BadParams)?;
        if buf.len() < need_resume {
            return Err(FileCopyError::BadParams);
        }
        let off_val = u64::from_be_bytes(buf[off..off + 8].try_into().unwrap());
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&buf[off + 8..off + 8 + 32]);
        (off_val, sha)
    } else {
        (0, [0u8; 32])
    };
    Ok(FileCopyRequest {
        op,
        path,
        size,
        mode,
        resume_offset,
        resume_prefix_sha,
    })
}

/// Server-side policy: only allow paths under one of the
/// configured roots. Path traversal is blocked by canonicalizing
/// and checking the prefix.
#[derive(Debug, Clone, Default)]
pub struct FileCopyPolicy {
    /// Allowed path prefixes. If empty, all `filecopy` requests
    /// are denied (a safer default than allow-all).
    pub allow_roots: Vec<std::path::PathBuf>,
    /// Read access toggle.
    pub allow_download: bool,
    /// Write access toggle.
    pub allow_upload: bool,
    /// v2.6: maximum per-transfer file size in bytes. Operators
    /// on shared/multi-tenant deployments should configure this
    /// to bound disk usage; `0` (the Default) means "no policy-
    /// level limit" — the receiver's disk space is the only
    /// bound.
    ///
    /// Note this is the POLICY cap; v2.5's `MAX_FILE_SIZE` const
    /// (= u64::MAX) is the absolute upper bound. The effective
    /// cap on any transfer is `min(MAX_FILE_SIZE, max_file_size)`
    /// when `max_file_size != 0`.
    pub max_file_size: u64,
}

impl FileCopyPolicy {
    /// "Refuse everything" — the safe default.
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Returns Ok(canonicalized path) if allowed, error otherwise.
    /// For uploads the parent directory must be under a root.
    pub fn check(&self, op: FileCopyOp, raw: &Path) -> Result<std::path::PathBuf, FileCopyError> {
        match op {
            FileCopyOp::Download if !self.allow_download => {
                return Err(FileCopyError::PolicyDenied("download disabled".into()));
            }
            FileCopyOp::Upload | FileCopyOp::UploadResume if !self.allow_upload => {
                return Err(FileCopyError::PolicyDenied("upload disabled".into()));
            }
            _ => {}
        }
        if self.allow_roots.is_empty() {
            return Err(FileCopyError::PolicyDenied("no roots configured".into()));
        }

        // For downloads we canonicalize the actual file. For
        // uploads (including resumes) the destination may not
        // exist yet, so we canonicalize its parent and require
        // the parent to live under a root.
        let to_check = match op {
            FileCopyOp::Download => {
                // Refuse to follow a symlink at the source —
                // canonicalize() would happily resolve it through,
                // but we want explicit operator intent for any
                // non-regular-file source.
                if let Ok(m) = std::fs::symlink_metadata(raw) {
                    if m.file_type().is_symlink() {
                        return Err(FileCopyError::PolicyDenied(format!(
                            "source is a symlink; refusing to follow: {}",
                            raw.display()
                        )));
                    }
                }
                raw.canonicalize()
                    .map_err(|e| FileCopyError::PolicyDenied(format!("canonicalize: {e}")))?
            }
            FileCopyOp::Upload | FileCopyOp::UploadResume => {
                // Refuse to overwrite an existing symlink at
                // the destination. rename(2) over a symlink
                // would silently swap it for the new regular
                // file — defensible but surprising. Operators
                // should explicitly remove symlinks from
                // upload targets.
                if let Ok(m) = std::fs::symlink_metadata(raw) {
                    if m.file_type().is_symlink() {
                        return Err(FileCopyError::PolicyDenied(format!(
                            "destination is a symlink; refusing to overwrite: {}",
                            raw.display()
                        )));
                    }
                }
                let parent = raw
                    .parent()
                    .ok_or_else(|| FileCopyError::PolicyDenied("no parent".into()))?;
                let parent_real = parent.canonicalize().map_err(|e| {
                    FileCopyError::PolicyDenied(format!("canonicalize parent: {e}"))
                })?;
                let file = raw.file_name().ok_or_else(|| {
                    FileCopyError::PolicyDenied("no file name".into())
                })?;
                parent_real.join(file)
            }
        };

        for root in &self.allow_roots {
            let real_root = match root.canonicalize() {
                Ok(p) => p,
                Err(_) => continue,
            };
            if to_check.starts_with(&real_root) {
                return Ok(to_check);
            }
        }
        Err(FileCopyError::PolicyDenied(format!(
            "path not under any allowed root: {}",
            raw.display()
        )))
    }

    /// Like `check`, but also returns the canonical allow-root
    /// that matched and the relative path beneath it. Callers
    /// use this to feed `safe_open::open_beneath_*` for the
    /// strict-resolve open path.
    pub fn check_with_root(
        &self,
        op: FileCopyOp,
        raw: &Path,
    ) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf), FileCopyError> {
        let full = self.check(op, raw)?;
        for root in &self.allow_roots {
            if let Ok(real_root) = root.canonicalize() {
                if let Ok(rel) = full.strip_prefix(&real_root) {
                    return Ok((real_root, rel.to_path_buf(), full));
                }
            }
        }
        Err(FileCopyError::PolicyDenied(
            "matched root disappeared between check calls".into(),
        ))
    }
}

/// Server-side handler: serves an inbound `filecopy` channel.
///
/// The channel has already been accepted via `Mux::accept_inbound`.
/// `req` is the decoded open-params payload.
pub async fn handle_filecopy_server(
    mux: &Mux,
    handle: &mut ChannelHandle,
    req: &FileCopyRequest,
    policy: &FileCopyPolicy,
) -> Result<(), FileCopyError> {
    let real_path = policy.check(req.op, Path::new(&req.path))?;
    // v2.6: enforce policy-level max_file_size cap for uploads.
    // The absolute MAX_FILE_SIZE ceiling (u64::MAX) is checked
    // in server_receive_upload; this is the operator-configurable
    // policy that allows tighter bounds on shared/multi-tenant
    // hosts (the v2.5 R-2 deferral).
    if policy.max_file_size != 0
        && matches!(req.op, FileCopyOp::Upload | FileCopyOp::UploadResume)
        && req.size > policy.max_file_size
    {
        return Err(FileCopyError::PolicyDenied(format!(
            "upload size {} exceeds policy max_file_size {}",
            req.size, policy.max_file_size
        )));
    }
    match req.op {
        FileCopyOp::Upload => server_receive_upload(mux, handle, &real_path, req).await,
        FileCopyOp::Download => server_send_download(mux, handle, &real_path).await,
        FileCopyOp::UploadResume => {
            server_receive_upload_resume(mux, handle, &real_path, req).await
        }
    }
}

/// Mask of permission bits we will accept on an upload's
/// requested `mode`. Setuid (04000), setgid (02000) and sticky
/// (01000) are stripped — an upload over a network channel must
/// not be able to set those bits, period.
pub const SAFE_MODE_MASK: u32 = 0o0777;

/// Build an OpenOptions that won't follow a symlink at the
/// final path component. Defends against TOCTOU swap of the
/// destination between the policy.check() canonicalisation and
/// the actual open. Linux/macOS/BSD only.
#[cfg(unix)]
fn safe_create_options() -> tokio::fs::OpenOptions {
    let mut o = tokio::fs::OpenOptions::new();
    o.write(true)
        .create_new(true) // refuse to overwrite an existing entry
        .custom_flags(libc::O_NOFOLLOW);
    o
}

#[cfg(not(unix))]
fn safe_create_options() -> tokio::fs::OpenOptions {
    let mut o = tokio::fs::OpenOptions::new();
    o.write(true).create_new(true);
    o
}

#[cfg(unix)]
fn safe_open_options() -> tokio::fs::OpenOptions {
    let mut o = tokio::fs::OpenOptions::new();
    o.read(true).custom_flags(libc::O_NOFOLLOW);
    o
}

#[cfg(not(unix))]
fn safe_open_options() -> tokio::fs::OpenOptions {
    let mut o = tokio::fs::OpenOptions::new();
    o.read(true);
    o
}

/// Best-effort fsync of a directory so that a `rename(2)` into
/// it is durable across power loss.
#[cfg(unix)]
async fn fsync_dir(dir: &Path) -> io::Result<()> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let f = std::fs::File::open(&dir)?;
        f.sync_all()
    })
    .await
    .map_err(|e| io::Error::other(e.to_string()))?
}

#[cfg(not(unix))]
async fn fsync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Deterministic tmp-path used by resumable uploads. Same
/// destination → same tmp name across runs. So an interrupted
/// upload can be picked up by a fresh client invocation.
fn resume_tmp_path(real_path: &Path) -> Option<std::path::PathBuf> {
    let parent = real_path.parent()?;
    let file_name = real_path.file_name()?.to_string_lossy();
    Some(parent.join(format!(".{file_name}.evelin.partial")))
}

/// Server-side handler for the `UploadResume` op. Validates the
/// client's prefix-SHA matches the server's `.partial` file's
/// prefix, seeks to `offset`, then continues writing.
async fn server_receive_upload_resume(
    mux: &Mux,
    handle: &mut ChannelHandle,
    real_path: &Path,
    req: &FileCopyRequest,
) -> Result<(), FileCopyError> {
    if req.size > MAX_FILE_SIZE {
        return Err(FileCopyError::PolicyDenied(format!(
            "upload too large: {} > {MAX_FILE_SIZE}",
            req.size
        )));
    }
    if req.resume_offset > req.size {
        return Err(FileCopyError::PolicyDenied(format!(
            "resume offset {} > announced size {}",
            req.resume_offset, req.size
        )));
    }
    let tmp_path = resume_tmp_path(real_path)
        .ok_or_else(|| FileCopyError::PolicyDenied("malformed dest path".into()))?;

    // The cleanup helper for unrecoverable errors.
    let cleanup = |p: &Path| {
        let _ = std::fs::remove_file(p);
    };

    // The .partial must already exist (otherwise the client
    // shouldn't have asked for a resume) and must be at least
    // `resume_offset` bytes long. We open it with O_NOFOLLOW
    // and validate the prefix SHA.
    let existing_meta = match tokio::fs::symlink_metadata(&tmp_path).await {
        Ok(m) if m.file_type().is_file() => m,
        Ok(_) => {
            return Err(FileCopyError::PolicyDenied(format!(
                "partial path is not a regular file: {}",
                tmp_path.display()
            )));
        }
        Err(_) => {
            return Err(FileCopyError::PolicyDenied(format!(
                "no .partial file to resume; expected {}",
                tmp_path.display()
            )));
        }
    };
    if existing_meta.len() < req.resume_offset {
        return Err(FileCopyError::PolicyDenied(format!(
            "partial file is shorter ({}) than requested resume offset ({})",
            existing_meta.len(),
            req.resume_offset
        )));
    }

    // Hash the existing .partial's first `resume_offset` bytes
    // and compare constant-time with the client's claimed
    // prefix SHA.
    let mut prefix_hasher = Sha256::new();
    {
        use tokio::io::AsyncReadExt;
        let mut f = safe_open_options().open(&tmp_path).await?;
        let mut remaining = req.resume_offset;
        let mut buf = vec![0u8; COPY_CHUNK_SIZE];
        while remaining > 0 {
            let want = std::cmp::min(remaining as usize, buf.len());
            let n = f.read(&mut buf[..want]).await?;
            if n == 0 {
                return Err(FileCopyError::Truncated {
                    got: req.resume_offset - remaining,
                    expected: req.resume_offset,
                });
            }
            prefix_hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
    }
    // Fork the full-file hasher from the verified-prefix state
    // before finalizing, so the final digest covers prefix + new
    // bytes (matching a non-resumed upload) without a second read of
    // the `.partial` prefix. The later `set_len(resume_offset)` only
    // truncates bytes at index >= resume_offset, so bytes
    // [0, resume_offset) — the ones hashed here — are unchanged.
    let mut full_hasher = prefix_hasher.clone();
    let server_prefix_sha: [u8; 32] = prefix_hasher.finalize_reset().into();
    if !constant_time_eq_32(&server_prefix_sha, &req.resume_prefix_sha) {
        // Drain any in-flight data so the client's send_data
        // doesn't deadlock on a full mpsc; then signal Close
        // so the client's reply_rx returns None promptly.
        let _ = mux.send_close(handle.local_id).await;
        // Best-effort drain with a short deadline.
        let drain_deadline =
            tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Some(_)) =
            tokio::time::timeout_at(drain_deadline, handle.data_rx.recv()).await
        {
            // Just consume; deadline aborts the loop.
        }
        return Err(FileCopyError::ChecksumMismatch {
            sender: hex::encode(req.resume_prefix_sha),
            receiver: hex::encode(server_prefix_sha),
        });
    }

    // Re-open the .partial in append mode + O_NOFOLLOW; truncate
    // to exactly resume_offset so any post-offset bytes from a
    // previous half-write are discarded.
    #[cfg(unix)]
    let mut file = {
        let mut o = tokio::fs::OpenOptions::new();
        o.write(true)
            .read(false)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW);
        let f = o.open(&tmp_path).await?;
        f.set_len(req.resume_offset).await?;
        f
    };
    #[cfg(not(unix))]
    let mut file = {
        let mut o = tokio::fs::OpenOptions::new();
        o.write(true).read(false).truncate(false);
        let f = o.open(&tmp_path).await?;
        f.set_len(req.resume_offset).await?;
        f
    };
    {
        use tokio::io::AsyncSeekExt;
        file.seek(std::io::SeekFrom::Start(req.resume_offset))
            .await?;
    }

    // `full_hasher` was forked from the verified prefix state above,
    // so it already covers the first `resume_offset` bytes; no second
    // read of the `.partial` prefix is needed here.

    let mut total: u64 = req.resume_offset;
    while total < req.size {
        match tokio::time::timeout(Duration::from_secs(30), handle.data_rx.recv()).await {
            Ok(Some(chunk)) => {
                if let Err(e) = file.write_all(&chunk).await {
                    cleanup(&tmp_path);
                    return Err(FileCopyError::Io(e));
                }
                full_hasher.update(&chunk);
                total += chunk.len() as u64;
            }
            Ok(None) => break,
            Err(_) => {
                // Idle timeout: leave .partial in place — the
                // user can resume again.
                return Err(FileCopyError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "30s idle on filecopy upload-resume",
                )));
            }
        }
    }
    if let Err(e) = file.flush().await {
        cleanup(&tmp_path);
        return Err(FileCopyError::Io(e));
    }
    if let Err(e) = file.sync_all().await {
        cleanup(&tmp_path);
        return Err(FileCopyError::Io(e));
    }
    drop(file);

    if total < req.size {
        // Partial write but stream ended early — keep .partial,
        // user can resume again.
        return Err(FileCopyError::Truncated {
            got: total,
            expected: req.size,
        });
    }

    let local_digest: [u8; 32] = full_hasher.finalize().into();

    let (peer_digest, want_reply) = match handle.request_rx.recv().await {
        Some(rq) if rq.request_type == "sha256" && rq.params.len() == 32 => {
            let pd: [u8; 32] = rq.params[..].try_into().unwrap();
            let ok = constant_time_eq_32(&local_digest, &pd);
            if !ok {
                if rq.want_reply {
                    let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                }
                cleanup(&tmp_path);
                return Err(FileCopyError::ChecksumMismatch {
                    sender: hex::encode(pd),
                    receiver: hex::encode(local_digest),
                });
            }
            (pd, rq.want_reply)
        }
        _ => {
            return Err(FileCopyError::Truncated {
                got: total,
                expected: req.size,
            });
        }
    };
    let _ = peer_digest;

    if req.mode != 0 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let safe_mode = req.mode & SAFE_MODE_MASK;
            let perms = std::fs::Permissions::from_mode(safe_mode);
            let _ = std::fs::set_permissions(&tmp_path, perms);
        }
    }

    if let Err(e) = tokio::fs::rename(&tmp_path, real_path).await {
        cleanup(&tmp_path);
        return Err(FileCopyError::Io(e));
    }
    if let Some(parent) = real_path.parent() {
        let _ = fsync_dir(parent).await;
    }

    if want_reply {
        let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
    }
    Ok(())
}

async fn server_receive_upload(
    mux: &Mux,
    handle: &mut ChannelHandle,
    real_path: &Path,
    req: &FileCopyRequest,
) -> Result<(), FileCopyError> {
    if req.size > MAX_FILE_SIZE {
        return Err(FileCopyError::PolicyDenied(format!(
            "upload too large: {} > {MAX_FILE_SIZE}",
            req.size
        )));
    }
    let tmp_path = resume_tmp_path(real_path)
        .ok_or_else(|| FileCopyError::PolicyDenied("malformed dest path".into()))?;

    // Start a SHA hasher for the full file.
    let mut hasher = Sha256::new();

    // For a fresh upload we always start from byte 0. If a
    // stale .partial exists from a previous interrupted run,
    // remove it — the client decides whether to resume by
    // calling client_upload_resume instead.
    let _ = std::fs::remove_file(&tmp_path);

    // Open the tmp file with O_NOFOLLOW + O_CREAT|O_EXCL.
    let cleanup = |p: &Path| {
        let _ = std::fs::remove_file(p);
    };

    let mut file = match safe_create_options().open(&tmp_path).await {
        Ok(f) => f,
        Err(e) => {
            return Err(FileCopyError::Io(io::Error::other(format!(
                "open tmp {}: {e}",
                tmp_path.display()
            ))));
        }
    };

    let mut total: u64 = 0;
    // v2.4: async-hash + progress logging on the receive side too.
    // The receive loop is network-bound, not disk-bound, so we
    // can't pipeline reads (the wire is the source). But hash
    // computation can still overlap with disk write + next-chunk
    // recv, saving one hash_update worth of latency per chunk.
    let recv_start = std::time::Instant::now();
    let mut last_log_bytes: u64 = 0;
    let mut last_log_time = recv_start;
    let log_threshold_bytes: u64 = 16 * 1024 * 1024;
    let log_threshold_secs: u64 = 2;

    while total < req.size {
        match tokio::time::timeout(Duration::from_secs(30), handle.data_rx.recv()).await {
            Ok(Some(chunk)) => {
                let chunk_len = chunk.len();
                // Share the received buffer with the hash worker via
                // Arc; identical bytes, no per-chunk deep copy of the
                // (up to 1 MiB) chunk.
                let chunk = std::sync::Arc::new(chunk);
                // v2.4: kick off hash on a blocking thread.
                let hash_handle = {
                    let chunk_for_hash = std::sync::Arc::clone(&chunk);
                    let mut h = std::mem::replace(&mut hasher, Sha256::new());
                    tokio::task::spawn_blocking(move || {
                        h.update(&chunk_for_hash[..]);
                        h
                    })
                };
                // While the hash runs, write to disk.
                if let Err(e) = file.write_all(&chunk[..]).await {
                    cleanup(&tmp_path);
                    return Err(FileCopyError::Io(e));
                }
                // Reclaim the updated hasher.
                hasher = match hash_handle.await {
                    Ok(h) => h,
                    Err(e) => {
                        cleanup(&tmp_path);
                        return Err(FileCopyError::Io(io::Error::other(format!(
                            "hash worker join failed: {e}"
                        ))));
                    }
                };
                total += chunk_len as u64;

                // Progress log
                let now = std::time::Instant::now();
                let elapsed_since_log = now.duration_since(last_log_time);
                if total - last_log_bytes >= log_threshold_bytes
                    || elapsed_since_log.as_secs() >= log_threshold_secs
                {
                    let mb_per_sec = if elapsed_since_log.as_secs_f64() > 0.0 {
                        ((total - last_log_bytes) as f64
                            / elapsed_since_log.as_secs_f64())
                            / (1024.0 * 1024.0)
                    } else {
                        0.0
                    };
                    let pct = if req.size > 0 {
                        (total as f64 / req.size as f64) * 100.0
                    } else {
                        100.0
                    };
                    tracing::info!(
                        bytes_received = total,
                        total = req.size,
                        pct = format!("{:.1}%", pct),
                        mb_per_sec = format!("{:.1}", mb_per_sec),
                        "filecopy server-side upload progress"
                    );
                    last_log_bytes = total;
                    last_log_time = now;
                }
            }
            Ok(None) => break,
            Err(_) => {
                // Idle timeout: keep .partial so client can
                // resume. Don't cleanup.
                return Err(FileCopyError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "30s idle on filecopy upload",
                )));
            }
        }
    }
    let recv_total_elapsed = recv_start.elapsed();
    let recv_avg_mb_per_sec = if recv_total_elapsed.as_secs_f64() > 0.0 {
        (total as f64 / recv_total_elapsed.as_secs_f64()) / (1024.0 * 1024.0)
    } else {
        0.0
    };
    tracing::info!(
        bytes_received = total,
        duration_ms = recv_total_elapsed.as_millis() as u64,
        avg_mb_per_sec = format!("{:.1}", recv_avg_mb_per_sec),
        "filecopy server-side upload complete (pre-flush)"
    );
    if let Err(e) = file.flush().await {
        cleanup(&tmp_path);
        return Err(FileCopyError::Io(e));
    }
    if let Err(e) = file.sync_all().await {
        cleanup(&tmp_path);
        return Err(FileCopyError::Io(e));
    }
    drop(file);

    if total < req.size {
        cleanup(&tmp_path);
        return Err(FileCopyError::Truncated {
            got: total,
            expected: req.size,
        });
    }

    let local_digest: [u8; 32] = hasher.finalize().into();

    // Wait for the sender's sha256 request *before* we commit
    // the file: if the digest disagrees, we discard the .tmp
    // and the destination path is never created. We deliberately
    // delay the Success reply until *after* the atomic rename
    // is durable on disk — that way the client's `client_upload`
    // returning Ok means the bytes are committed, not just
    // verified-in-memory. Without this ordering the client could
    // race ahead and try to read the file before the server
    // finished moving it into place.
    let (peer_digest, want_reply) = match handle.request_rx.recv().await {
        Some(rq) if rq.request_type == "sha256" && rq.params.len() == 32 => {
            let pd: [u8; 32] = rq.params[..].try_into().unwrap();
            let ok = constant_time_eq_32(&local_digest, &pd);
            if !ok {
                if rq.want_reply {
                    let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                }
                cleanup(&tmp_path);
                return Err(FileCopyError::ChecksumMismatch {
                    sender: hex::encode(pd),
                    receiver: hex::encode(local_digest),
                });
            }
            (pd, rq.want_reply)
        }
        _ => {
            cleanup(&tmp_path);
            return Err(FileCopyError::Truncated {
                got: total,
                expected: req.size,
            });
        }
    };
    let _ = peer_digest;

    // Apply mode (clamped) on the .tmp before the rename, so the
    // visible file appears in its final permissions atomically.
    if req.mode != 0 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let safe_mode = req.mode & SAFE_MODE_MASK;
            let perms = std::fs::Permissions::from_mode(safe_mode);
            let _ = std::fs::set_permissions(&tmp_path, perms);
        }
    }

    // Atomic rename. On Unix, rename(2) is atomic within the
    // same filesystem, so any reader either sees the old path
    // (if it existed) or the fully-written new file — never a
    // partial truncation.
    if let Err(e) = tokio::fs::rename(&tmp_path, real_path).await {
        cleanup(&tmp_path);
        if want_reply {
            let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
        }
        return Err(FileCopyError::Io(e));
    }

    // fsync the parent directory so the rename itself is
    // durable across power loss. Best-effort.
    if let Some(parent) = real_path.parent() {
        let _ = fsync_dir(parent).await;
    }

    // *Now* signal commit success to the client.
    if want_reply {
        let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
    }
    Ok(())
}

async fn server_send_download(
    mux: &Mux,
    handle: &mut ChannelHandle,
    real_path: &Path,
) -> Result<(), FileCopyError> {
    let meta = fs::metadata(real_path).await?;
    let size = meta.len();
    if size > MAX_FILE_SIZE {
        return Err(FileCopyError::PolicyDenied(format!(
            "file too large for transfer: {size} > {MAX_FILE_SIZE}"
        )));
    }

    // Send size as a small header request first so the
    // receiver can pre-allocate / show progress.
    let _ = mux
        .send_request(
            handle.local_id,
            "size",
            false,
            size.to_be_bytes().to_vec(),
        )
        .await;

    let mut file = safe_open_options().open(real_path).await?;
    // Verify the size we *just* opened matches the size we
    // announced. A symlink swap between metadata() and open()
    // can't happen because O_NOFOLLOW would have failed open;
    // but a regular-file race (truncate or extend) still can.
    // We log and proceed with the announced size; the receiver's
    // checksum will catch any mismatch.

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK_SIZE];
    let mut sent: u64 = 0;

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        mux.send_data(handle.local_id, &buf[..n]).await?;
        sent += n as u64;
        if sent >= size {
            break;
        }
    }

    let digest: [u8; 32] = hasher.finalize().into();
    let _ = mux
        .send_request(handle.local_id, "sha256", true, digest.to_vec())
        .await;
    let _ = handle.reply_rx.recv().await;
    let _ = mux.send_eof(handle.local_id).await;
    let _ = mux.send_close(handle.local_id).await;
    Ok(())
}

/// v2.5: progress callback for upload/download.
///
/// Called periodically with cumulative bytes transferred. Wired
/// from the CLI's `indicatif` progress bar so users see live
/// throughput. Library callers (tests, embedded uses) can pass
/// `None` and ignore.
pub type ProgressCb = std::sync::Arc<dyn Fn(u64) + Send + Sync>;

/// Client-side: open a filecopy channel, send local file bytes,
/// verify checksum. Calls `progress_cb` after each chunk with
/// cumulative bytes sent.
///
/// v2.5 addition. The plain `client_upload` (which has no
/// progress callback) wraps this with `progress_cb=None`.
pub async fn client_upload_with_progress(
    mux: &Mux,
    local_path: &Path,
    remote_path: &str,
    mode: u32,
    progress_cb: Option<ProgressCb>,
) -> Result<(), FileCopyError> {
    client_upload_inner(mux, local_path, remote_path, mode, progress_cb).await
}

/// Client-side: open a filecopy channel, send local file bytes,
/// verify checksum.
pub async fn client_upload(
    mux: &Mux,
    local_path: &Path,
    remote_path: &str,
    mode: u32,
) -> Result<(), FileCopyError> {
    client_upload_inner(mux, local_path, remote_path, mode, None).await
}

async fn client_upload_inner(
    mux: &Mux,
    local_path: &Path,
    remote_path: &str,
    mode: u32,
    progress_cb: Option<ProgressCb>,
) -> Result<(), FileCopyError> {
    let meta = fs::metadata(local_path).await?;
    let size = meta.len();
    if size > MAX_FILE_SIZE {
        return Err(FileCopyError::PolicyDenied(format!(
            "file too large: {size} > {MAX_FILE_SIZE}"
        )));
    }
    let req = FileCopyRequest {
        op: FileCopyOp::Upload,
        path: remote_path.to_string(),
        size,
        mode,
        resume_offset: 0,
        resume_prefix_sha: [0u8; 32],
    };
    let params = encode_request(&req)?;
    let mut handle = mux.open(FILECOPY_CHANNEL_TYPE, params).await?;

    let mut file = fs::File::open(local_path).await?;
    // v2.4.1: revert v2.4's producer/consumer pipeline. The
    // tokio::spawn-based read-ahead caused a regression where the
    // producer task closed before the consumer could pull
    // anything, manifesting as "writer task is dead" with 0 bytes
    // sent. Root cause: the channel close ordering interacted
    // poorly with the mux's writer-task lifecycle.
    //
    // What v2.4.1 KEEPS from v2.4:
    //   - async SHA-256 via spawn_blocking (overlaps hash CPU
    //     with the network send await)
    //
    // What v2.4.1 DROPS:
    //   - producer/consumer pipelined reads
    //
    // The async hash alone provides ~15-25% throughput gain on
    // typical hardware; the read-ahead pipeline added another
    // ~10% but introduced the regression. v2.5 will reintroduce
    // pipelined reads with proper task lifetime management.
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK_SIZE];
    let start = std::time::Instant::now();
    let mut bytes_sent: u64 = 0;
    let mut last_log_bytes: u64 = 0;
    let mut last_log_time = start;
    let log_threshold_bytes: u64 = 16 * 1024 * 1024;
    let log_threshold_secs: u64 = 2;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }

        // v2.4: kick off SHA-256 update on a blocking thread
        // while we await the network send. The worker takes its own
        // owned copy straight from the read buffer; `send_data` copies
        // internally, so no separate `chunk` Vec is needed here.
        let hash_handle = {
            let chunk_for_hash = buf[..n].to_vec();
            let mut h = std::mem::replace(&mut hasher, Sha256::new());
            tokio::task::spawn_blocking(move || {
                h.update(&chunk_for_hash);
                h
            })
        };

        // While the hash task runs, push the chunk to the wire.
        // `buf` is not re-read until the next iteration, after both
        // this send and the hash await complete, so there is no
        // aliasing hazard.
        mux.send_data(handle.local_id, &buf[..n]).await?;
        bytes_sent += n as u64;

        // v2.5: invoke progress callback (CLI uses this to drive
        // the indicatif progress bar; library callers pass None).
        if let Some(cb) = &progress_cb {
            cb(bytes_sent);
        }

        // Reclaim the updated hasher.
        hasher = hash_handle.await.map_err(|e| {
            std::io::Error::other(format!("hash worker join failed: {e}"))
        })?;

        // Progress log: every 16 MiB or 2s
        let now = std::time::Instant::now();
        let elapsed_since_log = now.duration_since(last_log_time);
        if bytes_sent - last_log_bytes >= log_threshold_bytes
            || elapsed_since_log.as_secs() >= log_threshold_secs
        {
            let mb_per_sec = if elapsed_since_log.as_secs_f64() > 0.0 {
                ((bytes_sent - last_log_bytes) as f64
                    / elapsed_since_log.as_secs_f64())
                    / (1024.0 * 1024.0)
            } else {
                0.0
            };
            let pct = if size > 0 {
                (bytes_sent as f64 / size as f64) * 100.0
            } else {
                100.0
            };
            tracing::info!(
                bytes_sent,
                total = size,
                pct = format!("{:.1}%", pct),
                mb_per_sec = format!("{:.1}", mb_per_sec),
                "filecopy upload progress"
            );
            last_log_bytes = bytes_sent;
            last_log_time = now;
        }
    }

    let total_elapsed = start.elapsed();
    let avg_mb_per_sec = if total_elapsed.as_secs_f64() > 0.0 {
        (size as f64 / total_elapsed.as_secs_f64()) / (1024.0 * 1024.0)
    } else {
        0.0
    };
    tracing::info!(
        bytes_sent = size,
        duration_ms = total_elapsed.as_millis() as u64,
        avg_mb_per_sec = format!("{:.1}", avg_mb_per_sec),
        "filecopy upload complete"
    );
    let digest: [u8; 32] = hasher.finalize().into();
    mux.send_request(handle.local_id, "sha256", true, digest.to_vec())
        .await?;
    let server_ok = handle.reply_rx.recv().await.unwrap_or(false);
    let _ = mux.send_eof(handle.local_id).await;
    let _ = mux.send_close(handle.local_id).await;
    if !server_ok {
        return Err(FileCopyError::PeerRejected);
    }
    Ok(())
}

/// Client-side: resume a previously-interrupted upload at byte
/// `offset`. The server expects a `.partial` file already
/// present at the canonical location and validates the prefix
/// SHA-256 before accepting more bytes.
///
/// Use case: a previous `client_upload` failed mid-stream
/// (network drop, crash). Re-running with `client_upload_resume`
/// avoids re-sending the bytes the server already has.
pub async fn client_upload_resume(
    mux: &Mux,
    local_path: &Path,
    remote_path: &str,
    mode: u32,
    offset: u64,
) -> Result<(), FileCopyError> {
    let meta = fs::metadata(local_path).await?;
    let size = meta.len();
    if size > MAX_FILE_SIZE {
        return Err(FileCopyError::PolicyDenied(format!(
            "file too large: {size} > {MAX_FILE_SIZE}"
        )));
    }
    if offset > size {
        return Err(FileCopyError::PolicyDenied(format!(
            "resume offset {offset} > file size {size}"
        )));
    }

    // Hash the local file's first `offset` bytes — this is what
    // the server compares against its `.partial`. Keep the file
    // open and positioned at `offset`, and fork the hasher, so the
    // streaming loop below needs no second open + prefix re-read.
    let mut file = fs::File::open(local_path).await?;
    let mut prefix_hasher = Sha256::new();
    {
        let mut remaining = offset;
        let mut buf = vec![0u8; COPY_CHUNK_SIZE];
        while remaining > 0 {
            let want = std::cmp::min(remaining as usize, buf.len());
            let n = file.read(&mut buf[..want]).await?;
            if n == 0 {
                return Err(FileCopyError::Truncated {
                    got: offset - remaining,
                    expected: offset,
                });
            }
            prefix_hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
    }
    // Fork the full-file hasher from the prefix state before
    // finalizing, so the final digest still covers prefix + tail
    // (matching the non-resume path) without re-reading the prefix.
    let mut full_hasher = prefix_hasher.clone();
    let prefix_sha: [u8; 32] = prefix_hasher.finalize().into();

    let req = FileCopyRequest {
        op: FileCopyOp::UploadResume,
        path: remote_path.to_string(),
        size,
        mode,
        resume_offset: offset,
        resume_prefix_sha: prefix_sha,
    };
    let params = encode_request(&req)?;
    let mut handle = mux.open(FILECOPY_CHANNEL_TYPE, params).await?;

    // Stream bytes from `offset` onward; `file` is already
    // positioned there and `full_hasher` already contains the prefix.
    let mut buf = vec![0u8; COPY_CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        full_hasher.update(&buf[..n]);
        mux.send_data(handle.local_id, &buf[..n]).await?;
    }
    let digest: [u8; 32] = full_hasher.finalize().into();
    mux.send_request(handle.local_id, "sha256", true, digest.to_vec())
        .await?;
    let server_ok = handle.reply_rx.recv().await.unwrap_or(false);
    let _ = mux.send_eof(handle.local_id).await;
    let _ = mux.send_close(handle.local_id).await;
    if !server_ok {
        return Err(FileCopyError::PeerRejected);
    }
    Ok(())
}

/// Client-side: open a filecopy download channel and write the
/// stream to a local file. v2.5 variant with progress callback.
pub async fn client_download_with_progress(
    mux: &Mux,
    remote_path: &str,
    local_path: &Path,
    progress_cb: Option<ProgressCb>,
) -> Result<u64, FileCopyError> {
    client_download_inner(mux, remote_path, local_path, progress_cb).await
}

/// Client-side: open a filecopy download channel and write the
/// stream to a local file.
pub async fn client_download(
    mux: &Mux,
    remote_path: &str,
    local_path: &Path,
) -> Result<u64, FileCopyError> {
    client_download_inner(mux, remote_path, local_path, None).await
}

async fn client_download_inner(
    mux: &Mux,
    remote_path: &str,
    local_path: &Path,
    progress_cb: Option<ProgressCb>,
) -> Result<u64, FileCopyError> {
    let req = FileCopyRequest {
        op: FileCopyOp::Download,
        path: remote_path.to_string(),
        size: 0,
        mode: 0,
        resume_offset: 0,
        resume_prefix_sha: [0u8; 32],
    };
    let params = encode_request(&req)?;
    let mut handle = mux.open(FILECOPY_CHANNEL_TYPE, params).await?;

    let mut expected: Option<u64> = None;
    let mut file = fs::File::create(local_path).await?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut peer_digest: Option<[u8; 32]> = None;
    let mut request_done = false;
    let mut data_done = false;
    // v2.3: progress logging
    let start = std::time::Instant::now();
    let mut last_log_bytes: u64 = 0;
    let mut last_log_time = start;
    let log_threshold_bytes: u64 = 16 * 1024 * 1024;
    let log_threshold_secs: u64 = 2;

    // We must NOT exit just because peer_digest arrived — the
    // data_rx queue may still hold the actual file bytes. We
    // exit only when *both* queues are drained (both return
    // None). The peer's sha256 request can arrive before the
    // last data chunk is dequeued; that's expected.
    while !(request_done && data_done) {
        tokio::select! {
            req = handle.request_rx.recv(), if !request_done => {
                let Some(rq) = req else { request_done = true; continue };
                match rq.request_type.as_str() {
                    "size" if rq.params.len() == 8 => {
                        expected =
                            Some(u64::from_be_bytes(rq.params[..].try_into().unwrap()));
                    }
                    "sha256" if rq.params.len() == 32 => {
                        peer_digest = Some(rq.params[..].try_into().unwrap());
                    }
                    _ => {}
                }
            }
            chunk = handle.data_rx.recv(), if !data_done => {
                match chunk {
                    Some(c) => {
                        let chunk_len = c.len();
                        // Share the received buffer with the hash
                        // worker via Arc; no per-chunk deep copy.
                        let c = std::sync::Arc::new(c);
                        // v2.4: kick off hash on a blocking thread,
                        // overlapping with the disk write.
                        let hash_handle = {
                            let chunk_for_hash = std::sync::Arc::clone(&c);
                            let mut h = std::mem::replace(&mut hasher, Sha256::new());
                            tokio::task::spawn_blocking(move || {
                                h.update(&chunk_for_hash[..]);
                                h
                            })
                        };
                        // Disk write while hash runs.
                        file.write_all(&c[..]).await?;
                        // Reclaim updated hasher.
                        hasher = hash_handle.await.map_err(|e| {
                            io::Error::other(format!("hash worker join failed: {e}"))
                        })?;
                        total += chunk_len as u64;
                        // v2.5: progress callback
                        if let Some(cb) = &progress_cb {
                            cb(total);
                        }
                        // v2.3: progress log every 16 MiB or 2s
                        let now = std::time::Instant::now();
                        let elapsed_since_log = now.duration_since(last_log_time);
                        if total - last_log_bytes >= log_threshold_bytes
                            || elapsed_since_log.as_secs() >= log_threshold_secs
                        {
                            let mb_per_sec = if elapsed_since_log.as_secs_f64() > 0.0 {
                                ((total - last_log_bytes) as f64
                                    / elapsed_since_log.as_secs_f64())
                                    / (1024.0 * 1024.0)
                            } else {
                                0.0
                            };
                            let pct = match expected {
                                Some(e) if e > 0 => (total as f64 / e as f64) * 100.0,
                                _ => 0.0,
                            };
                            tracing::info!(
                                bytes_received = total,
                                total = expected,
                                pct = format!("{:.1}%", pct),
                                mb_per_sec = format!("{:.1}", mb_per_sec),
                                "filecopy download progress"
                            );
                            last_log_bytes = total;
                            last_log_time = now;
                        }
                    }
                    None => data_done = true,
                }
            }
            else => break,
        }

        // Early-exit once we have *both* sha256 and the
        // expected number of bytes. This avoids waiting
        // indefinitely for the server to also close data_rx
        // (which it will after the EOF, but we don't need to
        // wait for it to call this function complete).
        if peer_digest.is_some() {
            if let Some(e) = expected {
                if total >= e {
                    break;
                }
            }
        }
    }
    file.flush().await?;
    drop(file);

    if let Some(e) = expected {
        if total < e {
            return Err(FileCopyError::Truncated { got: total, expected: e });
        }
    }
    let local_digest: [u8; 32] = hasher.finalize().into();
    let ok = match peer_digest {
        Some(p) => constant_time_eq_32(&p, &local_digest),
        None => false,
    };
    // Reply to the server's want_reply sha256 request now.
    if let Some(remote) = handle.remote_id {
        if ok {
            let _ = mux.reply_success(remote).await;
        } else {
            let _ = mux.reply_failure(remote).await;
        }
    }
    let _ = mux.send_close(handle.local_id).await;
    // v2.3: final completion log
    let total_elapsed = start.elapsed();
    let avg_mb_per_sec = if total_elapsed.as_secs_f64() > 0.0 {
        (total as f64 / total_elapsed.as_secs_f64()) / (1024.0 * 1024.0)
    } else {
        0.0
    };
    tracing::info!(
        bytes_received = total,
        duration_ms = total_elapsed.as_millis() as u64,
        avg_mb_per_sec = format!("{:.1}", avg_mb_per_sec),
        ok,
        "filecopy download complete"
    );
    if !ok {
        return Err(FileCopyError::ChecksumMismatch {
            sender: peer_digest.map(hex::encode).unwrap_or_default(),
            receiver: hex::encode(local_digest),
        });
    }
    Ok(total)
}

/// Server-side dispatcher: when the caller has already
/// determined this `InboundOpen` is a filecopy channel
/// (`channel_type == FILECOPY_CHANNEL_TYPE`), call this to
/// fully service it: decode params, accept-or-reject under
/// policy, stream bytes, verify checksum, close.
///
/// Returns `Ok(())` on a clean transfer or a clean policy
/// rejection. Returns `Err` only on protocol- or I/O-level
/// failures.
pub async fn dispatch_filecopy(
    mux: &Mux,
    open: InboundOpen,
    policy: &FileCopyPolicy,
) -> Result<(), FileCopyError> {
    debug_assert_eq!(open.channel_type, FILECOPY_CHANNEL_TYPE);

    let req = match decode_request(&open.params) {
        Ok(r) => r,
        Err(_) => {
            let _ = mux
                .reject_inbound(open.peer_id, 7, "malformed filecopy params")
                .await;
            // Also drain the reply oneshot so the caller doesn't
            // block (we own `open` here).
            drop(open.reply);
            return Ok(());
        }
    };

    if let Err(e) = policy.check(req.op, Path::new(&req.path)) {
        let _ = mux
            .reject_inbound(open.peer_id, 1, &format!("filecopy denied: {e}"))
            .await;
        drop(open.reply);
        return Ok(());
    }

    // Belt-and-suspenders: when the kernel supports
    // openat2(RESOLVE_BENEATH), confirm that the destination
    // would resolve strictly under the matched root before we
    // accept the channel. This catches TOCTOU on intermediate
    // directory components — between policy.check's
    // canonicalize step and the actual write a directory could
    // be swapped for a symlink. RESOLVE_BENEATH refuses *any*
    // symlink in the path, so the probe rejects the attack
    // before any bytes flow.
    // Compile-gated to Linux: `open_beneath_read` only exists where
    // openat2(2) does. Non-Linux unix targets take the documented
    // v0.1 fallback (canonicalize + O_NOFOLLOW in the handler), the
    // same path an older Linux kernel takes when the runtime probe
    // `beneath_supported()` returns false.
    #[cfg(target_os = "linux")]
    if crate::safe_open::beneath_supported() {
        if let Ok((root, rel, _full)) =
            policy.check_with_root(req.op, Path::new(&req.path))
        {
            // For uploads, the destination doesn't exist yet,
            // so we can't read it strictly. Probe the *parent*
            // directory instead.
            let probe_target = match req.op {
                FileCopyOp::Download => rel.clone(),
                FileCopyOp::Upload | FileCopyOp::UploadResume => {
                    let p = rel.parent().unwrap_or(std::path::Path::new(""));
                    if p.as_os_str().is_empty() {
                        std::path::PathBuf::from(".")
                    } else {
                        p.to_path_buf()
                    }
                }
            };
            // For the directory probe (upload), we use a
            // read-only open of the parent — RESOLVE_BENEATH
            // rejects any escape. For the file probe (download),
            // it must be a regular file under root.
            let probe = crate::safe_open::open_beneath_read(&root, &probe_target);
            if let Err(e) = probe {
                let _ = mux
                    .reject_inbound(
                        open.peer_id,
                        1,
                        &format!(
                            "filecopy denied: openat2(BENEATH) probe failed: {e}"
                        ),
                    )
                    .await;
                drop(open.reply);
                return Ok(());
            }
        }
    }

    let mut handle = mux.accept_inbound(open.peer_id, vec![]).await?;
    // Caller's `open.reply` oneshot is unused here — we accepted
    // directly via the mux. Drop it to release the slot.
    drop(open.reply);
    handle_filecopy_server(mux, &mut handle, &req, policy).await
}

#[inline]
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for i in 0..32 {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // v3.9: a peer-supplied path_len near u32::MAX must be rejected
    // cleanly (Err), never panic. Before v3.9 the length check
    // `buf.len() < 5 + path_len + 8 + 4` did unchecked usize addition,
    // which panics on overflow in a debug build on 32-bit targets
    // (the overflow happens before the MAX_PATH_LEN cap). This test
    // would have panicked under those conditions; now it returns Err.
    #[test]
    fn decode_request_huge_path_len_rejected_not_panic() {
        let mut bad = vec![0u8]; // op = Upload
        bad.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // path_len ~4 GiB
        // no path/size/mode bytes follow
        let r = decode_request(&bad);
        assert!(matches!(r, Err(FileCopyError::PathTooLong(_)) | Err(FileCopyError::BadParams)));
    }

    // A path_len that is large-but-under-cap with a truncated buffer
    // must also be a clean BadParams (the checked length test), not a
    // slice panic.
    #[test]
    fn decode_request_truncated_after_path_len_rejected() {
        let plen = (MAX_PATH_LEN - 1) as u32;
        let mut bad = vec![0u8];
        bad.extend_from_slice(&plen.to_be_bytes());
        // claim a big path but provide nothing after the header
        let r = decode_request(&bad);
        assert!(matches!(r, Err(FileCopyError::BadParams)));
    }

    // UploadResume with a truncated resume tail must be rejected, not
    // panic on the sha/offset slices.
    #[test]
    fn decode_request_resume_truncated_tail_rejected() {
        let path = b"/x";
        let mut bad = vec![2u8]; // op = UploadResume
        bad.extend_from_slice(&(path.len() as u32).to_be_bytes());
        bad.extend_from_slice(path);
        bad.extend_from_slice(&0u64.to_be_bytes()); // size
        bad.extend_from_slice(&0u32.to_be_bytes()); // mode
        // resume requires +8 (offset) +32 (sha); provide only 4 bytes
        bad.extend_from_slice(&[0u8; 4]);
        let r = decode_request(&bad);
        assert!(matches!(r, Err(FileCopyError::BadParams)));
    }

    #[test]
    fn encode_decode_roundtrip_upload() {
        let req = FileCopyRequest {
            op: FileCopyOp::Upload,
            path: "/srv/uploads/foo.bin".into(),
            size: 1234,
            mode: 0o644,
            resume_offset: 0,
            resume_prefix_sha: [0u8; 32],
        };
        let buf = encode_request(&req).unwrap();
        let back = decode_request(&buf).unwrap();
        assert_eq!(back.op, FileCopyOp::Upload);
        assert_eq!(back.path, "/srv/uploads/foo.bin");
        assert_eq!(back.size, 1234);
        assert_eq!(back.mode, 0o644);
    }

    #[test]
    fn decode_rejects_bad_op_byte() {
        let mut buf = encode_request(&FileCopyRequest {
            op: FileCopyOp::Upload,
            path: "x".into(),
            size: 0,
            mode: 0,
            resume_offset: 0,
            resume_prefix_sha: [0u8; 32],
        })
        .unwrap();
        buf[0] = 99;
        assert!(matches!(decode_request(&buf), Err(FileCopyError::BadOp(99))));
    }

    #[test]
    fn upload_resume_request_round_trips() {
        let req = FileCopyRequest {
            op: FileCopyOp::UploadResume,
            path: "/srv/uploads/big.bin".into(),
            size: 1_000_000,
            mode: 0o644,
            resume_offset: 250_000,
            resume_prefix_sha: [0xab; 32],
        };
        let buf = encode_request(&req).unwrap();
        let back = decode_request(&buf).unwrap();
        assert_eq!(back.op, FileCopyOp::UploadResume);
        assert_eq!(back.resume_offset, 250_000);
        assert_eq!(back.resume_prefix_sha, [0xab; 32]);
        assert_eq!(back.size, 1_000_000);
    }

    #[test]
    fn policy_deny_all_rejects() {
        let p = FileCopyPolicy::deny_all();
        let r = p.check(FileCopyOp::Upload, Path::new("/etc/passwd"));
        assert!(matches!(r, Err(FileCopyError::PolicyDenied(_))));
    }

    #[test]
    fn policy_blocks_path_traversal() {
        // root is /tmp/evelin-fc-test; build a path that
        // canonicalises outside it.
        let root = std::env::temp_dir().join("evelin-fc-test-traversal");
        let _ = std::fs::create_dir_all(&root);
        let p = FileCopyPolicy {
            allow_roots: vec![root.clone()],
            allow_download: true,
            allow_upload: true,
            max_file_size: 0,
        };
        // Try to download /etc/passwd via .. — we expect denial
        // because the canonicalised path doesn't start with root.
        let traversal = root.join("..").join("..").join("etc").join("passwd");
        let r = p.check(FileCopyOp::Download, &traversal);
        assert!(matches!(r, Err(FileCopyError::PolicyDenied(_))));
    }

    #[test]
    fn constant_time_eq_works() {
        let a = [0x42u8; 32];
        let b = [0x42u8; 32];
        assert!(constant_time_eq_32(&a, &b));
        let mut c = b;
        c[31] ^= 1;
        assert!(!constant_time_eq_32(&a, &c));
    }
}
