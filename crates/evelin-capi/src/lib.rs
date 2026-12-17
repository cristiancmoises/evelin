// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! # libevelin — C ABI for evelin
//!
//! This crate produces `libevelin.so` / `libevelin.dylib` /
//! `evelin.dll` and the matching static library, exposing a
//! stable C ABI that every language SDK (Rust, C, Python, Go,
//! Node, Ruby, Java, Swift, .NET, Elixir, OCaml, Guile) binds
//! against.
//!
//! ## Design contract
//!
//! - **Stable v1 ABI**. Every `evln_*` symbol exported from this
//!   crate is documented in `include/evelin.h` and is part of the
//!   v1 contract. We may *add* symbols and *append* to enums; we
//!   never remove, reorder, or repurpose. Breaking changes go to
//!   v2 with an SONAME bump.
//! - **`evln_init` once, `evln_shutdown` once**. The Tokio runtime
//!   is built lazily on the first `evln_init()` and torn down on
//!   `evln_shutdown()`. Both are idempotent and thread-safe.
//! - **Handles are `Send` but not `Sync`.** One thread at a time
//!   per handle. `evln_cancel()` is the documented exception:
//!   safe to call from any thread.
//! - **Caller-owned buffers, library-owned handles.** The library
//!   never returns a `malloc`'d pointer the caller must free.
//!   Buffers are caller-supplied with a length; handles are freed
//!   via `evln_*_free`.
//! - **Errors are `evln_status_t` returns.** No global `errno`.
//!   No exceptions. `evln_strerror` translates codes to stable
//!   strings.
//!
//! ## Threading model
//!
//! Internally, libevelin spins up a multi-threaded Tokio runtime
//! sized to `num_cpus::get_physical()` at `evln_init()` time. All
//! async work (handshakes, I/O, channel multiplex) runs on that
//! runtime. A C call into libevelin enters the runtime via
//! `Handle::block_on`, returning when the work completes or is
//! cancelled.

#![forbid(unsafe_op_in_unsafe_fn)]
// We unavoidably need `unsafe` at the FFI boundary (raw pointers,
// out-params). All blocks are documented and bounded.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char};
use std::future::Future;
use std::sync::Mutex;

use evelin_channel::params::{ExecRequest, ExitStatus};
use evelin_channel::{ChannelHandle, Mux, MuxTasks};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey, SigSecretKey};
use evelin_handshake::{ClientHandshake, HELLO_SERVER_LEN};
use evelin_record::{RecordReceiver, RecordSender};
use once_cell::sync::OnceCell;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::watch;

// =====================================================================
// ABI version
// =====================================================================

/// Major version of the v1 ABI.
const ABI_MAJOR: u32 = 1;
/// Minor version. Bumped on additive changes.
const ABI_MINOR: u32 = 0;

/// Returns `(major << 16) | minor` of the compiled-in ABI.
#[unsafe(no_mangle)]
pub extern "C" fn evln_abi_version() -> u32 {
    (ABI_MAJOR << 16) | ABI_MINOR
}

/// Returns the version string `1.4.0` (or the actual crate
/// version, kept in sync with the workspace `version.workspace`).
/// Statically allocated; never NULL.
#[unsafe(no_mangle)]
pub extern "C" fn evln_version_string() -> *const c_char {
    static V: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();
    V.as_ptr() as *const c_char
}

// =====================================================================
// Status codes
// =====================================================================

pub const EVLN_OK: i32 = 0;
pub const EVLN_E_INVAL: i32 = 1;
pub const EVLN_E_NOMEM: i32 = 2;
pub const EVLN_E_IO: i32 = 3;
pub const EVLN_E_AUTH: i32 = 4;
pub const EVLN_E_PROTO: i32 = 5;
pub const EVLN_E_TIMEOUT: i32 = 6;
pub const EVLN_E_CANCELLED: i32 = 7;
pub const EVLN_E_VERIFY: i32 = 8;
pub const EVLN_E_AGAIN: i32 = 9;
pub const EVLN_E_CLOSED: i32 = 10;
pub const EVLN_E_NOT_INIT: i32 = 11;
pub const EVLN_E_BUSY: i32 = 12;
pub const EVLN_E_TOO_LARGE: i32 = 13;
pub const EVLN_E_NOT_FOUND: i32 = 14;
pub const EVLN_E_INTERNAL: i32 = 255;

/// Maps a status code to a stable, statically-allocated string.
/// Safe to call before `evln_init()`. Never returns NULL.
#[unsafe(no_mangle)]
pub extern "C" fn evln_strerror(s: i32) -> *const c_char {
    let bytes: &[u8] = match s {
        EVLN_OK => b"ok\0",
        EVLN_E_INVAL => b"invalid argument\0",
        EVLN_E_NOMEM => b"allocation failed\0",
        EVLN_E_IO => b"i/o error\0",
        EVLN_E_AUTH => b"authentication failure\0",
        EVLN_E_PROTO => b"protocol violation\0",
        EVLN_E_TIMEOUT => b"timed out\0",
        EVLN_E_CANCELLED => b"cancelled\0",
        EVLN_E_VERIFY => b"verification failed\0",
        EVLN_E_AGAIN => b"would block\0",
        EVLN_E_CLOSED => b"closed\0",
        EVLN_E_NOT_INIT => b"evln_init not called\0",
        EVLN_E_BUSY => b"handle busy\0",
        EVLN_E_TOO_LARGE => b"input too large\0",
        EVLN_E_NOT_FOUND => b"not found\0",
        EVLN_E_INTERNAL => b"internal error\0",
        _ => b"unknown status\0",
    };
    bytes.as_ptr() as *const c_char
}

// =====================================================================
// Process init / shutdown
// =====================================================================

/// Global runtime, built once on first `evln_init()`.
/// `OnceCell<Mutex<Option<Runtime>>>`: the OnceCell makes the
/// Mutex itself initialise-once; the Mutex<Option<Runtime>>
/// lets us drop the runtime on `evln_shutdown()` without losing
/// the slot.
static RUNTIME: OnceCell<Mutex<Option<Runtime>>> = OnceCell::new();

fn rt_handle() -> Result<Handle, i32> {
    let cell = RUNTIME.get().ok_or(EVLN_E_NOT_INIT)?;
    let g = cell.lock().map_err(|_| EVLN_E_INTERNAL)?;
    g.as_ref()
        .map(|r| r.handle().clone())
        .ok_or(EVLN_E_NOT_INIT)
}

/// Initialise the global runtime. Idempotent. Thread-safe.
#[unsafe(no_mangle)]
pub extern "C" fn evln_init() -> i32 {
    let cell = RUNTIME.get_or_init(|| Mutex::new(None));
    let mut g = match cell.lock() {
        Ok(g) => g,
        Err(_) => return EVLN_E_INTERNAL,
    };
    if g.is_some() {
        return EVLN_OK;
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("evelin-rt")
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return EVLN_E_INTERNAL,
    };
    *g = Some(rt);
    EVLN_OK
}

/// Tear down the global runtime. Idempotent. Thread-safe.
/// All outstanding handles must already be freed by the caller;
/// dropping a runtime with active tasks may abort them.
#[unsafe(no_mangle)]
pub extern "C" fn evln_shutdown() {
    if let Some(cell) = RUNTIME.get() {
        if let Ok(mut g) = cell.lock() {
            *g = None;
        }
    }
}

// =====================================================================
// Opaque handle types
// =====================================================================

/// Client: holds identity + known-hosts policy.
pub struct EvlnClient {
    identity: Option<SigSecretKey>,
    known_hosts: Option<Vec<u8>>, // 32-byte fingerprints concatenated
}

/// Session: a live connection with sticky terminal cancellation.
pub struct EvlnSession {
    mux: Mux,
    peer_fp: [u8; 32],
    cancelled: watch::Sender<bool>,
    /// Owned pumps. Session cancellation and Drop explicitly abort them;
    /// dropping a JoinHandle alone would detach the task.
    _tasks: MuxTasks,
    /// Inbound-rejector task. Held so that inbound channel
    /// requests are drained and rejected for as long as the
    /// session is live.
    _inbound_rejector: tokio::task::JoinHandle<()>,
}

impl EvlnSession {
    fn cancel_and_abort(&self) {
        // Retain true even if no operation is currently subscribed.
        self.cancelled.send_replace(true);
        self._tasks.reader.abort();
        self._tasks.writer.abort();
        self._inbound_rejector.abort();
    }
}

impl Drop for EvlnSession {
    fn drop(&mut self) {
        // Abort requests are nonblocking, including on a runtime thread.
        self.cancel_and_abort();
    }
}

/// Channel: a multiplexed stream within a session. Wraps the
/// per-channel `ChannelHandle` from `evelin-channel`.
pub struct EvlnChannel {
    handle: ChannelHandle,
    /// Reference back to the mux so writes can address by local_id.
    mux: Mux,
    /// Independent signal ownership; no raw pointer to the parent session.
    cancelled: watch::Receiver<bool>,
    /// Buffer for partial reads (bytes received but not yet
    /// returned to the C caller).
    rx_buf: Vec<u8>,
    /// Cached exit code, set when the remote sends `exit-status`.
    exit_code: Option<i32>,
    /// Each mux receiver closes independently. Retain both states so
    /// one closed queue cannot truncate data or exit-status still
    /// draining from the other queue.
    data_closed: bool,
    requests_closed: bool,
}

// =====================================================================
// Helpers
// =====================================================================

async fn cancellable<T>(
    mut cancelled: watch::Receiver<bool>,
    operation: impl Future<Output = Result<T, i32>>,
) -> Result<T, i32> {
    // Callers subscribe/clone before checking state. A transition between
    // this check and changed() remains observable, so no wakeup is lost.
    if *cancelled.borrow_and_update() {
        return Err(EVLN_E_CANCELLED);
    }
    tokio::select! {
        biased;
        _ = cancelled.changed() => Err(EVLN_E_CANCELLED),
        result = operation => {
            // Cancellation can be published while this operation is polled,
            // after changed() was pending. Drop any unpublished owned result
            // when sticky cancellation has already won.
            let is_cancelled = *cancelled.borrow();
            if is_cancelled {
                drop(result);
                Err(EVLN_E_CANCELLED)
            } else {
                result
            }
        },
    }
}

/// Own an established exec until it is published or fully collected.
/// Mux's pending-open guard covers the earlier, pre-OpenOk stage.
struct ExecChannelGuard {
    mux: Mux,
    local_id: u32,
    armed: bool,
}

impl ExecChannelGuard {
    fn new(mux: &Mux, local_id: u32) -> Self {
        Self {
            mux: mux.clone(),
            local_id,
            armed: true,
        }
    }
}

impl Drop for ExecChannelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.mux.abort_channel(self.local_id);
        }
    }
}

/// Convert a NUL-terminated C string to &str. Returns None on
/// NULL or non-UTF-8.
///
/// # Safety
/// `p` must be NULL or point to a NUL-terminated string valid
/// for reads up to the NUL.
unsafe fn cstr_to_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    // SAFETY: caller contract.
    unsafe { CStr::from_ptr(p).to_str().ok() }
}

/// Parse a hex-encoded fingerprint from a known-hosts file. The
/// file format is one fingerprint per line, hex-encoded; lines
/// starting with `#` are comments.
fn parse_known_hosts(blob: &[u8]) -> Result<Vec<[u8; 32]>, i32> {
    let mut out = Vec::new();
    let text = std::str::from_utf8(blob).map_err(|_| EVLN_E_VERIFY)?;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.len() != 64 {
            return Err(EVLN_E_VERIFY);
        }
        let mut fp = [0u8; 32];
        hex::decode_to_slice(line, &mut fp).map_err(|_| EVLN_E_VERIFY)?;
        out.push(fp);
    }
    if out.is_empty() {
        return Err(EVLN_E_VERIFY);
    }
    Ok(out)
}

// =====================================================================
// Client construction & configuration
// =====================================================================

/// # Safety
/// `out` must be a valid, aligned, writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_client_new(out: *mut *mut EvlnClient) -> i32 {
    if out.is_null() {
        return EVLN_E_INVAL;
    }
    let c = Box::new(EvlnClient {
        identity: None,
        known_hosts: None,
    });
    // SAFETY: `out` validity is the caller's contract.
    unsafe {
        *out = Box::into_raw(c);
    }
    EVLN_OK
}

/// # Safety
/// `c` must be NULL or a pointer previously returned by
/// `evln_client_new`. After this call the pointer is invalid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_client_free(c: *mut EvlnClient) {
    if c.is_null() {
        return;
    }
    // SAFETY: caller contract.
    unsafe {
        let _ = Box::from_raw(c);
    }
}

/// # Safety
/// `c` and `path` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_client_load_identity(c: *mut EvlnClient, path: *const c_char) -> i32 {
    if c.is_null() {
        return EVLN_E_INVAL;
    }
    // SAFETY: caller contract.
    let path = match unsafe { cstr_to_str(path) } {
        Some(p) => p,
        None => return EVLN_E_INVAL,
    };
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(_) => return EVLN_E_IO,
    };
    // SAFETY: `c` validity is the caller's contract.
    let client = unsafe { &mut *c };
    load_identity_from_bytes(client, &bytes)
}

/// # Safety
/// `c` and `bytes` (with `len` bytes) must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_client_load_identity_bytes(
    c: *mut EvlnClient,
    bytes: *const u8,
    len: usize,
) -> i32 {
    if c.is_null() || (bytes.is_null() && len > 0) {
        return EVLN_E_INVAL;
    }
    // Rust requires a non-null pointer even for an empty slice. The C
    // boundary permits NULL for zero-length input, so represent it directly.
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: non-null checked above; remaining validity is caller contract.
        unsafe { std::slice::from_raw_parts(bytes, len) }
    };
    let client = unsafe { &mut *c };
    load_identity_from_bytes(client, slice)
}

fn load_identity_from_bytes(c: &mut EvlnClient, bytes: &[u8]) -> i32 {
    // The v1.3 keys API loads identity from a path. For
    // load-by-bytes we round-trip via a tempfile so we don't
    // need to expose a new API in evelin-keys for v1.4.
    use std::io::Write;
    let mut tf = match tempfile::NamedTempFile::new() {
        Ok(f) => f,
        Err(_) => return EVLN_E_IO,
    };
    if tf.write_all(bytes).is_err() {
        return EVLN_E_IO;
    }
    if tf.flush().is_err() {
        return EVLN_E_IO;
    }
    let path = tf.path().to_path_buf();
    drop(tf.reopen()); // ensure visible on macOS
    let _ = std::fs::set_permissions(
        &path,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    );
    match evelin_keys::load_identity_file(&path) {
        Ok(sk) => {
            c.identity = Some(sk);
            EVLN_OK
        }
        Err(_) => EVLN_E_VERIFY,
    }
}

/// # Safety
/// `c` and `path` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_client_known_hosts(c: *mut EvlnClient, path: *const c_char) -> i32 {
    if c.is_null() {
        return EVLN_E_INVAL;
    }
    // SAFETY: caller contract.
    let path = match unsafe { cstr_to_str(path) } {
        Some(p) => p,
        None => return EVLN_E_INVAL,
    };
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(_) => return EVLN_E_IO,
    };
    if let Err(error) = parse_known_hosts(&bytes) {
        return error;
    }
    // SAFETY: `c` validity.
    let client = unsafe { &mut *c };
    client.known_hosts = Some(bytes);
    EVLN_OK
}

// =====================================================================
// Connect & session lifecycle
// =====================================================================

/// # Safety
/// `c`, `host`, and `out` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_connect(
    c: *mut EvlnClient,
    host: *const c_char,
    port: u16,
    timeout_ms: u32,
    out: *mut *mut EvlnSession,
) -> i32 {
    if c.is_null() || out.is_null() {
        return EVLN_E_INVAL;
    }
    // SAFETY: caller contract.
    let host = match unsafe { cstr_to_str(host) } {
        Some(h) => h,
        None => return EVLN_E_INVAL,
    };
    let client = unsafe { &*c };
    let identity = match &client.identity {
        // SigSecretKey is not Clone (the underlying ML-DSA
        // keypair is large and zeroize-on-drop). Reconstruct
        // from the canonical 32-byte seed instead — same
        // crypto, deterministic.
        Some(i) => SigSecretKey::from_seed(&i.to_seed()),
        None => return EVLN_E_INVAL,
    };
    let known = match client.known_hosts.as_deref() {
        Some(bytes) => match parse_known_hosts(bytes) {
            Ok(pins) => pins,
            Err(error) => return error,
        },
        None => return EVLN_E_VERIFY,
    };

    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };
    let host = host.to_owned();
    let timeout = if timeout_ms == 0 {
        None
    } else {
        Some(std::time::Duration::from_millis(timeout_ms as u64))
    };

    let result =
        h.block_on(async move { connect_inner(&host, port, identity, &known, timeout).await });

    match result {
        Ok(session) => {
            let boxed = Box::new(session);
            unsafe {
                *out = Box::into_raw(boxed);
            }
            EVLN_OK
        }
        Err(e) => e,
    }
}

async fn connect_inner(
    host: &str,
    port: u16,
    identity: SigSecretKey,
    known: &[[u8; 32]],
    timeout: Option<std::time::Duration>,
) -> Result<EvlnSession, i32> {
    if known.is_empty() {
        return Err(EVLN_E_VERIFY);
    }
    let establish = establish_session(host, port, identity, known);
    match timeout {
        Some(duration) => tokio::time::timeout(duration, establish)
            .await
            .map_err(|_| EVLN_E_TIMEOUT)?,
        None => establish.await,
    }
}

async fn establish_session(
    host: &str,
    port: u16,
    identity: SigSecretKey,
    known: &[[u8; 32]],
) -> Result<EvlnSession, i32> {
    let addr = format!("{host}:{port}");
    let sock = tokio::net::TcpStream::connect(&addr)
        .await
        .map_err(|_| EVLN_E_IO)?;

    let _ = sock.set_nodelay(true);
    let (read_half, write_half) = sock.into_split();
    let mut read_half = read_half;
    let mut write_half = write_half;

    // Only explicitly pinned server identities may complete the handshake.
    let known_owned = known.to_vec();
    let allow = move |fp: &[u8; 32]| -> evelin_core::Result<()> {
        if known_owned.iter().any(|k| k == fp) {
            Ok(())
        } else {
            Err(evelin_core::Error::Unauthorized)
        }
    };

    let (client_st, hc_bytes) =
        ClientHandshake::start(identity, &allow, None).map_err(map_core_err)?;
    write_half
        .write_all(&hc_bytes)
        .await
        .map_err(|_| EVLN_E_IO)?;
    write_half.flush().await.map_err(|_| EVLN_E_IO)?;

    let mut hs_buf = vec![0u8; HELLO_SERVER_LEN];
    read_half
        .read_exact(&mut hs_buf)
        .await
        .map_err(|_| EVLN_E_IO)?;
    let (mut out, fin_bytes) = client_st.finish(&hs_buf).map_err(map_core_err)?;
    write_half
        .write_all(&fin_bytes)
        .await
        .map_err(|_| EVLN_E_IO)?;
    write_half.flush().await.map_err(|_| EVLN_E_IO)?;

    let peer_fp = out.peer_identity.fingerprint();

    // Move AEAD state into the record-layer wrappers, leaving
    // benign zero-keyed placeholders behind (matches the pattern
    // in evelin-client/main.rs).
    let sender = RecordSender::new(
        write_half,
        std::mem::replace(
            &mut out.outbound,
            Aead::new(&AeadKey::from_bytes([0u8; 32]), Direction::ClientToServer),
        ),
    );
    let receiver = RecordReceiver::new(
        read_half,
        std::mem::replace(
            &mut out.inbound,
            Aead::new(&AeadKey::from_bytes([0u8; 32]), Direction::ServerToClient),
        ),
    );

    let (mux, mut inbound, tasks) = Mux::spawn(sender, receiver);

    // Spawn an inbound dispatcher that just rejects everything —
    // libevelin v1 does not support reverse channels yet; that
    // feature is reserved for v1.x ABI minor additions.
    let mux_for_inbound = mux.clone();
    let dispatcher = tokio::spawn(async move {
        while let Some(open) = inbound.recv().await {
            let _ = mux_for_inbound
                .reject_inbound(
                    open.peer_id,
                    3,
                    "libevelin v1: reverse channels not supported",
                )
                .await;
            drop(open.reply);
        }
    });

    Ok(EvlnSession {
        mux,
        peer_fp,
        cancelled: watch::channel(false).0,
        _tasks: tasks,
        _inbound_rejector: dispatcher,
    })
}

fn map_core_err(e: evelin_core::Error) -> i32 {
    use evelin_core::Error;
    match e {
        Error::Unauthorized => EVLN_E_AUTH,
        Error::Config(_) => EVLN_E_INVAL,
        Error::Io(_) => EVLN_E_IO,
        _ => EVLN_E_PROTO,
    }
}

/// # Safety
/// `s` must be NULL or a pointer previously returned by
/// `evln_connect`. All operations and cancellation calls must have
/// returned before freeing. After this the pointer is invalid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_session_free(s: *mut EvlnSession) {
    if s.is_null() {
        return;
    }
    // SAFETY: caller contract.
    unsafe {
        let _ = Box::from_raw(s);
    }
}

/// Terminal cancellation of this session and all derived channels.
/// Thread-safe; new I/O requires a fresh session.
///
/// # Safety
/// `s` must be a valid session pointer or NULL. It must not be freed
/// while this call or any other operation is running.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_cancel(s: *mut EvlnSession) {
    if s.is_null() {
        return;
    }
    // SAFETY: caller contract; only synchronized interior state is touched.
    let session = unsafe { &*s };
    session.cancel_and_abort();
}

/// # Safety
/// `s` and `buf` (>= 32 bytes) and `written` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_session_peer_fingerprint(
    s: *mut EvlnSession,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    if s.is_null() || buf.is_null() || written.is_null() || cap < 32 {
        return EVLN_E_INVAL;
    }
    // SAFETY: caller contract.
    let session = unsafe { &*s };
    unsafe {
        std::ptr::copy_nonoverlapping(session.peer_fp.as_ptr(), buf, 32);
        *written = 32;
    }
    EVLN_OK
}

// =====================================================================
// Convenience: exec-and-collect
// =====================================================================

/// # Safety
/// `s`, `cmd`, `stdout_buf` (with `cap` bytes), `written`, and
/// `exit_code_out` must all be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_session_run(
    s: *mut EvlnSession,
    cmd: *const c_char,
    stdout_buf: *mut u8,
    cap: usize,
    written: *mut usize,
    exit_code_out: *mut i32,
) -> i32 {
    if s.is_null() || cmd.is_null() || written.is_null() || exit_code_out.is_null() {
        return EVLN_E_INVAL;
    }
    if cap > 0 && stdout_buf.is_null() {
        return EVLN_E_INVAL;
    }
    // SAFETY: caller contract.
    let cmd_str = match unsafe { cstr_to_str(cmd) } {
        Some(s) => s.to_owned(),
        None => return EVLN_E_INVAL,
    };
    let session = unsafe { &*s };
    let cancelled = session.cancelled.subscribe();
    if *cancelled.borrow() {
        return EVLN_E_CANCELLED;
    }
    let mux = session.mux.clone();

    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };
    let result = h.block_on(cancellable(cancelled, async move {
        run_inner(&mux, &cmd_str, cap).await
    }));

    match result {
        Ok((bytes, code)) => {
            let to_copy = bytes.len().min(cap);
            // SAFETY: caller contract; we bound to `cap`.
            unsafe {
                if to_copy > 0 {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), stdout_buf, to_copy);
                }
                *written = to_copy;
                *exit_code_out = code;
            }
            EVLN_OK
        }
        Err(e) => e,
    }
}

async fn run_inner(mux: &Mux, cmd: &str, cap: usize) -> Result<(Vec<u8>, i32), i32> {
    let mut handle = mux
        .open("session", vec![])
        .await
        .map_err(|_| EVLN_E_PROTO)?;
    let _guard = ExecChannelGuard::new(mux, handle.local_id);

    let req = ExecRequest {
        command: cmd.to_owned(),
    };
    mux.send_request(handle.local_id, "exec", true, req.encode())
        .await
        .map_err(|_| EVLN_E_PROTO)?;

    match handle.reply_rx.recv().await {
        Some(true) => {}
        Some(false) => return Err(EVLN_E_AUTH),
        None => return Err(EVLN_E_CLOSED),
    }

    let mut buf = Vec::new();
    let mut exit_code: i32 = 0;
    let mut data_open = true;
    let mut requests_open = true;
    while data_open || requests_open {
        tokio::select! {
            data = handle.data_rx.recv(), if data_open => {
                match data {
                    Some(chunk) => {
                        let take = chunk.len().min(cap.saturating_sub(buf.len()));
                        buf.extend_from_slice(&chunk[..take]);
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
    Ok((buf, exit_code))
}

// =====================================================================
// Channel API — open / read / write / close / free
// =====================================================================
//
// The channel API is the more granular interface used by SDKs
// that want streaming I/O (e.g. building a `cat -` pipe). The
// simpler `evln_session_run` wraps these for hello-evelin.

/// # Safety
/// `s`, `cmd`, and `out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_session_open_exec(
    s: *mut EvlnSession,
    cmd: *const c_char,
    out: *mut *mut EvlnChannel,
) -> i32 {
    if s.is_null() || cmd.is_null() || out.is_null() {
        return EVLN_E_INVAL;
    }
    // SAFETY: caller contract.
    let cmd_str = match unsafe { cstr_to_str(cmd) } {
        Some(s) => s.to_owned(),
        None => return EVLN_E_INVAL,
    };
    let session = unsafe { &*s };
    let cancelled = session.cancelled.subscribe();
    if *cancelled.borrow() {
        return EVLN_E_CANCELLED;
    }
    let mux = session.mux.clone();

    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };

    let result = h.block_on(cancellable(cancelled.clone(), async move {
        let mut handle = mux
            .open("session", vec![])
            .await
            .map_err(|_| EVLN_E_PROTO)?;
        let guard = ExecChannelGuard::new(&mux, handle.local_id);
        let req = ExecRequest { command: cmd_str };
        mux.send_request(handle.local_id, "exec", true, req.encode())
            .await
            .map_err(|_| EVLN_E_PROTO)?;
        match handle.reply_rx.recv().await {
            Some(true) => Ok::<_, i32>((handle, guard)),
            Some(false) => Err(EVLN_E_AUTH),
            None => Err(EVLN_E_CLOSED),
        }
    }));

    match result {
        Ok((handle, mut guard)) => {
            let ch = Box::new(EvlnChannel {
                handle,
                mux: session.mux.clone(),
                cancelled,
                rx_buf: Vec::new(),
                exit_code: None,
                data_closed: false,
                requests_closed: false,
            });
            unsafe {
                *out = Box::into_raw(ch);
            }
            guard.armed = false;
            EVLN_OK
        }
        Err(e) => e,
    }
}

/// # Safety
/// `ch`, `buf` (with `cap` bytes), and `written` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_channel_read(
    ch: *mut EvlnChannel,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    if ch.is_null() || written.is_null() {
        return EVLN_E_INVAL;
    }
    if cap > 0 && buf.is_null() {
        return EVLN_E_INVAL;
    }
    // SAFETY: caller contract.
    let chan = unsafe { &mut *ch };
    let cancelled = chan.cancelled.clone();
    if *cancelled.borrow() {
        return EVLN_E_CANCELLED;
    }

    // Drain any buffered bytes first.
    if !chan.rx_buf.is_empty() {
        let n = chan.rx_buf.len().min(cap);
        unsafe {
            if n > 0 {
                std::ptr::copy_nonoverlapping(chan.rx_buf.as_ptr(), buf, n);
            }
            *written = n;
        }
        chan.rx_buf.drain(..n);
        return EVLN_OK;
    }

    // Block on next event.
    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };
    let chunk_or_close = h.block_on(cancellable(cancelled, async {
        loop {
            if chan.data_closed {
                return Ok(None);
            }
            tokio::select! {
                data = chan.handle.data_rx.recv(), if !chan.data_closed => {
                    if data.is_none() {
                        chan.data_closed = true;
                    }
                    return Ok(data);
                }
                req = chan.handle.request_rx.recv(), if !chan.requests_closed => {
                    match req {
                        Some(req) if req.request_type == "exit-status" => {
                            if let Ok(status) = ExitStatus::decode(&req.params) {
                                chan.exit_code = Some(status.code);
                            }
                        }
                        Some(_) => {}
                        None => chan.requests_closed = true,
                    }
                    // keep looping for stdout
                }
            }
        }
    }));

    match chunk_or_close {
        Ok(None) => {
            // Channel closed cleanly.
            unsafe {
                *written = 0;
            }
            EVLN_OK
        }
        Ok(Some(chunk)) => {
            let n = chunk.len().min(cap);
            unsafe {
                if n > 0 {
                    std::ptr::copy_nonoverlapping(chunk.as_ptr(), buf, n);
                }
                *written = n;
            }
            if n < chunk.len() {
                chan.rx_buf.extend_from_slice(&chunk[n..]);
            }
            EVLN_OK
        }
        Err(e) => e,
    }
}

/// # Safety
/// `ch`, `buf` (with `len`), and `written` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_channel_write(
    ch: *mut EvlnChannel,
    buf: *const u8,
    len: usize,
    written: *mut usize,
) -> i32 {
    if ch.is_null() || written.is_null() {
        return EVLN_E_INVAL;
    }
    if len > 0 && buf.is_null() {
        return EVLN_E_INVAL;
    }
    // SAFETY: caller contract.
    let chan = unsafe { &mut *ch };
    let cancelled = chan.cancelled.clone();
    if *cancelled.borrow() {
        return EVLN_E_CANCELLED;
    }
    let bytes = if len == 0 {
        &[]
    } else {
        // SAFETY: non-null checked above; remaining validity is caller contract.
        unsafe { std::slice::from_raw_parts(buf, len) }
    };

    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };
    let local_id = chan.handle.local_id;
    let mux = chan.mux.clone();
    let n = bytes.len();
    let bytes_owned = bytes.to_vec();
    let res = h.block_on(cancellable(cancelled, async move {
        mux.send_data(local_id, &bytes_owned)
            .await
            .map_err(|_| EVLN_E_IO)
    }));

    match res {
        Ok(()) => {
            unsafe {
                *written = n;
            }
            EVLN_OK
        }
        Err(e) => e,
    }
}

/// # Safety
/// `ch` and `exit_code_out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_channel_close(ch: *mut EvlnChannel, exit_code_out: *mut i32) -> i32 {
    if ch.is_null() || exit_code_out.is_null() {
        return EVLN_E_INVAL;
    }
    // SAFETY: caller contract.
    let chan = unsafe { &mut *ch };
    let cancelled = chan.cancelled.clone();
    if *cancelled.borrow() {
        return EVLN_E_CANCELLED;
    }

    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };
    // Close is terminal: unread stdout is discarded. Cached exit-status
    // still requires both mux queues to finish before returning success.
    chan.rx_buf.clear();
    let result = h.block_on(cancellable(cancelled, async {
        while !chan.data_closed || !chan.requests_closed {
            tokio::select! {
                data = chan.handle.data_rx.recv(), if !chan.data_closed => {
                    match data {
                        Some(_) => {}
                        None => chan.data_closed = true,
                    }
                }
                req = chan.handle.request_rx.recv(), if !chan.requests_closed => {
                    match req {
                        Some(req) if req.request_type == "exit-status" => {
                            if let Ok(status) = ExitStatus::decode(&req.params) {
                                chan.exit_code = Some(status.code);
                            }
                        }
                        Some(_) => {}
                        None => chan.requests_closed = true,
                    }
                }
            }
        }
        Ok(())
    }));
    if let Err(e) = result {
        return e;
    }

    let code = chan.exit_code.unwrap_or(0);
    chan.exit_code = Some(code);
    unsafe {
        *exit_code_out = code;
    }
    EVLN_OK
}

/// # Safety
/// `ch` must be NULL or a pointer previously returned by an
/// open function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_channel_free(ch: *mut EvlnChannel) {
    if ch.is_null() {
        return;
    }
    // SAFETY: caller contract.
    unsafe {
        let channel = Box::from_raw(ch);
        channel.mux.abort_channel(channel.handle.local_id);
    }
}

// =====================================================================
// Tests — these run as a Rust integration test against the rlib
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn abi_version_is_v1_0() {
        assert_eq!(evln_abi_version(), 0x0001_0000);
    }

    #[test]
    fn version_string_is_nul_terminated() {
        let p = evln_version_string();
        assert!(!p.is_null());
        // SAFETY: we just produced this from a static byte slice.
        let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap();
        assert_eq!(s, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn strerror_is_stable() {
        for code in [
            EVLN_OK,
            EVLN_E_INVAL,
            EVLN_E_NOMEM,
            EVLN_E_IO,
            EVLN_E_AUTH,
            EVLN_E_PROTO,
            EVLN_E_TIMEOUT,
            EVLN_E_CANCELLED,
            EVLN_E_VERIFY,
            EVLN_E_AGAIN,
            EVLN_E_CLOSED,
            EVLN_E_NOT_INIT,
            EVLN_E_BUSY,
            EVLN_E_TOO_LARGE,
            EVLN_E_NOT_FOUND,
            EVLN_E_INTERNAL,
        ] {
            let p = evln_strerror(code);
            assert!(!p.is_null());
            // SAFETY: we control the static strings.
            let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap();
            assert!(!s.is_empty());
        }
    }

    #[test]
    fn strerror_unknown_returns_nonempty() {
        let p = evln_strerror(9999);
        // SAFETY: same as above.
        let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap();
        assert_eq!(s, "unknown status");
    }

    #[test]
    fn init_is_idempotent() {
        assert_eq!(evln_init(), EVLN_OK);
        assert_eq!(evln_init(), EVLN_OK);
        // (we don't shutdown — other tests may need the runtime)
    }

    #[test]
    fn client_lifecycle_no_panic() {
        let mut c: *mut EvlnClient = ptr::null_mut();
        // SAFETY: c is on the stack and we pass a valid pointer to it.
        let r = unsafe { evln_client_new(&mut c) };
        assert_eq!(r, EVLN_OK);
        assert!(!c.is_null());
        // SAFETY: c was just created.
        unsafe { evln_client_free(c) };
    }

    #[test]
    fn client_free_null_is_safe() {
        // SAFETY: NULL input is documented as safe.
        unsafe { evln_client_free(ptr::null_mut()) };
        unsafe { evln_session_free(ptr::null_mut()) };
        unsafe { evln_channel_free(ptr::null_mut()) };
    }

    #[test]
    fn empty_identity_bytes_with_null_pointer_are_rejected_without_panicking() {
        let mut client = EvlnClient {
            identity: None,
            known_hosts: None,
        };
        // A zero length permits a null data pointer at the C boundary.
        // Empty bytes are invalid identity contents, not a Rust slice.
        assert_eq!(
            unsafe { evln_client_load_identity_bytes(&mut client, ptr::null(), 0) },
            EVLN_E_VERIFY
        );
        assert!(client.identity.is_none());
    }

    fn empty_io_channel() -> (
        EvlnChannel,
        (Mux, ChannelHandle),
        evelin_channel::MuxTasks,
        evelin_channel::MuxTasks,
        watch::Sender<bool>,
    ) {
        use evelin_crypto::{Aead, AeadKey};

        assert_eq!(evln_init(), EVLN_OK);
        rt_handle().unwrap().block_on(async {
            let (client_socket, server_socket) = tokio::io::duplex(4096);
            let (client_read, client_write) = tokio::io::split(client_socket);
            let (server_read, server_write) = tokio::io::split(server_socket);
            let c2s = AeadKey::from_bytes([51; 32]);
            let s2c = AeadKey::from_bytes([52; 32]);
            let (client, _, client_tasks) = Mux::spawn(
                RecordSender::new(client_write, Aead::new(&c2s, Direction::ClientToServer)),
                RecordReceiver::new(client_read, Aead::new(&s2c, Direction::ServerToClient)),
            );
            let (server, mut inbound, server_tasks) = Mux::spawn(
                RecordSender::new(server_write, Aead::new(&s2c, Direction::ServerToClient)),
                RecordReceiver::new(server_read, Aead::new(&c2s, Direction::ClientToServer)),
            );
            let accept = tokio::spawn(async move {
                let open = inbound.recv().await.unwrap();
                let handle = server.accept_inbound(open.peer_id, vec![]).await.unwrap();
                (handle, server)
            });
            let handle = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                client.open("session", vec![]),
            )
            .await
            .unwrap()
            .unwrap();
            let (server_handle, server) = accept.await.unwrap();
            let (cancelled, cancel_rx) = watch::channel(false);
            (
                EvlnChannel {
                    handle,
                    mux: client,
                    cancelled: cancel_rx,
                    rx_buf: vec![1, 2, 3],
                    exit_code: None,
                    data_closed: false,
                    requests_closed: false,
                },
                (server, server_handle),
                client_tasks,
                server_tasks,
                cancelled,
            )
        })
    }

    #[test]
    fn zero_capacity_read_accepts_null_buffer_and_preserves_pending_data() {
        let (mut channel, _peer, client_tasks, server_tasks, _cancelled) = empty_io_channel();
        let mut written = usize::MAX;
        // SAFETY: channel and output are valid; a zero capacity needs no buffer.
        let result = unsafe { evln_channel_read(&mut channel, ptr::null_mut(), 0, &mut written) };
        client_tasks.reader.abort();
        client_tasks.writer.abort();
        server_tasks.reader.abort();
        server_tasks.writer.abort();
        assert_eq!(result, EVLN_OK);
        assert_eq!(written, 0);
        assert_eq!(channel.rx_buf, [1, 2, 3]);
    }

    #[test]
    fn zero_length_write_accepts_null_buffer() {
        let (mut channel, _peer, client_tasks, server_tasks, _cancelled) = empty_io_channel();
        let mut written = usize::MAX;
        // SAFETY: channel and output are valid; zero-length input may be NULL.
        let result = unsafe { evln_channel_write(&mut channel, ptr::null(), 0, &mut written) };
        client_tasks.reader.abort();
        client_tasks.writer.abort();
        server_tasks.reader.abort();
        server_tasks.writer.abort();
        assert_eq!(result, EVLN_OK);
        assert_eq!(written, 0);
    }

    #[test]
    fn identity_file_loading_preserves_the_original_identity() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity");
        let identity = SigSecretKey::from_seed(&[19; 32]);
        evelin_keys::write_identity_file(&path, &identity).unwrap();
        let path_c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let mut client = EvlnClient {
            identity: None,
            known_hosts: None,
        };
        // SAFETY: the client and NUL-terminated path remain valid throughout.
        assert_eq!(
            unsafe { evln_client_load_identity(&mut client, path_c.as_ptr()) },
            EVLN_OK
        );
        assert_eq!(
            client.identity.as_ref().unwrap().public_key().fingerprint(),
            identity.public_key().fingerprint()
        );
        assert!(client.known_hosts.is_none());
    }

    #[test]
    fn invalid_known_hosts_cannot_replace_a_valid_pin_set() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pins");
        let path_c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let valid = format!("{} # verified server\n", "12".repeat(32)).into_bytes();
        std::fs::write(&path, &valid).unwrap();
        let mut client = EvlnClient {
            identity: None,
            known_hosts: None,
        };
        // SAFETY: the client and NUL-terminated path remain valid throughout.
        assert_eq!(
            unsafe { evln_client_known_hosts(&mut client, path_c.as_ptr()) },
            EVLN_OK
        );
        for invalid in [
            Vec::new(),
            b"\n# comments alone are not a trust policy\n".to_vec(),
            b"not-a-fingerprint\n".to_vec(),
            format!("{}\ninvalid\n", "12".repeat(32)).into_bytes(),
            format!("localhost:7222 {}\n", "12".repeat(32)).into_bytes(),
            vec![0xff],
        ] {
            std::fs::write(&path, invalid).unwrap();
            // SAFETY: same live client and valid path as above.
            assert_eq!(
                unsafe { evln_client_known_hosts(&mut client, path_c.as_ptr()) },
                EVLN_E_VERIFY
            );
            assert_eq!(client.known_hosts.as_deref(), Some(valid.as_slice()));
        }
    }

    #[tokio::test]
    async fn missing_pins_reject_before_opening_a_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            connect_inner(
                "127.0.0.1",
                address.port(),
                SigSecretKey::from_seed(&[11; 32]),
                &[],
                Some(std::time::Duration::from_millis(100)),
            ),
        )
        .await
        .expect("missing trust pins must fail before the handshake");
        assert_eq!(result.err(), Some(EVLN_E_VERIFY));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(25), listener.accept())
                .await
                .is_err(),
            "an unpinned client must not dial the server"
        );
    }

    #[tokio::test]
    async fn connect_timeout_also_bounds_a_silent_handshake_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            connect_inner(
                "127.0.0.1",
                address.port(),
                SigSecretKey::from_seed(&[11; 32]),
                &[[23; 32]],
                Some(std::time::Duration::from_millis(50)),
            ),
        )
        .await;
        peer.abort();
        let _ = peer.await;
        assert_eq!(
            result
                .expect("connect timeout must include the handshake")
                .err(),
            Some(EVLN_E_TIMEOUT)
        );
    }

    #[tokio::test]
    async fn matching_pins_complete_handshake_and_mismatched_pins_send_no_finish() {
        use evelin_handshake::{FINISH_LEN, HELLO_CLIENT_LEN, ServerHandshake};

        for matches_pin in [true, false] {
            let client_identity = SigSecretKey::from_seed(&[51; 32]);
            let client_fp = client_identity.public_key().fingerprint();
            let server_identity = SigSecretKey::from_seed(&[52; 32]);
            let server_fp = server_identity.public_key().fingerprint();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut hello = vec![0; HELLO_CLIENT_LEN];
                socket.read_exact(&mut hello).await.unwrap();
                let authorize = |fp: &[u8; 32]| {
                    if fp == &client_fp {
                        Ok(())
                    } else {
                        Err(evelin_core::Error::Unauthorized)
                    }
                };
                let (state, response) =
                    ServerHandshake::respond(server_identity, &hello, &authorize, None).unwrap();
                socket.write_all(&response).await.unwrap();
                let mut finish = vec![0; FINISH_LEN];
                if matches_pin {
                    socket.read_exact(&mut finish).await.unwrap();
                    assert_eq!(
                        state.finalize(&finish).unwrap().peer_identity.fingerprint(),
                        client_fp
                    );
                } else {
                    let mut first_byte = [0];
                    assert_eq!(socket.read(&mut first_byte).await.unwrap(), 0);
                }
            });
            let pins = if matches_pin { [server_fp] } else { [[53; 32]] };
            let result = connect_inner(
                "127.0.0.1",
                address.port(),
                client_identity,
                &pins,
                Some(std::time::Duration::from_secs(2)),
            )
            .await;
            if matches_pin {
                assert_eq!(result.unwrap().peer_fp, server_fp);
            } else {
                assert_eq!(result.err(), Some(EVLN_E_AUTH));
            }
            tokio::time::timeout(std::time::Duration::from_secs(2), peer)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn collected_output_is_bounded_but_exit_status_still_drains() {
        for (cap, expected) in [
            (0, b"".as_slice()),
            (4, b"alph"),
            (8, b"alphabet"),
            (20, b"alphabeta"),
        ] {
            let (client_socket, server_socket) = tokio::io::duplex(64 * 1024);
            let (client_read, client_write) = tokio::io::split(client_socket);
            let (server_read, server_write) = tokio::io::split(server_socket);
            let c2s = AeadKey::from_bytes([41; 32]);
            let s2c = AeadKey::from_bytes([42; 32]);
            let (client, _, _client_tasks) = Mux::spawn(
                RecordSender::new(client_write, Aead::new(&c2s, Direction::ClientToServer)),
                RecordReceiver::new(client_read, Aead::new(&s2c, Direction::ServerToClient)),
            );
            let (server, mut inbound, _server_tasks) = Mux::spawn(
                RecordSender::new(server_write, Aead::new(&s2c, Direction::ServerToClient)),
                RecordReceiver::new(server_read, Aead::new(&c2s, Direction::ClientToServer)),
            );
            let peer = tokio::spawn(async move {
                let open = inbound.recv().await.unwrap();
                let mut channel = server.accept_inbound(open.peer_id, vec![]).await.unwrap();
                let request = channel.request_rx.recv().await.unwrap();
                assert_eq!(request.request_type, "exec");
                server.reply_success(channel.local_id).await.unwrap();
                server.send_data(channel.local_id, b"alpha").await.unwrap();
                server.send_data(channel.local_id, b"beta").await.unwrap();
                server
                    .send_request(
                        channel.local_id,
                        "exit-status",
                        false,
                        ExitStatus { code: 37 }.encode(),
                    )
                    .await
                    .unwrap();
                server.send_eof(channel.local_id).await.unwrap();
                server.send_close(channel.local_id).await.unwrap();
            });
            let (bytes, exit_code) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                run_inner(&client, "fixture", cap),
            )
            .await
            .unwrap()
            .unwrap();
            peer.await.unwrap();
            assert_eq!(bytes, expected);
            assert_eq!(exit_code, 37);
        }
    }

    #[test]
    fn session_peer_fingerprint_arg_validation() {
        // Validate the NULL/zero-cap argument path without a session.
        let mut buf = [0u8; 16];
        let mut written = 0;
        // SAFETY: we pass NULL session pointer.
        let r = unsafe {
            evln_session_peer_fingerprint(ptr::null_mut(), buf.as_mut_ptr(), 16, &mut written)
        };
        assert_eq!(r, EVLN_E_INVAL);
    }
}

#[cfg(test)]
mod lifecycle_regressions;
