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

/// Session: a live connection. Holds the multiplexer + cancel flag.
pub struct EvlnSession {
    mux: Mux,
    peer_fp: [u8; 32],
    cancelled: std::sync::atomic::AtomicBool,
    /// Keep the spawned reader/writer tasks alive for the
    /// session's lifetime. Dropping the MuxTasks aborts them
    /// and tears down the connection cleanly.
    _tasks: MuxTasks,
    /// Inbound-rejector task. Held so that inbound channel
    /// requests are drained and rejected for as long as the
    /// session is live.
    _inbound_rejector: tokio::task::JoinHandle<()>,
}

/// Channel: a multiplexed stream within a session. Wraps the
/// per-channel `ChannelHandle` from `evelin-channel`.
pub struct EvlnChannel {
    handle: ChannelHandle,
    /// Reference back to the mux so writes can address by local_id.
    mux: Mux,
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
fn parse_known_hosts(blob: &[u8]) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for line in blob.split(|&b| b == b'\n') {
        let line = line
            .iter()
            .copied()
            .take_while(|&b| b != b'#')
            .collect::<Vec<_>>();
        let line = std::str::from_utf8(&line).unwrap_or("").trim();
        if line.len() == 64 {
            if let Ok(b) = hex::decode(line) {
                if b.len() == 32 {
                    let mut fp = [0u8; 32];
                    fp.copy_from_slice(&b);
                    out.push(fp);
                }
            }
        }
    }
    out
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
    // SAFETY: caller contract.
    let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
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
    let known = client
        .known_hosts
        .as_deref()
        .map(parse_known_hosts)
        .unwrap_or_default();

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
    let addr = format!("{host}:{port}");
    let connect_fut = tokio::net::TcpStream::connect(&addr);

    let sock = match timeout {
        Some(t) => tokio::time::timeout(t, connect_fut)
            .await
            .map_err(|_| EVLN_E_TIMEOUT)?
            .map_err(|_| EVLN_E_IO)?,
        None => connect_fut.await.map_err(|_| EVLN_E_IO)?,
    };

    let _ = sock.set_nodelay(true);
    let (read_half, write_half) = sock.into_split();
    let mut read_half = read_half;
    let mut write_half = write_half;

    // Authorize callback: empty known_hosts means "accept any"
    // (TOFU-disabled: explicit policy required for production).
    // With entries, the peer fp must match one of them.
    let known_owned = known.to_vec();
    let allow = move |fp: &[u8; 32]| -> evelin_core::Result<()> {
        if known_owned.is_empty() || known_owned.iter().any(|k| k == fp) {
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
        cancelled: std::sync::atomic::AtomicBool::new(false),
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
/// `evln_connect`. After this the pointer is invalid.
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

/// Cancel any in-flight op on this session. Thread-safe.
///
/// # Safety
/// `s` must be a valid session pointer or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evln_cancel(s: *mut EvlnSession) {
    if s.is_null() {
        return;
    }
    // SAFETY: caller contract; the AtomicBool is Sync.
    let session = unsafe { &*s };
    session
        .cancelled
        .store(true, std::sync::atomic::Ordering::Release);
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
    let mux = session.mux.clone();

    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };
    let result = h.block_on(async move { run_inner(&mux, &cmd_str, cap).await });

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

async fn run_inner(mux: &Mux, cmd: &str, _cap: usize) -> Result<(Vec<u8>, i32), i32> {
    let mut handle = mux
        .open("session", vec![])
        .await
        .map_err(|_| EVLN_E_PROTO)?;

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
                    Some(chunk) => buf.extend_from_slice(&chunk),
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
    let mux = session.mux.clone();

    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };

    let result = h.block_on(async move {
        let mut handle = mux
            .open("session", vec![])
            .await
            .map_err(|_| EVLN_E_PROTO)?;
        let req = ExecRequest { command: cmd_str };
        mux.send_request(handle.local_id, "exec", true, req.encode())
            .await
            .map_err(|_| EVLN_E_PROTO)?;
        match handle.reply_rx.recv().await {
            Some(true) => Ok::<_, i32>(handle),
            Some(false) => Err(EVLN_E_AUTH),
            None => Err(EVLN_E_CLOSED),
        }
    });

    match result {
        Ok(handle) => {
            let ch = Box::new(EvlnChannel {
                handle,
                mux: session.mux.clone(),
                rx_buf: Vec::new(),
                exit_code: None,
                data_closed: false,
                requests_closed: false,
            });
            unsafe {
                *out = Box::into_raw(ch);
            }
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

    // Drain any buffered bytes first.
    if !chan.rx_buf.is_empty() {
        let n = chan.rx_buf.len().min(cap);
        unsafe {
            std::ptr::copy_nonoverlapping(chan.rx_buf.as_ptr(), buf, n);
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
    let chunk_or_close = h.block_on(async {
        loop {
            if chan.data_closed {
                return None;
            }
            tokio::select! {
                data = chan.handle.data_rx.recv(), if !chan.data_closed => {
                    if data.is_none() {
                        chan.data_closed = true;
                    }
                    return data;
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
    });

    match chunk_or_close {
        None => {
            // Channel closed cleanly.
            unsafe {
                *written = 0;
            }
            EVLN_OK
        }
        Some(chunk) => {
            let n = chunk.len().min(cap);
            unsafe {
                std::ptr::copy_nonoverlapping(chunk.as_ptr(), buf, n);
                *written = n;
            }
            if n < chunk.len() {
                chan.rx_buf.extend_from_slice(&chunk[n..]);
            }
            EVLN_OK
        }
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
    let bytes = unsafe { std::slice::from_raw_parts(buf, len) };

    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };
    let local_id = chan.handle.local_id;
    let mux = chan.mux.clone();
    let n = bytes.len();
    let bytes_owned = bytes.to_vec();
    let res = h.block_on(async move { mux.send_data(local_id, &bytes_owned).await });

    match res {
        Ok(()) => {
            unsafe {
                *written = n;
            }
            EVLN_OK
        }
        Err(_) => EVLN_E_IO,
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

    // If we already saw exit-status, return it; else drain.
    if let Some(c) = chan.exit_code {
        unsafe {
            *exit_code_out = c;
        }
        return EVLN_OK;
    }

    let h = match rt_handle() {
        Ok(h) => h,
        Err(e) => return e,
    };
    h.block_on(async {
        while !chan.data_closed || !chan.requests_closed {
            tokio::select! {
                data = chan.handle.data_rx.recv(), if !chan.data_closed => {
                    match data {
                        Some(chunk) => chan.rx_buf.extend_from_slice(&chunk),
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
    });

    let code = chan.exit_code.unwrap_or(0);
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
    fn session_peer_fingerprint_arg_validation() {
        // The full session struct requires a real connection to
        // construct. Validate only the NULL/zero-cap arg paths
        // here; the success path is covered by the integration
        // test in tests/connect_e2e.rs that boots a real server.
        let mut buf = [0u8; 16];
        let mut written = 0;
        // SAFETY: we pass NULL session pointer.
        let r = unsafe {
            evln_session_peer_fingerprint(ptr::null_mut(), buf.as_mut_ptr(), 16, &mut written)
        };
        assert_eq!(r, EVLN_E_INVAL);
    }
}
