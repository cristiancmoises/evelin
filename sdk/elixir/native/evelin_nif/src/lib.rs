// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// evelin_nif — Rustler NIF that wraps libevelin from Elixir.
//
// Blocking calls (connect, run) are tagged DirtyCpu so the BEAM
// scheduler is never blocked. Handles are wrapped in `ResourceArc`
// so they participate in BEAM GC.

use rustler::{Atom, Binary, Encoder, Env, Error, NifResult, OwnedBinary, ResourceArc, Term};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::sync::Mutex;

mod atoms {
    rustler::atoms! {
        ok, error,
        invalid_arg, nomem, io, auth, protocol, timeout, cancelled,
        verify, again, closed, not_init, busy, too_large, not_found,
        internal,
        stdout, exit_code,
    }
}

// ---- libevelin bindings (subset we need) -----------------------------

#[link(name = "evelin")]
unsafe extern "C" {
    fn evln_abi_version() -> u32;
    fn evln_version_string() -> *const c_char;
    fn evln_init() -> c_int;
    fn evln_client_new(out: *mut *mut c_void) -> c_int;
    fn evln_client_free(c: *mut c_void);
    fn evln_client_load_identity(c: *mut c_void, path: *const c_char) -> c_int;
    fn evln_connect(c: *mut c_void, host: *const c_char, port: u16,
                    timeout_ms: u32, out: *mut *mut c_void) -> c_int;
    fn evln_session_free(s: *mut c_void);
    fn evln_cancel(s: *mut c_void);
    fn evln_session_peer_fingerprint(s: *mut c_void, buf: *mut u8, cap: usize,
                                     written: *mut usize) -> c_int;
    fn evln_session_run(s: *mut c_void, cmd: *const c_char, buf: *mut u8, cap: usize,
                        written: *mut usize, exit_code: *mut i32) -> c_int;
}

// ---- Resources -------------------------------------------------------

pub struct ClientHandle(Mutex<*mut c_void>);
pub struct SessionHandle(Mutex<*mut c_void>);
unsafe impl Send for ClientHandle {}
unsafe impl Sync for ClientHandle {}
unsafe impl Send for SessionHandle {}
unsafe impl Sync for SessionHandle {}

impl Drop for ClientHandle {
    fn drop(&mut self) {
        let mut g = self.0.lock().unwrap();
        if !g.is_null() {
            unsafe { evln_client_free(*g) };
            *g = std::ptr::null_mut();
        }
    }
}
impl Drop for SessionHandle {
    fn drop(&mut self) {
        let mut g = self.0.lock().unwrap();
        if !g.is_null() {
            unsafe { evln_session_free(*g) };
            *g = std::ptr::null_mut();
        }
    }
}

fn map_status(s: c_int) -> Atom {
    match s {
        1 => atoms::invalid_arg(), 2 => atoms::nomem(), 3 => atoms::io(),
        4 => atoms::auth(), 5 => atoms::protocol(), 6 => atoms::timeout(),
        7 => atoms::cancelled(), 8 => atoms::verify(), 9 => atoms::again(),
        10 => atoms::closed(), 11 => atoms::not_init(), 12 => atoms::busy(),
        13 => atoms::too_large(), 14 => atoms::not_found(),
        _ => atoms::internal(),
    }
}

// ---- NIFs ------------------------------------------------------------

#[rustler::nif]
fn libevelin_version<'a>(env: Env<'a>) -> Term<'a> {
    let p = unsafe { evln_version_string() };
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap_or("?");
    s.encode(env)
}

#[rustler::nif]
fn abi_version() -> (u32, u32) {
    let v = unsafe { evln_abi_version() };
    ((v >> 16) & 0xFFFF, v & 0xFFFF)
}

#[rustler::nif(schedule = "DirtyCpu")]
fn client_new<'a>(env: Env<'a>, path: String) -> NifResult<Term<'a>> {
    if unsafe { evln_init() } != 0 {
        return Ok((atoms::error(), atoms::internal()).encode(env));
    }
    let mut handle: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { evln_client_new(&mut handle) };
    if rc != 0 {
        return Ok((atoms::error(), map_status(rc)).encode(env));
    }
    let cpath = CString::new(path).map_err(|_| Error::Atom("invalid_arg"))?;
    let rc = unsafe { evln_client_load_identity(handle, cpath.as_ptr()) };
    if rc != 0 {
        unsafe { evln_client_free(handle) };
        return Ok((atoms::error(), map_status(rc)).encode(env));
    }
    let arc = ResourceArc::new(ClientHandle(Mutex::new(handle)));
    Ok((atoms::ok(), arc).encode(env))
}

#[rustler::nif]
fn client_free(c: ResourceArc<ClientHandle>) -> Atom {
    let mut g = c.0.lock().unwrap();
    if !g.is_null() {
        unsafe { evln_client_free(*g) };
        *g = std::ptr::null_mut();
    }
    atoms::ok()
}

#[rustler::nif(schedule = "DirtyIo")]
fn connect<'a>(env: Env<'a>, c: ResourceArc<ClientHandle>,
               host: String, port: u16, timeout_ms: u32) -> NifResult<Term<'a>> {
    let g = c.0.lock().unwrap();
    if g.is_null() {
        return Ok((atoms::error(), atoms::closed()).encode(env));
    }
    let chost = CString::new(host).map_err(|_| Error::Atom("invalid_arg"))?;
    let mut sh: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { evln_connect(*g, chost.as_ptr(), port, timeout_ms, &mut sh) };
    if rc != 0 {
        return Ok((atoms::error(), map_status(rc)).encode(env));
    }
    let arc = ResourceArc::new(SessionHandle(Mutex::new(sh)));
    Ok((atoms::ok(), arc).encode(env))
}

#[rustler::nif]
fn session_free(s: ResourceArc<SessionHandle>) -> Atom {
    let mut g = s.0.lock().unwrap();
    if !g.is_null() {
        unsafe { evln_session_free(*g) };
        *g = std::ptr::null_mut();
    }
    atoms::ok()
}

#[rustler::nif]
fn cancel(s: ResourceArc<SessionHandle>) -> Atom {
    let g = s.0.lock().unwrap();
    if !g.is_null() { unsafe { evln_cancel(*g) }; }
    atoms::ok()
}

#[rustler::nif]
fn peer_fingerprint<'a>(env: Env<'a>, s: ResourceArc<SessionHandle>) -> NifResult<Term<'a>> {
    let g = s.0.lock().unwrap();
    if g.is_null() { return Ok((atoms::error(), atoms::closed()).encode(env)); }
    let mut buf = [0u8; 32];
    let mut written: usize = 0;
    let rc = unsafe { evln_session_peer_fingerprint(*g, buf.as_mut_ptr(), 32, &mut written) };
    if rc != 0 { return Ok((atoms::error(), map_status(rc)).encode(env)); }
    let mut bin = OwnedBinary::new(written).ok_or(Error::Atom("nomem"))?;
    bin.as_mut_slice().copy_from_slice(&buf[..written]);
    Ok((atoms::ok(), Binary::from_owned(bin, env)).encode(env))
}

#[rustler::nif(schedule = "DirtyIo")]
fn session_run<'a>(env: Env<'a>, s: ResourceArc<SessionHandle>,
                   cmd: String, capacity: usize) -> NifResult<Term<'a>> {
    let g = s.0.lock().unwrap();
    if g.is_null() { return Ok((atoms::error(), atoms::closed()).encode(env)); }
    let ccmd = CString::new(cmd).map_err(|_| Error::Atom("invalid_arg"))?;
    let mut buf = vec![0u8; capacity];
    let mut written: usize = 0;
    let mut exit: i32 = 0;
    let rc = unsafe {
        evln_session_run(*g, ccmd.as_ptr(), buf.as_mut_ptr(),
                         capacity, &mut written, &mut exit)
    };
    if rc != 0 { return Ok((atoms::error(), map_status(rc)).encode(env)); }
    let mut bin = OwnedBinary::new(written).ok_or(Error::Atom("nomem"))?;
    bin.as_mut_slice().copy_from_slice(&buf[..written]);
    let map = rustler::Term::map_new(env)
        .map_put(atoms::stdout().to_term(env), Binary::from_owned(bin, env).to_term(env))?
        .map_put(atoms::exit_code().to_term(env), exit.encode(env))?;
    Ok((atoms::ok(), map).encode(env))
}

fn on_load(env: Env, _info: Term) -> bool {
    rustler::resource!(ClientHandle, env);
    rustler::resource!(SessionHandle, env);
    true
}

rustler::init!("Elixir.Evelin.NIF", load = on_load);
