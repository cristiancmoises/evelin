// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

use std::ffi::c_void;
use std::sync::{Mutex, MutexGuard};

type NativeFn = unsafe extern "C" fn(*mut c_void);

struct State {
    ptr: *mut c_void,
    active: usize,
    close_requested: bool,
}

/// Owns one native handle while keeping long operations independent from
/// cancellation and close bookkeeping.
pub(crate) struct NativeHandle {
    operation: Mutex<()>,
    state: Mutex<State>,
    release: NativeFn,
    cancel: Option<NativeFn>,
}

// The native APIs accept these opaque handles across threads. Access is
// serialized by `operation`; close and cancellation use the separate state
// lock so they never wait for peer-controlled I/O.
unsafe impl Send for NativeHandle {}
unsafe impl Sync for NativeHandle {}

impl NativeHandle {
    pub(crate) fn new(ptr: *mut c_void, release: NativeFn, cancel: Option<NativeFn>) -> Self {
        Self {
            operation: Mutex::new(()),
            state: Mutex::new(State {
                ptr,
                active: 0,
                close_requested: false,
            }),
            release,
            cancel,
        }
    }

    /// Acquire exclusive ownership for a native operation. Callers that may
    /// wait for this lease must run on a dirty I/O scheduler.
    pub(crate) fn lease(&self) -> Option<NativeLease<'_>> {
        let operation = self.operation.lock().unwrap();
        let ptr = {
            let mut state = self.state.lock().unwrap();
            if state.ptr.is_null() || state.close_requested {
                return None;
            }
            state.active += 1;
            state.ptr
        };
        Some(NativeLease {
            handle: self,
            ptr,
            _operation: operation,
        })
    }

    /// Publish cancellation without acquiring the peer-I/O operation lock.
    pub(crate) fn cancel(&self) -> bool {
        let state = self.state.lock().unwrap();
        let Some(cancel) = self.cancel else {
            return false;
        };
        if state.ptr.is_null() {
            return false;
        }
        // SAFETY: state.ptr remains owned while the state lock is held. Close
        // uses the same lock before taking the pointer for final release.
        unsafe { cancel(state.ptr) };
        true
    }

    /// Make the handle unavailable immediately. An active operation is
    /// cancelled when supported, and final release is deferred to its lease.
    pub(crate) fn close(&self) {
        let release_now = {
            let mut state = self.state.lock().unwrap();
            if state.ptr.is_null() || state.close_requested {
                return;
            }
            state.close_requested = true;
            if let Some(cancel) = self.cancel {
                // SAFETY: the state lock prevents a lease from releasing the
                // pointer until cancellation has returned.
                unsafe { cancel(state.ptr) };
            }
            if state.active == 0 {
                Some(std::mem::replace(&mut state.ptr, std::ptr::null_mut()))
            } else {
                None
            }
        };
        if let Some(ptr) = release_now {
            // SAFETY: this path atomically took the sole owned pointer.
            unsafe { (self.release)(ptr) };
        }
    }
}

impl Drop for NativeHandle {
    fn drop(&mut self) {
        self.close();
        debug_assert_eq!(self.state.get_mut().unwrap().active, 0);
    }
}

pub(crate) struct NativeLease<'a> {
    handle: &'a NativeHandle,
    ptr: *mut c_void,
    _operation: MutexGuard<'a, ()>,
}

impl NativeLease<'_> {
    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.ptr
    }
}

impl Drop for NativeLease<'_> {
    fn drop(&mut self) {
        let release_now = {
            let mut state = self.handle.state.lock().unwrap();
            debug_assert_eq!(state.active, 1);
            state.active -= 1;
            if state.active == 0 && state.close_requested && !state.ptr.is_null() {
                Some(std::mem::replace(&mut state.ptr, std::ptr::null_mut()))
            } else {
                None
            }
        };
        if let Some(ptr) = release_now {
            // SAFETY: this lease was the last active owner and atomically took
            // the sole pointer after close had made the handle unavailable.
            unsafe { (self.handle.release)(ptr) };
        }
    }
}
