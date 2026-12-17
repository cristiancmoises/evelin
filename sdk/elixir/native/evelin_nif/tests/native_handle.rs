// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#[path = "../src/native_handle.rs"]
mod native_handle;

use native_handle::NativeHandle;
use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

static CANCELS: AtomicUsize = AtomicUsize::new(0);
static RELEASES: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn record_cancel(_: *mut c_void) {
    CANCELS.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn record_release(_: *mut c_void) {
    RELEASES.fetch_add(1, Ordering::SeqCst);
}

fn reset_counts() {
    CANCELS.store(0, Ordering::SeqCst);
    RELEASES.store(0, Ordering::SeqCst);
}

#[test]
fn close_cancels_active_operation_and_defers_release() {
    reset_counts();
    let handle = NativeHandle::new(1usize as *mut c_void, record_release, Some(record_cancel));
    let lease = handle.lease().expect("initial operation lease");

    handle.close();
    assert_eq!(CANCELS.load(Ordering::SeqCst), 1);
    assert_eq!(RELEASES.load(Ordering::SeqCst), 0);

    drop(lease);
    assert_eq!(RELEASES.load(Ordering::SeqCst), 1);
    assert!(handle.lease().is_none());

    handle.close();
    assert_eq!(CANCELS.load(Ordering::SeqCst), 1);
    assert_eq!(RELEASES.load(Ordering::SeqCst), 1);
}

#[test]
fn cancel_reaches_native_handle_while_operation_lease_is_active() {
    reset_counts();
    let handle = NativeHandle::new(1usize as *mut c_void, record_release, Some(record_cancel));
    let lease = handle.lease().expect("initial operation lease");

    assert!(handle.cancel());
    assert_eq!(CANCELS.load(Ordering::SeqCst), 1);
    assert_eq!(lease.as_ptr(), 1usize as *mut c_void);

    drop(lease);
    handle.close();
    assert_eq!(RELEASES.load(Ordering::SeqCst), 1);
}

#[test]
fn inactive_handle_is_released_immediately_without_cancellation_hook() {
    reset_counts();
    let handle = NativeHandle::new(1usize as *mut c_void, record_release, None);

    handle.close();
    assert_eq!(CANCELS.load(Ordering::SeqCst), 0);
    assert_eq!(RELEASES.load(Ordering::SeqCst), 1);
    assert!(handle.lease().is_none());
}
