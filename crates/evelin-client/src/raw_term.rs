// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! `RawTerminal`: turn the controlling terminal into raw mode
//! when constructed, restore the saved state when dropped.
//! Used by `evelin-client shell` so keystrokes like Ctrl-C and
//! line-editing reach the remote PTY instead of being eaten by
//! the local tty driver.
//!
//! The implementation is zero-unsafe in our code: we use the
//! `rustix::termios` API which wraps the unsafe FFI internally.
//!
//! # Drop / panic safety
//!
//! `RawTerminal` restores in `Drop`. If a panic unwinds through
//! `run_shell`, the guard's `Drop` runs and the user's terminal
//! comes back to cooked mode.
//!
//! For abort-on-panic (release builds with `panic = "abort"`),
//! `Drop` is *not* run, so we additionally install a panic hook
//! that restores termios before the process exits. The hook is
//! installed once per process (dedup by an `OnceLock`).

#[cfg(unix)]
use rustix::stdio::stdin as rustix_stdin;
#[cfg(unix)]
use rustix::termios::{tcgetattr, tcsetattr, OptionalActions, Termios};
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};

#[cfg(unix)]
static SAVED_TERMIOS: OnceLock<Mutex<Option<Termios>>> = OnceLock::new();

#[cfg(unix)]
fn saved_slot() -> &'static Mutex<Option<Termios>> {
    SAVED_TERMIOS.get_or_init(|| Mutex::new(None))
}

#[cfg(unix)]
fn install_panic_hook() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // Restore termios first, then call the previous hook.
            // We only restore if a saved state exists.
            if let Some(saved) = saved_slot().lock().ok().and_then(|g| g.clone()) {
                let stdin = rustix_stdin();
                let _ = tcsetattr(stdin, OptionalActions::Now, &saved);
            }
            prev(info);
        }));
    });
}

/// RAII guard: stdin is in raw mode for as long as this value
/// is alive.
#[cfg(unix)]
pub struct RawTerminal {
    saved: Termios,
}

#[cfg(unix)]
impl RawTerminal {
    /// Save the current termios, switch to raw mode, install
    /// the panic-hook safety net.
    pub fn enter() -> std::io::Result<Self> {
        let stdin = rustix_stdin();
        let current = tcgetattr(stdin)
            .map_err(|e| std::io::Error::other(format!("tcgetattr: {e:?}")))?;
        let mut raw = current.clone();
        // cfmakeraw equivalent — disable canonical mode, echo,
        // signal generation, output processing, and per-character
        // input flags so bytes pass through unaltered.
        raw.make_raw();
        tcsetattr(stdin, OptionalActions::Now, &raw)
            .map_err(|e| std::io::Error::other(format!("tcsetattr raw: {e:?}")))?;

        // Stash the saved state where the panic hook can find it.
        if let Ok(mut g) = saved_slot().lock() {
            *g = Some(current.clone());
        }
        install_panic_hook();
        Ok(Self { saved: current })
    }
}

#[cfg(unix)]
impl Drop for RawTerminal {
    fn drop(&mut self) {
        // Best-effort restore. We can't propagate errors from
        // Drop, so swallow them — the panic hook is the second
        // safety net.
        let stdin = rustix_stdin();
        let _ = tcsetattr(stdin, OptionalActions::Now, &self.saved);
        if let Ok(mut g) = saved_slot().lock() {
            *g = None;
        }
    }
}

/// Query the current terminal window size. Returns
/// `(cols, rows)` or an error if stdin isn't a tty.
#[cfg(unix)]
pub fn window_size() -> std::io::Result<(u16, u16)> {
    let stdin = rustix_stdin();
    let sz = rustix::termios::tcgetwinsize(stdin)
        .map_err(|e| std::io::Error::other(format!("tcgetwinsize: {e:?}")))?;
    Ok((sz.ws_col, sz.ws_row))
}

#[cfg(not(unix))]
pub struct RawTerminal;

#[cfg(not(unix))]
impl RawTerminal {
    pub fn enter() -> std::io::Result<Self> {
        // No-op on non-Unix; cooked mode is the only thing we
        // can reasonably do here in v0.2.
        Ok(Self)
    }
}

#[cfg(not(unix))]
pub fn window_size() -> std::io::Result<(u16, u16)> {
    Ok((80, 24))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn drop_runs_when_stdin_is_not_a_tty() {
        // In the test harness, stdin is typically a pipe, so
        // `enter` will fail at the tcgetattr step. We just
        // assert that the function gracefully reports the
        // failure without panicking.
        let res = RawTerminal::enter();
        // Either success (running interactively) or a
        // structured error — never a panic.
        match res {
            Ok(_guard) => { /* drops here; restores state */ }
            Err(e) => {
                let s = format!("{e}");
                assert!(s.contains("tcgetattr") || s.contains("Inappropriate"));
            }
        }
    }
}
