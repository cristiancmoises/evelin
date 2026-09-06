// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// PTY (pseudo-terminal) channel handler.
//
// Architecture: protocol/dispatch validated; the actual PTY
// system call lives behind a `PtyBackend` trait so operators
// can wire in `nix`, `portable-pty`, or `pty-process` without
// the core crate dep tree growing.
//
// `NoPtyBackend` is the safe default: every PTY allocation is
// refused. Operators that want shell access install a real
// backend at deploy time.

use evelin_channel::params::{ExitStatus, PtyRequest, WindowChange};
use evelin_channel::{ChannelHandle, Mux};

pub trait PtyBackend: Send + Sync + 'static {
    fn allocate(&self, req: &PtyRequest) -> Result<Box<dyn PtySession>, PtyError>;
}

pub trait PtySession: Send {
    fn resize(&mut self, wc: &WindowChange) -> Result<(), PtyError>;
    fn signal(&mut self, name: &str) -> Result<(), PtyError>;
    fn wait(&mut self) -> Result<i32, PtyError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoPtyBackend;

impl PtyBackend for NoPtyBackend {
    fn allocate(&self, _req: &PtyRequest) -> Result<Box<dyn PtySession>, PtyError> {
        Err(PtyError::BackendDisabled)
    }
}

pub async fn handle_pty_session<B: PtyBackend>(
    mux: Mux,
    mut handle: ChannelHandle,
    pty_req: PtyRequest,
    backend: &B,
) -> Result<(), PtyError> {
    let mut session = match backend.allocate(&pty_req) {
        Ok(s) => s,
        Err(e) => {
            let _ = mux.send_close(handle.local_id).await;
            return Err(e);
        }
    };

    while let Some(req) = handle.request_rx.recv().await {
        match req.request_type.as_str() {
            "window-change" => {
                if let Ok(wc) = WindowChange::decode(&req.params) {
                    let _ = session.resize(&wc);
                }
            }
            "signal" => {
                if let Ok(name) = std::str::from_utf8(&req.params) {
                    let _ = session.signal(name);
                }
            }
            "shell" | "exec" => {
                if req.want_reply {
                    let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
                }
                break;
            }
            _ => {
                if req.want_reply {
                    let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                }
            }
        }
    }

    let code = session.wait().unwrap_or(-1);
    let exit_msg = ExitStatus { code };
    let _ = mux
        .send_request(handle.local_id, "exit-status", false, exit_msg.encode())
        .await;
    let _ = mux.send_eof(handle.local_id).await;
    let _ = mux.send_close(handle.local_id).await;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum PtyError {
    #[error("evelin error: {0}")]
    Evelin(#[from] evelin_core::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("mux error: {0}")]
    Mux(#[from] evelin_channel::MuxError),
    #[error("PTY backend disabled by configuration")]
    BackendDisabled,
    #[error("PTY backend error: {0}")]
    Backend(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockBackend {
        exit_code: i32,
    }
    struct MockSession {
        resizes: Vec<WindowChange>,
        signals: Vec<String>,
        exit_code: i32,
    }
    impl PtyBackend for MockBackend {
        fn allocate(&self, _req: &PtyRequest) -> Result<Box<dyn PtySession>, PtyError> {
            Ok(Box::new(MockSession {
                resizes: vec![],
                signals: vec![],
                exit_code: self.exit_code,
            }))
        }
    }
    impl PtySession for MockSession {
        fn resize(&mut self, wc: &WindowChange) -> Result<(), PtyError> {
            self.resizes.push(wc.clone());
            Ok(())
        }
        fn signal(&mut self, n: &str) -> Result<(), PtyError> {
            self.signals.push(n.to_string());
            Ok(())
        }
        fn wait(&mut self) -> Result<i32, PtyError> {
            Ok(self.exit_code)
        }
    }

    #[test]
    fn nopty_refuses() {
        let req = PtyRequest {
            term: "xterm".into(),
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        };
        assert!(matches!(
            NoPtyBackend.allocate(&req),
            Err(PtyError::BackendDisabled)
        ));
    }

    #[test]
    fn mock_records_calls() {
        let b = MockBackend { exit_code: 42 };
        let req = PtyRequest {
            term: "vt100".into(),
            cols: 100,
            rows: 30,
            pixel_w: 0,
            pixel_h: 0,
        };
        let mut s = b.allocate(&req).unwrap();
        s.resize(&WindowChange {
            cols: 132,
            rows: 50,
            pixel_w: 0,
            pixel_h: 0,
        })
        .unwrap();
        s.signal("INT").unwrap();
        assert_eq!(s.wait().unwrap(), 42);
    }
}
