// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Real PTY backend implementation using the `portable-pty`
// crate, gated behind the `pty-shell` Cargo feature so the
// protocol crate stays clean for embedded use.
//
// `portable-pty` wraps the platform-specific `posix_openpt`
// (Unix) and `ConPty` (Windows) calls in safe Rust; no `unsafe`
// is needed in this crate.
//
// The whole module is gated at its `mod` declaration in `lib.rs`
// (`#[cfg(feature = "pty-shell")] pub mod pty_shell;`), so a
// redundant inner `#![cfg(feature = "pty-shell")]` here would only
// trip the `duplicated_attributes` lint without changing behavior.

use crate::pty::{PtyBackend, PtyError, PtySession};
use evelin_channel::params::{PtyRequest, WindowChange};
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};

/// PTY backend that spawns `command_path` (typically `/bin/sh`)
/// inside a freshly allocated PTY. The default is `/bin/sh`.
#[derive(Debug, Clone)]
pub struct ShellPtyBackend {
    pub command_path: String,
    pub args: Vec<String>,
}

impl Default for ShellPtyBackend {
    fn default() -> Self {
        Self {
            command_path: "/bin/sh".into(),
            args: vec![],
        }
    }
}

impl ShellPtyBackend {
    pub fn new(command: &str, args: Vec<String>) -> Self {
        Self {
            command_path: command.to_string(),
            args,
        }
    }
}

impl PtyBackend for ShellPtyBackend {
    fn allocate(&self, req: &PtyRequest) -> Result<Box<dyn PtySession>, PtyError> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: req.rows,
                cols: req.cols,
                pixel_width: req.pixel_w,
                pixel_height: req.pixel_h,
            })
            .map_err(|e| PtyError::Backend(format!("openpty: {e}")))?;

        let mut cmd = CommandBuilder::new(&self.command_path);
        for a in &self.args {
            cmd.arg(a);
        }
        cmd.env("TERM", &req.term);
        // v2.0.1: avoid portable-pty's default cwd lookup against
        // /etc/passwd which fails on system users like `evelin`
        // whose home is /nonexistent.
        cmd.cwd("/tmp");

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::Backend(format!("spawn: {e}")))?;

        // Drop the slave so EOF on master propagates correctly
        // when the child closes its end.
        drop(pair.slave);

        Ok(Box::new(ShellPtySession {
            master: pair.master,
            child,
        }))
    }
}

struct ShellPtySession {
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
}

impl PtySession for ShellPtySession {
    fn resize(&mut self, wc: &WindowChange) -> Result<(), PtyError> {
        self.master
            .resize(PtySize {
                rows: wc.rows,
                cols: wc.cols,
                pixel_width: wc.pixel_w,
                pixel_height: wc.pixel_h,
            })
            .map_err(|e| PtyError::Backend(format!("resize: {e}")))
    }

    fn signal(&mut self, name: &str) -> Result<(), PtyError> {
        // Map the protocol-defined names to portable-pty's
        // kill semantics. Only INT/TERM/KILL are universally
        // portable; HUP/QUIT/USR1/USR2 are POSIX-only and
        // currently routed to TERM under Windows.
        match name {
            "INT" | "TERM" | "KILL" | "HUP" | "QUIT" => self
                .child
                .kill()
                .map_err(|e| PtyError::Backend(format!("kill: {e}"))),
            other => Err(PtyError::Backend(format!("unsupported signal {other}"))),
        }
    }

    fn wait(&mut self) -> Result<i32, PtyError> {
        let status = self
            .child
            .wait()
            .map_err(|e| PtyError::Backend(format!("wait: {e}")))?;
        Ok(status.exit_code() as i32)
    }
}

/// Server-side: drive a complete shell session over an
/// already-accepted `session` channel. Handles the standard
/// SSH-like sequence: optional pty-req, then shell or exec,
/// followed by bidirectional byte transfer between the PTY
/// master and the channel, with `window-change` and `signal`
/// requests routed to the live PTY, and a final `exit-status`
/// channel-request when the child exits.
///
/// Like `run_shell_session`, but the caller has already consumed
/// the `pty-req` request from the channel (and replied Success
/// to it). This is the entry point used by the v1.8.1 dispatcher
/// in `evelin-session::exec::handle_session_server`.
pub async fn run_shell_session_with_pty_req(
    mux: evelin_channel::Mux,
    mut handle: evelin_channel::ChannelHandle,
    pty_req: evelin_channel::params::PtyRequest,
    shell_command: String,
    shell_args: Vec<String>,
    login_user: String,
) -> Result<(), PtyError> {
    use evelin_channel::params::{ExitStatus, WindowChange};
    use std::io::{Read, Write};
    use tokio::sync::mpsc;

    // -- Wait for shell|exec request (pty-req already consumed by caller).
    let next = handle
        .request_rx
        .recv()
        .await
        .ok_or_else(|| PtyError::Backend("client gone before shell/exec".into()))?;
    let exec_cmd: Option<String> = match next.request_type.as_str() {
        "shell" => None,
        "exec" => {
            let er = evelin_channel::params::ExecRequest::decode(&next.params)
                .map_err(|e| PtyError::Backend(format!("exec decode: {e}")))?;
            Some(er.command)
        }
        other => {
            if next.want_reply {
                let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
            }
            return Err(PtyError::Backend(format!(
                "second request was {other:?}, expected shell|exec"
            )));
        }
    };

    // -- Allocate PTY + spawn child.
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: pty_req.rows,
            cols: pty_req.cols,
            pixel_width: pty_req.pixel_w,
            pixel_height: pty_req.pixel_h,
        })
        .map_err(|e| PtyError::Backend(format!("openpty: {e}")))?;

    // v2.2: when login_user is set, wrap the shell with `su -`
    // so the spawned process runs as the requested uid. This
    // requires the server to be running as root (so su can drop
    // privileges) — operators set User=root in the systemd unit
    // when they want this. portable-pty doesn't expose a uid
    // setter, so wrapping via su is the cleanest path.
    let mut cmd = if login_user.is_empty() {
        // Existing behavior: spawn the configured shell directly.
        match exec_cmd.as_ref() {
            Some(line) => {
                let mut c = CommandBuilder::new(&shell_command);
                c.arg("-c");
                c.arg(line);
                c
            }
            None => {
                let mut c = CommandBuilder::new(&shell_command);
                for a in &shell_args {
                    c.arg(a);
                }
                c
            }
        }
    } else {
        // login_user mode: wrap with /bin/su -. We construct:
        //   /bin/su - <login_user> -s <shell> [-c <line>]
        // The `-` (login dash) re-initializes the environment as
        // if the user logged in fresh. `-s` pins the shell so an
        // operator-configured shell takes precedence over the
        // user's passwd entry. If exec_cmd is set, we pass it as
        // a `-c` argument; otherwise an interactive login.
        let mut c = CommandBuilder::new("/bin/su");
        c.arg("-");
        c.arg(&login_user);
        c.arg("-s");
        c.arg(&shell_command);
        if let Some(line) = exec_cmd.as_ref() {
            c.arg("-c");
            c.arg(line);
        }
        c
    };
    cmd.env("TERM", &pty_req.term);
    // v2.0.1: pin cwd to /tmp; portable-pty's default of $HOME
    // can fail when running as a system user. v2.2 still sets
    // /tmp; the spawned shell (via `su -`) will chdir to the
    // target user's home as part of su's normal startup flow.
    cmd.cwd("/tmp");

    let mut child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| PtyError::Backend(format!("spawn: {e}")))?;
    drop(pair.slave);

    if next.want_reply {
        let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
    }

    // -- I/O plumbing (master → channel and channel → master).
    let mut master_reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| PtyError::Backend(format!("clone_reader: {e}")))?;
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 8192];
        loop {
            match master_reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mux_for_out = mux.clone();
    let local_id = handle.local_id;
    let out_task = tokio::spawn(async move {
        while let Some(chunk) = out_rx.recv().await {
            if mux_for_out.send_data(local_id, &chunk).await.is_err() {
                break;
            }
        }
    });

    let mut master_writer = pair
        .master
        .take_writer()
        .map_err(|e| PtyError::Backend(format!("take_writer: {e}")))?;
    let (in_tx, in_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(32);
    std::thread::spawn(move || {
        for chunk in in_rx {
            if master_writer.write_all(&chunk).is_err() {
                break;
            }
            let _ = master_writer.flush();
        }
    });

    let master_resize = pair.master;
    let (exit_tx, mut exit_rx) = tokio::sync::oneshot::channel::<i32>();
    std::thread::spawn(move || {
        let code = match child.wait() {
            Ok(s) => s.exit_code() as i32,
            Err(_) => -1,
        };
        let _ = exit_tx.send(code);
    });

    let mut exit_code: i32 = -1;
    loop {
        tokio::select! {
            biased;

            res = &mut exit_rx => {
                if let Ok(c) = res {
                    exit_code = c;
                }
                break;
            }

            data = handle.data_rx.recv() => {
                match data {
                    Some(chunk) => {
                        let _ = in_tx.send(chunk);
                    }
                    None => break,
                }
            }

            req = handle.request_rx.recv() => {
                let Some(req) = req else { break };
                match req.request_type.as_str() {
                    "window-change" => {
                        if let Ok(wc) = WindowChange::decode(&req.params) {
                            let _ = master_resize.resize(PtySize {
                                rows: wc.rows,
                                cols: wc.cols,
                                pixel_width: wc.pixel_w,
                                pixel_height: wc.pixel_h,
                            });
                        }
                    }
                    "signal" => {
                        // Best-effort no-op; SIGHUP via master close
                        // is the v0.1 strategy.
                    }
                    _ => {
                        if req.want_reply {
                            let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                        }
                    }
                }
            }
        }
    }

    let _ = out_task.await;
    let status = ExitStatus { code: exit_code };
    let _ = mux
        .send_request(handle.local_id, "exit-status", false, status.encode())
        .await;
    let _ = mux.send_eof(handle.local_id).await;
    let _ = mux.send_close(handle.local_id).await;
    Ok(())
}

/// The first `InboundRequest` in the channel must be `pty-req`;
/// the second must be `shell` or `exec`. Anything else is
/// politely refused with a Failure reply.
pub async fn run_shell_session(
    mux: evelin_channel::Mux,
    mut handle: evelin_channel::ChannelHandle,
    shell_command: String,
    shell_args: Vec<String>,
) -> Result<(), PtyError> {
    use evelin_channel::params::{ExitStatus, PtyRequest, WindowChange};
    use std::io::{Read, Write};
    use tokio::sync::mpsc;

    // -- Request 1: pty-req
    let req = handle
        .request_rx
        .recv()
        .await
        .ok_or_else(|| PtyError::Backend("client gone before pty-req".into()))?;
    if req.request_type != "pty-req" {
        if req.want_reply {
            let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
        }
        return Err(PtyError::Backend(format!(
            "first request was {:?}, expected pty-req",
            req.request_type
        )));
    }
    let pty_req = PtyRequest::decode(&req.params)
        .map_err(|e| PtyError::Backend(format!("pty-req decode: {e}")))?;
    if req.want_reply {
        let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
    }

    // -- Request 2: shell (or exec)
    let next = handle
        .request_rx
        .recv()
        .await
        .ok_or_else(|| PtyError::Backend("client gone before shell/exec".into()))?;
    let exec_cmd: Option<String> = match next.request_type.as_str() {
        "shell" => None,
        "exec" => {
            let er = evelin_channel::params::ExecRequest::decode(&next.params)
                .map_err(|e| PtyError::Backend(format!("exec decode: {e}")))?;
            Some(er.command)
        }
        other => {
            if next.want_reply {
                let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
            }
            return Err(PtyError::Backend(format!(
                "second request was {other:?}, expected shell|exec"
            )));
        }
    };

    // -- Allocate the PTY and spawn the child.
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: pty_req.rows,
            cols: pty_req.cols,
            pixel_width: pty_req.pixel_w,
            pixel_height: pty_req.pixel_h,
        })
        .map_err(|e| PtyError::Backend(format!("openpty: {e}")))?;

    let mut cmd = match exec_cmd.as_ref() {
        Some(line) => {
            // Run the user-requested command via the shell so
            // shell metacharacters work as expected.
            let mut c = CommandBuilder::new(&shell_command);
            c.arg("-c");
            c.arg(line);
            c
        }
        None => {
            let mut c = CommandBuilder::new(&shell_command);
            for a in &shell_args {
                c.arg(a);
            }
            c
        }
    };
    cmd.env("TERM", &pty_req.term);
    // v2.0.1: see run_shell_session_with_pty_req for the full
    // explanation. Pin cwd to /tmp.
    cmd.cwd("/tmp");

    let mut child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| PtyError::Backend(format!("spawn: {e}")))?;
    drop(pair.slave);

    if next.want_reply {
        let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
    }

    // -- Reader: blocking thread → mpsc → async forwarder to mux
    let mut master_reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| PtyError::Backend(format!("clone_reader: {e}")))?;
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 8192];
        loop {
            match master_reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        // out_tx drops here → out_rx will get None and the
        // async forwarder exits.
    });

    let mux_for_out = mux.clone();
    let local_id = handle.local_id;
    let out_task = tokio::spawn(async move {
        while let Some(chunk) = out_rx.recv().await {
            if mux_for_out.send_data(local_id, &chunk).await.is_err() {
                break;
            }
        }
    });

    // -- Writer: data_rx → mpsc → blocking thread that writes
    //    to the master.
    let mut master_writer = pair
        .master
        .take_writer()
        .map_err(|e| PtyError::Backend(format!("take_writer: {e}")))?;
    let (in_tx, in_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(32);
    std::thread::spawn(move || {
        for chunk in in_rx {
            if master_writer.write_all(&chunk).is_err() {
                break;
            }
            let _ = master_writer.flush();
        }
    });

    let master_resize = pair.master;
    // -- Main loop: drain channel data + requests until child
    //    exits or peer EOF.
    //
    // We use a blocking thread to wait on the child and signal
    // a oneshot when it's done. That way `tokio::select!` can
    // poll a normal Receiver alongside the channel mpscs.
    let (exit_tx, mut exit_rx) = tokio::sync::oneshot::channel::<i32>();
    std::thread::spawn(move || {
        let code = match child.wait() {
            Ok(s) => s.exit_code() as i32,
            Err(_) => -1,
        };
        let _ = exit_tx.send(code);
    });

    let mut exit_code: i32 = -1;
    loop {
        tokio::select! {
            biased;

            // Child exited → break the loop with its code.
            res = &mut exit_rx => {
                if let Ok(c) = res {
                    exit_code = c;
                }
                break;
            }

            data = handle.data_rx.recv() => {
                match data {
                    Some(chunk) => {
                        let _ = in_tx.send(chunk);
                    }
                    None => break,
                }
            }

            req = handle.request_rx.recv() => {
                let Some(req) = req else { break };
                match req.request_type.as_str() {
                    "window-change" => {
                        if let Ok(wc) = WindowChange::decode(&req.params) {
                            let _ = master_resize.resize(PtySize {
                                rows: wc.rows,
                                cols: wc.cols,
                                pixel_width: wc.pixel_w,
                                pixel_height: wc.pixel_h,
                            });
                        }
                    }
                    "signal" => {
                        // The wait()-in-thread pattern gives us
                        // no live child handle here; SIGHUP via
                        // closing the master is the v0.1 path.
                    }
                    _ => {
                        if req.want_reply {
                            let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                        }
                    }
                }
            }
        }
    }

    // Best-effort: drain remaining stdout, then send exit-status.
    let _ = out_task.await;
    let status = ExitStatus { code: exit_code };
    let _ = mux
        .send_request(handle.local_id, "exit-status", false, status.encode())
        .await;
    let _ = mux.send_eof(handle.local_id).await;
    let _ = mux.send_close(handle.local_id).await;
    Ok(())
}
