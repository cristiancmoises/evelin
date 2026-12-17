// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Server-side `session` channel handler.
//
// When a `session` channel is accepted, this handler waits for
// the first ChannelRequest. Currently supported:
//   - "exec" — run a single command, stream stdout/stderr back
//              over the channel data path, send exit-status as
//              an out-of-band channel request.
//
// The client sees:
//   1. Send Open("session"), receive OpenOk.
//   2. Send Request("exec", want_reply=true, ExecRequest).
//   3. Receive Success or Failure reply.
//   4. Receive Data chunks until EOF.
//   5. Receive Request("exit-status") with the exit code.
//   6. Receive Close.

use std::process::Stdio;

#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

use evelin_channel::params::{ExecRequest, ExitStatus};
use evelin_channel::{ChannelHandle, Mux};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tracing::{debug, warn};

/// Policy for what an exec request is allowed to run.
///
/// v0.1 default is `AllowList::strict_default()` — empty list,
/// every exec is rejected. Operators must explicitly populate
/// the list to enable exec. There is intentionally no shell
/// passthrough; commands are exec'd directly via the
/// argv-style splitting documented in `split_command`.
#[derive(Debug, Clone, Default)]
pub struct AllowList {
    pub commands: Vec<String>,
}

impl AllowList {
    pub fn strict_default() -> Self {
        Self { commands: vec![] }
    }
    pub fn permits(&self, command: &str) -> bool {
        let argv0 = command.split_ascii_whitespace().next().unwrap_or("");
        self.commands.iter().any(|c| c == argv0)
    }
}

struct AbortMuxChannelOnDrop {
    mux: Mux,
    local_id: u32,
}

impl AbortMuxChannelOnDrop {
    fn new(mux: &Mux, local_id: u32) -> Self {
        Self {
            mux: mux.clone(),
            local_id,
        }
    }
}

impl Drop for AbortMuxChannelOnDrop {
    fn drop(&mut self) {
        self.mux.abort_channel(self.local_id);
    }
}

struct AbortAgentListenerOnDrop {
    task: tokio::task::JoinHandle<()>,
    path: std::path::PathBuf,
}

impl AbortAgentListenerOnDrop {
    fn abort(&self) {
        self.task.abort();
    }

    #[cfg(unix)]
    fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

impl Drop for AbortAgentListenerOnDrop {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
static NEXT_AGENT_SOCKET_NONCE: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
fn unique_agent_socket_path(local_id: u32) -> std::path::PathBuf {
    let nonce = NEXT_AGENT_SOCKET_NONCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "evelin-agent-fwd-{}-{nonce}-{local_id}.sock",
        std::process::id()
    ))
}

/// Run one accepted session channel to completion.
/// Configuration for a single session — passed by the server's
/// dispatcher so the session handler knows which optional
/// per-session features the operator has authorized.
#[derive(Debug, Clone, Default)]
pub struct SessionConfig {
    /// If true, the server will honor a `forward-agent` request
    /// from the client by allocating a per-session Unix socket
    /// and setting `EVELIN_AUTH_SOCK` on spawned children.
    /// Defaults to false (deny).
    pub allow_agent_forward: bool,

    /// If true, the server accepts `pty-req` + `shell` requests
    /// and runs an interactive PTY shell. Off by default.
    /// Requires the `pty-shell` Cargo feature to be compiled in;
    /// without that feature, this flag is honored but every
    /// allocate() call returns BackendDisabled (see pty.rs).
    pub allow_shell: bool,

    /// Path to the shell binary to spawn (e.g. "/bin/bash").
    /// Only meaningful when `allow_shell == true`.
    pub shell_command: String,

    /// Args passed to an interactive `shell_command`. An explicit
    /// exec request uses the shell's `-c` interface instead.
    pub shell_args: Vec<String>,

    /// v2.2: username (or numeric uid) to spawn the shell as.
    /// Empty = use the server's own uid. Non-empty = resolve the
    /// account (including a numeric uid), then use a trusted
    /// root-owned `su` to drop to it (server must run as root).
    pub shell_login_user: String,
}

///
/// `mux` is needed to send replies, exit-status, EOF, and
/// Close. `handle` owns the channel I/O.
pub async fn handle_session_server(
    mux: Mux,
    mut handle: ChannelHandle,
    allow: AllowList,
    cfg: SessionConfig,
) -> Result<(), SessionError> {
    let _channel_guard = AbortMuxChannelOnDrop::new(&mux, handle.local_id);
    // Optional per-session state set by pre-exec requests.
    // For now: an `EVELIN_AUTH_SOCK` path if forward-agent
    // was requested AND the server policy allows it.
    #[cfg(unix)]
    let mut forwarded_agent_sock: Option<std::path::PathBuf> = None;
    #[cfg(not(unix))]
    let forwarded_agent_sock: Option<std::path::PathBuf> = None;
    #[cfg(unix)]
    let mut agent_listener_task: Option<AbortAgentListenerOnDrop> = None;
    #[cfg(not(unix))]
    let agent_listener_task: Option<AbortAgentListenerOnDrop> = None;

    // Process pre-exec requests in a loop until exec/shell
    // arrives. Cap at a small number to prevent a malicious
    // client from looping forever sending `forward-agent`.
    for _ in 0..8 {
        let req = handle
            .request_rx
            .recv()
            .await
            .ok_or(SessionError::ClientGone)?;

        match req.request_type.as_str() {
            "forward-agent@evelin.securityops.co" => {
                if !cfg.allow_agent_forward {
                    debug!("forward-agent denied by policy");
                    if req.want_reply {
                        let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                    }
                    continue;
                }
                // Unix-socket based: on non-unix targets the
                // feature does not exist — reply Failure exactly
                // like a policy denial.
                #[cfg(not(unix))]
                {
                    debug!("forward-agent unsupported on this platform");
                    if req.want_reply {
                        let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                    }
                    continue;
                }
                // Allocate a per-session socket in the OS temporary
                // directory, honoring the operator's TMPDIR setting.
                // The listener guard removes its socket on teardown.
                #[cfg(unix)]
                {
                    // A repeated request for this session is idempotent:
                    // keep the already-bound listener and path. Rebinding
                    // would let the old listener guard unlink the new one.
                    if let (Some(sock_path), Some(listener)) =
                        (&forwarded_agent_sock, &agent_listener_task)
                    {
                        if !listener.is_finished() {
                            debug!(path = %sock_path.display(), "agent listener already active");
                            if req.want_reply {
                                let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
                            }
                            continue;
                        }
                    }

                    // A listener that exited is never reused. Dropping its
                    // guard removes the stale path before a unique replacement
                    // is bound.
                    drop(agent_listener_task.take());
                    forwarded_agent_sock = None;

                    let sock_path = unique_agent_socket_path(handle.local_id);
                    let listener = match crate::agent::bind_agent_listener(&sock_path) {
                        Ok(listener) => listener,
                        Err(e) => {
                            warn!(error = %e, "agent listener bind failed");
                            if req.want_reply {
                                let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                            }
                            continue;
                        }
                    };
                    let mux_for_listener = mux.clone();
                    let cleanup_path = sock_path.clone();
                    let task = tokio::spawn(async move {
                        if let Err(e) =
                            crate::agent::run_bound_agent_listener(mux_for_listener, listener).await
                        {
                            warn!(error = %e, "agent listener ended");
                        }
                    });
                    let listener_guard = AbortAgentListenerOnDrop {
                        task,
                        path: cleanup_path,
                    };
                    forwarded_agent_sock = Some(sock_path);
                    agent_listener_task = Some(listener_guard);
                    if req.want_reply {
                        let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
                    }
                    continue;
                }
            }
            "exec" => {
                let exec = ExecRequest::decode(&req.params)?;
                if !allow.permits(&exec.command) {
                    if req.want_reply {
                        mux.reply_failure(handle.remote_id.expect("opened channel has remote_id"))
                            .await?;
                    }
                    debug!(command = %exec.command, "exec denied by allow-list");
                    let _ = mux.send_close(handle.local_id).await;
                    if let Some(t) = agent_listener_task {
                        t.abort();
                    }
                    return Err(SessionError::Denied(exec.command));
                }
                if req.want_reply {
                    mux.reply_success(handle.remote_id.expect("opened channel has remote_id"))
                        .await?;
                }
                let res = run_exec(mux, handle, exec, forwarded_agent_sock.clone()).await;
                if let Some(t) = agent_listener_task {
                    t.abort();
                }
                if let Some(p) = forwarded_agent_sock {
                    let _ = std::fs::remove_file(&p);
                }
                return res;
            }
            "pty-req" => {
                // v1.8.1: PTY shell support.
                //
                // Validate that the operator has enabled shell access.
                // The pty-shell Cargo feature ALSO has to be compiled
                // in; if not, run_shell_session is unavailable and
                // we fall through to the unsupported branch.
                if !cfg.allow_shell {
                    debug!("pty-req denied: [shell] enable = false");
                    if req.want_reply {
                        let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                    }
                    let _ = mux.send_close(handle.local_id).await;
                    if let Some(t) = agent_listener_task {
                        t.abort();
                    }
                    return Err(SessionError::UnsupportedRequest(
                        "pty-req (shell disabled)".into(),
                    ));
                }

                #[cfg(feature = "pty-shell")]
                {
                    // Reply OK to the pty-req now; run_shell_session
                    // will consume the next request (shell or exec)
                    // and stream I/O until the child exits.
                    //
                    // We re-inject the consumed pty-req at the front
                    // of the queue conceptually by reusing the
                    // handle: run_shell_session expects pty-req to
                    // be the FIRST recv. Since we already consumed
                    // it, we hand off the parsed PtyRequest directly.
                    use evelin_channel::params::PtyRequest;
                    let pty_req = match PtyRequest::decode(&req.params) {
                        Ok(p) => p,
                        Err(e) => {
                            warn!(error = %e, "pty-req decode failed");
                            if req.want_reply {
                                let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                            }
                            let _ = mux.send_close(handle.local_id).await;
                            if let Some(t) = agent_listener_task {
                                t.abort();
                            }
                            return Err(SessionError::UnsupportedRequest(format!(
                                "pty-req decode: {e}"
                            )));
                        }
                    };
                    if req.want_reply {
                        let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
                    }
                    let res = crate::pty_shell::run_shell_session_with_pty_req(
                        mux,
                        handle,
                        pty_req,
                        cfg.shell_command.clone(),
                        cfg.shell_args.clone(),
                        cfg.shell_login_user.clone(),
                    )
                    .await;
                    if let Some(t) = agent_listener_task {
                        t.abort();
                    }
                    return res.map_err(|e| SessionError::Pty(e.to_string()));
                }
                #[cfg(not(feature = "pty-shell"))]
                {
                    warn!("pty-req received but server was not built with pty-shell feature");
                    if req.want_reply {
                        let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                    }
                    let _ = mux.send_close(handle.local_id).await;
                    if let Some(t) = agent_listener_task {
                        t.abort();
                    }
                    return Err(SessionError::UnsupportedRequest(
                        "pty-req (build without pty-shell)".into(),
                    ));
                }
            }
            other => {
                warn!(request = %other, "unsupported session request");
                if req.want_reply {
                    let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                }
                let _ = mux.send_close(handle.local_id).await;
                if let Some(t) = agent_listener_task {
                    t.abort();
                }
                return Err(SessionError::UnsupportedRequest(other.to_string()));
            }
        }
    }
    // Hit the request cap.
    if let Some(t) = agent_listener_task {
        t.abort();
    }
    let _ = mux.send_close(handle.local_id).await;
    Err(SessionError::ClientGone)
}

async fn run_exec(
    mux: Mux,
    mut handle: ChannelHandle,
    exec: ExecRequest,
    forwarded_agent_sock: Option<std::path::PathBuf>,
) -> Result<(), SessionError> {
    let argv = split_command(&exec.command);
    if argv.is_empty() {
        return Err(SessionError::EmptyCommand);
    }
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(sock) = forwarded_agent_sock {
        cmd.env("EVELIN_AUTH_SOCK", sock);
    }
    let mut child = cmd.spawn()?;

    let stdout = child.stdout.take().expect("piped");
    let stderr = child.stderr.take().expect("piped");
    let mut stdin = child.stdin.take();

    let local_id = handle.local_id;
    // The owning exec future cancels all pipe tasks on any early return or
    // cancellation, so they cannot retain this channel independently.
    let mut io_tasks = tokio::task::JoinSet::new();

    // Forward client->process stdin in a task; the channel's
    // data_rx becomes the process's stdin.
    let stdin_task = io_tasks.spawn(async move {
        let mut data_rx = handle.data_rx;
        if let Some(mut stdin) = stdin.take() {
            while let Some(chunk) = data_rx.recv().await {
                if stdin.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            // Closing stdin signals EOF to the child.
        }
    });

    // Forward stdout to the channel.
    let mux_stdout = mux.clone();
    io_tasks.spawn(async move {
        let mut buf = vec![0u8; 8 * 1024];
        let mut r = stdout;
        loop {
            match r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if mux_stdout.send_data(local_id, &buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Forward stderr similarly. v0.1 muxes stderr in-band with
    // stdout; v0.2 will introduce an extended-data channel like
    // SSH's `extended_data type=stderr`.
    let mux_stderr = mux.clone();
    io_tasks.spawn(async move {
        let mut buf = vec![0u8; 8 * 1024];
        let mut r = stderr;
        loop {
            match r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if mux_stderr.send_data(local_id, &buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let exit_status = tokio::select! {
        status = child.wait() => status?,
        _ = &mut handle.closed_rx => {
            // Terminate and reap only this directly owned child. This does
            // not claim supervision of jobs that detached from the command.
            child.kill().await?;
            return Err(SessionError::ClientGone);
        }
    };
    // The client may leave input open after a noninteractive command exits.
    // Cancel its stdin task while preserving ordinary stdout/stderr draining.
    stdin_task.abort();
    while !io_tasks.is_empty() {
        tokio::select! {
            _ = &mut handle.closed_rx => return Err(SessionError::ClientGone),
            _ = io_tasks.join_next() => {}
        }
    }

    let code = exit_status.code().unwrap_or(-1);
    let exit_msg = ExitStatus { code };
    mux.send_request(local_id, "exit-status", false, exit_msg.encode())
        .await?;
    mux.send_eof(local_id).await?;
    mux.send_close(local_id).await?;
    Ok(())
}

/// Split a command string into argv. v0.1 uses simple
/// whitespace splitting — there is intentionally no shell
/// metacharacter interpretation. Commands with shell-quoting
/// needs should pass them as multiple args (which the wire
/// format would need to be extended to support — out of scope
/// for v0.1's exec-with-allow-list use case).
pub fn split_command(s: &str) -> Vec<String> {
    s.split_ascii_whitespace().map(str::to_string).collect()
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("evelin error: {0}")]
    Evelin(#[from] evelin_core::Error),
    #[error("mux error: {0}")]
    Mux(#[from] evelin_channel::MuxError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("client closed before request")]
    ClientGone,
    #[error("command denied by allow-list: {0}")]
    Denied(String),
    #[error("unsupported session request: {0}")]
    UnsupportedRequest(String),
    #[error("empty command")]
    EmptyCommand,
    #[error("pty error: {0}")]
    Pty(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn forwarded_agent_socket_uses_the_configured_temporary_directory() {
        let first = unique_agent_socket_path(7);
        let second = unique_agent_socket_path(7);
        assert_eq!(first.parent(), Some(std::env::temp_dir().as_path()));
        assert_ne!(first, second);
    }

    #[test]
    fn allow_list_denies_by_default() {
        let a = AllowList::strict_default();
        assert!(!a.permits("/bin/ls"));
        assert!(!a.permits("echo hello"));
    }

    #[test]
    fn allow_list_permits_listed_argv0() {
        let a = AllowList {
            commands: vec!["/bin/echo".into(), "uptime".into()],
        };
        assert!(a.permits("/bin/echo hello world"));
        assert!(a.permits("uptime"));
        assert!(!a.permits("/bin/sh -c 'rm -rf /'"));
        assert!(!a.permits("/bin/echox"));
    }

    #[test]
    fn split_command_strips_whitespace() {
        assert_eq!(
            split_command("  /bin/echo   hello  "),
            vec!["/bin/echo", "hello"]
        );
        assert_eq!(split_command(""), Vec::<String>::new());
    }
}
