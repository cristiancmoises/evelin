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
use evelin_channel::params::{ExitStatus, PtyRequest, WindowChange};
use evelin_channel::{ChannelHandle, Mux};
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(20);
const TERM_GRACE: Duration = Duration::from_millis(400);
const KILL_SETTLE_GRACE: Duration = Duration::from_secs(1);
const CHILD_TEARDOWN_WAIT: Duration = Duration::from_secs(3);
const INPUT_BACKPRESSURE_GRACE: Duration = Duration::from_secs(2);
const READER_EOF_GRACE: Duration = Duration::from_secs(1);
const OUTPUT_STALL_GRACE: Duration = Duration::from_secs(5);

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

/// Abort a detached Tokio task if its owning PTY session future is
/// cancelled. `JoinHandle` detaches on drop, which is the wrong
/// lifecycle for a per-channel output pump.
struct AbortTaskOnDrop(tokio::task::AbortHandle);

impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Keep the accepted mux channel owned by the complete PTY session
/// future. Cancellation at any await closes the peer channel through
/// the mux's reserved, ordered control capacity.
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

struct NotifyThreadDoneOnDrop(Option<tokio::sync::oneshot::Sender<()>>);

impl Drop for NotifyThreadDoneOnDrop {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

/// Owns a child until its supervisor has completed a normal wait. If
/// supervisor startup fails or the supervisor unwinds, dropping this
/// guard terminates and reaps the already-spawned child instead of
/// leaving it detached from the PTY session lifecycle.
struct KillAndReapChildOnDrop {
    child: Option<Box<dyn portable_pty::Child + Send + Sync>>,
}

impl KillAndReapChildOnDrop {
    fn new(child: Box<dyn portable_pty::Child + Send + Sync>) -> Self {
        Self { child: Some(child) }
    }

    fn child_mut(&mut self) -> &mut (dyn portable_pty::Child + Send + Sync) {
        self.child
            .as_deref_mut()
            .expect("supervisor child guard is armed")
    }

    fn disarm(&mut self) {
        let _ = self.child.take();
    }
}

impl Drop for KillAndReapChildOnDrop {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_deref_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ChildResult {
    code: i32,
    teardown_complete: bool,
}

#[derive(Debug)]
struct ChildProcessIdentity {
    process_id: Option<u32>,
    #[cfg(target_os = "linux")]
    start_time: Option<u64>,
    #[cfg(target_os = "linux")]
    leader_pidfd: Option<rustix::fd::OwnedFd>,
}

fn capture_child_identity(process_id: Option<u32>) -> ChildProcessIdentity {
    #[cfg(target_os = "linux")]
    let leader_pidfd = process_id
        .and_then(|raw| unix_pid(Some(raw)))
        .and_then(|pid| {
            rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()
        });
    #[cfg(target_os = "linux")]
    let start_time = process_id.and_then(|raw| {
        read_linux_proc_stat(raw)
            .ok()
            .flatten()
            .filter(|stat| stat.process_id == raw && stat.session == raw)
            .map(|stat| stat.start_time)
    });

    ChildProcessIdentity {
        process_id,
        #[cfg(target_os = "linux")]
        start_time,
        #[cfg(target_os = "linux")]
        leader_pidfd,
    }
}

/// Spawn the sole owner of the portable-pty child. On Linux it keeps
/// the session leader unreaped (and therefore its numeric SID
/// reserved) until every live member has been addressed through a
/// validated pidfd. A disconnected command channel is cancellation.
type ChildSupervisorChannels = (
    mpsc::Sender<Option<u32>>,
    tokio::sync::oneshot::Receiver<ChildResult>,
    tokio::sync::oneshot::Receiver<()>,
);

type SupervisorJob = Box<dyn FnOnce() + Send + 'static>;

fn spawn_child_supervisor(
    child: Box<dyn portable_pty::Child + Send + Sync>,
    identity: ChildProcessIdentity,
) -> Result<ChildSupervisorChannels, PtyError> {
    spawn_child_supervisor_with(child, identity, |job| {
        std::thread::Builder::new()
            .name("evelin-pty-child-supervisor".into())
            .spawn(job)
            .map(|_| ())
    })
}

fn spawn_child_supervisor_with<F>(
    child: Box<dyn portable_pty::Child + Send + Sync>,
    identity: ChildProcessIdentity,
    spawn: F,
) -> Result<ChildSupervisorChannels, PtyError>
where
    F: FnOnce(SupervisorJob) -> std::io::Result<()>,
{
    let (terminate_tx, terminate_rx) = mpsc::channel::<Option<u32>>();
    let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<ChildResult>();
    let (supervisor_done_tx, supervisor_done_rx) = tokio::sync::oneshot::channel::<()>();
    let child = KillAndReapChildOnDrop::new(child);

    let job: SupervisorJob = Box::new(move || {
        let _done = NotifyThreadDoneOnDrop(Some(supervisor_done_tx));
        // Move the guard into a local declared after `_done`, so its
        // kill/reap fallback completes before the done notification
        // is emitted during unwinding.
        let mut child = child;
        #[cfg(target_os = "linux")]
        let result = supervise_linux_child(child.child_mut(), &identity, &terminate_rx);
        #[cfg(not(target_os = "linux"))]
        let result = supervise_portable_child(child.child_mut(), &terminate_rx);
        // Both supervisor implementations have synchronously reaped
        // the child before returning.
        child.disarm();
        let _ = exit_tx.send(result);
    });
    spawn(job)
        .map_err(|error| PtyError::Backend(format!("spawn PTY child supervisor: {error}")))?;

    Ok((terminate_tx, exit_rx, supervisor_done_rx))
}

#[cfg(unix)]
fn unix_pid(raw: Option<u32>) -> Option<rustix::process::Pid> {
    raw.and_then(|pid| i32::try_from(pid).ok())
        .and_then(rustix::process::Pid::from_raw)
}

#[cfg(unix)]
fn configure_master_nonblocking(master: &dyn MasterPty) -> Result<(), PtyError> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};

    let fd = master
        .as_raw_fd()
        .ok_or_else(|| PtyError::Backend("PTY master has no Unix file descriptor".into()))?;
    let current = fcntl(fd, FcntlArg::F_GETFL)
        .map_err(|error| PtyError::Backend(format!("PTY get flags: {error}")))?;
    let flags = OFlag::from_bits_truncate(current);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))
        .map_err(|error| PtyError::Backend(format!("PTY set nonblocking: {error}")))?;
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
#[derive(Debug)]
struct ProcessGroupTargets {
    identity: ChildProcessIdentity,
    fallback_process_id: Option<u32>,
    groups: Vec<u32>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct LinuxProcStat {
    process_id: u32,
    state: char,
    process_group: u32,
    session: u32,
    start_time: u64,
}

#[cfg(target_os = "linux")]
fn parse_linux_proc_stat(stat: &str) -> Option<LinuxProcStat> {
    // /proc/PID/stat starts with `pid (comm)`. `comm` may contain
    // spaces or ')', so parse PID before the first " (" and fields
    // after the final closing parenthesis.
    let (process_id, _) = stat.split_once(" (")?;
    let (_, fields) = stat.rsplit_once(") ")?;
    let fields: Vec<&str> = fields.split_whitespace().collect();
    Some(LinuxProcStat {
        process_id: process_id.parse().ok()?,
        state: fields.first()?.chars().next()?,
        process_group: fields.get(2)?.parse().ok()?,
        session: fields.get(3)?.parse().ok()?,
        // starttime is field 22; `fields[0]` is field 3 (state).
        start_time: fields.get(19)?.parse().ok()?,
    })
}

#[cfg(target_os = "linux")]
fn read_linux_proc_stat(process_id: u32) -> Result<Option<LinuxProcStat>, ()> {
    match std::fs::read_to_string(format!("/proc/{process_id}/stat")) {
        Ok(stat) => parse_linux_proc_stat(&stat).map(Some).ok_or(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

#[cfg(target_os = "linux")]
fn linux_visible_process_stats() -> Result<Vec<LinuxProcStat>, ()> {
    let entries = std::fs::read_dir("/proc").map_err(|_| ())?;
    let mut stats = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ())?;
        let Ok(process_id) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        match std::fs::read_to_string(entry.path().join("stat")) {
            Ok(stat) => {
                let parsed = parse_linux_proc_stat(&stat).ok_or(())?;
                if parsed.process_id != process_id {
                    return Err(());
                }
                stats.push(parsed);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(()),
        }
    }
    Ok(stats)
}

#[cfg(target_os = "linux")]
fn linux_identity_is_anchored(identity: &ChildProcessIdentity) -> bool {
    let (Some(process_id), Some(start_time), Some(_)) = (
        identity.process_id,
        identity.start_time,
        identity.leader_pidfd.as_ref(),
    ) else {
        return false;
    };
    matches!(
        read_linux_proc_stat(process_id),
        Ok(Some(stat))
            if stat.process_id == process_id
                && stat.session == process_id
                && stat.start_time == start_time
    )
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct LinuxProcessTarget {
    pidfd: rustix::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
fn linux_session_targets(identity: &ChildProcessIdentity) -> Result<Vec<LinuxProcessTarget>, ()> {
    if !linux_identity_is_anchored(identity) {
        return Err(());
    }
    let session_id = identity.process_id.ok_or(())?;
    let mut targets = Vec::new();
    for before in linux_visible_process_stats()?
        .into_iter()
        .filter(|stat| stat.session == session_id && !matches!(stat.state, 'Z' | 'X'))
    {
        let Some(pid) = unix_pid(Some(before.process_id)) else {
            return Err(());
        };
        let pidfd = match rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()) {
            Ok(pidfd) => pidfd,
            Err(error) if error == rustix::io::Errno::SRCH => continue,
            Err(_) => return Err(()),
        };
        let Some(after) = read_linux_proc_stat(before.process_id)? else {
            continue;
        };
        if before.process_id != after.process_id
            || before.start_time != after.start_time
            || after.session != session_id
            || matches!(after.state, 'Z' | 'X')
        {
            continue;
        }
        targets.push(LinuxProcessTarget { pidfd });
    }
    if !linux_identity_is_anchored(identity) {
        return Err(());
    }
    Ok(targets)
}

#[cfg(target_os = "linux")]
fn signal_linux_session_once(
    identity: &ChildProcessIdentity,
    signal: rustix::process::Signal,
) -> Result<bool, ()> {
    let targets = linux_session_targets(identity)?;
    let empty = targets.is_empty();
    for target in targets {
        match rustix::process::pidfd_send_signal(&target.pidfd, signal) {
            Ok(()) => {}
            Err(error) if error == rustix::io::Errno::SRCH => {}
            Err(_) => return Err(()),
        }
    }
    Ok(empty)
}

#[cfg(target_os = "linux")]
fn converge_linux_session(
    identity: &ChildProcessIdentity,
    signal: rustix::process::Signal,
    grace: Duration,
) -> bool {
    let deadline = Instant::now() + grace;
    let mut consecutive_empty_scans = 0;
    loop {
        match signal_linux_session_once(identity, signal) {
            Ok(true) => {
                consecutive_empty_scans += 1;
                if consecutive_empty_scans >= 2 {
                    return true;
                }
            }
            Ok(false) => consecutive_empty_scans = 0,
            Err(()) => return false,
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(CHILD_POLL_INTERVAL);
    }
}

#[cfg(target_os = "linux")]
fn cleanup_linux_session(identity: &ChildProcessIdentity) -> bool {
    if converge_linux_session(identity, rustix::process::Signal::Term, TERM_GRACE) {
        return true;
    }
    converge_linux_session(identity, rustix::process::Signal::Kill, KILL_SETTLE_GRACE)
}

#[cfg(target_os = "linux")]
fn linux_child_exit_observed(identity: &ChildProcessIdentity) -> Result<bool, ()> {
    use rustix::fd::AsFd;
    use rustix::process::{WaitId, WaitidOptions};

    if !linux_identity_is_anchored(identity) {
        return Err(());
    }
    let leader_pidfd = identity.leader_pidfd.as_ref().ok_or(())?;
    rustix::process::waitid(
        WaitId::PidFd(leader_pidfd.as_fd()),
        WaitidOptions::EXITED | WaitidOptions::NOHANG | WaitidOptions::NOWAIT,
    )
    .map(|status| status.is_some())
    .map_err(|_| ())
}

fn reap_child(child: &mut dyn portable_pty::Child) -> i32 {
    child
        .wait()
        .map(|status| status.exit_code() as i32)
        .unwrap_or(-1)
}

#[cfg(target_os = "linux")]
fn supervise_linux_child(
    child: &mut dyn portable_pty::Child,
    identity: &ChildProcessIdentity,
    terminate_rx: &mpsc::Receiver<Option<u32>>,
) -> ChildResult {
    if !linux_identity_is_anchored(identity) {
        let _ = child.kill();
        return ChildResult {
            code: reap_child(child),
            teardown_complete: false,
        };
    }

    let terminate_requested = loop {
        match linux_child_exit_observed(identity) {
            Ok(true) => break false,
            Ok(false) => {}
            Err(()) => {
                let _ = child.kill();
                return ChildResult {
                    code: reap_child(child),
                    teardown_complete: false,
                };
            }
        }
        match terminate_rx.recv_timeout(CHILD_POLL_INTERVAL) {
            Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => break true,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };

    let teardown_complete = cleanup_linux_session(identity);
    if terminate_requested && !teardown_complete {
        // The direct Child handle remains unreaped, so this fallback
        // cannot hit a recycled PID. Never use a numeric descendant
        // or process-group fallback on Linux.
        let _ = child.kill();
    }
    ChildResult {
        code: reap_child(child),
        teardown_complete,
    }
}

#[cfg(not(target_os = "linux"))]
fn supervise_portable_child(
    child: &mut dyn portable_pty::Child,
    terminate_rx: &mpsc::Receiver<Option<u32>>,
) -> ChildResult {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return ChildResult {
                    code: status.exit_code() as i32,
                    teardown_complete: true,
                };
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                return ChildResult {
                    code: reap_child(child),
                    teardown_complete: false,
                };
            }
        }
        match terminate_rx.recv_timeout(CHILD_POLL_INTERVAL) {
            Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.kill();
                return ChildResult {
                    code: reap_child(child),
                    teardown_complete: true,
                };
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn capture_process_group_targets(
    identity: ChildProcessIdentity,
    foreground_process_group: Option<u32>,
) -> ProcessGroupTargets {
    // portable-pty's Unix backend calls setsid() immediately
    // before exec, so the spawned child PID is also the dedicated
    // session/process-group id. Retain the preexisting numeric group
    // fallback only on non-Linux Unix targets; Linux uses pidfds.
    let mut groups = Vec::new();
    let fallback_process_id = identity.process_id;
    if let Some(process_id) = identity.process_id {
        groups.push(process_id);
    }
    if let Some(foreground_process_group) = foreground_process_group {
        groups.push(foreground_process_group);
    }
    groups.sort_unstable();
    groups.dedup();
    ProcessGroupTargets {
        identity,
        fallback_process_id,
        groups,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn refresh_process_group_targets(targets: &mut ProcessGroupTargets) {
    let _ = targets;
}

#[cfg(all(unix, not(target_os = "linux")))]
fn signal_process_group_targets(
    targets: &mut ProcessGroupTargets,
    signal: rustix::process::Signal,
) {
    refresh_process_group_targets(targets);
    let mut child_group_signaled = false;
    for group in &targets.groups {
        let Some(pid) = unix_pid(Some(*group)) else {
            continue;
        };
        if rustix::process::kill_process_group(pid, signal).is_ok()
            && Some(*group) == targets.identity.process_id
        {
            child_group_signaled = true;
        }
    }
    // If the original group lookup races with an unusual backend,
    // fall back to signaling the child itself.
    if !child_group_signaled {
        if let Some(pid) = unix_pid(targets.fallback_process_id) {
            let _ = rustix::process::kill_process(pid, signal);
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_group_targets_exist(targets: &mut ProcessGroupTargets) -> bool {
    refresh_process_group_targets(targets);
    targets.groups.iter().any(|group| {
        let Some(pid) = unix_pid(Some(*group)) else {
            return false;
        };
        match rustix::process::test_kill_process_group(pid) {
            Ok(()) => true,
            Err(err) if err == rustix::io::Errno::SRCH => false,
            // EPERM still proves that a process exists. Treat other
            // transient errors conservatively and continue teardown.
            Err(_) => true,
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn poll_child_exit(child: &mut dyn portable_pty::Child) -> Option<i32> {
    match child.try_wait() {
        Ok(Some(status)) => Some(status.exit_code() as i32),
        Ok(None) | Err(_) => None,
    }
}

/// Terminate a disconnected PTY child and reap the direct child.
/// On Unix the whole dedicated process group receives TERM and,
/// after a bounded grace period, KILL. This catches resistant
/// descendants rather than only the top-level shell.
#[cfg(not(target_os = "linux"))]
fn terminate_child_and_reap(
    child: &mut dyn portable_pty::Child,
    identity: ChildProcessIdentity,
    foreground_process_group: Option<u32>,
) -> ChildResult {
    let identity_has_no_process_id = identity.process_id.is_none();
    #[cfg(unix)]
    let mut process_groups = capture_process_group_targets(identity, foreground_process_group);
    #[cfg(unix)]
    signal_process_group_targets(&mut process_groups, rustix::process::Signal::Term);
    #[cfg(unix)]
    if identity_has_no_process_id {
        // portable-pty reports a PID on Unix, but retain a direct
        // child fallback instead of turning a backend regression into
        // an unkillable supervisor wait.
        let _ = child.kill();
    }

    #[cfg(not(unix))]
    let _ = child.kill();

    let mut exit_code = None;
    let term_deadline = Instant::now() + TERM_GRACE;
    while Instant::now() < term_deadline {
        if exit_code.is_none() {
            exit_code = poll_child_exit(child);
        }

        #[cfg(unix)]
        if exit_code.is_some() && !process_group_targets_exist(&mut process_groups) {
            return ChildResult {
                code: exit_code.unwrap_or(-1),
                teardown_complete: true,
            };
        }
        #[cfg(not(unix))]
        if exit_code.is_some() {
            return ChildResult {
                code: exit_code.unwrap_or(-1),
                teardown_complete: true,
            };
        }

        std::thread::sleep(CHILD_POLL_INTERVAL);
    }

    #[cfg(unix)]
    signal_process_group_targets(&mut process_groups, rustix::process::Signal::Kill);
    #[cfg(not(unix))]
    let _ = child.kill();

    let kill_deadline = Instant::now() + KILL_SETTLE_GRACE;
    while Instant::now() < kill_deadline {
        if exit_code.is_none() {
            exit_code = poll_child_exit(child);
        }

        #[cfg(unix)]
        if exit_code.is_some() && !process_group_targets_exist(&mut process_groups) {
            return ChildResult {
                code: exit_code.unwrap_or(-1),
                teardown_complete: true,
            };
        }
        #[cfg(not(unix))]
        if exit_code.is_some() {
            return ChildResult {
                code: exit_code.unwrap_or(-1),
                teardown_complete: true,
            };
        }

        std::thread::sleep(CHILD_POLL_INTERVAL);
    }

    // SIGKILL has already been issued. wait() is required to reap
    // the direct child; it runs only on this supervisor thread, and
    // the async session has its own bounded wait for the supervisor.
    let code = exit_code.unwrap_or_else(|| {
        child
            .wait()
            .map(|status| status.exit_code() as i32)
            .unwrap_or(-1)
    });

    ChildResult {
        code,
        teardown_complete: false,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn terminate_lingering_process_group_sync(
    identity: ChildProcessIdentity,
    foreground_process_group: Option<u32>,
) -> bool {
    let mut process_groups = capture_process_group_targets(identity, foreground_process_group);
    if !process_group_targets_exist(&mut process_groups) {
        return true;
    }

    signal_process_group_targets(&mut process_groups, rustix::process::Signal::Term);
    let deadline = Instant::now() + TERM_GRACE;
    while Instant::now() < deadline {
        if !process_group_targets_exist(&mut process_groups) {
            return true;
        }
        std::thread::sleep(CHILD_POLL_INTERVAL);
    }

    signal_process_group_targets(&mut process_groups, rustix::process::Signal::Kill);
    let deadline = Instant::now() + KILL_SETTLE_GRACE;
    while Instant::now() < deadline {
        if !process_group_targets_exist(&mut process_groups) {
            return true;
        }
        std::thread::sleep(CHILD_POLL_INTERVAL);
    }
    false
}

#[cfg(not(target_os = "linux"))]
async fn terminate_lingering_process_group(
    identity: ChildProcessIdentity,
    foreground_process_group: Option<u32>,
) -> bool {
    #[cfg(unix)]
    {
        tokio::task::spawn_blocking(move || {
            terminate_lingering_process_group_sync(identity, foreground_process_group)
        })
        .await
        .unwrap_or(false)
    }

    #[cfg(not(unix))]
    {
        let _ = (identity, foreground_process_group);
        true
    }
}

async fn receive_shell_or_exec(
    mux: &Mux,
    handle: &mut ChannelHandle,
) -> Result<(Option<String>, bool), PtyError> {
    let next = handle
        .request_rx
        .recv()
        .await
        .ok_or_else(|| PtyError::Backend("client gone before shell/exec".into()))?;
    let exec_cmd = match next.request_type.as_str() {
        "shell" => None,
        "exec" => {
            let request = evelin_channel::params::ExecRequest::decode(&next.params)
                .map_err(|e| PtyError::Backend(format!("exec decode: {e}")))?;
            Some(request.command)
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
    Ok((exec_cmd, next.want_reply))
}

/// Allocate, spawn, and drive the lifecycle shared by both PTY
/// entry points. No session/idle timeout is imposed: the bounded
/// deadlines below begin only after child exit or peer EOF/Close.
async fn drive_pty_session(
    mux: Mux,
    mut handle: ChannelHandle,
    pty_req: PtyRequest,
    command: CommandBuilder,
    reply_to_start: bool,
) -> Result<(), PtyError> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: pty_req.rows,
            cols: pty_req.cols,
            pixel_width: pty_req.pixel_w,
            pixel_height: pty_req.pixel_h,
        })
        .map_err(|e| PtyError::Backend(format!("openpty: {e}")))?;

    #[cfg(unix)]
    configure_master_nonblocking(pair.master.as_ref())?;

    let child = pair
        .slave
        .spawn_command(command)
        .map_err(|e| PtyError::Backend(format!("spawn: {e}")))?;
    drop(pair.slave);
    let process_id = child.process_id();
    let child_identity = capture_child_identity(process_id);
    // Establish child ownership before the first post-spawn await.
    // Any cancellation or early error below drops terminate_tx;
    // the supervisor interprets that as a teardown request.
    let (terminate_tx, mut exit_rx, mut supervisor_done_rx) =
        spawn_child_supervisor(child, child_identity)?;

    if reply_to_start {
        let _ = mux.reply_success(handle.remote_id.unwrap_or(0)).await;
    }

    // Reader: PTY master -> bounded mpsc -> async mux writer.
    // reader_done differentiates a true PTY EOF from an output
    // pump that is merely backpressured.
    let mut master_reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| PtyError::Backend(format!("clone_reader: {e}")))?;
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
    let (reader_done_tx, mut reader_done_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 8192];
        loop {
            if out_tx.is_closed() {
                break;
            }
            match master_reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(CHILD_POLL_INTERVAL);
                }
                Err(_) => break,
            }
        }
        drop(master_reader);
        let _ = reader_done_tx.send(());
    });

    let mux_for_out = mux.clone();
    let local_id = handle.local_id;
    // A capacity-one edge notification is sufficient: the drain
    // watchdog only needs to know that progress occurred, not count
    // every chunk. Keeping this bounded avoids accumulating one
    // marker per chunk during a long-running high-output session.
    let (output_progress_tx, mut output_progress_rx) = tokio::sync::mpsc::channel::<()>(1);
    let mut out_task = tokio::spawn(async move {
        while let Some(chunk) = out_rx.recv().await {
            if mux_for_out.send_data(local_id, &chunk).await.is_err() {
                break;
            }
            let _ = output_progress_tx.try_send(());
        }
    });
    let _out_task_guard = AbortTaskOnDrop(out_task.abort_handle());

    // Writer: channel data -> blocking PTY master writer.
    let mut master_writer = pair
        .master
        .take_writer()
        .map_err(|e| PtyError::Backend(format!("take_writer: {e}")))?;
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
    let (writer_done_tx, mut writer_done_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        'input: while let Some(chunk) = in_rx.blocking_recv() {
            let mut written = 0;
            while written < chunk.len() {
                match master_writer.write(&chunk[written..]) {
                    Ok(0) => break 'input,
                    Ok(count) => written += count,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if in_rx.is_closed() {
                            break 'input;
                        }
                        std::thread::sleep(CHILD_POLL_INTERVAL);
                    }
                    Err(_) => break 'input,
                }
            }
            let _ = master_writer.flush();
        }
        drop(master_writer);
        let _ = writer_done_tx.send(());
    });

    let master_resize = pair.master;

    let mut peer_gone = false;
    let mut exit_code = -1;
    let mut teardown_complete = true;
    let mut terminal_error: Option<&'static str> = None;
    let mut pending_input: Option<Vec<u8>> = None;
    let mut input_backpressure_deadline = None;
    loop {
        tokio::select! {
            biased;

            result = &mut exit_rx => {
                match result {
                    Ok(result) => {
                        exit_code = result.code;
                        teardown_complete &= result.teardown_complete;
                    }
                    Err(_) => {
                        teardown_complete = false;
                    }
                }
                break;
            }

            _ = &mut handle.closed_rx => {
                peer_gone = true;
                break;
            }

            permit = in_tx.reserve(), if pending_input.is_some() => {
                match permit {
                    Ok(permit) => {
                        permit.send(pending_input.take().expect("guarded pending PTY input"));
                        input_backpressure_deadline = None;
                    }
                    Err(_) => {
                        peer_gone = true;
                        terminal_error = Some("PTY input writer stopped unexpectedly");
                        break;
                    }
                }
            }

            _ = async {
                if let Some(deadline) = input_backpressure_deadline.as_mut() {
                    std::pin::Pin::new(deadline).await;
                }
            }, if input_backpressure_deadline.is_some() => {
                peer_gone = true;
                terminal_error = Some("PTY input queue remained saturated");
                break;
            }

            data = handle.data_rx.recv(), if pending_input.is_none() => {
                match data {
                    Some(chunk) => {
                        pending_input = Some(chunk);
                        input_backpressure_deadline = Some(Box::pin(tokio::time::sleep(
                            INPUT_BACKPRESSURE_GRACE,
                        )));
                    }
                    None => {
                        peer_gone = true;
                        break;
                    }
                }
            }

            request = handle.request_rx.recv() => {
                let Some(request) = request else {
                    peer_gone = true;
                    break;
                };
                match request.request_type.as_str() {
                    "window-change" => {
                        if let Ok(change) = WindowChange::decode(&request.params) {
                            let _ = master_resize.resize(PtySize {
                                rows: change.rows,
                                cols: change.cols,
                                pixel_width: change.pixel_w,
                                pixel_height: change.pixel_h,
                            });
                        }
                    }
                    "signal" => {
                        // Preserve the existing protocol behavior. Peer
                        // disconnect uses the explicit supervisor path.
                    }
                    _ => {
                        if request.want_reply {
                            let _ = mux.reply_failure(handle.remote_id.unwrap_or(0)).await;
                        }
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    let foreground_process_group = master_resize
        .process_group_leader()
        .and_then(|group| u32::try_from(group).ok());
    #[cfg(not(unix))]
    let foreground_process_group = None;

    // Closing every owned input/master handle is part of EOF
    // teardown. The reader clone remains only long enough to drain
    // final output; group termination closes the slave side.
    drop(pending_input);
    drop(in_tx);
    drop(master_resize);

    if peer_gone {
        let _ = terminate_tx.send(foreground_process_group);
        match tokio::time::timeout(CHILD_TEARDOWN_WAIT, &mut exit_rx).await {
            Ok(Ok(result)) => {
                exit_code = result.code;
                teardown_complete &= result.teardown_complete;
            }
            Ok(Err(_)) | Err(_) => {
                teardown_complete = false;
            }
        }
    }
    drop(terminate_tx);
    if !matches!(
        tokio::time::timeout(CHILD_TEARDOWN_WAIT, &mut supervisor_done_rx).await,
        Ok(Ok(()))
    ) {
        teardown_complete = false;
    }

    // Drain normal output for as long as it is making progress. This
    // avoids the old absolute deadline, which truncated large output
    // on a healthy but slow connection, while still bounding a pump
    // that is genuinely wedged after the terminal session event.
    let output_stall = tokio::time::sleep(OUTPUT_STALL_GRACE);
    tokio::pin!(output_stall);
    let mut output_task_complete = false;
    let mut output_progress_open = true;
    loop {
        tokio::select! {
            biased;

            result = &mut out_task => {
                output_task_complete = true;
                if result.is_err() {
                    terminal_error.get_or_insert("PTY output task failed");
                }
                break;
            }

            progress = output_progress_rx.recv(), if output_progress_open => {
                match progress {
                    Some(()) => {
                        output_stall.as_mut().reset(
                            tokio::time::Instant::now() + OUTPUT_STALL_GRACE,
                        );
                    }
                    None => output_progress_open = false,
                }
            }

            _ = &mut handle.closed_rx, if !peer_gone => {
                terminal_error.get_or_insert("peer disconnected during PTY output drain");
                break;
            }

            _ = &mut output_stall => {
                terminal_error.get_or_insert("PTY output drain made no progress");
                break;
            }
        }
    }
    if !output_task_complete {
        out_task.abort();
        let _ = out_task.await;
    }

    // Completion of the output task normally implies the reader has
    // already sent this signal and dropped out_tx. On abort, retain a
    // short independent proof that the blocking reader thread exited.
    if !matches!(
        tokio::time::timeout(READER_EOF_GRACE, &mut reader_done_rx).await,
        Ok(Ok(()))
    ) {
        teardown_complete = false;
    }
    if !matches!(
        tokio::time::timeout(READER_EOF_GRACE, &mut writer_done_rx).await,
        Ok(Ok(()))
    ) {
        teardown_complete = false;
    }

    let status = ExitStatus { code: exit_code };
    let _ = mux
        .send_request(handle.local_id, "exit-status", false, status.encode())
        .await;
    let _ = mux.send_eof(handle.local_id).await;
    let _ = mux.send_close(handle.local_id).await;
    if !teardown_complete {
        return Err(PtyError::Backend(
            "PTY process group persisted after SIGKILL or could not be verified gone".into(),
        ));
    }
    if let Some(error) = terminal_error {
        return Err(PtyError::Backend(error.into()));
    }
    Ok(())
}

fn shell_command_parts(
    shell_command: &str,
    shell_args: &[String],
    login_user: &str,
    exec_command: Option<&str>,
    su_program: &str,
) -> (String, Vec<String>) {
    if login_user.is_empty() {
        let args = match exec_command {
            Some(command) => vec!["-c".into(), command.into()],
            None => shell_args.to_vec(),
        };
        return (shell_command.into(), args);
    }

    // Keep every su option before the explicit end-of-options
    // boundary. Options placed after USER rely on GNU getopt
    // permutation and can instead become arguments to the target
    // shell under POSIXLY_CORRECT or a different su implementation.
    let mut args = vec!["--login".into(), "--shell".into(), shell_command.into()];
    if let Some(command) = exec_command {
        args.extend(["--command".into(), command.into()]);
    }
    args.extend(["--".into(), login_user.into()]);
    if exec_command.is_none() {
        args.extend(shell_args.iter().cloned());
    }
    (su_program.into(), args)
}

#[cfg(unix)]
fn normalized_login_user(login_user: &str) -> Result<String, PtyError> {
    use nix::unistd::{Uid, User};

    let user = match login_user.parse::<u32>() {
        Ok(raw_uid) => User::from_uid(Uid::from_raw(raw_uid)),
        Err(_) => User::from_name(login_user),
    }
    .map_err(|error| PtyError::Backend(format!("resolve login user: {error}")))?
    .ok_or_else(|| PtyError::Backend("configured login user does not exist".into()))?;
    Ok(user.name)
}

#[cfg(unix)]
fn trusted_su_program() -> Result<String, PtyError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const CANDIDATES: &[&str] = &[
        "/run/privileged/bin/su",
        "/run/current-system/profile/bin/su",
        "/usr/bin/su",
        "/bin/su",
    ];
    for candidate in CANDIDATES {
        let Ok(metadata) = std::fs::metadata(candidate) else {
            continue;
        };
        let mode = metadata.permissions().mode();
        if metadata.is_file() && metadata.uid() == 0 && mode & 0o111 != 0 && mode & 0o022 == 0 {
            return Ok((*candidate).into());
        }
    }
    Err(PtyError::Backend(
        "login_user requires a trusted root-owned su executable".into(),
    ))
}

fn build_pty_command(
    shell_command: &str,
    shell_args: &[String],
    login_user: &str,
    exec_command: Option<&str>,
    term: &str,
) -> Result<CommandBuilder, PtyError> {
    #[cfg(unix)]
    let (login_user, su_program) = if login_user.is_empty() {
        (String::new(), String::new())
    } else {
        (normalized_login_user(login_user)?, trusted_su_program()?)
    };
    #[cfg(not(unix))]
    let (login_user, su_program) = if login_user.is_empty() {
        (String::new(), String::new())
    } else {
        return Err(PtyError::Backend(
            "login_user is unsupported on this platform".into(),
        ));
    };
    let (program, args) = shell_command_parts(
        shell_command,
        shell_args,
        &login_user,
        exec_command,
        &su_program,
    );
    let mut command = CommandBuilder::new(program);
    for argument in args {
        command.arg(argument);
    }
    command.env("TERM", term);
    // portable-pty's default cwd lookup fails for service users whose
    // home is intentionally nonexistent. `su -` changes to the target
    // user's home during its normal login setup.
    command.cwd("/tmp");
    Ok(command)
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
    mux: Mux,
    mut handle: ChannelHandle,
    pty_req: PtyRequest,
    shell_command: String,
    shell_args: Vec<String>,
    login_user: String,
) -> Result<(), PtyError> {
    let _channel_guard = AbortMuxChannelOnDrop::new(&mux, handle.local_id);
    let (exec_cmd, want_reply) = receive_shell_or_exec(&mux, &mut handle).await?;

    // A non-empty login_user wraps the configured shell with
    // util-linux su using options before an explicit `--` boundary.
    // This requires the server to run as root so su can drop uid.
    let cmd = build_pty_command(
        &shell_command,
        &shell_args,
        &login_user,
        exec_cmd.as_deref(),
        &pty_req.term,
    )?;

    drive_pty_session(mux, handle, pty_req, cmd, want_reply).await
}

/// The first `InboundRequest` in the channel must be `pty-req`;
/// the second must be `shell` or `exec`. Anything else is
/// politely refused with a Failure reply.
pub async fn run_shell_session(
    mux: Mux,
    mut handle: ChannelHandle,
    shell_command: String,
    shell_args: Vec<String>,
) -> Result<(), PtyError> {
    let _channel_guard = AbortMuxChannelOnDrop::new(&mux, handle.local_id);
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

    let (exec_cmd, want_reply) = receive_shell_or_exec(&mux, &mut handle).await?;

    let cmd = build_pty_command(
        &shell_command,
        &shell_args,
        "",
        exec_cmd.as_deref(),
        &pty_req.term,
    )?;

    drive_pty_session(mux, handle, pty_req, cmd, want_reply).await
}

#[cfg(test)]
mod lifecycle_command_tests {
    use super::shell_command_parts;

    #[cfg(unix)]
    use std::sync::Arc;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[cfg(unix)]
    #[derive(Debug, Default)]
    struct FakeChildState {
        kill_calls: AtomicUsize,
        wait_calls: AtomicUsize,
    }

    #[cfg(unix)]
    #[derive(Clone, Debug)]
    struct FakeChild {
        state: Arc<FakeChildState>,
    }

    #[cfg(unix)]
    impl portable_pty::ChildKiller for FakeChild {
        fn kill(&mut self) -> std::io::Result<()> {
            self.state.kill_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
            Box::new(self.clone())
        }
    }

    #[cfg(unix)]
    impl portable_pty::Child for FakeChild {
        fn try_wait(&mut self) -> std::io::Result<Option<portable_pty::ExitStatus>> {
            Ok(None)
        }

        fn wait(&mut self) -> std::io::Result<portable_pty::ExitStatus> {
            self.state.wait_calls.fetch_add(1, Ordering::SeqCst);
            Ok(portable_pty::ExitStatus::with_exit_code(0))
        }

        fn process_id(&self) -> Option<u32> {
            None
        }
    }

    #[cfg(unix)]
    fn fake_child() -> (
        Box<dyn portable_pty::Child + Send + Sync>,
        Arc<FakeChildState>,
    ) {
        let state = Arc::new(FakeChildState::default());
        (
            Box::new(FakeChild {
                state: Arc::clone(&state),
            }),
            state,
        )
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_thread_start_failure_kills_and_reaps_child() {
        let (child, state) = fake_child();
        let result =
            super::spawn_child_supervisor_with(child, super::capture_child_identity(None), |job| {
                drop(job);
                Err(std::io::Error::other("injected thread startup failure"))
            });

        assert!(matches!(result, Err(super::PtyError::Backend(_))));
        assert_eq!(state.kill_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.wait_calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_panic_guard_kills_and_reaps_child() {
        let (child, state) = fake_child();
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _child = super::KillAndReapChildOnDrop::new(child);
            panic!("injected supervisor panic");
        }));

        assert!(unwind.is_err());
        assert_eq!(state.kill_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.wait_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn login_user_exec_keeps_the_exact_su_boundary() {
        let (program, args) = shell_command_parts(
            "/bin/fish",
            &["-l".into()],
            "service-user",
            Some("id"),
            "/trusted/su",
        );
        assert_eq!(program, "/trusted/su");
        assert_eq!(
            args,
            [
                "--login",
                "--shell",
                "/bin/fish",
                "--command",
                "id",
                "--",
                "service-user"
            ]
        );
    }

    #[test]
    fn empty_login_user_preserves_direct_shell_and_args() {
        let (program, args) = shell_command_parts("/bin/fish", &["-l".into()], "", None, "");
        assert_eq!(program, "/bin/fish");
        assert_eq!(args, ["-l"]);
    }

    #[test]
    fn login_user_interactive_shell_keeps_configured_shell_args() {
        let (program, args) = shell_command_parts(
            "/bin/fish",
            &["-l".into()],
            "service-user",
            None,
            "/trusted/su",
        );
        assert_eq!(program, "/trusted/su");
        assert_eq!(
            args,
            [
                "--login",
                "--shell",
                "/bin/fish",
                "--",
                "service-user",
                "-l"
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn numeric_login_user_is_resolved_through_the_account_database() {
        assert_eq!(
            super::normalized_login_user("0").expect("resolve uid 0"),
            "root"
        );
    }

    #[cfg(unix)]
    #[test]
    fn su_resolution_never_falls_back_to_a_relative_path() {
        let program = super::trusted_su_program().expect("trusted su program");
        assert!(std::path::Path::new(&program).is_absolute());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_stat_parser_preserves_the_process_identity_fields() {
        let process_id = std::process::id();
        let stat = super::read_linux_proc_stat(process_id)
            .expect("read /proc stat")
            .expect("current process stat exists");
        assert_eq!(stat.process_id, process_id);
        assert_ne!(stat.start_time, 0);
        assert_ne!(stat.session, 0);
    }
}
