// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Adversarial PTY lifecycle tests. A peer disconnect must not leave a
// canonical-mode shell, a TERM-resistant descendant, or the server-side
// session future behind.

#![cfg(all(feature = "pty-shell", unix))]
#![forbid(unsafe_code)]

use std::path::Path;
use std::time::{Duration, Instant};

use evelin_channel::params::{ExecRequest, ExitStatus, PtyRequest};
use evelin_channel::{ChannelHandle, Mux, MuxTasks};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender};
use evelin_session::pty_shell::{run_shell_session, run_shell_session_with_pty_req};
use rustix::process::{Pid, Signal};
use tempfile::TempDir;
use tokio::io::duplex;

const SESSION_BOUND: Duration = Duration::from_secs(6);
const PROCESS_GONE_BOUND: Duration = Duration::from_secs(5);

fn pty_request() -> PtyRequest {
    PtyRequest {
        term: "xterm-256color".into(),
        cols: 80,
        rows: 24,
        pixel_w: 0,
        pixel_h: 0,
    }
}

fn make_aead_pair() -> (Aead, Aead, Aead, Aead) {
    let client_to_server = AeadKey([0x35; 32]);
    let server_to_client = AeadKey([0x79; 32]);
    (
        Aead::new(&client_to_server, Direction::ClientToServer),
        Aead::new(&client_to_server, Direction::ClientToServer),
        Aead::new(&server_to_client, Direction::ServerToClient),
        Aead::new(&server_to_client, Direction::ServerToClient),
    )
}

fn wire_muxes() -> (
    Mux,
    Mux,
    tokio::sync::mpsc::Receiver<evelin_channel::InboundOpen>,
    MuxTasks,
    MuxTasks,
) {
    let (client_writer, server_reader) = duplex(256 * 1024);
    let (server_writer, client_reader) = duplex(256 * 1024);
    let (client_send, server_recv, server_send, client_recv) = make_aead_pair();
    let (client, _client_inbound, client_tasks) = Mux::spawn(
        RecordSender::new(client_writer, client_send),
        RecordReceiver::new(client_reader, client_recv),
    );
    let (server, server_inbound, server_tasks) = Mux::spawn(
        RecordSender::new(server_writer, server_send),
        RecordReceiver::new(server_reader, server_recv),
    );
    (client, server, server_inbound, client_tasks, server_tasks)
}

fn resistant_shell_args(pid_file: &Path, ready_file: &Path) -> Vec<String> {
    // `cat` waits on a partial canonical line. The background shell
    // explicitly ignores HUP and TERM, forcing the teardown path to
    // escalate to a process-group KILL.
    let script = r#"
(
    trap '' HUP TERM
    : > "$2"
    while :; do sleep 30; done
) &
resistant=$!
printf '%s %s\n' "$$" "$resistant" > "$1"
while [ ! -e "$2" ]; do :; done
cat
"#;
    vec![
        "-c".into(),
        script.into(),
        "evelin-pty-disconnect-test".into(),
        pid_file.to_string_lossy().into_owned(),
        ready_file.to_string_lossy().into_owned(),
    ]
}

fn nonreading_raw_shell_args(pid_file: &Path, ready_file: &Path) -> Vec<String> {
    // Raw mode makes PTY input flow directly into the finite slave
    // input queue. No process reads it, so the master writer and the
    // bounded application queue become deterministically saturated.
    let script = r#"
stty raw -echo
(
    trap '' HUP TERM
    while :; do sleep 30; done
) &
resistant=$!
printf '%s %s\n' "$$" "$resistant" > "$1"
: > "$2"
while :; do sleep 30; done
"#;
    vec![
        "-c".into(),
        script.into(),
        "evelin-pty-backpressure-test".into(),
        pid_file.to_string_lossy().into_owned(),
        ready_file.to_string_lossy().into_owned(),
    ]
}

async fn wait_for_pid_record(pid_file: &Path, ready_file: &Path) -> (u32, u32) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if ready_file.exists() {
            if let Ok(record) = std::fs::read_to_string(pid_file) {
                let pids: Vec<u32> = record
                    .split_whitespace()
                    .map(|field| field.parse::<u32>().expect("numeric pid"))
                    .collect();
                if pids.len() == 2 {
                    return (pids[0], pids[1]);
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "PTY test shell did not become ready"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn pid(raw: u32) -> Pid {
    let raw = i32::try_from(raw).expect("pid fits pid_t");
    Pid::from_raw(raw).expect("positive pid")
}

fn process_exists(raw: u32) -> bool {
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{raw}/stat")) {
        if let Some((_, fields)) = stat.rsplit_once(") ") {
            if let Some(state) = fields.split_whitespace().next() {
                // A zombie cannot execute, retain a PTY fd, or service the
                // abandoned shell. PID 1 may reap it asynchronously, so do
                // not mistake that inert bookkeeping state for a survivor.
                return !matches!(state, "Z" | "X");
            }
        }
    }

    match rustix::process::test_kill_process(pid(raw)) {
        Ok(()) => true,
        Err(error) if error == rustix::io::Errno::SRCH => false,
        Err(_) => true,
    }
}

fn process_group(raw: u32) -> Pid {
    rustix::process::getpgid(Some(pid(raw))).expect("read process group")
}

async fn assert_processes_gone(shell_pid: u32, descendant_pid: u32) {
    let deadline = Instant::now() + PROCESS_GONE_BOUND;
    while Instant::now() < deadline {
        if !process_exists(shell_pid) && !process_exists(descendant_pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !process_exists(shell_pid),
        "direct PTY child {shell_pid} survived disconnect"
    );
    assert!(
        !process_exists(descendant_pid),
        "TERM-resistant descendant {descendant_pid} survived disconnect"
    );
}

#[derive(Debug)]
struct ProcessGroupCleanup(Vec<Pid>);

impl ProcessGroupCleanup {
    fn new(shell_pid: u32) -> Self {
        Self(vec![pid(shell_pid)])
    }

    fn add(&mut self, process_group: u32) {
        let process_group = pid(process_group);
        if !self.0.contains(&process_group) {
            self.0.push(process_group);
        }
    }

    fn disarm(&mut self) {
        self.0.clear();
    }
}

impl Drop for ProcessGroupCleanup {
    fn drop(&mut self) {
        for group in self.0.drain(..) {
            let _ = rustix::process::kill_process_group(group, Signal::Kill);
        }
    }
}

async fn start_client_session(client: &Mux) -> ChannelHandle {
    client.open("session", vec![]).await.expect("open session")
}

async fn stop_mux_tasks(client_tasks: MuxTasks, server_tasks: MuxTasks) {
    client_tasks.reader.abort();
    client_tasks.writer.abort();
    server_tasks.reader.abort();
    server_tasks.writer.abort();
    let _ = client_tasks.reader.await;
    let _ = client_tasks.writer.await;
    let _ = server_tasks.reader.await;
    let _ = server_tasks.writer.await;
}

async fn assert_data_eof_reaps_partial_line(partial: Vec<u8>) {
    let temp = TempDir::new().expect("tempdir");
    let pid_file = temp.path().join("pids");
    let ready_file = temp.path().join("ready");
    let shell_args = resistant_shell_args(&pid_file, &ready_file);
    let (client, server, mut server_inbound, client_tasks, server_tasks) = wire_muxes();

    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session(server_clone, handle, "/bin/sh".into(), shell_args).await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "pty-req", true, pty_request().encode())
        .await
        .expect("send pty-req");
    assert_eq!(handle.reply_rx.recv().await, Some(true));
    client
        .send_request(handle.local_id, "shell", true, vec![])
        .await
        .expect("send shell");
    assert_eq!(handle.reply_rx.recv().await, Some(true));

    let (shell_pid, descendant_pid) = wait_for_pid_record(&pid_file, &ready_file).await;
    let mut cleanup = ProcessGroupCleanup::new(shell_pid);
    if !partial.is_empty() {
        client
            .send_data(handle.local_id, &partial)
            .await
            .expect("send partial line");
    }
    client.send_eof(handle.local_id).await.expect("send EOF");

    let result = tokio::time::timeout(SESSION_BOUND, server_task)
        .await
        .expect("server PTY handler exceeded disconnect bound")
        .expect("server task panicked");
    assert!(result.is_ok(), "server PTY handler failed: {result:?}");
    assert_processes_gone(shell_pid, descendant_pid).await;
    cleanup.disarm();
    stop_mux_tasks(client_tasks, server_tasks).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_eof_reaps_shell_at_canonical_and_io_chunk_boundaries() {
    for length in [0, 1, 4095, 4096, 8191, 8192] {
        assert_data_eof_reaps_partial_line(vec![b'x'; length]).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_close_terminates_preconsumed_path_and_resistant_descendant() {
    let temp = TempDir::new().expect("tempdir");
    let pid_file = temp.path().join("pids");
    let ready_file = temp.path().join("ready");
    let request = pty_request();
    let (client, server, mut server_inbound, _client_tasks, _server_tasks) = wire_muxes();

    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session_with_pty_req(
            server_clone,
            handle,
            request,
            "/bin/sh".into(),
            vec![],
            String::new(),
        )
        .await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "shell", true, vec![])
        .await
        .expect("send shell");
    assert_eq!(handle.reply_rx.recv().await, Some(true));

    // Drive a real interactive shell so its foreground job gets a
    // process group distinct from the shell/session leader. The job
    // ignores TERM and waits on a partial canonical line using the
    // shell `read` builtin.
    let command = format!(
        "/bin/sh -c 'trap \"\" HUP TERM; printf \"%s %s\\n\" \"$1\" \"$$\" > \"$2\"; : > \"$3\"; while :; do IFS= read -r line || :; done' evelin-foreground-job $$ {} {}\n",
        pid_file.display(),
        ready_file.display(),
    );
    client
        .send_data(handle.local_id, command.as_bytes())
        .await
        .expect("start foreground job");

    let (shell_pid, descendant_pid) = wait_for_pid_record(&pid_file, &ready_file).await;
    let mut cleanup = ProcessGroupCleanup::new(shell_pid);
    cleanup.add(descendant_pid);
    assert_ne!(
        process_group(shell_pid),
        process_group(descendant_pid),
        "foreground job must use a distinct process group"
    );
    client
        .send_data(handle.local_id, b"another-partial-canonical-line")
        .await
        .expect("send partial line");
    for _ in 0..3 {
        client
            .send_request(handle.local_id, "signal", false, b"TERM".to_vec())
            .await
            .expect("send repeated signal request");
    }
    client
        .send_close(handle.local_id)
        .await
        .expect("close channel");

    let result = tokio::time::timeout(SESSION_BOUND, server_task)
        .await
        .expect("preconsumed PTY handler exceeded disconnect bound")
        .expect("server task panicked");
    assert!(result.is_ok(), "server PTY handler failed: {result:?}");
    assert_processes_gone(shell_pid, descendant_pid).await;
    cleanup.disarm();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_loss_without_channel_close_terminates_partial_line_shell() {
    let temp = TempDir::new().expect("tempdir");
    let pid_file = temp.path().join("pids");
    let ready_file = temp.path().join("ready");
    let shell_args = resistant_shell_args(&pid_file, &ready_file);
    let (client, server, mut server_inbound, client_tasks, _server_tasks) = wire_muxes();

    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session(server_clone, handle, "/bin/sh".into(), shell_args).await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "pty-req", true, pty_request().encode())
        .await
        .expect("send pty-req");
    assert_eq!(handle.reply_rx.recv().await, Some(true));
    client
        .send_request(handle.local_id, "shell", true, vec![])
        .await
        .expect("send shell");
    assert_eq!(handle.reply_rx.recv().await, Some(true));

    let (shell_pid, descendant_pid) = wait_for_pid_record(&pid_file, &ready_file).await;
    let mut cleanup = ProcessGroupCleanup::new(shell_pid);
    client
        .send_data(handle.local_id, b"transport-loss-partial-line")
        .await
        .expect("send partial line");

    // Kill the complete peer transport without emitting logical
    // Eof/Close. The server mux must close every live ChannelHandle,
    // which in turn drives the same bounded PTY group teardown.
    client_tasks.reader.abort();
    client_tasks.writer.abort();
    let _ = client_tasks.reader.await;
    let _ = client_tasks.writer.await;
    drop(handle);
    drop(client);

    let result = tokio::time::timeout(SESSION_BOUND, server_task)
        .await
        .expect("PTY handler exceeded transport-loss bound")
        .expect("server task panicked");
    assert!(result.is_ok(), "server PTY handler failed: {result:?}");
    assert_processes_gone(shell_pid, descendant_pid).await;
    cleanup.disarm();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_cancellation_after_spawn_still_reaps_the_pty_process_group() {
    let temp = TempDir::new().expect("tempdir");
    let pid_file = temp.path().join("pids");
    let ready_file = temp.path().join("ready");
    let request = pty_request();
    let (client, server, mut server_inbound, _client_tasks, _server_tasks) = wire_muxes();

    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session_with_pty_req(
            server_clone,
            handle,
            request,
            "/bin/sh".into(),
            vec![],
            String::new(),
        )
        .await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "shell", false, vec![])
        .await
        .expect("send shell");

    let command = format!(
        "/bin/sh -c 'trap \"\" HUP TERM; printf \"%s %s\\n\" \"$1\" \"$$\" > \"$2\"; : > \"$3\"; while :; do IFS= read -r line || :; done' evelin-cancel-foreground $$ {} {}\n",
        pid_file.display(),
        ready_file.display(),
    );
    client
        .send_data(handle.local_id, command.as_bytes())
        .await
        .expect("start foreground job");
    let (shell_pid, descendant_pid) = wait_for_pid_record(&pid_file, &ready_file).await;
    let mut cleanup = ProcessGroupCleanup::new(shell_pid);
    cleanup.add(descendant_pid);
    assert_ne!(
        process_group(shell_pid),
        process_group(descendant_pid),
        "cancelled foreground job must use a distinct process group"
    );

    // Dropping the async driver must notify the already-installed
    // child supervisor; JoinHandle cancellation cannot strand an
    // unsupervised std::process::Child.
    server_task.abort();
    let cancelled = server_task.await;
    assert!(
        cancelled
            .expect_err("task should be cancelled")
            .is_cancelled()
    );
    tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
        .await
        .expect("cancelled handler left its mux channel resident")
        .expect("client close signal sender disappeared");
    assert_processes_gone(shell_pid, descendant_pid).await;
    cleanup.disarm();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn input_backpressure_cannot_hide_disconnect_or_wedge_teardown() {
    let temp = TempDir::new().expect("tempdir");
    let pid_file = temp.path().join("pids");
    let ready_file = temp.path().join("ready");
    let shell_args = nonreading_raw_shell_args(&pid_file, &ready_file);
    let (client, server, mut server_inbound, _client_tasks, _server_tasks) = wire_muxes();

    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session(server_clone, handle, "/bin/sh".into(), shell_args).await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "pty-req", true, pty_request().encode())
        .await
        .expect("send pty-req");
    assert_eq!(handle.reply_rx.recv().await, Some(true));
    client
        .send_request(handle.local_id, "shell", true, vec![])
        .await
        .expect("send shell");
    assert_eq!(handle.reply_rx.recv().await, Some(true));

    let (shell_pid, descendant_pid) = wait_for_pid_record(&pid_file, &ready_file).await;
    let mut cleanup = ProcessGroupCleanup::new(shell_pid);
    let channel_id = handle.local_id;

    // Fill the PTY canonical input and both bounded queues. The
    // flood runs separately so the test can still issue Close; an
    // implementation that calls std::sync::mpsc::send in the async
    // handler wedges here and never observes either Close or its
    // own bounded saturation deadline.
    let flood_client = client.clone();
    let flood_task = tokio::spawn(async move {
        let chunk = vec![b'x'; 8192];
        for _ in 0..256 {
            if flood_client.send_data(channel_id, &chunk).await.is_err() {
                break;
            }
        }
    });
    let close_client = client.clone();
    let close_task = tokio::spawn(async move {
        // Schedule a real disconnect, but leave enough time for the
        // finite PTY/input queues to saturate first. The handler must
        // fail closed on its bounded saturation deadline rather than
        // wait indefinitely for Close to reach the mux reader.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let _ = close_client.send_close(channel_id).await;
    });

    let result = tokio::time::timeout(SESSION_BOUND, server_task)
        .await
        .expect("backpressured PTY handler exceeded teardown bound")
        .expect("server task panicked");
    let error = result.expect_err("saturated PTY input must fail closed");
    assert!(
        error.to_string().contains("input queue remained saturated"),
        "unexpected backpressure teardown error: {error}"
    );
    assert_processes_gone(shell_pid, descendant_pid).await;
    cleanup.disarm();

    flood_task.abort();
    close_task.abort();
    let _ = flood_task.await;
    let _ = close_task.await;
}

async fn collect_normal_exit(mut handle: ChannelHandle) -> (Vec<u8>, Option<i32>) {
    let mut output = Vec::new();
    let mut exit_code = None;
    let mut data_closed = false;
    let mut requests_closed = false;
    let mut close_seen = false;
    let deadline = tokio::time::sleep(SESSION_BOUND);
    tokio::pin!(deadline);

    while !data_closed || !requests_closed {
        tokio::select! {
            _ = &mut deadline => panic!("normal PTY exit timed out"),
            data = handle.data_rx.recv(), if !data_closed => {
                match data {
                    Some(bytes) => output.extend_from_slice(&bytes),
                    None => data_closed = true,
                }
            }
            request = handle.request_rx.recv(), if !requests_closed => {
                match request {
                    Some(request) if request.request_type == "exit-status" => {
                        exit_code = Some(ExitStatus::decode(&request.params).expect("exit status").code);
                    }
                    Some(_) => {}
                    None => requests_closed = true,
                }
            }
            _ = &mut handle.closed_rx, if !close_seen => {
                close_seen = true;
            }
        }
    }
    (output, exit_code)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn normal_shell_exit_status_and_output_are_unchanged() {
    let (client, server, mut server_inbound, _client_tasks, _server_tasks) = wire_muxes();
    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session(server_clone, handle, "/bin/sh".into(), vec![]).await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "pty-req", true, pty_request().encode())
        .await
        .expect("send pty-req");
    assert_eq!(handle.reply_rx.recv().await, Some(true));
    let exec = ExecRequest {
        command: "printf 'normal-pty-exit\\n'; exit 7".into(),
    };
    client
        .send_request(handle.local_id, "exec", true, exec.encode())
        .await
        .expect("send exec");
    assert_eq!(handle.reply_rx.recv().await, Some(true));

    let (output, exit_code) = collect_normal_exit(handle).await;
    let result = tokio::time::timeout(SESSION_BOUND, server_task)
        .await
        .expect("normal PTY handler exceeded bound")
        .expect("server task panicked");
    assert!(result.is_ok(), "server PTY handler failed: {result:?}");
    assert_eq!(exit_code, Some(7));
    assert!(
        String::from_utf8_lossy(&output).contains("normal-pty-exit"),
        "normal PTY output was lost: {:?}",
        String::from_utf8_lossy(&output)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pty_spawn_failure_removes_the_accepted_mux_channel() {
    let (client, server, mut server_inbound, _client_tasks, _server_tasks) = wire_muxes();
    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session(
            server_clone,
            handle,
            "/path/that/does/not/exist/evelin-shell".into(),
            vec![],
        )
        .await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "pty-req", true, pty_request().encode())
        .await
        .expect("send pty-req");
    assert_eq!(handle.reply_rx.recv().await, Some(true));
    client
        .send_request(handle.local_id, "shell", true, vec![])
        .await
        .expect("send shell");
    tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
        .await
        .expect("spawn failure left its mux channel resident")
        .expect("client close signal sender disappeared");
    let result = server_task.await.expect("server task");
    assert!(result.is_err(), "missing shell unexpectedly spawned");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_user_resolution_failure_removes_the_accepted_mux_channel() {
    let request = pty_request();
    let (client, server, mut server_inbound, _client_tasks, _server_tasks) = wire_muxes();
    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session_with_pty_req(
            server_clone,
            handle,
            request,
            "/bin/sh".into(),
            vec![],
            "evelin-account-that-must-not-exist".into(),
        )
        .await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "shell", true, vec![])
        .await
        .expect("send shell");
    tokio::time::timeout(Duration::from_secs(2), &mut handle.closed_rx)
        .await
        .expect("login-user failure left its mux channel resident")
        .expect("client close signal sender disappeared");
    let result = server_task.await.expect("server task");
    assert!(
        result.is_err(),
        "nonexistent login user unexpectedly resolved"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leader_exit_still_reaps_a_term_resistant_session_member() {
    let temp = TempDir::new().expect("tempdir");
    let pid_file = temp.path().join("pids");
    let ready_file = temp.path().join("ready");
    let (client, server, mut server_inbound, _client_tasks, _server_tasks) = wire_muxes();
    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session(server_clone, handle, "/bin/sh".into(), vec![]).await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "pty-req", true, pty_request().encode())
        .await
        .expect("send pty-req");
    assert_eq!(handle.reply_rx.recv().await, Some(true));
    let command = format!(
        "(trap '' HUP TERM; : > {}; while :; do sleep 30; done) & resistant=$!; printf '%s %s\\n' $$ $resistant > {}; while [ ! -e {} ]; do :; done; exit 0",
        ready_file.display(),
        pid_file.display(),
        ready_file.display(),
    );
    let exec = ExecRequest { command };
    client
        .send_request(handle.local_id, "exec", true, exec.encode())
        .await
        .expect("send exec");
    assert_eq!(handle.reply_rx.recv().await, Some(true));

    let (shell_pid, descendant_pid) = wait_for_pid_record(&pid_file, &ready_file).await;
    let mut cleanup = ProcessGroupCleanup::new(shell_pid);
    let (_output, exit_code) = collect_normal_exit(handle).await;
    let result = tokio::time::timeout(SESSION_BOUND, server_task)
        .await
        .expect("leader-exit PTY handler exceeded bound")
        .expect("server task panicked");
    assert!(result.is_ok(), "server PTY handler failed: {result:?}");
    assert_eq!(exit_code, Some(0));
    assert_processes_gone(shell_pid, descendant_pid).await;
    cleanup.disarm();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_normal_output_survives_slow_client_beyond_old_total_deadline() {
    const OUTPUT_BYTES: usize = 1024 * 1024;

    let (client, server, mut server_inbound, _client_tasks, _server_tasks) = wire_muxes();
    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let open = server_inbound.recv().await.expect("session open");
        let handle = server_clone
            .accept_inbound(open.peer_id, vec![])
            .await
            .expect("accept session");
        run_shell_session(server_clone, handle, "/bin/sh".into(), vec![]).await
    });

    let mut handle = start_client_session(&client).await;
    client
        .send_request(handle.local_id, "pty-req", true, pty_request().encode())
        .await
        .expect("send pty-req");
    assert_eq!(handle.reply_rx.recv().await, Some(true));
    let exec = ExecRequest {
        command: "dd if=/dev/zero bs=4096 count=256 2>/dev/null".into(),
    };
    client
        .send_request(handle.local_id, "exec", true, exec.encode())
        .await
        .expect("send exec");
    assert_eq!(handle.reply_rx.recv().await, Some(true));

    // Exceed the previous absolute two-second drain deadline while
    // deliberately not consuming the bounded client queues. Once the
    // client resumes, continuing progress must preserve every byte.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (output, exit_code) = collect_normal_exit(handle).await;
    let result = tokio::time::timeout(Duration::from_secs(10), server_task)
        .await
        .expect("large-output PTY handler exceeded bound")
        .expect("server task panicked");
    assert!(result.is_ok(), "server PTY handler failed: {result:?}");
    assert_eq!(exit_code, Some(0));
    assert_eq!(
        output.iter().filter(|byte| **byte == 0).count(),
        OUTPUT_BYTES,
        "large normal output payload was truncated"
    );
}
