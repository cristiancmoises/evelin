// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// End-to-end smoke for v1.3.0 features. Boots the server binary
// against a temp config, drives traffic at the TCP level (no
// handshake — we're testing the pre-handshake gates and the audit
// log), and asserts on the audit-log output.
//
// What this verifies:
//   - CIDR deny rejects at TCP-accept time and emits
//     `kind=rejected_cidr` in the audit log.
//   - The `kind=info` startup line is emitted on bring-up.
//   - Audit append and rotation work outside the compatibility /tmp rule.
//   - The audit log file is created in a v1.3.0-shaped layout
//     (one record per line, ts= prefix, kind= field).
//
// What this does NOT verify (covered by unit tests):
//   - Token-bucket arithmetic (session_rate)
//   - Identity-cap RAII semantics

#![forbid(unsafe_code)]

use std::io::Read;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct ServerHandle {
    child: ChildGuard,
    port: u16,
    audit_path: PathBuf,
    diagnostics_path: PathBuf,
    // Drop the owned process before removing its unique files.
    _directory: tempfile::TempDir,
}

fn read_log(path: &std::path::Path) -> String {
    let mut text = String::new();
    match std::fs::File::open(path).and_then(|file| file.take(64 * 1024).read_to_string(&mut text))
    {
        Ok(_) => text,
        Err(error) => format!("cannot read {}: {error}", path.display()),
    }
}

impl ServerHandle {
    fn assert_running(&mut self) {
        let status = self.child.0.try_wait().expect("inspect server process");
        assert!(
            status.is_none(),
            "server exited with {status:?}: {}",
            read_log(&self.diagnostics_path)
        );
    }

    fn wait_for_audit(&mut self, expected: &str) -> String {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            self.assert_running();
            let log = read_log(&self.audit_path);
            if log.contains(expected) {
                return log;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "audit event {expected:?} missing: {log}; server: {}",
                read_log(&self.diagnostics_path)
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn pick_port() -> u16 {
    // Bind to ephemeral, then close to release. Race window
    // exists; that's fine for a test.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn boot_server(deny_self: bool) -> ServerHandle {
    boot_server_with_limit(deny_self, 1024 * 1024)
}

fn boot_server_with_limit(deny_self: bool, max_bytes: u64) -> ServerHandle {
    // Linux's historical /tmp allowance must not mask a missing audit rule.
    // A private test root can replace /dev/shm in isolated builders.
    #[cfg(target_os = "linux")]
    let directory = {
        let fixture_root = std::env::var_os("EVELIN_TEST_AUDIT_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| "/dev/shm".into());
        let fixture_root = fixture_root
            .canonicalize()
            .expect("resolve server fixture root");
        assert!(!fixture_root.starts_with("/tmp"));
        tempfile::tempdir_in(fixture_root).expect("create outside-/tmp server fixture")
    };
    #[cfg(not(target_os = "linux"))]
    let directory = tempfile::tempdir().expect("create isolated server fixture");
    let dir = directory.path();
    let id_key = dir.join("server.key");
    let auth_keys = dir.join("authorized_keys");
    std::fs::write(&auth_keys, "").expect("write empty authorized keys");

    let keygen_log_path = dir.join("keygen.log");
    let keygen_log = std::fs::File::create(&keygen_log_path).expect("create keygen log");
    let mut keygen = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_evelin-keygen"))
            .arg("--out")
            .arg(&id_key)
            .stdin(Stdio::null())
            .stdout(Stdio::from(
                keygen_log.try_clone().expect("clone keygen log"),
            ))
            .stderr(Stdio::from(keygen_log))
            .spawn()
            .expect("spawn Cargo-built keygen"),
    );
    let keygen_deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = keygen.0.try_wait().expect("inspect keygen process") {
            assert!(
                status.success(),
                "keygen failed: {}",
                read_log(&keygen_log_path)
            );
            break;
        }
        assert!(
            std::time::Instant::now() < keygen_deadline,
            "keygen deadline exceeded: {}",
            read_log(&keygen_log_path)
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let port = pick_port();
    let audit_dir = dir.join("audit");
    std::fs::create_dir(&audit_dir).expect("create dedicated audit directory");
    let audit_path = audit_dir.join("audit.log");
    let cfg_path = dir.join("server.toml");

    let deny_block = if deny_self {
        r#"deny  = ["127.0.0.0/8"]"#
    } else {
        r#"deny  = []"#
    };

    let toml = format!(
        r#"
bind            = "127.0.0.1:{port}"
identity_key    = "{id}"
authorized_keys = "{ak}"
log_format      = "text"
log_level       = "info"

[network_acl]
{deny_block}
allow = []

[identity_limits]
max_sessions_per_identity = 8

[session_rate]
exec_per_sec     = 10
filecopy_per_sec = 5
forward_per_sec  = 20
burst_multiplier = 3

[audit_log]
path         = "{audit}"
max_bytes    = {max_bytes}
keep_rotated = 2
honeypot     = false
"#,
        id = id_key.display(),
        ak = auth_keys.display(),
        audit = audit_path.display(),
    );
    std::fs::write(&cfg_path, toml).unwrap();

    let diagnostics_path = dir.join("server.log");
    let diagnostics = std::fs::File::create(&diagnostics_path).expect("create server log");
    let child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_evelin-server"))
            .arg("-c")
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(
                diagnostics.try_clone().expect("clone server log"),
            ))
            .stderr(Stdio::from(diagnostics))
            .spawn()
            .expect("spawn Cargo-built server"),
    );
    let mut handle = ServerHandle {
        child,
        port,
        audit_path,
        diagnostics_path,
        _directory: directory,
    };
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        handle.assert_running();
        if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            handle.wait_for_audit("kind=info");
            return handle;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "server listener deadline exceeded: {}",
            read_log(&handle.diagnostics_path)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn audit_log_records_startup_info() {
    let mut h = boot_server(false);
    let startup = format!("evelin-server v{} started", env!("CARGO_PKG_VERSION"));
    let log = h.wait_for_audit(&startup);
    assert!(
        log.lines()
            .any(|line| line.contains("kind=info") && line.contains(&startup)),
        "expected current-version startup info line; got:\n{log}"
    );
    // Every line begins with ts=, has kind= somewhere.
    for l in log.lines() {
        assert!(l.starts_with("ts="), "malformed line: {l:?}");
        assert!(l.contains(" kind="), "missing kind: {l:?}");
    }
}

#[test]
fn cidr_deny_rejects_and_logs() {
    let mut h = boot_server(true);
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], h.port));
    for _ in 0..3 {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))
            .expect("connect to CIDR-denying server");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read deadline");
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("CIDR-denied connection did not close promptly: {other:?}"),
        }
    }
    let log = h.wait_for_audit("kind=rejected_cidr");
    assert!(
        log.lines().any(|l| l.contains("kind=rejected_cidr")),
        "expected at least one rejected_cidr line; got:\n{log}"
    );
    // Reason field is present.
    let denied = log
        .lines()
        .find(|l| l.contains("kind=rejected_cidr"))
        .unwrap();
    assert!(
        denied.contains("reason=") && denied.contains("denied by deny-list"),
        "rejected_cidr line missing reason: {denied:?}"
    );
}

#[test]
fn audit_rotates_in_dedicated_directory_outside_tmp() {
    let mut handle = boot_server_with_limit(true, 256);
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], handle.port));
    for _ in 0..16 {
        let mut connection = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut byte = [0];
        match connection.read(&mut byte) {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("denied connection did not close: {other:?}"),
        }
    }
    let oldest = handle.audit_path.with_file_name("audit.log.2");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !oldest.exists() {
        handle.assert_running();
        assert!(
            std::time::Instant::now() < deadline,
            "rotation missing: {}",
            read_log(&handle.diagnostics_path)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    handle.wait_for_audit("kind=rejected_cidr");
    for name in ["audit.log", "audit.log.1", "audit.log.2"] {
        let log = read_log(&handle.audit_path.with_file_name(name));
        assert!(!log.is_empty(), "empty audit file: {name}");
        assert!(
            log.lines()
                .all(|line| line.starts_with("ts=") && line.contains(" kind=")),
            "malformed {name}: {log}"
        );
    }
    assert_eq!(
        std::fs::read_dir(handle.audit_path.parent().unwrap())
            .unwrap()
            .count(),
        3
    );
    assert!(!read_log(&handle.diagnostics_path).contains("audit log rotation failed"));
    handle.assert_running();
}
