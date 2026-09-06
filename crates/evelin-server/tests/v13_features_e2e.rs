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
//   - The audit log file is created in a v1.3.0-shaped layout
//     (one record per line, ts= prefix, kind= field).
//
// What this does NOT verify (covered by unit tests):
//   - Token-bucket arithmetic (session_rate)
//   - Identity-cap RAII semantics
//   - Audit log rotation (size-based)

#![forbid(unsafe_code)]

use std::io::Read;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn target_dir() -> PathBuf {
    // Tests run with cwd = crate dir. target/ is at workspace root.
    let here = std::env::current_dir().unwrap();
    here.parent().unwrap().parent().unwrap().join("target")
}

fn server_bin() -> PathBuf {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    target_dir().join(profile).join("evelin-server")
}

fn keygen_bin() -> PathBuf {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    target_dir().join(profile).join("evelin-keygen")
}

struct ServerHandle {
    child: Child,
    port: u16,
    audit_path: PathBuf,
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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

fn boot_server(deny_self: bool) -> Option<ServerHandle> {
    if !server_bin().exists() {
        eprintln!("evelin-server not built at {:?} — skip", server_bin());
        return None;
    }
    if !keygen_bin().exists() {
        eprintln!("evelin-keygen not built at {:?} — skip", keygen_bin());
        return None;
    }

    let dir = std::env::temp_dir().join(format!("evelin-v13-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let id_key = dir.join("server.key");
    let auth_keys = dir.join("authorized_keys");
    std::fs::write(&auth_keys, "").unwrap();

    // Generate a host key. With no passphrase flag, the file is
    // written unencrypted (v1 format).
    let st = Command::new(keygen_bin())
        .arg("--out")
        .arg(&id_key)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .ok()?;
    if !st.success() {
        eprintln!("keygen failed");
        return None;
    }

    let port = pick_port();
    let audit_path = dir.join("audit.log");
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
max_bytes    = 1048576
keep_rotated = 2
honeypot     = false
"#,
        id = id_key.display(),
        ak = auth_keys.display(),
        audit = audit_path.display(),
    );
    std::fs::write(&cfg_path, toml).unwrap();

    let child = Command::new(server_bin())
        .arg("-c")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    // Wait for the listener to come up.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            // For deny_self, the connect succeeds (TCP accept) but
            // the server immediately drops. For non-deny it'd wait
            // for handshake bytes. Either way the listener is up.
            let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
            return Some(ServerHandle {
                child,
                port,
                audit_path,
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

#[test]
fn audit_log_records_startup_info() {
    let Some(h) = boot_server(false) else {
        return;
    };
    // Give the server a beat to write the startup line.
    std::thread::sleep(Duration::from_millis(200));
    let log = std::fs::read_to_string(&h.audit_path).unwrap_or_default();
    assert!(
        log.lines()
            .any(|l| l.contains("kind=info") && l.contains("v1.3.0 started")),
        "expected v1.3.0 startup info line; got:\n{log}"
    );
    // Every line begins with ts=, has kind= somewhere.
    for l in log.lines() {
        assert!(l.starts_with("ts="), "malformed line: {l:?}");
        assert!(l.contains(" kind="), "missing kind: {l:?}");
    }
}

#[test]
fn cidr_deny_rejects_and_logs() {
    let Some(h) = boot_server(true) else {
        return;
    };

    // Connect a few times. Each TCP accept on the server is gated
    // by the CIDR check; 127.0.0.0/8 is denied so each connect is
    // accepted at TCP layer then immediately closed.
    for _ in 0..3 {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", h.port)) {
            // Server closes promptly. Read EOF.
            let mut buf = [0u8; 1];
            let _ = s.read(&mut buf);
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    std::thread::sleep(Duration::from_millis(300));

    let log = std::fs::read_to_string(&h.audit_path).unwrap_or_default();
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
