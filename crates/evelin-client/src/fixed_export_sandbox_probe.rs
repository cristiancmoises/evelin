// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#![forbid(unsafe_code)]

use crate::fixed_export_sandbox;

use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub(crate) fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init()
        .unwrap_or_else(|error| {
            eprintln!("probe logging preflight failed: {error}");
            std::process::exit(2);
        });
    let validator = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
        .map(|directory| directory.join("true"))
        .chain(
            ["/usr/bin/true", "/bin/true"]
                .into_iter()
                .map(std::path::PathBuf::from),
        )
        .find_map(|path| std::fs::canonicalize(path).ok())
        .unwrap_or_else(|| {
            eprintln!("probe validator is unavailable");
            std::process::exit(2);
        });
    let destination_parent = std::env::var_os("EVELIN_FIXED_EXPORT_PROBE_DESTINATION")
        .ok_or_else(|| std::io::Error::other("probe destination is unset"))
        .and_then(std::fs::canonicalize)
        .unwrap_or_else(|error| {
            eprintln!("probe destination preflight failed: {error}");
            std::process::exit(2);
        });
    let secret_path = std::env::var_os("EVELIN_FIXED_EXPORT_PROBE_SECRET")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            eprintln!("probe secret path is unset");
            std::process::exit(2);
        });
    let listener_addr = std::env::var("EVELIN_FIXED_EXPORT_PROBE_LISTENER")
        .ok()
        .and_then(|address| address.parse::<std::net::SocketAddr>().ok())
        .unwrap_or_else(|| {
            eprintln!("probe listener address is unavailable");
            std::process::exit(2);
        });

    let policy = fixed_export_sandbox::FixedExportSandboxPolicy {
        destination_parent: destination_parent.clone(),
        validator_program: Some(validator.clone()),
    };
    let sandbox = match fixed_export_sandbox::install_fixed_export_pre_runtime(&policy) {
        Ok(sandbox) => sandbox,
        Err(fixed_export_sandbox::FixedExportSandboxError::Installation(error)) => {
            eprintln!("sandbox install failed: {error}");
            std::process::exit(2);
        }
        Err(fixed_export_sandbox::FixedExportSandboxError::NotEnforced) => {
            eprintln!("sandbox not enforced");
            std::process::exit(3);
        }
        Err(fixed_export_sandbox::FixedExportSandboxError::PartiallyEnforced) => {
            eprintln!("sandbox partially enforced");
            std::process::exit(4);
        }
    };

    let checked = Arc::new(AtomicUsize::new(0));
    let escaped = Arc::new(AtomicBool::new(false));
    let allowed_read_failed = Arc::new(AtomicBool::new(false));
    let network_failed = Arc::new(AtomicBool::new(false));
    let checked_worker = Arc::clone(&checked);
    let escaped_worker = Arc::clone(&escaped);
    let allowed_worker = Arc::clone(&allowed_read_failed);
    let network_worker = Arc::clone(&network_failed);
    let allowed_path = validator.clone();
    let secret_worker = secret_path.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .on_thread_start(move || {
            if std::fs::read("/etc/passwd").is_ok() {
                escaped_worker.store(true, Ordering::SeqCst);
            }
            if std::fs::read(&secret_worker).is_ok() {
                escaped_worker.store(true, Ordering::SeqCst);
            }
            if std::fs::read(&allowed_path).is_err() {
                allowed_worker.store(true, Ordering::SeqCst);
            }
            if std::net::TcpStream::connect(listener_addr).is_err() {
                network_worker.store(true, Ordering::SeqCst);
            }
            checked_worker.fetch_add(1, Ordering::SeqCst);
        })
        .build()
        .unwrap_or_else(|error| {
            eprintln!("runtime build failed after sandbox: {error}");
            std::process::exit(5);
        });
    drop(sandbox);

    let workers_ready = runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while checked.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    });
    if !workers_ready
        || escaped.load(Ordering::SeqCst)
        || allowed_read_failed.load(Ordering::SeqCst)
        || network_failed.load(Ordering::SeqCst)
    {
        eprintln!(
            "runtime worker sandbox inheritance failed: ready={workers_ready} escaped={} allowed_read_failed={} network_failed={}",
            escaped.load(Ordering::SeqCst),
            allowed_read_failed.load(Ordering::SeqCst),
            network_failed.load(Ordering::SeqCst)
        );
        std::process::exit(5);
    }

    let allowed_output = destination_parent.join("probe-output");
    if std::fs::write(&allowed_output, b"bounded output").is_err() {
        eprintln!("destination write failed after sandbox");
        std::process::exit(5);
    }

    let validator_file = std::fs::File::open(&validator).unwrap_or_else(|error| {
        eprintln!("validator open failed after sandbox: {error}");
        std::process::exit(5);
    });
    let pinned_validator = format!("/proc/self/fd/{}", validator_file.as_raw_fd());
    let status = Command::new(pinned_validator)
        // Preserve the applet name when true is provided by a multicall binary.
        .arg0("true")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|error| {
            eprintln!("pinned validator exec failed after sandbox: {error}");
            std::process::exit(5);
        });
    if !status.success() {
        eprintln!("pinned validator rejected probe");
        std::process::exit(5);
    }

    eprintln!("fixed-export client workers inherited full Landlock confinement");
    std::process::exit(42);
}
