// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Tiny test binary: installs Landlock with a strict policy before
// creating a Tokio runtime, then attempts to open /etc/passwd from
// both the original thread and every runtime worker. Used by
// `tests/sandbox_blocks_etc_passwd.rs` which spawns this and
// asserts the open fails.

#[allow(dead_code)]
#[path = "../sandbox.rs"]
mod sandbox;

fn verify_runtime_workers_inherit_landlock(
    sandbox: sandbox::FixedExportPreRuntimeSandbox,
) -> Result<(), String> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let checked = Arc::new(AtomicUsize::new(0));
    let escaped = Arc::new(AtomicBool::new(false));
    let unexpected_error = Arc::new(AtomicBool::new(false));

    let checked_worker = Arc::clone(&checked);
    let escaped_worker = Arc::clone(&escaped);
    let unexpected_worker = Arc::clone(&unexpected_error);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .on_thread_start(move || {
            match std::fs::read_to_string("/etc/passwd") {
                Ok(_) => escaped_worker.store(true, Ordering::SeqCst),
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(_) => unexpected_worker.store(true, Ordering::SeqCst),
            }
            checked_worker.fetch_add(1, Ordering::SeqCst);
        })
        .build()
        .map_err(|error| format!("runtime build failed after Landlock: {error}"))?;
    drop(sandbox);

    runtime
        .block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while checked.load(Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
        })
        .map_err(|_| "runtime workers did not start before timeout".to_owned())?;

    if escaped.load(Ordering::SeqCst) {
        return Err("a post-Landlock runtime worker read /etc/passwd".to_owned());
    }
    if unexpected_error.load(Ordering::SeqCst) {
        return Err("a runtime worker got an unexpected /etc/passwd error".to_owned());
    }
    Ok(())
}

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init()
        .unwrap_or_else(|error| {
            eprintln!("probe logging preflight failed: {error}");
            std::process::exit(2);
        });
    let denied_tmp_path =
        std::env::var_os("EVELIN_SANDBOX_PROBE_TMP_PATH").map(std::path::PathBuf::from);
    let refer_source_path =
        std::env::var_os("EVELIN_SANDBOX_PROBE_REFER_SOURCE").map(std::path::PathBuf::from);
    let refer_destination_path =
        std::env::var_os("EVELIN_SANDBOX_PROBE_REFER_DESTINATION").map(std::path::PathBuf::from);
    let policy = sandbox::SandboxPolicy::default();
    let sandbox = match sandbox::install_fixed_export_pre_runtime(&policy) {
        Ok(sandbox) => sandbox,
        Err(sandbox::FixedExportSandboxError::Installation(error)) => {
            eprintln!("sandbox install failed: {error}");
            std::process::exit(2);
        }
        Err(sandbox::FixedExportSandboxError::PartiallyEnforced) => {
            eprintln!("sandbox only partially enforced");
            std::process::exit(4); // sentinel = unsupported for fail-closed use
        }
        Err(sandbox::FixedExportSandboxError::NotEnforced) => {
            eprintln!("sandbox NOT enforced — kernel too old or LSM disabled");
            std::process::exit(3); // sentinel = unsupported
        }
    };
    eprintln!("sandbox installed and enforced");
    match std::fs::read_to_string("/etc/passwd") {
        Ok(_) => {
            eprintln!("/etc/passwd READ SUCCEEDED — sandbox not enforcing");
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("/etc/passwd read refused as expected: {e}");
        }
    }
    if let Some(path) = denied_tmp_path.as_ref() {
        if std::fs::read(path).is_ok() {
            eprintln!("shared temporary file read succeeded after fixed-export sandbox");
            std::process::exit(5);
        }
        let sibling = path.with_extension("new");
        if std::fs::write(&sibling, b"must not be created").is_ok() {
            eprintln!("shared temporary file creation succeeded after fixed-export sandbox");
            std::process::exit(5);
        }
    }
    if let Some(path) = denied_tmp_path.as_ref() {
        if std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .is_ok()
        {
            eprintln!("outside file was opened with O_TRUNC after fixed-export sandbox");
            std::process::exit(5);
        }
    }
    if let (Some(source), Some(destination)) =
        (refer_source_path.as_ref(), refer_destination_path.as_ref())
    {
        if std::fs::hard_link(source, destination).is_ok() {
            eprintln!("outside hard link succeeded after fixed-export sandbox");
            std::process::exit(5);
        }
    }
    if let Err(error) = verify_runtime_workers_inherit_landlock(sandbox) {
        eprintln!("runtime worker Landlock inheritance failed: {error}");
        std::process::exit(5);
    }
    eprintln!("runtime workers inherited Landlock confinement");
    std::process::exit(42);
}
