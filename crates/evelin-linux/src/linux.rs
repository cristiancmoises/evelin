// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

use std::io;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use evelin_core::Direction;
use evelin_crypto::{Aead, AeadKey};
use evelin_record::{RecordReceiver, RecordSender, RecordWriteBackend};
use serde::Serialize;
use tokio::io::AsyncWrite;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RECORDS: u32 = 1_000_000;
const MAX_CONNECTIONS: u32 = 8;
const MAX_ITERATIONS: u32 = 10;
const RATCHET_BYTES: u64 = 8 * 1024 * 1024;
const RUN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Stock Linux capabilities and bounded loopback record benchmarks"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Probe actual loopback TCP and vectored-write support on this host.
    Capabilities {
        /// Emit a JSON report.
        #[arg(long)]
        json: bool,
    },
    /// Measure AEAD records using fresh synthetic keys, without a PQ handshake.
    Bench {
        /// Stock socket write strategy; unsupported vectored writers fall back.
        #[arg(long, value_enum, default_value = "buffered")]
        backend: Backend,
        #[arg(long, default_value_t = 65536)]
        payload_bytes: usize,
        #[arg(long, default_value_t = 256)]
        records: u32,
        #[arg(long, default_value_t = 1)]
        connections: u32,
        #[arg(long, default_value_t = 3)]
        iterations: u32,
        /// Emit the complete measurements and failures as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
enum Backend {
    Buffered,
    Vectored,
}

impl From<Backend> for RecordWriteBackend {
    fn from(value: Backend) -> Self {
        match value {
            Backend::Buffered => Self::Buffered,
            Backend::Vectored => Self::Vectored,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
struct BenchConfig {
    backend: Backend,
    payload_bytes: usize,
    records: u32,
    connections: u32,
    iterations: u32,
}

impl BenchConfig {
    fn validate(&self) -> Result<(), String> {
        let max_payload =
            evelin_core::protocol::MAX_FRAME_LEN_BIG - evelin_crypto::aead::AEAD_TAG_LEN;
        if !(1..=max_payload).contains(&self.payload_bytes) {
            return Err(format!("payload bytes must be in 1..={max_payload}"));
        }
        if !(1..=MAX_RECORDS).contains(&self.records)
            || !(1..=MAX_CONNECTIONS).contains(&self.connections)
            || !(1..=MAX_ITERATIONS).contains(&self.iterations)
        {
            return Err(format!(
                "records must be 1..={MAX_RECORDS}, connections 1..={MAX_CONNECTIONS}, iterations 1..={MAX_ITERATIONS}"
            ));
        }
        let total = (self.payload_bytes as u64)
            .checked_mul(u64::from(self.records))
            .and_then(|n| n.checked_mul(u64::from(self.connections)))
            .and_then(|n| n.checked_mul(u64::from(self.iterations)))
            .ok_or("total byte count overflow")?;
        if total > MAX_TOTAL_BYTES {
            return Err(format!(
                "total payload exceeds {MAX_TOTAL_BYTES} bytes (512 MiB)"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
struct Environment {
    version: &'static str,
    compiler: &'static str,
    architecture: &'static str,
    kernel: Option<String>,
    cpu_model: Option<String>,
    allowed_cpus: Option<String>,
    runtime_workers: usize,
    module_required: bool,
}

fn proc_value(path: &str, field: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()?
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.trim() == field).then(|| value.trim().to_owned())
        })
}

fn environment(workers: usize) -> Environment {
    Environment {
        version: env!("CARGO_PKG_VERSION"),
        compiler: env!("EVELIN_LINUX_RUSTC_VERSION"),
        architecture: std::env::consts::ARCH,
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_owned()),
        cpu_model: proc_value("/proc/cpuinfo", "model name"),
        allowed_cpus: proc_value("/proc/self/status", "Cpus_allowed_list"),
        runtime_workers: workers,
        module_required: false,
    }
}

#[derive(Debug, Serialize)]
struct Capabilities {
    environment: Environment,
    loopback_tcp: bool,
    tcp_nodelay: bool,
    vectored_write: bool,
    default_backend: &'static str,
    crypto_location: &'static str,
    kernel_crypto_offload: bool,
}

async fn sockets() -> Result<(TcpStream, TcpStream), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let client = client.map_err(|e| e.to_string())?;
    let server = server.map_err(|e| e.to_string())?.0;
    client.set_nodelay(true).map_err(|e| e.to_string())?;
    server.set_nodelay(true).map_err(|e| e.to_string())?;
    Ok((client, server))
}

async fn capabilities(workers: usize) -> Result<Capabilities, String> {
    let (client, _server) = sockets().await?;
    Ok(Capabilities {
        environment: environment(workers),
        loopback_tcp: true,
        tcp_nodelay: client.nodelay().map_err(|e| e.to_string())?,
        vectored_write: client.is_write_vectored(),
        default_backend: "buffered",
        crypto_location: "userspace",
        kernel_crypto_offload: false,
    })
}

#[derive(Debug, Default)]
struct WriteCounts {
    scalar: AtomicU64,
    vectored: AtomicU64,
}

#[derive(Debug)]
struct MeasuredWriter {
    socket: TcpStream,
    counts: Arc<WriteCounts>,
}

impl AsyncWrite for MeasuredWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.socket).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = result {
            if n > 0 {
                self.counts.scalar.fetch_add(1, Ordering::Relaxed);
            }
        }
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.socket).poll_write_vectored(cx, bytes);
        if let Poll::Ready(Ok(n)) = result {
            if n > 0 {
                self.counts.vectored.fetch_add(1, Ordering::Relaxed);
            }
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[derive(Debug, Serialize)]
struct Measurement {
    iteration: u32,
    connection: u32,
    effective_backend: &'static str,
    bytes_verified: u64,
    seconds: f64,
    mib_per_second: f64,
    send_call_p50_ns: u128,
    send_call_p95_ns: u128,
    send_call_p99_ns: u128,
    scalar_write_completions: u64,
    vectored_write_completions: u64,
}

fn percentile(sorted: &[u128], percent: usize) -> u128 {
    sorted[sorted.len().saturating_sub(1) * percent / 100]
}

async fn measure(
    config: BenchConfig,
    iteration: u32,
    connection: u32,
) -> Result<Measurement, String> {
    // Fresh entropy for every connection and iteration. These keys only protect
    // synthetic loopback benchmark bytes; no identity or handshake is involved.
    let mut key = AeadKey([0; 32]);
    getrandom::fill(&mut key.0).map_err(|e| format!("benchmark entropy: {e}"))?;
    let outbound = Aead::new(&key, Direction::ClientToServer);
    let inbound = Aead::new(&key, Direction::ClientToServer);
    drop(key);
    let (client, server) = sockets().await?;
    let counts = Arc::new(WriteCounts::default());
    let mut sender = RecordSender::new(
        MeasuredWriter {
            socket: client,
            counts: counts.clone(),
        },
        outbound,
    );
    sender.set_write_backend(config.backend.into());
    sender.set_ratchet_threshold(RATCHET_BYTES);
    let effective_backend = match sender.effective_write_backend() {
        RecordWriteBackend::Buffered => "buffered",
        RecordWriteBackend::Vectored => "vectored",
    };
    let mut receiver = RecordReceiver::new(server, inbound);
    receiver.set_ratchet_threshold(RATCHET_BYTES);
    let mut readers = JoinSet::new();
    readers.spawn(async move {
        for sequence in 0..config.records {
            let plaintext = receiver.recv().await.map_err(|e| e.to_string())?;
            if plaintext.len() != config.payload_bytes
                || !plaintext.iter().all(|byte| *byte == (sequence % 251) as u8)
            {
                return Err("authenticated benchmark payload did not match".to_owned());
            }
        }
        Ok::<(), String>(())
    });
    let mut latencies = Vec::with_capacity(config.records as usize);
    let start = Instant::now();
    for sequence in 0..config.records {
        let mut plaintext =
            Vec::with_capacity(config.payload_bytes + evelin_crypto::aead::AEAD_TAG_LEN);
        plaintext.resize(config.payload_bytes, (sequence % 251) as u8);
        let send_start = Instant::now();
        sender
            .send_owned_no_flush(plaintext)
            .await
            .map_err(|e| e.to_string())?;
        if (sequence + 1) % 64 == 0 {
            sender.flush().await.map_err(|e| e.to_string())?;
        }
        latencies.push(send_start.elapsed().as_nanos());
        if (sequence + 1) % 64 == 0 {
            tokio::task::yield_now().await;
        }
    }
    sender.flush().await.map_err(|e| e.to_string())?;
    readers
        .join_next()
        .await
        .ok_or("receiver task disappeared")?
        .map_err(|e| e.to_string())??;
    let seconds = start.elapsed().as_secs_f64();
    latencies.sort_unstable();
    let bytes_verified = config.payload_bytes as u64 * u64::from(config.records);
    Ok(Measurement {
        iteration,
        connection,
        effective_backend,
        bytes_verified,
        seconds,
        mib_per_second: bytes_verified as f64 / seconds / 1048576.0,
        send_call_p50_ns: percentile(&latencies, 50),
        send_call_p95_ns: percentile(&latencies, 95),
        send_call_p99_ns: percentile(&latencies, 99),
        scalar_write_completions: counts.scalar.load(Ordering::Relaxed),
        vectored_write_completions: counts.vectored.load(Ordering::Relaxed),
    })
}

#[derive(Debug, Serialize)]
struct BenchReport {
    environment: Environment,
    config: BenchConfig,
    scope: &'static str,
    latency_scope: &'static str,
    counter_scope: &'static str,
    ratchet_bytes: u64,
    measurements: Vec<Measurement>,
    failures: Vec<String>,
    expected_connections: u32,
    failed_or_incomplete_connections: usize,
    process_peak_rss: Option<String>,
    process_user_cpu_ticks: Option<u64>,
    process_system_cpu_ticks: Option<u64>,
    main_thread_voluntary_context_switches: Option<String>,
    main_thread_involuntary_context_switches: Option<String>,
}

fn process_cpu_ticks() -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let (_, fields) = stat.rsplit_once(") ")?;
    let fields: Vec<_> = fields.split_whitespace().collect();
    Some((fields.get(11)?.parse().ok()?, fields.get(12)?.parse().ok()?))
}

async fn bench(config: BenchConfig, workers: usize) -> BenchReport {
    let cpu_before = process_cpu_ticks();
    let mut measurements = Vec::new();
    let mut failures = Vec::new();
    let work = async {
        for iteration in 0..config.iterations {
            let mut connections = JoinSet::new();
            for connection in 0..config.connections {
                connections.spawn(measure(config, iteration, connection));
            }
            while let Some(result) = connections.join_next().await {
                match result {
                    Ok(Ok(measurement)) => measurements.push(measurement),
                    Ok(Err(error)) => failures.push(error),
                    Err(error) => failures.push(format!("benchmark task: {error}")),
                }
            }
        }
    };
    if tokio::time::timeout(RUN_TIMEOUT, work).await.is_err() {
        failures.push("benchmark exceeded the 30-second total deadline".to_owned());
    }
    let expected_connections = config.connections * config.iterations;
    let failed_or_incomplete_connections = expected_connections as usize - measurements.len();
    let cpu_delta = cpu_before.zip(process_cpu_ticks()).map(|(before, after)| {
        (
            after.0.saturating_sub(before.0),
            after.1.saturating_sub(before.1),
        )
    });
    BenchReport {
        environment: environment(workers),
        config,
        scope: "AEAD record layer over IPv4 loopback; synthetic data; no PQ handshake or peer authentication",
        latency_scope: "sender call duration including every 64th flush; excludes payload allocation; not network RTT",
        counter_scope: "successful AsyncWrite completions, not a syscall trace; aggregate process CPU deltas are Linux clock ticks; peak RSS covers the command; context switches describe the main thread",
        ratchet_bytes: RATCHET_BYTES,
        expected_connections,
        failed_or_incomplete_connections,
        measurements,
        failures,
        process_peak_rss: proc_value("/proc/self/status", "VmHWM"),
        process_user_cpu_ticks: cpu_delta.map(|delta| delta.0),
        process_system_cpu_ticks: cpu_delta.map(|delta| delta.1),
        main_thread_voluntary_context_switches: proc_value(
            "/proc/self/status",
            "voluntary_ctxt_switches",
        ),
        main_thread_involuntary_context_switches: proc_value(
            "/proc/self/status",
            "nonvoluntary_ctxt_switches",
        ),
    }
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(3));
    if let Command::Bench {
        backend,
        payload_bytes,
        records,
        connections,
        iterations,
        ..
    } = &cli.command
    {
        let config = BenchConfig {
            backend: *backend,
            payload_bytes: *payload_bytes,
            records: *records,
            connections: *connections,
            iterations: *iterations,
        };
        if let Err(error) = config.validate() {
            eprintln!("evelin-linux: {error}");
            return ExitCode::from(2);
        }
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(1)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("evelin-linux: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async move {
        match cli.command {
            Command::Capabilities { json } => {
                match tokio::time::timeout(Duration::from_secs(5), capabilities(workers)).await {
                    Ok(Ok(report)) => {
                        if json { println!("{}", serde_json::to_string(&report).expect("serialize report")); }
                        else { println!("Loopback TCP: available\nVectored writes: {}\nDefault backend: buffered\nCryptography: userspace\nKernel module: not required", report.vectored_write); }
                        ExitCode::SUCCESS
                    }
                    Ok(Err(error)) => { eprintln!("evelin-linux: {error}"); ExitCode::FAILURE }
                    Err(_) => { eprintln!("evelin-linux: capability probe timed out"); ExitCode::FAILURE }
                }
            }
            Command::Bench { backend, payload_bytes, records, connections, iterations, json } => {
                let report = bench(BenchConfig { backend, payload_bytes, records, connections, iterations }, workers).await;
                if json { println!("{}", serde_json::to_string(&report).expect("serialize report")); }
                else {
                    for result in &report.measurements { println!("iteration={} connection={} backend={} verified={} bytes throughput={:.2} MiB/s", result.iteration, result.connection, result.effective_backend, result.bytes_verified, result.mib_per_second); }
                    for error in &report.failures { eprintln!("evelin-linux: {error}"); }
                    println!("successful={} failed={}", report.measurements.len(), report.failures.len());
                }
                if report.failures.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> BenchConfig {
        BenchConfig {
            backend: Backend::Buffered,
            payload_bytes: 1024,
            records: 4,
            connections: 1,
            iterations: 1,
        }
    }

    #[test]
    fn benchmark_limits_reject_zero_and_excessive_work() {
        assert!(config().validate().is_ok());
        let mut invalid = config();
        invalid.payload_bytes = usize::MAX;
        assert!(invalid.validate().is_err());
        invalid = config();
        invalid.records = 0;
        assert!(invalid.validate().is_err());
        invalid = config();
        invalid.connections = MAX_CONNECTIONS + 1;
        assert!(invalid.validate().is_err());
        invalid = config();
        invalid.iterations = MAX_ITERATIONS + 1;
        assert!(invalid.validate().is_err());
        invalid = config();
        invalid.records = MAX_RECORDS;
        assert!(invalid.validate().is_err());
    }

    #[tokio::test]
    async fn both_backends_verify_real_loopback_records() {
        for backend in [Backend::Buffered, Backend::Vectored] {
            let mut cfg = config();
            cfg.backend = backend;
            cfg.payload_bytes = 128 * 1024;
            let result = tokio::time::timeout(Duration::from_secs(5), measure(cfg, 0, 0))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(result.bytes_verified, 512 * 1024);
            assert!(result.scalar_write_completions + result.vectored_write_completions > 0);
            if matches!(backend, Backend::Vectored) {
                assert_eq!(result.effective_backend, "vectored");
                assert!(result.vectored_write_completions > 0);
            }
        }
    }
}
