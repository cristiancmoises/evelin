# Evelin Linux integration (4.5.0 development)

[Português brasileiro](../pt-br/linux-integration.md) · [CLI reference](../../crates/evelin-linux/README.md)

`evelin-linux` is an optional userspace diagnostic and measurement executable.
It works on stock Linux kernels without a module, DKMS, boot changes, special
container privileges or global feature switches. Authentication, identities,
passphrase handling, policy and record cryptography remain in ordinary Evelin.
The normal client and server retain their buffered socket backend.

## Run and interpret the tool

```sh
evelin-linux capabilities --json
evelin-linux bench --backend buffered --payload-bytes 65536 --records 256 \
  --connections 2 --iterations 3 --json
evelin-linux bench --backend vectored --payload-bytes 65536 --records 256 \
  --connections 2 --iterations 3 --json
```

The tool opens ephemeral loopback sockets only. Each connection uses fresh
synthetic keys and validates every decrypted byte. It exercises the AEAD record
layer and ratcheting, not a post-quantum peer handshake or an application
transfer. Payload, connection, iteration, total-byte and runtime limits bound
work. Reports expose the effective backend, elapsed time, send-call latency,
write completions and available resource counters; they contain no keys.

`vectored` uses the existing `writev`/`AsyncWrite::write_vectored` interface for
the length prefix and ciphertext. Availability is checked on the actual writer.
A writer lacking that interface selects buffered operation before output;
partial completions advance the existing record, without duplicating bytes.
A failed or canceled write makes that sender unusable. There is no plaintext
fallback or automatic replay. Switching the state of an active cryptographic
stream is not implemented.

## Measurements and tradeoffs

The recorded preliminary pass on 2026-10-02 used Rust 1.93.0, an Intel
i7-13700HX, Linux 7.2.8, three runtime workers affined to CPUs 0–2, and IPv4
loopback. CPUs were not reserved from other host work. Each invocation used
64 KiB payloads, 128 records per connection, four concurrent connections and
three iterations. The order was buffered, vectored, vectored, buffered.

| Invocation | Median per-connection MiB/s | Per-connection range | Scalar / vectored write completions |
|---|---|---|---|
| Buffered 1 | 350.45 | 335.76–375.02 | 3073 / 0 |
| Vectored 1 | 383.22 | 355.02–582.90 | 32 / 1536 |
| Vectored 2 | 407.14 | 357.13–582.87 | 26 / 1536 |
| Buffered 2 | 375.26 | 360.16–440.51 | 3073 / 0 |

Each invocation verified 96 MiB across 12 connection samples, with no reported
failed or incomplete connection. The overlapping connection rates cannot be
summed as aggregate throughput. Variation between repeated invocations and
within them prevents a fixed percentage-improvement claim. Write completions
are successful AsyncWrite operations, not measured syscalls.

[Recorded samples and source hashes](../../verification/benchmarks/linux-record-loopback-20261002.json)
include sender-call latency percentiles, process CPU ticks, peak RSS and main
thread context switches. Latency excludes allocation and is not round-trip
latency. No syscall trace, hardware-counter or allocation/copy measurement was
completed in this record-layer pass. A separate rebuilt 4.4.0 comparison is
recorded below. Measurements of the final immutable candidate remain pending.
These results do not establish WAN, NIC, zero-copy or production performance.

### Record-layer comparison with 4.4.0

On 2026-11-24 UTC, we rebuilt the tagged 4.4.0 record library and the
development version with Rust 1.93.0 and their respective locked dependencies.
The tag did not include `evelin-linux`: its measurement used the development
harness with the original buffered writer. Both builds ran on the same logical
CPU (Core i5-8500T, Linux 7.0.14-25-pve), with one runtime worker and fresh synthetic keys for each connection.

Median whole-process throughput in MiB/s (minimum–maximum across six runs):

| Payload × records × connections | 4.4.0 buffered | 4.5.0 dev buffered | 4.5.0 dev vectored |
|---|---:|---:|---:|
| 1 KiB × 8192 × 1 | 106.2 (95.0–112.0) | 111.3 (67.6–113.3) | 109.9 (89.7–112.0) |
| 64 KiB × 256 × 1 | 340.8 (232.3–360.5) | 341.3 (268.6–367.3) | 348.1 (210.1–359.7) |
| 16 KiB × 512 × 4 | 317.6 (311.6–325.9) | 328.5 (318.1–332.5) | 321.5 (319.5–334.0) |
| 64 KiB × 128 × 4 | 329.9 (306.4–354.9) | 356.9 (271.4–364.6) | 352.2 (268.9–369.4) |

The clock covers process launch through exit, including verification of the
received bytes. Each arm occupied each position twice, after a warmup for
each case. These are aggregate rates across concurrent connections; the
per-connection figures in the October table use a different denominator.

At 1 and 16 KiB, even the vectored backend coalesced records in the 64 KiB
writer buffer: no vectored socket writes completed. At 64 KiB both concurrency
levels exercised vectored socket writes, but the throughput ranges overlapped
with those of the buffered writer. The cgroup reported no quota throttling
during the measured trials; scheduling on the shared host was not controlled.
These results support keeping buffered writes as the default. They provide
no performance case for a kernel module.

[Samples, CPU time, memory, latency, write counts and build hashes](../../verification/benchmarks/linux-record-comparison-20261124.json).

To rebuild the historical diagnostic, use the candidate checkout containing
this report and the [benchmark adapter](../../verification/benchmarks/v4.4.0-record-harness.patch).
The temporary directory keeps the checkout intact. The build uses the network
only if the historical crates are not already available locally:

```sh
project=$(git rev-parse --show-toplevel)
baseline=$(mktemp -d)
git -C "$project" archive v4.4.0 -o "$baseline/source.tar" &&
tar -xf "$baseline/source.tar" -C "$baseline" &&
cp -R "$project/crates/evelin-linux" "$baseline/crates/" &&
(cd "$baseline" &&
 git apply --check "$project/verification/benchmarks/v4.4.0-record-harness.patch" &&
 git apply "$project/verification/benchmarks/v4.4.0-record-harness.patch" &&
 cargo build --locked --release -p evelin-linux)
```

### Rebuilt 4.4.0 and development CLI comparison

A separate authenticated CLI comparison rebuilt both versions with Rust 1.93.0,
their original locked dependencies and release profiles. Both used the same
three CPUs, two client/server workers, v1 protocol and temporary storage. Two
blocks followed baseline, candidate, candidate, baseline order. Each table cell
has 12 measured copy groups; warmups are excluded. Every transfer checked exact
bytes, SHA256, quiet output and successful completion.

| Payload | Direction | Connections | 4.4.0 median MiB/s | Development median MiB/s |
|---|---|---|---|---|
| 64 KiB | Upload | 1 | 5.209 | 3.989 |
| 64 KiB | Upload | 2 | 10.710 | 7.236 |
| 64 KiB | Download | 1 | 6.085 | 4.022 |
| 64 KiB | Download | 2 | 11.346 | 7.497 |
| 2 MiB + 123 bytes | Upload | 1 | 77.455 | 79.065 |
| 2 MiB + 123 bytes | Upload | 2 | 163.466 | 149.332 |
| 2 MiB + 123 bytes | Download | 1 | 80.510 | 83.582 |
| 2 MiB + 123 bytes | Download | 2 | 154.922 | 179.937 |

Small-file medians were lower for the candidate; large-file results were mixed.
The authenticated marker-command median was 15.684 ms for 4.4.0 and 14.972 ms
for development over 40 samples each. These times include process startup, key
loading and handshake. Shared-CPU variation and differing dependencies prevent
a general improvement or backend-specific attribution.

[Distributions, CPU observations, source identities and measurement limits](../../verification/benchmarks/linux-cli-baseline-20261002.json)
retain ranges and empirical percentiles. The original wait4 peak-RSS counters
include the launcher's fork/exec lifetime, so they are not steady-state Evelin
memory. A separate 2 ms post-exec sampling diagnostic observed client HWM
medians of 8062 KiB and 8320 KiB across 28 clients per version; sampling can miss
the final peak and its timing is excluded from the comparison. A separate
strace 7.0 diagnostic counted client syscalls across 28 measured clients per
version under the same sandbox privileges. It includes startup and handshake;
its instrumented timing is excluded. These counts and the unmeasured allocation,
memory-copy and hardware counters do not justify a new kernel API.

## Why there is no kernel patch

Available measurements do not justify a new kernel API.
Existing readiness sockets and vectored writes address the measured submission
opportunity while leaving keys and authenticated record state in user space.
No kernel implementation, module test, RFC series or upstream submission was
completed. The Linux artifact is a working userspace component, not a kernel stub.

kTLS implements TLS record semantics and cannot directly offload Evelin's custom
record framing. eBPF/XDP does not inherently accelerate an authenticated TCP
stream. `io_uring` would require explicit ordered completion, cancellation,
buffer-lifetime, resource-limit and sandbox analysis. `MSG_ZEROCOPY` would also
require page accounting, immutable buffers until completion, teardown tests and
measurements on a real network; loopback uses deferred copying. Neither backend
was implemented or enabled by this work.

Directional keys/counters, nonce uniqueness, authentication before delivery,
ratcheting and ownership remain in `evelin-record`. Receive cancellation retains
bounded framing progress; authentication errors terminate reception. One mux
writer and reader own ordinary stream progress. No session secrets are exposed
through status, tracing, debugfs or a new ABI. Existing secret zeroization is not
a claim that every compiler temporary or plaintext buffer is erased.

Any future kernel proposal needs a measured remaining problem, a selected
subsystem/base tree, GPL-2.0-only-compatible provenance, disposable-VM tests and
real human review/sign-off/sending under the then-current kernel contribution
policy. Existing AGPL code cannot be copied into the kernel and relabeled.

## Installation and limits

The component has a separate optional Linux package and no service. Native
packages and the source Guix definition are development work; see
[packaging status](../../packaging/README.md). Proxmox CTs use the host kernel and
need no module or elevated capability for this tool.

Ordinary Evelin and this diagnostic are separate from fixed-export prerequisites.
In particular, fixed-export executable pinning rejects a group-writable ancestor
such as `/gnu/store`; do not weaken that check or change store permissions.
Use the [fixed-export guide](fixed-export.md) for the supported dedicated-service
model and retain that limitation until a reviewed design resolves it.
