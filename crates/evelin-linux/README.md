# evelin-linux

[Português (Brasil)](README.pt-BR.md)

Linux capability diagnostics and bounded Evelin record benchmarks. This tool
works on stock Linux without a kernel module or elevated privileges. It opens
ephemeral IPv4 loopback sockets; the environment must permit local TCP sockets.
The package installs a command and documentation, with no service or system
configuration changes.

```sh
evelin-linux capabilities --json
evelin-linux bench --backend buffered --payload-bytes 65536 --records 256 --connections 1 --iterations 3 --json
evelin-linux bench --backend vectored --payload-bytes 65536 --records 256 --connections 1 --iterations 3 --json
```

`capabilities` checks a real loopback connection, TCP_NODELAY and the socket
writer's vectored-write support. `bench` selects either existing buffered writes
or scatter/gather writes of the record prefix and ciphertext. Both keep
ChaCha20-Poly1305, nonce sequencing and ratcheting in userspace and produce the
same wire format. An unsupported vectored writer uses the buffered backend;
each measurement reports the effective backend. Normal client/server behavior
continues to use the buffered default.

The benchmark measures the **AEAD record layer**, without a post-quantum
handshake, peer authentication, channel multiplexing or file I/O. Every
connection and iteration uses a fresh synthetic key. Every decrypted payload
is checked, and the benchmark ratchets at 8 MiB. No identity, passphrase,
configuration file or production destination is accepted.

Reports include compiler, kernel, CPU information, throughput, send-call latency
percentiles, successful socket write completions and resource observations.
Send-call percentiles are not network round-trip latency, and write completions
are not a direct syscall trace. Process peak RSS covers the whole command;
context-switch counters describe the main thread. Compare both backends with
the same CPU allocation, payload, concurrency and repetitions. Keep failed runs
in comparisons. JSON failures accompany a nonzero exit status.

Work is capped at 512 MiB total, 1,000,000 records per connection, 8 concurrent
connections, 10 iterations, 3 runtime workers and a 30-second total deadline.
Payloads must fit one authenticated record (1–1,048,560 bytes). Cancellation
aborts outstanding connection tasks; partially written records are never
replayed. A failed capability probe exits nonzero. Non-Linux builds report that
the command is unsupported.

No kernel acceleration is claimed. kTLS uses TLS framing and cannot replace
Evelin's custom record format. io_uring and MSG_ZEROCOPY need separate evidence
and completion, buffer lifetime, cancellation and sandbox analysis before use.

Source and first-party code retain the workspace's
`AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial` license. This component does
not contain a kernel patch or a kernel contribution sign-off.
