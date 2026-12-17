# evelin C SDK

[Português brasileiro](README.pt-BR.md)

The C ABI is used by the C, Python, Node.js, Go, Ruby, Java, Swift, .NET,
Elixir, OCaml and Guile bindings. The [native Rust SDK](../rust/README.md)
uses the protocol crates directly and has a separate API.
The SDK *is* the header `include/evelin.h`; link against `libevelin.so`
(or `.dylib`/`.dll`) and call the documented `evln_*` functions.

## Quick start

```bash
# Assuming libevelin.so is installed under /usr/local/lib:
make EVELIN_PREFIX=/usr/local
make test

# Or against an in-tree workspace build:
make LIBDIR=$(realpath ../../target/release) INCDIR=$(realpath include)
```

## hello-evelin contract

The C reference is `examples/hello.c`. Its arguments are an existing client
identity, a required server pin-list file, and optional host and port:

```sh
./examples/hello-evelin /absolute/path/client.key \
  /absolute/path/server-pins 127.0.0.1 22000
```

1. `evln_init()`
2. `evln_client_new()` + `evln_client_load_identity()` + `evln_client_known_hosts()`
3. `evln_connect(client, host, port, timeout_ms, &session)`
4. `evln_session_run("echo Quantum-secured!", out, cap, &written, &exit)`
5. Print `Quantum-secured!` and the exit code
6. `evln_session_free()` / `evln_client_free()` / `evln_shutdown()`

## Required server pins

Obtain the expected server identity fingerprint through an independent trusted
channel. Each non-comment line of the UTF-8 pin-list file must contain one
64-digit hexadecimal fingerprint (SHA-256 of the encoded ML-DSA-87 public key).
Blank lines, `#` comments and inline `#` comments are allowed. This file is a
list of allowed fingerprints, **not** the CLI's address-to-fingerprint
`known_hosts` file. Use a list restricted to the intended peer: entries are not
associated with hostnames or ports.

`evln_client_known_hosts` rejects empty, malformed or mixed valid/invalid lists
with `EVLN_E_VERIFY`; a failed update preserves the previous valid list.
Unreadable files return `EVLN_E_IO`. Callers must check the return status.
`evln_connect` rejects missing pins with `EVLN_E_VERIFY` before dialing and
rejects a server outside the list during authentication. A fingerprint printed
after connecting is a diagnostic, not a substitute for configuring verified
pins before connecting. The server must also authorize the client identity.

The existing wrappers expose these configuration points:

| Binding | Configure the required pin-list file |
| --- | --- |
| C | `evln_client_known_hosts(client, path)` |
| Python | `Client(identity=identity, known_hosts=path)` |
| Node.js | `new Client(identity, { knownHosts: path })` |
| Go | `client.SetKnownHosts(path)` before `client.Connect(...)` |
| Ruby | `Client.new(identity: identity, known_hosts: path)` |
| Java | `new EvelinClient(identity, path)` |
| .NET | `new Client(identity, knownHostsPath: path)` |
| OCaml | `Client.create ~identity ~known_hosts:path ()` |
| Swift | Import `CEvelin` and call `evln_client_known_hosts` through the C API. |
| Elixir | `:ok = Evelin.client_known_hosts(client, path)` before `Evelin.connect(...)` |
| Guile | `(evelin-client-known-hosts! client path)` before `(evelin-connect ...)` |

Swift's `CEvelin` module exposes the C functions directly; it does not define
a higher-level Swift client. For an already constructed client with an identity
loaded, load its pins and check the status before calling `evln_connect`:

```swift
import CEvelin

let status = "/absolute/path/server-pins".withCString {
    evln_client_known_hosts(client, $0)
}
guard status == EVLN_OK else {
    fatalError("Unable to load the required server pin list")
}
```

## Deadlines and command output

The C API's `timeout_ms` bounds name resolution, TCP dialing and the entire
handshake. Zero disables this deadline; it does not provide a command execution
timeout. Wrapper connection defaults are 10 seconds, except Go, which takes an
explicit `time.Duration`. These synchronous bindings block the calling thread.

`evln_session_run` drains command output and collects the remote exit status,
retaining at most the caller's `cap` bytes. Excess output is silently discarded.
A successful return and an exit code do not prove that all output was captured;
the unchanged ABI has no truncation indicator. Use a sufficient capacity or the
C channel-read API when complete output is required. The native Rust SDK's
timeout and pin-file parser are separate; see its README rather than assuming
these C ABI guarantees apply to it.

## Cancellation and handle lifetime

`evln_cancel` permanently cancels the session and every channel opened from it.
Pending operations and later run, open, read, write and close calls return
`EVLN_E_CANCELLED` when cancellation wins. Connect a new session to resume I/O;
there is no reset. Fingerprint queries and matching frees remain valid. A call
that completed before cancellation may succeed. Bytes already queued or sent
are not rolled back, and a failed write must not be replayed automatically.

Serialize ordinary operations on each handle. Cancellation may run concurrently
with session or derived-channel operations, but wait for every operation and
cancellation call to return before freeing its session. A channel has one caller
at a time and must be freed only after its operations return. Freeing a session
requests transport teardown without waiting; derived channel allocations remain
safe to free, but their I/O is cancelled. Free every allocated handle once, then
call `evln_shutdown` after all handles and calls are finished.

`evln_channel_close` discards all unread stdout and waits for channel teardown,
even if the exit code is already cached. Read to EOF before close when complete
stdout is required. Successful close preserves the exit code for repeated close
calls; subsequent reads return zero bytes. Close does not free the handle.

## ABI version

`evln_abi_version()` returns `(major << 16) | minor`. SDKs should
refuse to load if the major doesn't match the major they were
compiled against.

## License

AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial.
Commercial licensing: sac@securityops.co.

Quantum-secured!
