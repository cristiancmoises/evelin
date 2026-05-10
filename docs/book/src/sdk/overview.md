# SDK overview

Evelin ships an SDK matrix covering 12 languages. They all bind
to the same v1 stable C ABI exposed by **libevelin** (see
[the C ABI reference](../sdk/c.md)).

## Hello-evelin contract

Every SDK in the matrix implements the same six-step "hello-evelin"
example — a pedagogical lowest common denominator that lets you
verify the SDK works end-to-end against a real evelin-server:

1. `evln_init()` — initialize the global runtime.
2. Load a client identity from a key file.
3. Connect over TCP and complete a post-quantum handshake.
4. Run `echo Quantum-secured!` on the remote.
5. Print the captured stdout and the exit code.
6. Free resources cleanly.

## Matrix

| SDK                  | Status | Banner             | Build path              | FFI                  |
|----------------------|--------|--------------------|-------------------------|----------------------|
| C                    | ✅ E2E | Quantum-secured!   | `make`                  | direct (the contract)|
| Rust                 | ✅ E2E | Quantum-secured!   | `cargo build`           | n/a (native crates)  |
| Python               | ✅ E2E | Quantum-secured!   | `pip install`           | stdlib `ctypes`      |
| Node.js              | ✅ E2E | Quantum-secured!   | `npm install`           | `koffi` (no build)   |
| Guile Scheme         | ✅ E2E | Protect the world! | `guile -L ...`          | dynamic FFI          |
| Go                   | 📝 src | Quantum-secured!   | `go build` (cgo)        | cgo                  |
| Ruby                 | 📝 src | Quantum-secured!   | `gem install`           | stdlib `Fiddle`      |
| Java                 | 📝 src | Quantum-secured!   | `javac` + JDK 21+ FFM   | `java.lang.foreign`  |
| Swift                | 📝 src | Quantum-secured!   | `swift build`           | system-library       |
| .NET                 | 📝 src | Quantum-secured!   | `dotnet build`          | LibraryImport        |
| Elixir               | 📝 src | Quantum-secured!   | `mix compile`           | Rustler NIF          |
| OCaml                | 📝 src | Quantum-secured!   | `dune build`            | `ctypes`             |

Legend: ✅ E2E = built and verified end-to-end against a live evelin-server in
this development environment. 📝 src = source-complete; build verified with the
target language toolchain in the user's environment.

## Library lookup

All SDKs except Rust look for `libevelin.so` (or `.dylib`/`.dll`)
via the standard ld search path, with `EVELIN_LIB` as an explicit
override. The Rust SDK uses the underlying crates directly and
doesn't need libevelin installed.

## ABI compatibility

Every SDK reads `evln_abi_version()` at load time and refuses to
proceed if the major version doesn't match what the SDK was
built against. Within v1.x we may *add* symbols and *append* to
enum variants but never break.
