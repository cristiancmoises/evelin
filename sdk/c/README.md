# evelin C SDK

[Português brasileiro](README.pt-BR.md)

The C ABI is the foundation that every evelin language SDK binds to.
The SDK *is* the header `include/evelin.h`; link against `libevelin.so`
(or `.dylib`/`.dll`) and call the documented `evln_*` functions.

## Quick start

```bash
# Assuming libevelin.so is installed under /usr/local/lib:
make EVELIN_PREFIX=/usr/local
make test

# Or against an in-tree workspace build:
make EVELIN_PREFIX=$(realpath ../../target/release) \
     INCDIR=$(realpath include)
```

## hello-evelin contract

Every SDK in the matrix implements the same six steps. The C
reference is `examples/hello.c`:

1. `evln_init()`
2. `evln_client_new()` + `evln_client_load_identity()`
3. `evln_connect(host, port, timeout_ms, &session)`
4. `evln_session_run("echo Quantum-secured!", out, cap, &written, &exit)`
5. Print `Quantum-secured!` and the exit code
6. `evln_session_free()` / `evln_client_free()` / `evln_shutdown()`

## ABI version

`evln_abi_version()` returns `(major << 16) | minor`. SDKs should
refuse to load if the major doesn't match the major they were
compiled against.

## License

AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial.
Commercial licensing: sac@securityops.co.

Quantum-secured!
