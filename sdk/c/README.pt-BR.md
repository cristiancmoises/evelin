# SDK C do evelin

[English](README.md)

A ABI C é a base à qual cada SDK de linguagem do evelin se vincula.
O SDK *é* o header `include/evelin.h`; vincule o programa a `libevelin.so`
(ou `.dylib`/`.dll`) e chame as funções `evln_*` documentadas.

## Início rápido

```bash
# Supondo que libevelin.so esteja instalado em /usr/local/lib:
make EVELIN_PREFIX=/usr/local
make test

# Ou usando um build dentro da árvore do workspace:
make EVELIN_PREFIX=$(realpath ../../target/release) \
     INCDIR=$(realpath include)
```

## Contrato hello-evelin

Todo SDK na matriz implementa as mesmas seis etapas. A referência em C é
`examples/hello.c`:

1. `evln_init()`
2. `evln_client_new()` + `evln_client_load_identity()`
3. `evln_connect(host, port, timeout_ms, &session)`
4. `evln_session_run("echo Quantum-secured!", out, cap, &written, &exit)`
5. Imprimir `Quantum-secured!` e o código de saída
6. `evln_session_free()` / `evln_client_free()` / `evln_shutdown()`

## Versão da ABI

`evln_abi_version()` retorna `(major << 16) | minor`. SDKs devem recusar o
carregamento quando a versão major não corresponder àquela usada na compilação.

## Licença

AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial.
Licenciamento comercial: sac@securityops.co.

Quantum-secured!
