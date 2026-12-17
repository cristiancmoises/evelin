# Evelin

[Português brasileiro](pt-br/intro.md)

Evelin provides authenticated remote commands, interactive shells and file transfers.
The handshake uses ML-KEM-1024 for key establishment and ML-DSA-87 for identity
signatures. The record layer protects channel data with separate traffic keys
for each direction. The operator pins the server identity and authorizes each
client before opening a connection.

Start with the [quick start](./quickstart.md) to run an allowed command. The
[SDK overview](./sdk/overview.md) distinguishes the native Rust API from the C
ABI used by the other bindings.

## Published documentation

These links refer to the published 4.4.0 release. The 4.5.0 source checkout
contains the corresponding development guides under `docs/en/` and
`docs/pt-br/`.

| Topic | English | Português brasileiro |
| --- | --- | --- |
| Installation, identities and first connection | [Getting started](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/en/getting-started.md) | [Primeiros passos](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/pt-br/getting-started.md) |
| Protocol and trust boundaries | [Architecture](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/en/architecture.md) | [Arquitetura](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/pt-br/architecture.md) |
| Configuration and commands | [Examples](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/en/examples.md) | [Exemplos](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/pt-br/examples.md) |
| Platform coverage | [Platform builds](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/PLATFORM_BUILDS.md) | [Compilações por plataforma](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/pt-br/PLATFORM_BUILDS.md) |
