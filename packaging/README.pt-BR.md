# Empacotamento do Evelin 4.4.0

[English](README.md) · [Builds por plataforma](../docs/pt-br/PLATFORM_BUILDS.md)

Os artefatos são publicados com manifestos SHA-256 no
[lançamento canônico Forgejo](https://git.securityops.co/cristiancmoises/evelin/releases/tag/v4.4.0)
e no [espelho GitHub](https://github.com/cristiancmoises/evelin-mirror/releases/tag/v4.4.0).
A lista de artefatos é a referência dos formatos e arquiteturas disponíveis.

## Arquivos Linux

`evelin-v4.4.0-linux-x86_64-musl.tar.gz` fornece executáveis Linux estáticos,
resultados de build da API C, headers, man pages, guias bilíngues e
`BUILD-INFO.json`. Os 11 binários operacionais e as limitações dos alvos estão em
[builds por plataforma](../docs/pt-br/PLATFORM_BUILDS.md). `bin/ev` aponta para
`evelin-client`.

Após verificar o checksum publicado, extraia e instale no prefixo do serviço ou
perfil do usuário. Instalações por usuário podem usar `~/.local/bin`; no sistema,
`/usr/local/bin`. Ajuste os caminhos dos serviços. Os arquivos não criam contas,
identidades, clientes autorizados nem serviços.

## GNU Guix

A definição Guix instala o arquivo estático pré-compilado em um perfil com nome
de pacote `evelin-bin`, incluindo binários, bibliotecas, headers e docs:

```sh
guix package -f packaging/guix/evelin.scm
```

Para um arquivo já baixado e verificado contra o manifesto do lançamento:

```sh
EVELIN_RELEASE_ARCHIVE=/caminho/absoluto/evelin-v4.4.0-linux-x86_64-musl.tar.gz \
  guix package -f packaging/guix/evelin.scm
```

A substituição local usa seu arquivo; verifique-o primeiro. O pacote suporta
`x86_64-linux` e não configura nem inicia servidor. Gerações de perfil Guix
oferecem rollback normal; use `guix package --roll-back` para restaurar a geração
anterior do perfil se necessário.

## Debian e RPM

O workspace define pacotes `evelin-server`, `evelin-client` e `evelin-agent`.
Metadados ficam no `Cargo.toml` de cada crate; scripts de serviço Debian ficam
em `packaging/debian/`. Instale a versão/arquitetura realmente publicada, por
exemplo:

```sh
sudo apt install ./evelin-server_4.4.0-1_amd64.deb \
  ./evelin-client_4.4.0-1_amd64.deb ./evelin-agent_4.4.0-1_amd64.deb
```

Para criar pacotes nativos com `cargo-deb` / `cargo-generate-rpm` instalados:

```sh
cargo build --locked --release --workspace
cargo deb -p evelin-server --no-build
cargo deb -p evelin-client --no-build
cargo deb -p evelin-agent --no-build
cargo generate-rpm -p crates/evelin-server
cargo generate-rpm -p crates/evelin-client
cargo generate-rpm -p crates/evelin-agent
```

Dependências de ABI seguem os binários usados no empacotamento; resultados
nativos glibc não são intercambiáveis automaticamente com o build musl do
lançamento. Inspecione metadados e conteúdo do pacote antes de implantar.

## Serviços

O modelo systemd do servidor é
[`systemd/evelin-server.service`](systemd/evelin-server.service); o agente tem
[modelo de serviço do usuário](systemd/evelin-agent.service). A integração
Alpine/OpenRC fica em [`openrc/evelin-server.initd`](openrc/evelin-server.initd).

Provisione a conta do serviço e restrinja as chaves de identidade ao seu UID.
Caminhos do executável, configuração e raízes graváveis da unit devem refletir
a instalação. Valide sob a conta real com `evelin-server --config … --check`
antes de reiniciar. O suporte a shell interativo é compilado por padrão no
build Linux comum, mas ainda exige `[shell] enable = true`.

Exportação fixa vem desabilitada e exige daemon dedicado e serviços de backend
próprios. A unit genérica não provisiona exportadores nem sockets de backend.
Siga o [guia de exportação fixa](../docs/pt-br/fixed-export.md).

## Outras plataformas e montagem do lançamento

O [guia de plataformas](../docs/pt-br/PLATFORM_BUILDS.md) descreve os conjuntos
macOS, Windows, Android e FreeBSD e suas limitações de execução. A fórmula
Homebrew em `packaging/homebrew/` é um modelo histórico, não um caminho de
instalação 4.4.0 verificado.

`scripts/package-release.py` monta binários concluídos em arquivos selecionados
com guias bilíngues, checksums e proveniência. Exclui arquivos temporários e
prompts do workspace. Lançamentos de código-fonte usam a árvore versionada,
incluindo as dependências fixadas; logs de build/teste e credenciais privadas
devem permanecer fora dessa árvore.
