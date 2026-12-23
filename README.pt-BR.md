# Evelin

> Tradução para pt-BR de `README.md`. Em caso de divergência, a versão em inglês prevalece.

**Acesso remoto pós-quântico para comandos, shells, transferência de arquivos e túneis.**

Evelin é uma ferramenta de acesso remoto seguro escrita em Rust, com protocolo
próprio. Autentica as duas pontas com ML-DSA-87, estabelece chaves com
ML-KEM-1024 e cifra os registros com ChaCha20-Poly1305. Não é uma
implementação de SSH e não interopera com servidores ou clientes SSH.

| | |
|---|---|
| **Versão atual** | 4.5.2 — [notas de versão](CHANGELOG.md) |
| **Licença** | AGPL-3.0-or-later ou contrato comercial ([NOTICE](NOTICE)) |
| **Site** | <https://evelin.securityops.co> |
| **Código-fonte** | [git.securityops.com.br](https://git.securityops.com.br/cristiancmoises/evelin) (principal) · [Codeberg](https://codeberg.org/berkeley/evelin) · [GitHub](https://github.com/cristiancmoises/evelin-mirror) |
| **Idioma** | [English](README.md) · Português |

[Primeiros passos](docs/pt-br/getting-started.md) ·
[Exemplos](docs/pt-br/examples.md) ·
[Arquitetura](docs/pt-br/architecture.md) ·
[Exportações fixas](docs/pt-br/fixed-export.md) ·
[Integração com Linux](docs/pt-br/linux-integration.md) ·
[FAQ](docs/pt-br/faq.md) ·
[Toda a documentação](docs/pt-br/README.md)

## Recursos

- **Execução remota e shells** — execute um comando com o código de saída
  propagado ou abra um shell interativo com PTY.
- **Cópia de arquivos** — transferências no estilo `scp`, com progresso.
- **Túneis** — encaminhamento TCP local e reverso, proxy SOCKS5, jump hosts e
  encadeamento no estilo `ProxyCommand`.
- **Exportações fixas** — no Linux, o servidor pode oferecer exportações
  predefinidas (dumps PostgreSQL, arquivos do Forgejo) que o cliente recebe em
  um novo arquivo local, sem obter um shell.
- **Confiança explícita** — não há confiança no primeiro uso. A impressão
  digital do servidor é fixada por um canal independente; clientes são
  autorizados pela impressão digital.
- **Privilégio mínimo por padrão** — comandos, shells e raízes de cópia
  precisam ser permitidos explicitamente na configuração do servidor; operações
  de gerenciamento ficam negadas até serem configuradas.
- **Recursos limitados** — limite de taxa por IP, prazo de handshake, limite de
  admissão de canais e filas limitadas.
- **Bindings** — ABI C com SDKs para Rust, Go, Python, Node, Java, .NET, Ruby,
  Swift, OCaml, Elixir e Guile (veja [`sdk/`](sdk)).

## Novidades da 4.5

A 4.5.2 é a versão 4.5 atual. Ela corrige a unidade systemd empacotada e o
modo do diretório de configuração no pacote Debian, e adiciona
`evelin-keyscan --identity`; veja o [changelog](CHANGELOG.md). A tag `v4.5.0`
não tem artefatos de release; a 4.5.1 e a 4.5.2 contêm todas as mudanças da 4.5.0.

- O Tamarin 1.10.0 verifica todos os 15 lemas principais e os 6 lemas v2,
  depois que as falsificações da 4.5.0 foram atribuídas a limites de
  comprometimento ausentes. São modelos simbólicos, não uma prova dos binários Rust.
- O protocolo v2 mantém o limite de quadro anunciado quando o par omite essa
  capacidade; registros grandes demais falham de forma fechada.
- A recepção de registros sobrevive ao cancelamento assíncrono; uma escrita
  com falha ou cancelada invalida o emissor, em vez de reutilizar o estado
  criptográfico.
- A admissão de canais no mux é limitada (64 por padrão,
  `[limits].max_concurrent_channels`), e pedidos de encaminhamento reverso
  contam no limite de taxa de encaminhamento.
- Arquivos de identidade são abertos uma única vez, com leitura limitada, e
  rejeitados se forem links simbólicos ou tiverem múltiplos links.
- Novo executável opcional `evelin-linux`, para diagnóstico de capacidades de
  sockets e benchmarks locais limitados. Roda em espaço de usuário, em kernels
  padrão.
- Correções de dependências para RUSTSEC-2026-0385, -0386, -0486, -0286,
  -0620, -0649, -0650 e -0659. O Rust mínimo suportado agora é **1.87**.
- Os arquivos de release passam ao formato `.zupt`; os pacotes nativos não
  mudam.

A lista completa, com as limitações, está no [changelog](CHANGELOG.md).

## Instalação

### Arquivos de release

Baixe o arquivo da sua plataforma na
[página de releases](https://git.securityops.com.br/cristiancmoises/evelin/releases).
As builds Linux musl não dependem da glibc e também funcionam no GNU Guix.
A partir da 4.5.0, os arquivos são contêineres `.zupt` com um único `.tar`.
Confira o checksum e extraia em duas etapas:

```sh
sha256sum -c evelin-v4.5.2-linux-x86_64-musl.zupt.sha256
zupt test evelin-v4.5.2-linux-x86_64-musl.zupt
dir=$(mktemp -d)
zupt extract --output "$dir" evelin-v4.5.2-linux-x86_64-musl.zupt
tar --no-same-owner -xf "$dir/evelin-v4.5.2-linux-x86_64-musl.tar" -C "$dir"
```

O checksum detecta corrupção; sozinho, não autentica quem publicou. Obtenha os
checksums por uma conexão HTTPS verificada. Detalhes de arquivos e pacotes em
[packaging/README.md](packaging/README.md).

### GNU Guix

```sh
guix package -f packaging/guix/evelin.scm
```

Instala o `evelin-bin` (binários, API C e documentação) no seu perfil, com
gerações e rollback normais do Guix. Não configura nem inicia um servidor.

### A partir do código-fonte

Requer Rust 1.87 ou mais recente; o `rust-toolchain.toml` fixa a versão
testada, 1.93.0.

```sh
git clone https://git.securityops.com.br/cristiancmoises/evelin.git
cd evelin
git checkout v4.5.2
cargo build --locked --release --workspace
cargo test  --locked --release --workspace
```

O suporte a shell interativo (`pty-shell`) vem habilitado por padrão no
`evelin-server`; compile com `--no-default-features` para omiti-lo.
Exportações fixas existem apenas no Linux.

## Início rápido

Crie a identidade e a configuração do cliente:

```sh
mkdir -p "$HOME/.evelin" && chmod 700 "$HOME/.evelin"
evelin-keygen --out "$HOME/.evelin/identity.key"
cat > "$HOME/.evelin/client.toml" <<TOML
server_addr  = "server.example.com:7222"
identity_key = "$HOME/.evelin/identity.key"
TOML
chmod 600 "$HOME/.evelin/client.toml"
evelin-client --config "$HOME/.evelin/client.toml" print-auth-line
```

No servidor, adicione a linha impressa ao `authorized_keys`, abaixo do
cabeçalho obrigatório `# evelin-authorized-keys v1`. Obtenha a impressão
digital do servidor por um canal confiável, fixe-a e conecte:

```sh
evelin-client --config "$HOME/.evelin/client.toml" trust \
  --addr server.example.com:7222 --fingerprint <impressao-digital-de-64-hex>

evelin-client --config "$HOME/.evelin/client.toml" exec uname -a
evelin-client --config "$HOME/.evelin/client.toml" shell
evelin-client --config "$HOME/.evelin/client.toml" cp ./relatorio.pdf remote:/srv/uploads/relatorio.pdf
```

Caminhos em arquivos TOML devem ser absolutos; `~` e `$HOME` não são
expandidos dentro de valores TOML. O cliente é silencioso por padrão: use
`-v`/`-vv`/`-vvv` para mais detalhes, `-q` para só erros, ou `RUST_LOG` para
ajustar o filtro. A configuração do servidor está em
[primeiros passos](docs/pt-br/getting-started.md).

## Componentes

| Binário | Função |
|---|---|
| `evelin-server` | Daemon do servidor |
| `evelin-client` | Exec, shell, cópia, exportação fixa, encaminhamento, SOCKS, jump e proxy-command |
| `evelin-keygen` | Gera chaves de identidade |
| `evelin-agent` | Mantém chaves desbloqueadas em memória |
| `evelin-keyscan` | Lê o fingerprint da identidade local do servidor |
| `evelin-multisig-verify` | Verifica assinaturas de release |
| `evelin-sandbox-probe`, `evelin-seccomp-probe` | Inspecionam o suporte a sandbox do host |
| `evelin-fixed-export-pg-dump` | Backend de exportação PostgreSQL (Linux) |
| `evelin-fixed-export-forgejo-tar` | Backend de exportação de arquivos do Forgejo (Linux) |
| `evelin-fixed-export-forgejo-tar-validator` | Valida um arquivo do Forgejo pela entrada padrão, sem extraí-lo |
| `evelin-linux` | Diagnóstico de sockets e benchmarks limitados de registros (Linux, opcional) |

## Criptografia

| Camada | Algoritmo |
|---|---|
| Encapsulamento de chaves | ML-KEM-1024 |
| Autenticação mútua | ML-DSA-87 |
| Cifra de registros | ChaCha20-Poly1305 |
| Derivação de chaves | HKDF-SHA-512 |
| Proteção por senha | Argon2id (64 MiB, 3 iterações, 1 faixa) |
| Impressão digital da identidade | SHA-256 da chave pública ML-DSA-87 codificada |

A negociação de capacidades do protocolo v2 é opcional, com
`max_protocol_version = 2` nas duas pontas; veja
[extensões](docs/pt-br/extensions.md).

## Situação de segurança

O Evelin é publicado pelo próprio autor e **não** passou por uma auditoria
criptográfica independente concluída. Os resultados de modelos formais cobrem
os lemas e versões listados em
[situação da verificação](verification/VERIFICATION_STATUS.pt-BR.md), não a
implementação inteira. Medições de desempenho e seus limites estão em
[benchmarks](docs/BENCHMARKS.md).

Relate vulnerabilidades de forma privada, como descrito em
[SECURITY.md](docs/pt-br/SECURITY.md), que também documenta o modelo de ameaças.

## Contribuindo

Contribuições são bem-vindas. Leia [CONTRIBUTING.md](docs/pt-br/CONTRIBUTING.md),
[GOVERNANCE.md](docs/pt-br/GOVERNANCE.md) e o
[código de conduta](docs/pt-br/CODE_OF_CONDUCT.md); o trabalho planejado está no
[roadmap](docs/pt-br/ROADMAP.md).

## Licença

O Evelin está disponível sob a [GNU AGPL-3.0-or-later](LICENSE-AGPL-3.0) ou,
para código próprio elegível, sob contrato comercial separado.
[LICENSE-COMMERCIAL](LICENSE-COMMERCIAL) descreve o escopo dessas consultas;
não é, por si, uma concessão de licença comercial e não relicencia
dependências. Veja [NOTICE](NOTICE) ou escreva para `sac@securityops.co`.

© Cristian Cezar Moisés / SecurityOps
