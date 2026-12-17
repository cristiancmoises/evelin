# Evelin

Túnel seguro pós-quântico com comandos, shells interativos, cópia de arquivos e
encaminhamento de portas. Escrito em Rust; seu protocolo é independente do SSH.

**Versão em preparação:** 4.5.0 · **Licença:** AGPL-3.0-or-later ou comercial (veja [NOTICE](NOTICE))

**Autor:** Cristian Cezar Moisés / SecurityOps · `sac@securityops.co`

**Site:** <https://evelin.securityops.co> · **English:** [README.md](README.md)

[Primeiros passos](docs/pt-br/getting-started.md) · [Exemplos](docs/pt-br/examples.md) ·
[Exportações fixas](docs/pt-br/fixed-export.md) · [Arquitetura](docs/pt-br/architecture.md) ·
[FAQ](docs/pt-br/faq.md) · [Índice da documentação](docs/pt-br/README.md)

Esta é a tradução brasileira do README. Em caso de divergência, a versão em
inglês prevalece.

## Novidades da versão 4.5.0 em preparação

- Logs de auditoria Linux confinados usam diretório dedicado validado e
  permissões restritas de rotação; locais compartilhados inseguros são rejeitados.
  A fila do escritor assíncrono é limitada e registra um resumo de overflow após
  o armazenamento voltar a progredir, evitando crescimento ilimitado da memória.
- O prazo de handshake limita a autenticação; sessões autenticadas ociosas
  mantêm os limites de conexão e identidade. Conexões dos SDKs exigem
  fingerprints verificados e configurados explicitamente; Python carrega a
  biblioteca nativa com segurança no primeiro uso.
- Enxurradas de endereços de origem no mesmo intervalo mantêm a tabela de
  limites por IP dentro do alvo configurado mais um lote de 1.024 remoções.
- O carregamento da identidade associa validação e leitura limitada ao mesmo
  arquivo aberto; links simbólicos e identidades com múltiplos hardlinks são
  rejeitados no Unix.
- Fechar um canal exec encerra e recolhe o processo do comando diretamente
  associado e cancela suas tarefas de E/S. Jobs desvinculados ficam fora dessa
  supervisão.
- A ABI C trata buffers de identidade e escrita de tamanho zero sem criar uma
  fatia Rust inválida; identidades vazias continuam falhando na verificação.
- O cancelamento na ABI C encerra a sessão e interrompe operações nos canais
  derivados; novas operações exigem uma sessão autenticada nova. Fechar o canal
  descarta saída não lida e aguarda o encerramento; leia até EOF para preservá-la.
- O SDK Go mantém a sessão nativa viva até `Cancel` retornar e permite que o
  cancelamento interrompa `Run` enquanto `Close` aguarda.
- Descartar a `Session` Rust nativa libera sua tarefa de recusa de canais; canais
  com propriedade independente continuam utilizáveis. Transportes ociosos
  encerram após liberar a última referência da aplicação, sem prazo limitado
  para envio ou flush já bloqueado.
- A dependência PKCS#11 inclui a correção da RUSTSEC-2026-0286, e as chaves de
  assinatura ML-DSA expandidas usam o destrutor com limpeza da dependência.
  Avisos de manutenção das dependências e limites de limpeza de segredos ainda
  precisam de revisão.
- O helper opcional de assinatura de releases via PKCS#11 cria explicitamente
  chaves Ed25519 privadas, sensíveis e não extraíveis. Ele é separado da
  autenticação do transporte e não assina handshakes ML-DSA.
- Recepção de registros preserva progresso quando uma operação assíncrona é
  cancelada. Falha ou cancelamento de escrita inutiliza aquele remetente,
  evitando reutilização ambígua do estado criptográfico.
- O protocolo v2 preserva o limite anunciado de aceitação de frames quando o
  par omite essa capacidade; records maiores falham de forma fechada. O v1
  permanece inalterado.
- Ordem consistente dos locks no `OrderingRing` e escalonamento limitado do
  multiplexador corrigem travamentos reproduzidos por testes. Um consumidor
  parado continua limitado, sem bloquear os demais canais indefinidamente.
- `evelin-linux` fornece diagnóstico de capacidades e benchmarks locais com
  backends `buffered` e `vectored` selecionados explicitamente. É código de
  espaço de usuário para kernels Linux comuns; nenhum módulo foi implementado.
- Verificação de assinaturas falha se o verificador criptográfico estiver
  ausente. SBOMs usam a versão e as dependências reais; um dry-run não cria
  arquivos que poderiam ser confundidos com assinaturas.
- Definição Guix compilada do código-fonte, integração Shepherd opcional,
  empacotamento nativo em preparação e exemplo de configuração válido com
  operações de gerenciamento inicialmente negadas.

A 4.5.0 ainda não foi publicada. A instalação abaixo aponta para a última
versão publicada, 4.4.0. Consulte [CHANGELOG.md](CHANGELOG.md),
[evelin-linux](crates/evelin-linux/README.pt-BR.md) e
[empacotamento](packaging/README.pt-BR.md). As medições incluem falhas da base
anterior e variação de desempenho; não demonstram aceleração geral.

## Instalação

Baixe o arquivo correspondente à sua máquina no
[lançamento v4.4.0](https://github.com/cristiancmoises/evelin/releases/tag/v4.4.0).
Use o build Linux musl quando precisar de binários sem dependência da glibc,
inclusive no GNU Guix. A lista de artefatos do lançamento identifica as
plataformas e os formatos de pacote disponíveis.

Checksums detectam corrupção; isoladamente, não autenticam o publicador.
A versão 4.4.0 não tem assinatura de lançamento publicada. Obtenha os checksums
pelo destino HTTPS verificado e confira-os antes de extrair:

```sh
sha256sum evelin-v4.4.0-linux-x86_64-musl.tar.gz
# Compare o resultado com a entrada correspondente em SHA256SUMS-v4.4.0.
tar xzf evelin-v4.4.0-linux-x86_64-musl.tar.gz
```

O candidato 4.5.0 ainda não publicado muda os arquivos de release para
contêineres `.zupt` reais, contendo um tar sem compressão. A extração exige
Zupt e depois tar para preservar modos executáveis e aliases Unix. Os formatos
de pacotes nativos não mudam. Consulte as [instruções de extração](packaging/README.pt-BR.md#arquivos-de-release)
antes de extrair essa versão; os comandos da 4.4.0 acima continuam válidos.

No GNU Guix, use a definição de pacote de um checkout do código-fonte para
instalar o arquivo verificado em um perfil com gerações e rollback do Guix:

```sh
EVELIN_RELEASE_ARCHIVE=/caminho/absoluto/evelin-v4.4.0-linux-x86_64-musl.tar.gz \
  guix package -f packaging/guix/evelin.scm
evelin-client --version
evelin-server --version
```

O pacote se chama `evelin-bin` e inclui binários, resultados da API C e docs;
não configura nem inicia servidor. Omita `EVELIN_RELEASE_ARCHIVE` para baixar
o arquivo fixado do lançamento. Para instalação manual por usuário, copie os
executáveis `bin/evelin-*` extraídos para `~/.local/bin` e adicione o diretório
ao `PATH`. Veja [empacotamento](packaging/README.pt-BR.md).

Serviços de sistema devem usar o caminho real do binário instalado. Siga
[primeiros passos](docs/pt-br/getting-started.md) para criar identidades,
configurar o daemon, autorizar um cliente e fixar o fingerprint do servidor.
Os detalhes de empacotamento e integração de serviços ficam em
[packaging/](packaging/README.pt-BR.md).

## Primeira conexão

Crie a identidade e a configuração antes de executar os comandos do cliente:

```sh
mkdir -p "$HOME/.evelin"
chmod 700 "$HOME/.evelin"
evelin-keygen --out "$HOME/.evelin/identity.key"
cat > "$HOME/.evelin/client.toml" <<TOML
server_addr = "server.example.com:7222"
identity_key = "$HOME/.evelin/identity.key"
TOML
chmod 600 "$HOME/.evelin/client.toml"
evelin-client --config "$HOME/.evelin/client.toml" print-auth-line
```

Adicione o fingerprint impresso ao `authorized_keys` do servidor abaixo da
primeira linha obrigatória, `# evelin-authorized-keys v1`. Obtenha o fingerprint
do servidor por um canal independente confiável e fixe-o:

```sh
evelin-client --config "$HOME/.evelin/client.toml" trust \
  --addr server.example.com:7222 --fingerprint SUBSTITUA_PELOS_64_DIGITOS_HEX

evelin-client --config "$HOME/.evelin/client.toml" exec uname -a
evelin-client --config "$HOME/.evelin/client.toml" shell
evelin-client --config "$HOME/.evelin/client.toml" cp ./local.txt remote:/srv/uploads/local.txt
```

O servidor precisa permitir explicitamente o comando, shell ou raiz de cópia
solicitados. Não há confiança automática no primeiro uso. Caminhos no TOML
devem ser absolutos; `~` e `$HOME` em um valor TOML literal não são expandidos.
No exemplo acima, o shell expande `$HOME` ao criar o arquivo.

O cliente é silencioso por padrão. Use `-v`, `-vv` ou `-vvv` para mais detalhes,
`-q` para somente erros e `RUST_LOG` para substituir o filtro de logs. Logs e
progresso de cópia vão para stderr. O servidor usa logs JSON por padrão.

## Ferramentas

| Binário | Finalidade |
|---|---|
| `evelin-server` | Daemon servidor |
| `evelin-client` | Exec, shell, cópia, exportação fixa, encaminhamento, SOCKS, jump e proxy-command |
| `evelin-keygen` | Geração de chaves de identidade |
| `evelin-agent` | Mantém chaves desbloqueadas na memória |
| `evelin-keyscan` | Descobre fingerprints para verificação independente |
| `evelin-multisig-verify` | Verifica assinaturas de lançamentos |
| `evelin-sandbox-probe` / `evelin-seccomp-probe` | Inspecionam o suporte ao sandbox do host |
| `evelin-fixed-export-pg-dump` | Backend Linux de exportação PostgreSQL |
| `evelin-fixed-export-forgejo-tar` | Backend Linux de arquivo Forgejo |
| `evelin-fixed-export-forgejo-tar-validator` | Valida arquivo Forgejo pela entrada padrão sem extração |
| `evelin-linux` | Diagnóstico de sockets Linux e benchmarks limitados de registros |

## Compilar a partir do código-fonte

```sh
git clone https://github.com/cristiancmoises/evelin
cd evelin
git checkout v4.4.0
cargo build --locked --release --workspace
cargo test --locked --release --workspace
```

`rust-toolchain.toml` seleciona Rust 1.93.0 com rustfmt e clippy; o
`Cargo.lock` versionado fixa as dependências. O suporte a
shell interativo (`pty-shell`) está habilitado por padrão em `evelin-server`;
um build com `--no-default-features` pode omiti-lo. A exportação fixa é
exclusiva do Linux.

## Criptografia

| Camada | Algoritmo |
|---|---|
| Encapsulamento de chave | ML-KEM-1024 |
| Autenticação mútua | ML-DSA-87 |
| Criptografia de registros | ChaCha20-Poly1305 |
| Derivação de chaves | HKDF-SHA-512 |
| Proteção por frase secreta | Argon2id, 64 MiB de memória, 3 iterações, 1 via |
| Fingerprint de identidade | SHA-256 da chave pública ML-DSA-87 codificada, 64 dígitos hexadecimais |

A negociação de capacidades do protocolo v2 continua opcional, com
`max_protocol_version = 2` nas duas pontas. `max_frame_kib` controla o anúncio
de tamanho de frame do v2; veja [extensões](docs/pt-br/extensions.md).

O Evelin é publicado pelo próprio projeto e não possui auditoria criptográfica
paga de terceiros concluída. Os resultados dos modelos formais se aplicam aos
lemas e versões em [status de verificação](verification/VERIFICATION_STATUS.pt-BR.md),
não à implementação inteira. Veja [SECURITY.md](SECURITY.md) para o modelo de
ameaças e o processo privado de relato de vulnerabilidades, e
[benchmarks](docs/BENCHMARKS.md) para desempenho medido e limitações.

## Projeto e licença

[Contribuições](docs/pt-br/CONTRIBUTING.md) · [Governança](docs/pt-br/GOVERNANCE.md) ·
[Roadmap](docs/pt-br/ROADMAP.md) · [Código de conduta](docs/pt-br/CODE_OF_CONDUCT.md)

O Evelin está disponível sob [AGPL-3.0-or-later](LICENSE-AGPL-3.0) ou acordo
comercial separado para código próprio elegível. [LICENSE-COMMERCIAL](LICENSE-COMMERCIAL)
é um aviso de consulta e escopo, não uma licença comercial pública; ele não
relicencia dependências. Contato: `sac@securityops.co`. Veja [NOTICE](NOTICE).
