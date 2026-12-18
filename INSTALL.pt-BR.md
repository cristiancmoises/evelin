# Instalação e atualização do Evelin

[English](INSTALL.md)

Este guia descreve o Evelin **4.5.1**. Os builds e testes de pacotes descritos
aqui não comprovam aceitação em uma distribuição.

## Instalar a versão estável

Escolha um arquivo para sua plataforma no
[lançamento v4.5.1](https://git.securityops.com.br/cristiancmoises/evelin/releases/tag/v4.5.1).
Consulte a [matriz de plataformas](docs/pt-br/PLATFORM_BUILDS.md) para saber
quais componentes existem e distinguir compilação cruzada de execução validada.
A partir da 4.5.0, os arquivos de lançamento são contêineres `.zupt` com um
único `.tar`. Para Linux x86-64, baixe o arquivo musl e o manifesto de checksums:

```sh
base=https://git.securityops.com.br/cristiancmoises/evelin/releases/download/v4.5.1
curl -fLO "$base/evelin-v4.5.1-linux-x86_64-musl.zupt"
curl -fLO "$base/SHA256SUMS-v4.5.1"
sha256sum --check --ignore-missing SHA256SUMS-v4.5.1
```

Continue apenas se o arquivo baixado aparecer como `OK`. O checksum detecta
alterações em relação ao manifesto baixado; ele não autentica o publicador
independentemente. Verifique qualquer assinatura da versão com uma chave de
assinatura confiável obtida por outro canal quando a versão fornecer uma.
Não presuma que uma versão histórica tenha assinaturas ou atestações ausentes
de sua lista de artefatos.
Quando a versão oferecer um conjunto de assinaturas, confira todo o diretório
de downloads com o manifesto assinado. [Verificação dos arquivos assinados](packaging/README.pt-BR.md#verificar-os-arquivos-assinados-da-versão).

Teste e extraia o arquivo em um diretório novo, depois inspecione `bin/`:

```sh
zupt test evelin-v4.5.1-linux-x86_64-musl.zupt
dir=$(mktemp -d)
zupt extract --output "$dir" evelin-v4.5.1-linux-x86_64-musl.zupt
tar --no-same-owner -xf "$dir/evelin-v4.5.1-linux-x86_64-musl.tar" -C "$dir"
find "$dir" -maxdepth 3 -type f
```

Instale os comandos necessários em um diretório do `PATH`, como
`~/.local/bin`; instale os manuais e a documentação do mesmo arquivo, se
desejar. Execute `evelin-client --version` e `evelin-server --version` pelos
caminhos escolhidos. Uma instalação por usuário não cria um serviço de sistema.
Evite substituir arquivos que pertencem ao gerenciador de pacotes.

A receita `evelin-bin` do GNU Guix ainda fixa o arquivo binário da 4.4.0; ela
não foi atualizada para o formato `.zupt` da 4.5.1. Para instalar esse pacote
4.4.0 fixado a partir deste checkout usando um arquivo local explícito:

```sh
EVELIN_RELEASE_ARCHIVE=/absolute/path/evelin-v4.4.0-linux-x86_64-musl.tar.gz \
  guix package -f packaging/guix/evelin.scm
```

A receita `evelin-bin` confere o mesmo SHA-256 fixado antes de extrair
um arquivo local ou baixado. Consulte também a documentação do
[pacote de código-fonte e serviço Shepherd](packaging/guix/README.pt-BR.md) em desenvolvimento.

## Compilar o código em desenvolvimento

Use uma revisão de código revisada e a toolchain Rust fixada em
`rust-toolchain.toml` (1.93.0). Um compilador/linker C e os pré-requisitos de
compilação da plataforma também são necessários. Na raiz do código:

```sh
cargo build --locked --release --workspace
cargo test --locked --workspace
```

Os comandos são gerados em `target/release/`. Um build comum de desenvolvimento
pode baixar as fontes dos crates fixados pelo Cargo. Builds de distribuição
devem resolver previamente as entradas de código declaradas e compilar offline;
consulte a [visão geral de empacotamento nativo](packaging/README.pt-BR.md),
[GNU Guix](packaging/guix/README.pt-BR.md) e [Arch Linux](packaging/arch/README.pt-BR.md).
Essas receitas locais não indicam aceitação nos repositórios oficiais.

O comando `evelin-linux` testa capacidades de TCP/AsyncWrite e informa o status
da implementação. Não testa aplicação de sandbox nem disponibilidade de offload
no kernel.
Sua saída não carrega módulos, habilita recursos do kernel, altera configurações
globais nem comprova que o transporte do Evelin usa determinado recurso. Veja
[integração Linux](docs/pt-br/linux-integration.md).

## Provisionar identidade e serviço

Siga os [primeiros passos](docs/pt-br/getting-started.md) para o formato de
configuração, fingerprints autorizadas e pin do servidor verificado de forma
independente. Cada servidor e cliente precisa de identidade própria. Nunca
inclua identidades privadas em pacotes, imagens de contêiner, arquivos de código
ou no store do Guix, que é legível por todos. Gere uma identidade ausente uma
única vez com `evelin-keygen` e preserve-a nas atualizações. Restrinja as
permissões da chave privada a `0600` ou mais restritas.

Pacotes nativos fornecem exemplos e definições opcionais de serviço. A instalação
não habilita um serviço nem gera previamente sua identidade. Crie a configuração
ativa, o arquivo de chaves autorizadas e o estado privado com propriedade adequada
à conta do serviço; inspecione o serviço empacotado antes de iniciá-lo.

```sh
evelin-server --config /etc/evelin/server.toml --check
```

`--check` valida a configuração sem abrir um listener nem criar uma chave.
O `--init` explícito do servidor comum cria uma chave somente quando ela não
existe. O serviço Shepherd opcional faz essa inicialização no primeiro início
solicitado pelo operador, salvo quando `initialize-identity?` está desabilitado.
Instâncias de exportação fixa rejeitam `--init` e exigem identidades provisionadas
separadamente.

Inicie apenas o serviço configurado, usando o gerenciador do seu sistema. O
serviço fornecido, sem privilégios, não é uma configuração de shell root.
Alterar usuário, política de shell ou sandbox exige revisão do operador.
A instalação não deve instalar automaticamente módulos do kernel, DKMS,
configurações globais de rede ou overrides do systemd que relaxem privilégios.

Para exportações fixas de PostgreSQL/Forgejo, siga o
[guia específico](docs/pt-br/fixed-export.md). A verificação estrita do caminho
do executável auxiliar rejeita ancestrais graváveis, como um `/gnu/store`
típico com modo 1775; essa operação opcional falha de forma fechada nesses
ambientes Guix. Não altere as permissões do store nem enfraqueça a verificação.

## Log estruturado de auditoria opcional

Desde a 4.5.0, o servidor altera a validação do caminho de auditoria em
instâncias Linux com shell desabilitado. Se `[audit_log].path` estiver configurado,
o diretório pai já deve existir, ser dedicado, pertencer a root ou à conta do
serviço e não permitir escrita pelo grupo/outros; recomenda-se modo `0700`.
Somente o log ativo e suas rotações com números positivos podem estar presentes.
Mantenha configuração, identidade, chaves autorizadas e logs de console fora dele.
Logs devem ser arquivos regulares com um único link, propriedade e permissões
adequadas; links simbólicos e hardlinks são rejeitados.

Antes de atualizar um servidor auditado desse tipo, transfira seus logs de
qualquer diretório compartilhado para um local dedicado, ajuste `audit_log.path`
e execute `--check` como a conta real do serviço. Para uma conta `evelin` já
existente, um administrador pode preparar o novo diretório com:

```sh
install -d -m 0700 -o evelin -g evelin /var/log/evelin
```

Defina `path = "/var/log/evelin/audit.log"` em `[audit_log]`. A unidade systemd
fornecida usa `ProtectSystem=strict`; um drop-in local revisado também precisa
permitir esse caminho com `ReadWritePaths=/var/log/evelin`. O `log-file` de console
do Shepherd é separado e deve permanecer fora desse diretório. Veja o [guia de
primeiros passos](docs/pt-br/getting-started.md#log-estruturado-de-auditoria-opcional)
e `evelin.conf(5)` para os requisitos de ancestrais e caminhos protegidos.

Um caminho inseguro de auditoria agora impede a inicialização e falha em `--check`
antes que `--init` crie uma identidade. Instâncias fixed-export rejeitam caminhos
de auditoria não vazios e devem usar a saída de tracing. O comportamento de
auditoria com shell habilitado e em sistemas não Linux permanece inalterado.

## Atualizar e reverter

1. Leia as notas da versão de destino e confirme a publicação e verificação
   de todos os artefatos necessários. Snapshots de desenvolvimento não são
   atualizações estáveis.
2. Registre a versão instalada, geração do pacote ou caminhos exatos dos
   executáveis. Faça backup da configuração e dos binários/pacotes anteriores.
   Proteja backups de chaves privadas e mantenha-os fora de diretórios públicos.
3. Instale pelo mesmo gerenciador de pacotes ou prepare a instalação manual em
   um diretório separado por versão. Preserve identidades, chaves autorizadas e
   fingerprints fixadas.
4. Valide a configuração pretendida com `--check` no servidor novo. Reinicie
   apenas o serviço pretendido, mantenha uma sessão independente de recuperação
   e teste a autenticação e os recursos usados naquela implantação.
5. Se a validação falhar, restaure o pacote/geração ou caminhos anteriores e a
   configuração compatível; reinicie o serviço. Verifique a fingerprint original
   e a conectividade. Reverter uma versão não é rotacionar uma chave.

**Atualização a partir do pacote Debian amd64 de servidor do projeto, versão
4.4.0-1.** Em hosts com systemd, o `prerm` do pacote instalado chama
`systemctl stop evelin-server.service` antes que o dpkg extraia a nova
versão. Consulte o script instalado com `dpkg-query --control-show evelin-server prerm`.
Se a sessão de administração usa Evelin, programe uma interrupção. Antes de
atualizar, teste e arme um temporizador local capaz de restaurar o pacote
anterior, a configuração e o serviço. Execute a atualização e a partida do
serviço por um console independente ou por uma tarefa local do host. Cancele
o temporizador somente depois que uma nova conexão com a identidade fixada
passar pelas verificações acima. Para reverter, reinstale a versão anterior
sobre a atual. O purge da 4.4.0-1 pode excluir a conta do serviço enquanto
os arquivos mantêm o proprietário numérico. Registre o UID e o GID numéricos
no backup privado.

**RPMs x86_64 do projeto no Fedora 44.** Se você editou
`/etc/evelin/server.example.toml`, faça uma cópia de segurança. Na atualização
da 4.4.0-1 para os pacotes de desenvolvimento 4.5.0-1, o RPM manteve o exemplo
editado no lugar e gravou a nova versão ao lado, com o sufixo `.rpmnew`. Na
reversão para a 4.4.0-1, o RPM reinstalou o exemplo do pacote e salvou as
edições em `.rpmsave`. Compare os dois arquivos com a cópia de segurança antes
de reiniciar. Se o serviço usa esse exemplo diretamente, restaure o conteúdo,
o proprietário, o grupo e as permissões desejados. Em seguida, valide o arquivo
com `--check` do servidor anterior. O teste dos pacotes foi executado em um
contêiner Fedora sem uma instância do systemd em execução.

Desde a 4.5.0, o servidor adiciona
`[limits].max_concurrent_channels` (padrão 64) e rejeita limites de conexão/canal
iguais a zero ou fora do intervalo aceito. Servidores anteriores rejeitam a
nova chave como desconhecida. Se ela for adicionada na atualização, restaure a
configuração compatível salva junto com o binário anterior na reversão e execute
`--check` daquele binário antes de reiniciar. Aumentar essa cota no servidor não
negocia uma cota maior no cliente. Veja os
[exemplos de configuração](docs/pt-br/examples.md#limits-desenvolvimento-da-450).

### Compatibilidade do handshake e dos registros

Um teste offline compilou as bibliotecas de handshake e de registros da 4.4.0
e da candidata 4.5.0 com o `Cargo.lock` de cada versão. As quatro combinações
de cliente e servidor passaram com os protocolos v1 e v2. Cada par verificou
as identidades esperadas e recebeu quatro registros autenticados em cada
direção, inclusive após a troca de chave. A comunicação ocorreu por pipes
anônimos. Consulte os resultados de PTY abaixo ao planejar a atualização.

### Evidências de compatibilidade PTY para a 4.5.0 em desenvolvimento

Um teste isolado e limitado executou um programa PTY fixo que verificou os três
descritores do terminal, leu uma linha de entrada positiva e devolveu uma
confirmação. O cliente 4.5.0 em desenvolvimento com o servidor 4.4.0 passou, e o
cliente encerrou com sucesso. Com o cliente 4.4.0 e o servidor 4.5.0, o terminal
iniciou e confirmou a entrada, mas o cliente não encerrou dentro do limite de
22 segundos enquanto sua entrada permanecia aberta. O controle cliente/servidor
4.4.0, usando a mesma sonda, também chegou ao terminal e confirmou a entrada, mas
o cliente não encerrou nesse limite. Portanto, ambos os pares falharam nessa
condição específica de ciclo de vida PTY. Um par cliente/servidor 4.5.0 em
desenvolvimento passou.

Esses resultados isolados não determinam a causa dos comportamentos dos clientes
mais antigos nem estabelecem compatibilidade geral. Os executáveis ELF 4.4.0
testados corresponderam aos membros dos pacotes Debian arquivados, e os digests
completos dos pacotes corresponderam à tabela histórica de checksums do
lançamento. As assinaturas do lançamento não foram verificadas. Preserve um
cliente funcional verificado separadamente para acesso de reversão e teste, em
pré-produção, as versões exatas de cliente/servidor e o comportamento PTY antes
de uma atualização em produção.

O teste da CLI no código-fonte (`scripts/tests/cli-compatibility.py`) também
executou um shell interativo no Linux x86-64 com os protocolos v1 e v2.
Após o shell receber `exit`, o cliente 4.5.0 em desenvolvimento encerrou com
ambas as versões do servidor, mesmo com a entrada do terminal local aberta.
O cliente 4.4.0 exibiu a saída esperada e continuava em execução após 20
segundos com ambas as versões. Nesta atualização, prepare primeiro o novo
cliente de administração ao lado do cliente de recuperação. Use o novo cliente
para abrir e encerrar um shell no servidor atual antes de testar o novo
servidor em uma instância piloto.

Remover binários não exige apagar identidades, listas de autorização ou backups
do operador. Preserve-os salvo se o operador pedir sua destruição separadamente.

## Fluxo de lançamento

O workflow Forgejo `release-artifacts` é acionado manualmente com uma referência
de código. Ele compila artefatos para revisão; enviar uma tag não publica
implicitamente uma versão nem uma imagem Docker. As imagens dos runners
hospedados não estão totalmente fixadas, e sua saída isolada não satisfaz o
critério de lançamento imutável.

Um lançamento exige candidato imutável revisado, tag pretendida, todos os
artefatos, checksums, evidências de código/dependências/licenças e recibos
aplicáveis de verificação e assinatura. Publique apenas o conjunto verificado;
depois atualize links e implantações. Siga os
[requisitos de contribuição](docs/pt-br/CONTRIBUTING.md) e as regras atuais de
cada distribuição. Revisão humana, responsabilidade pela conta e atestações DCO
obrigatórias devem vir do humano responsável; um pacote local ou push para fork
não é um pacote submetido ou aceito pela distribuição.
