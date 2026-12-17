# Empacotamento do Evelin — 4.5.0 em desenvolvimento

[English](README.md) · [Builds por plataforma](../docs/pt-br/PLATFORM_BUILDS.md)

A versão 4.5.0 está em preparação e ainda não foi publicada. A última versão
publicada é a [4.4.0](https://git.securityops.co/cristiancmoises/evelin/releases/tag/v4.4.0).
Consulte os arquivos da API de releases e os checksums dessa versão. Checksum
verifica bytes, mas não autentica o publicador. Não foi identificado um
assinante confiável estabelecido para este candidato; os arquivos históricos
4.4.0 não têm assinatura. O cadastro de signatários com placeholders não é
uma âncora de confiança.

Quando houver uma política de múltiplas assinaturas revisada, o `MANIFEST`
assinado deve começar com `# Evelin <tag> release manifest (SHA256SUMS format)`.
O verificador exige que essa identidade seja igual a `--tag` e conta apenas
slots canônicos de inteiros positivos. Uma grafia alternativa como `01.sig`
é rejeitada. O fingerprint de cada signatário ativo contado deve conter
exatamente 64 caracteres hexadecimais ASCII; valores malformados são
rejeitados. Os fingerprints são convertidos para minúsculas antes da
detecção de duplicatas, impedindo que uma mudança de maiúsculas/minúsculas
dê outro voto à mesma chave pública.

O wrapper em desenvolvimento, `scripts/multisig-verify.sh`, exige Bash 4 ou
mais recente, GNU coreutils e awk, com o `evelin-multisig-verify` real no
`PATH`. Ele captura o `MANIFEST` uma única vez em um arquivo de modo 0600
dentro de um diretório temporário de modo 0700. A captura lê no máximo 1 MiB
mais um byte e rejeita manifestos maiores que 1 MiB (1.048.576 bytes).
A validação do cabeçalho e a verificação criptográfica de cada signatário usam
essa mesma cópia. Alterações no pacote original após a captura não mudam a
mensagem verificada. O limite de bytes não estabelece um prazo para E/S do
sistema de arquivos. Use um diretório temporário local confiável e uma
política de signatários revisada; os arquivos temporários são removidos na
saída normal. Essas verificações não estabelecem uma identidade de assinatura
de releases nem validação em produção.

### Verificar os arquivos assinados da versão

Quando o projeto tiver provisionado uma política de signatários confiável e
publicado uma versão assinada, execute o script a partir de uma cópia confiável
do código dessa versão. Use a política obtida por um canal independente e as
respectivas chaves públicas. Guarde o conjunto de assinaturas e os artefatos
baixados em diretórios separados.

```sh
bash scripts/multisig-verify.sh --tag v4.5.0 \
  --signers "$TRUSTED_POLICY" --keys "$PUBLIC_KEYS" \
  --signatures "$SIGNATURE_BUNDLE" --artifacts-dir "$RELEASE_ASSETS"
```

Com `--artifacts-dir`, o script requer Python 3.11 ou superior. Após verificar o
número de assinaturas e de jurisdições, ele compara a cópia de `MANIFEST` byte
a byte com `SHA256SUMS` e com a lista de checksums versionada. Em seguida,
confere os artefatos listados e seus checksums individuais. Antes de instalar
um arquivo, confira o código de saída do comando completo. Sem essa opção, o
script verifica apenas o conjunto de assinaturas.

## Arquivos de release

A release 4.5.0 esperada usa arquivos `.zupt` reais e sem criptografia para
binários, código-fonte, dependências vendorizadas e avisos. Cada arquivo contém
exatamente um `.tar` sem compressão, com o mesmo nome-base. O tar preserva os
modos executáveis e os aliases Unix `ev`. Extratores comuns de `.zip` não abrem
esse formato. Pacotes nativos `.deb`, `.rpm` e `.pkg` mantêm seus formatos.
Downloads publicados da 4.4.0 mantêm os nomes e comandos de extração originais.

Os builds exigem a ferramenta Zupt 5.2.10 ou 5.2.11 previamente disponibilizada. O helper
`scripts/release_archive.py` usa o codec portátil LZHP e uma thread, confere o
trailer de integridade original e executa `zupt test` antes de normalizar o
horário de criação para zero e o identificador informativo para os primeiros
16 bytes do SHA256 do tar. Depois recalcula o checksum do formato, executa
`zupt test` novamente, extrai o único tar para staging privado e compara seu
tamanho exato e SHA256 com o original. A normalização rejeita arquivos
criptografados, outras versões do formato, flags diferentes de zero, campos
desconhecidos no cabeçalho e trailers inválidos; blocos, índice e rodapé não
são alterados. Falhas não deixam arquivo ou checksum final. Isso verifica
bytes, sem comprovar a identidade do publicador, execução na plataforma ou
prontidão da release. Os comentários do helper identificam a revisão
upstream inspecionada; sua implementação original de XXH64 para uma entrada
de tamanho fixo segue o algoritmo publicado e não autentica criptograficamente.

Quando a release estiver disponível, autentique os metadados pelo processo de
confiança documentado e confira o checksum correspondente antes de extrair.
As duas etapas para o arquivo Linux esperado são:

```sh
sha256sum -c evelin-v4.5.0-linux-x86_64-musl.zupt.sha256
zupt test evelin-v4.5.0-linux-x86_64-musl.zupt
unpack_dir=$(mktemp -d)
zupt extract --output "$unpack_dir" evelin-v4.5.0-linux-x86_64-musl.zupt
tar -tf "$unpack_dir/evelin-v4.5.0-linux-x86_64-musl.tar"
tar --no-same-owner -xf "$unpack_dir/evelin-v4.5.0-linux-x86_64-musl.tar" -C "$unpack_dir"
```

Inspecione o conteúdo antes de copiar arquivos para os destinos de instalação.
Nenhuma etapa executa um instalador ou binário do pacote. O Zupt extrai o tar
como arquivo regular; a segunda etapa restaura modos e aliases do conteúdo.
No Windows, também são necessárias ferramentas Zupt e tar compatíveis.
O candidato ainda não foi publicado; os comandos não comprovam a existência
dos arquivos de release.

Para um tar já montado de código-fonte ou vendor, use
`python3 scripts/release_archive.py --payload INPUT.tar --out OUTPUT.zupt`.
Para gerar o arquivo de código-fonte da 4.5.0, defina `REVIEWED_COMMIT` com
o identificador completo do commit que você revisou e execute o script a seguir
nesse checkout. O Guix entra no primeiro diretório que extrai. O prefixo
mantém o `Cargo.toml` do workspace na raiz desse diretório.

```sh
set -eu
commit=$(git rev-parse --verify --end-of-options "${REVIEWED_COMMIT:?}^{commit}")
stage=$(mktemp -d)
name=evelin-v4.5.0-source
git archive --format=tar --prefix="$name/" --output="$stage/$name.tar" "$commit"
python3 scripts/release_archive.py --payload "$stage/$name.tar" --out "$stage/$name.zupt"
```

As exclusões de exportação omitem instruções operacionais e registros privados
de execução, preservando o histórico e a documentação necessária do projeto.
Entradas para pacotes-fonte nativos seguem o formato da distribuição; uma
submissão Debian exige empacotamento adequado, separado desses downloads.

O pacote-fonte separado do `evelin-linux` usa o mesmo commit revisado.
Ele inclui os manifestos do workspace, os arquivos Rust e o `Cargo.lock`
original para o Cargo resolver as dependências herdadas. A lista inclui também
o manual, os dois guias de integração, as entradas dos benchmarks e os arquivos
usados nos testes de estado da verificação formal. Gere o pacote a partir do
checkout revisado.

```sh
set -eu
commit=$(git rev-parse --verify --end-of-options "${REVIEWED_COMMIT:?}^{commit}")
stage=$(mktemp -d)
name=evelin-linux-v4.5.0-source
git show "$commit:packaging/linux-source.paths" > "$stage/paths"
set --
while IFS= read -r path; do
  set -- "$@" "$path"
done < "$stage/paths"
test "$#" -gt 0
git archive --format=tar --prefix="$name/" --output="$stage/$name.tar" "$commit" -- "$@"
python3 scripts/release_archive.py --payload "$stage/$name.tar" --out "$stage/$name.zupt"
```

Na pasta extraída, execute `cargo test --locked -p evelin-linux` e
`cargo build --locked --release -p evelin-linux`. Para compilar sem rede,
configure antes o diretório de dependências Cargo verificado para esta versão.
O pacote-fonte completo contém as receitas das distribuições e as demais
ferramentas do projeto.

## Famílias de pacotes

| Receita | Modelo de compilação | Escopo atual |
|---|---|---|
| [GNU Guix](guix/README.pt-BR.md) | Código-fonte, origens Cargo fixadas, serviço Shepherd opcional | Definição do projeto, distinta do canal SecurityOps e do Guix oficial |
| [Arch](arch/README.pt-BR.md) | PKGBUILD nativo, dependências offline e quatro pacotes separados | Empacotamento do projeto; AUR e repositório oficial são etapas distintas |
| `debian-source/debian/` | Pacote-fonte nativo com Cargo offline e quatro componentes | Perfil local com vendoring; faltam dependências do arquivo Debian, DEP5 completo e patrocínio |
| `fedora/evelin.spec` | RPM-fonte nativo, macros Cargo, lista de dependências e licenças | Candidato local; exige mock/SELinux, revisão e mantenedor responsável |
| Metadados Cargo das crates | `cargo-deb` e `cargo-generate-rpm` empacotam builds do projeto | Distribuição de binários do projeto, sem comprovar aceitação Debian/Fedora |

As receitas de pacotes-fonte separados do Debian e Ubuntu param na primeira
falha no staging de um componente, na remoção de notas de instalação upstream
empacotadas ou na instalação da documentação do operador. Componentes ou linhas
posteriores da receita não ocultam a falha. Isso não comprova compilação nativa,
instalação de pacote ou teste de serviço bem-sucedido.

Os componentes são `evelin-client`, `evelin-server`, `evelin-agent` e
`evelin-linux`. Cliente e servidor comuns não dependem do diagnóstico Linux nem
de módulo de kernel. O servidor inclui ferramentas de identidade e exportação
fixa; o cliente inclui o validador de arquivos. O instalador de staging
`scripts/install-native.py` exige destino diferente da raiz do sistema e
fontes vendorizadas verificadas para preservar avisos de terceiros. Não instala
no host ativo, não cria identidades e não inicia serviços.

No componente servidor, `--sbindir` define o caminho do binário instalado e
os caminhos de `ExecStartPre`/`ExecStart` na unit systemd de staging. Caracteres
de controle, aspas, barras invertidas, `$`, `*`, `?` e `[` são rejeitados antes
do staging; espaços e `%` literal são aceitos.

No componente agente, `--prefix` define o caminho instalado de
`bin/evelin-agent` e o executável na unit por usuário de staging. As mesmas
restrições de caminho se aplicam antes do staging. O caminho de identidade
com `%h`, os argumentos e as opções de hardening são preservados. Os dois
modelos de serviço rejeitam diretivas de executável inesperadas ou duplicadas
antes de criar a árvore de staging.

Os três consumidores de avisos usam `scripts/release_support.py` para conferir
o conjunto de dependências de registro do `Cargo.lock` principal e os bytes
exatos de manifestos/licenças contra checksums do Cargo vendor, incluindo
`license-file` declarado. Links simbólicos e caminhos que escapam das fontes
são rejeitados. Isso pressupõe fontes/vendor autenticados e imutáveis; um
arquivo de checksum não autentica sua própria origem. O staging deve ser
privado ao build: componentes simbólicos são rejeitados e arquivos regulares
são substituídos atomicamente, sem alterar aliases por hardlink. Mutação
concorrente pelo mesmo UID ou por root fica fora dessa proteção. No Linux,
percorrer diretórios exige permissão de busca, não de listagem, sem contornar
permissões normais do sistema de arquivos ou a rejeição de links simbólicos;
sistemas sem `O_PATH` mantêm o fallback `O_RDONLY` existente. Receitas nativas
devem manter o helper compartilhado ao lado do instalador.

Arquivos binários copiam documentação, exemplos e manuais somente da lista
revisada `packaging/archive-payload.json`. Inclusões exigem atualizar a lista;
arquivos temporários não são descobertos recursivamente. Arquivos para sistemas
não Windows incluem o alias `ev.1`. O workflow Forgejo continua sendo uma
verificação de desenvolvimento com ambiente não totalmente fixado; seus testes
CLI entre candidatos não substituem a matriz histórica cliente/servidor nem o
workflow Apple nativo com requisitos próprios.

O perfil Debian preserva metadados Cargo vendorizados durante `dh_clean`, sem
desabilitar checksums. As macros Fedora geram a relação real de licenças de
dependências normais e o manifesto de vendoring. Disponibilizar esse arquivo não
significa que todas as distribuições aceitam o modelo. O caminho livre usa
AGPL-3.0-or-later sem aceite comercial. Material copiado dos modelos GNU Guix
mantém atribuição GPL-3.0-or-later.

## Instalação no GNU Guix

Use o [guia do pacote-fonte e Shepherd](guix/README.pt-BR.md). Resultados de
`guix build` e `guix lint` devem identificar as fontes exatas do candidato.
A definição antiga `guix/evelin.scm` instala o arquivo estático 4.4.0 verificado
como `evelin-bin`; não é o novo pacote-fonte e não atualiza automaticamente o
Guix oficial ou o canal SecurityOps.

Mantenha a geração anterior e um cliente funcional fora da troca de perfil.
`guix package --roll-back` restaura a geração anterior. Nunca escreva manualmente
em `/gnu/store`, altere suas permissões para contornar pinning de exportação
fixa ou descarte identidades e pins existentes. Consulte as
[limitações de exportação fixa](../docs/pt-br/fixed-export.md) e o guia Guix.

## Serviços e propriedade da instalação

A [unit systemd padrão](systemd/evelin-server.service) usa conta dedicada.
Condições de configuração e identidade impedem iniciar um serviço ainda não
configurado. Receitas nativas instalam um exemplo em loopback, sem gerar chave
compartilhada durante a compilação. No primeiro uso, crie identidade única e
autorize explicitamente a chave pública do cliente pretendido. Valide a
configuração usando a conta real do serviço antes de ativá-lo.

A [unit do agente](systemd/evelin-agent.service) é um modelo por usuário.
Existe integração [OpenRC](openrc/evelin-server.initd), mas isso não comprova
pacote Alpine ou teste de execução. Shepherd é opcional na receita Guix.
Pacotes comuns não instalam DKMS, carregam módulos ou alteram o kernel.

O template OpenRC genérico cria `/etc/evelin` como `root:evelin`, modo `0750`,
e `/srv/uploads` como `evelin:evelin`, modo `0755`, somente quando ausentes.
Preserva proprietário e modos dos diretórios existentes, rejeita caminhos finais
com link simbólico ou outro tipo de arquivo e impede o início se `checkpath`
falhar. Prepare acesso adequado nos diretórios existentes. O Alpine usa um
[init script separado](alpine/evelin-server.initd).

Preserve configuração, chaves, propriedade, confiança e overrides na atualização
e remoção. Contas permanecem enquanto houver estado privado para evitar
reatribuição de UID. Não sobrescreva executáveis gerenciados por pacotes nem
oculte uma versão com outra no PATH. Inspecione conteúdo, dependências e
caminhos: Fedora e Arch podem usar `/usr/bin` para o servidor, enquanto a unit
de fonte tem `/usr/sbin` como padrão; a unit do servidor em staging segue
`--sbindir`. Overrides explícitos de gerenciamento como root
exigem preservação e revisão individual; o exemplo novo não concede esse modo.

Quando Evelin é o caminho de administração, faça backup dos pacotes e estado,
teste rollback temporizado independente no host, valide um listener de teste
autenticado e uma conexão nova após a troca antes de cancelar rollback. Uma
sessão antiga sobrevivente não comprova atualização. Veja
[instalação e rollback](../INSTALL.pt-BR.md).

## Lançamentos e contribuições às distribuições

[release-manifest.json](release-manifest.json) define os artefatos esperados
antes de compilar. Preserva todas as plataformas anteriores e adiciona o
componente Linux, fontes das dependências, avisos, SBOM e evidências. Alvos
faltantes continuam bloqueando o lançamento. Arquivos finais devem partir do
commit imutável do candidato e registrar toolchain, ambiente, features e nível
de validação reais. Compilação cruzada não equivale a teste completo da plataforma.

Use o [guia de plataformas](../docs/pt-br/PLATFORM_BUILDS.md) para montar os
arquivos. Credenciais, inventários privados, backups, materiais internos de planejamento e registros de
trabalho ficam fora das fontes. Evidências públicas precisam de sanitização.

As políticas do Debian, Gentoo e Guix foram verificadas novamente em
2026-11-18. O Debian espera que os colaboradores entendam, revisem e testem o
que submetem e respondam pelo licenciamento. Um pacote novo também precisa de
um mantenedor e de um envio autorizado ao repositório.
[Resolução do Debian, opção 5](https://www.debian.org/vote/2026/vote_002#texte).

As políticas oficiais do Guix e do Gentoo excluem estas receitas. O projeto
pode manter seu próprio canal Guix. [Guia de empacotamento Guix](guix/README.pt-BR.md).

O Fedora exige revisão do pacote e uma declaração quando parte significativa
da contribuição vem de um assistente de programação sem alterações.
[Política de contribuição do Fedora](https://docs.fedoraproject.org/en-US/council/policy/ai-contribution-policy/).

A inclusão no Ubuntu segue o processo de envio da distribuição. Os pacotes do
AUR são mantidos pelos usuários. As regras do Void excluem este trabalho. O
Nixpkgs exige revisão humana e divulgação de qualquer uso substancial de
automação. Não há registro de submissão ou aceitação destas receitas pelas
distribuições.

## Avisos de dependências e runtimes

Arquivos do projeto e os quatro pacotes binários exigem dois inventários
separados: os avisos preservados das 269 crates de registro do `Cargo.lock`
principal e o suplemento de biblioteca padrão Rust, runtimes do compilador e
código de inicialização. Receitas nativas escolhem o perfil de seu compilador e
runtime; não substitua uma toolchain dinâmica ou modificada da distribuição
pelo perfil estático do projeto.

Cada `.deb` do projeto inclui `THIRD-PARTY-NOTICES.txt` e o diretório
`third-party-runtime/` em `/usr/share/doc/<pacote>/`. Algumas imagens
mínimas do Debian configuram o `dpkg` para excluir a documentação. Se esses
arquivos estiverem ausentes após a instalação, liste o conteúdo do pacote
verificado com `dpkg-deb --contents "$pacote"` e confira as regras em
`/etc/dpkg/dpkg.cfg.d/`. Para ler os avisos sem alterar essas regras, extraia
o pacote em um diretório vazio com `dpkg-deb --extract "$pacote" "$diretorio"`.

Manifestos revisados ficam em `runtime-profiles/`; os avisos originais são
entradas externas, como as fontes vendorizadas. Disponibilize a árvore exata
`PLATFORM/files/` e aponte `EVELIN_RUNTIME_INPUT_ROOT` para seu diretório pai.
Não há endpoint de download nem entrada de runner provisionada automaticamente
para estes conjuntos de desenvolvimento. O workflow falha antes de compilar o
release quando faltam entradas ou o perfil está `NOT_BUILT`, como ocorre com
ambos os perfis macOS. Mudança de compilador, sysroot ou runtime exige nova
proveniência e revisão, mesmo que a tripla de destino seja igual.

O workflow macOS nativo manual usa `mode: collect-runtime` por padrão. Após
revisão humana real e sign-off do commit exato, esse modo verifica arquitetura
nativa, Xcode 16.4/16F6, SDK 15.5 e identidade Rust 1.93.0, registrando caminhos,
tamanhos e hashes de avisos/runtimes com limites definidos. Não exige perfil
`COLLECTED`, não vendoriza dependências, não compila e não exporta arquivos de
SDK/compilador. O relatório continua `NOT_BUILT` e exige revisão de fontes e
licenças. Use as versões nativas registradas para preparar os avisos externos
delimitados e o perfil revisado; somente então selecione `mode: build`. O
comando futuro equivalente no runner é `EVELIN_MACOS_MODE=collect-runtime
python3 scripts/macos-development.py`, com commit revisado, destino nativo,
deployment e `RUNNER_TEMP` definidos pelo workflow. Nenhuma coleta ou compilação
macOS foi executada. O job Windows do Forgejo também falha se as versões
CRT/GCC do MinGW instalado diferirem do perfil coletado; imagens hospedadas
mutáveis não podem herdar silenciosamente a proveniência do build cruzado fixado.

Para o perfil Linux musl coletado do projeto:

```sh
python3 scripts/generate-release-notices.py --vendor-dir vendor \
  --output packaging/release-notices/THIRD-PARTY-NOTICES.txt
python3 scripts/runtime-notices.py \
  --runtime-manifest packaging/runtime-profiles/upstream-linux-x86_64-musl.json \
  --runtime-dir "$EVELIN_RUNTIME_INPUT_ROOT/linux-x86_64-musl/files" \
  --target x86_64-unknown-linux-musl --rust-version 1.93.0 \
  --rust-commit 254b59607d4417e9dffbc307138ae5c86280fe4c \
  --output packaging/release-notices/runtime
```

O segundo comando cria `RUNTIME-NOTICES.txt` e `RUNTIME-NOTICES.json`
determinísticos, sem sobrescrever saídas existentes. O empacotamento direto
pelo Cargo exige esse par em `packaging/release-notices/runtime/`. Arquivos
gerados não devem ser commitados. O empacotador e o instalador nativo recebem
`--runtime-manifest`, `--runtime-dir`, `--target` (instalador), `--rust-version`
e `--rust-commit`, verificam as entradas e instalam o par em
`third-party-runtime/`. O comando exclusivo de runtime atende às fontes
descompactadas separadamente pelo Guix, sem exigir o layout Cargo vendor.

O esquema 1 associa um perfil `COLLECTED` ao destino, versão/commit exatos do
Rust, categoria de ligação da libc, proveniência das fontes e SHA256 de cada
aviso. `source.sha256` identifica o artefato descrito e delimitado no registro:
pode ser um arquivo de fontes, um registro de pacote assinado ou um aviso exato;
não significa implicitamente o hash do compilador inteiro. O verificador
rejeita papéis obrigatórios ausentes, arquivos alterados/extras/vazios, fontes
desconhecidas, links simbólicos e caminhos que escapam da raiz. Proveniência e
papéis declarados ainda exigem revisão: hashes autodeclarados não autenticam o
publicador nem provam que a compilação usou aquelas entradas.

O suplemento inclui conservadoramente as fontes de registro do workspace da
biblioteca padrão fixada, inclusive outros destinos/testes, e avisos dos
runtimes selecionados. O perfil musl preserva atribuições específicas de fontes
além de `COPYRIGHT`; os perfis MinGW/ARM incluem os textos padrão referenciados
pelos arquivos copyright de seus pacotes. É um inventário de atribuição de
fontes, sem representar auditoria jurídica ou mapa exato dos objetos ligados
a cada binário. Dependências dinâmicas do sistema ficam distintas do código
estático/CRT incorporado. A saída das 269 crates permanece inalterada e não é
tratada como suficiente para essas entradas adicionais.

Na raiz do repositório, gere o SBOM das fontes em um diretório de trabalho
privado com os metadados completos do Cargo para essa cópia do código.

```sh
release_work=$(mktemp -d)
cargo metadata --locked --offline --all-features --format-version 1 > "$release_work/cargo-metadata.json" &&
  python3 scripts/generate-sbom.py --metadata-json "$release_work/cargo-metadata.json" > "$release_work/evelin.sbom.cdx.json"
```

O gerador lê a expressão de licença do Evelin no manifesto e verifica se os
metadados fornecidos cobrem todos os pacotes do arquivo de lock. Ele representa
o separador de licenças antigo do Cargo (`/`) pelo operador SPDX `OR`. Mantenha
os metadados intermediários do Cargo na máquina de build, pois incluem caminhos
absolutos. Acrescente um par `--runtime-input MANIFEST RAWDIR` por perfil de
runtime coletado para vincular ao SBOM a plataforma, o compilador e os hashes
verificados dos avisos de licença.

`scripts/package-notices.py --vendor-dir VENDOR --sbom SBOM --source-commit
COMMIT --out OUTPUT` monta o arquivo de avisos da versão. Informe
`--runtime-input PLATFORM RAWDIR` para as sete plataformas do manifesto e,
quando necessário, `--native-runtime-input NATIVE_PROFILE_BASENAME RAWDIR`
para perfis nativos adicionais. O comando lê os perfis canônicos, verifica
os avisos originais e renderizados e exige que o SBOM associe exatamente as
mesmas entradas. Antes de gravar o arquivo, ele confere se cada pacote do
`Cargo.lock` aparece uma única vez no SBOM, com a URL do pacote, a origem e o
SHA-256 registrado, quando disponível. Para concluir o arquivo da versão, ainda
é preciso coletar os dois perfis macOS.

`scripts/verify-release-assets.py --artifacts-dir STAGING` verifica o conjunto
exato de 42 artefatos e seus hashes sem alterar arquivos. `SHA256SUMS` e
`SHA256SUMS-v4.5.0` devem listar todos os demais artefatos, incluindo arquivos
`.sha256` separados; os dois arquivos agregados são excluídos para evitar ciclos. Para assinar um inventário,
defina `RELEASE_ASSETS` como o diretório que contém os outros 40 arquivos.
Use outro diretório temporário privado para `RELEASE_WORK`.

```sh
manifest=$(mktemp "${RELEASE_WORK:?}/MANIFEST.XXXXXXXX") || exit 1
python3 scripts/verify-release-assets.py --artifacts-dir "$RELEASE_ASSETS" \
  --emit-manifest > "$manifest" || exit 1
```

A saída começa com `# Evelin v4.5.0 release manifest (SHA256SUMS format)` e LF.
As linhas seguintes contêm os hashes em ordem de nome de arquivo. Use os mesmos
bytes nos dois arquivos agregados e no `MANIFEST` do conjunto de assinaturas.
Se um agregado já existir, seus bytes precisam coincidir. O comando confere os
hashes separados e verifica os arquivos novamente antes de emitir a lista.
Os signatários assinam o arquivo inteiro, incluindo o cabeçalho.
Inventários sem cabeçalho continuam válidos para conferir os hashes.
Cada arquivo `.sha256` separado contém uma única linha de checksum.
Arquivos ausentes ou adicionais (inclusive arquivos privados extras), links
simbólicos e checksums divergentes causam falha. A verificação não procura
conteúdo privado dentro dos artefatos esperados. Salve o relatório JSON fora de
`STAGING`. A verificação
comprova apenas a completude dos bytes; validação das plataformas, proveniência,
assinaturas, segurança e revisão humana continuam como etapas independentes.

O perfil-fonte local Fedora usa `Source3` com nome
`native-runtime-native-fedora44-x86_64.tar.gz`, SHA256
`dc80b0cbaa4715c053559c0e74f37fd482447653a8735b0b51e982572a1e9c3f`,
e perfil `native-fedora44-x86_64`. Está associado ao Fedora 44 Rust/Cargo
`1.98.0-1.fc44`, GCC `16.2.1-2.fc44` e glibc-devel `2.43-8.fc44`.
Cada um dos quatro pacotes separados possui o par de runtime como `%license`.
Outras versões de compilador ou destinos exigem seu próprio perfil coletado.

Para reconstruir o ambiente x86_64, use os repositórios de lançamento,
de atualizações e `updates-archive` do Fedora 44 em um ambiente descartável.
Em 24/11/2026, o repositório histórico continha os RPMs das versões fixadas
de Rust, Cargo e GCC. Para resolver as dependências, também foi preciso
fornecer dois RPMs da mesma compilação do Koji, `glibc-devel-2.43-8.fc44`
e `glibc-common-2.43-8.fc44`. Verifique cada RPM com
`rpmkeys --verbose --checksig` usando a chave de assinatura do Fedora 44.
Confira o nome, a versão, a revisão e a arquitetura antes de adicionar o
pacote ao ambiente. [Configuração do repositório histórico](https://packages.fedoraproject.org/pkgs/fedora-repos/fedora-repos-archive/) · [Compilação da glibc no Fedora](https://koji.fedoraproject.org/koji/buildinfo?buildID=3073599)

O comando `rpmbuild -bs` gerou o SRPM candidato. Na imagem Fedora 44 Toolbox
usada na validação, o DNF selecionou 70 instalações e 14 atualizações.
As assinaturas e os hashes de conteúdo dos 84 RPMs passaram na verificação.
O teste offline com `rpm -U --test` passou em uma cópia da base de pacotes
da imagem. Faltam a compilação dos binários a partir do SRPM em um ambiente
limpo e a análise com o `rpmlint` do Fedora.
