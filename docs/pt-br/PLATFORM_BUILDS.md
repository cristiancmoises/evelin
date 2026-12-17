# Builds por plataforma do Evelin — 4.5.0 em desenvolvimento

[English](../PLATFORM_BUILDS.md) · [Arquivos publicados 4.4.0](https://github.com/cristiancmoises/evelin/releases/tag/v4.4.0)

A 4.5.0 ainda não foi publicada. O [manifesto esperado](../../packaging/release-manifest.json)
preserva a matriz anterior e define 42 arquivos obrigatórios antes de compilar.
Ele não é uma lista de artefatos concluídos ou disponíveis para download.
Compilação, execução real e suporte ao sandbox são fatos distintos.
`BUILD-INFO.json` e evidências finais devem identificar commit, lockfile,
compilador, ambiente, features e nível de validação exatos.

## Matriz obrigatória

| Alvo | Família de arquivos/pacotes | Executáveis | Requisito mínimo e limitações |
|---|---|---|---|
| Linux x86_64 musl | Arquivo estático `.zupt`; quatro componentes `.deb`/`.rpm` | 12 ferramentas Linux | `END_TO_END_TESTED`, incluindo PTY autenticado, exec e cópia; sem dependência glibc |
| Cliente Linux aarch64 GNU | `evelin-client_4.5.0-1_arm64.deb` | Cliente e validador de arquivo | `SMOKE_TESTED`; metadado Debian `arm64`, glibc >= 2.36; QEMU não é validação completa em host ARM |
| Android aarch64 | `android-aarch64.zupt` | 6 ferramentas Unix | `BUILD_ONLY`, baseline NDK/API 24; execução Android não validada |
| FreeBSD 14 amd64 | `.pkg` nativo, montado a partir de uma entrada `.zupt` privada | 6 ferramentas Unix | Seis executáveis e duas bibliotecas C: `SMOKE_TESTED` no FreeBSD 14.4. Instalação, reinstalação e remoção do `.pkg` nativo verificadas |
| macOS x86_64 | `macos-x86_64.zupt` | 4 ferramentas básicas | Build nativo Apple obrigatório ainda pendente; alvo mínimo 10.14 |
| macOS aarch64 | `macos-aarch64.zupt` | 4 ferramentas básicas | Mesma etapa nativa não executada; alvo mínimo 11 |
| Windows x86_64 | `windows-x86_64.zupt` | 4 ferramentas `.exe` | `BUILD_ONLY`, MinGW; execução e confinamento do servidor não validados |

Arquivos usam prefixo `evelin-v4.5.0-`. Um servidor não Linux compilado não está
validado para exposição pública. Preserve as limitações do sandbox.
Assinatura/notarização e testes nativos são etapas distintas para macOS/Windows;
não há alegação de assinatura ou certificação dessas plataformas.

Todo arquivo esperado é um contêiner Zupt real e sem criptografia, contendo
um único tar sem compressão. Extraia com Zupt e depois tar; o tar interno
preserva modos executáveis e aliases Unix. O build exige a ferramenta Zupt
5.2.10 ou 5.2.11 revisada e rejeita falhas de integridade ou diferenças na extração.
Consulte as [instruções em duas etapas](../../packaging/README.pt-BR.md#arquivos-de-release).
Pacotes nativos mantêm seus formatos; extratores `.zip` não abrem os novos
arquivos. O arquivo intermediário FreeBSD é uma entrada de empacotamento,
sem promessa de um download adicional.

Ferramentas básicas: `evelin-server`, `evelin-client`, `evelin-keygen` e
`evelin-multisig-verify`. Unix adiciona `evelin-agent` e `evelin-keyscan`.
Linux inclui também `evelin-sandbox-probe`, `evelin-seccomp-probe`,
`evelin-fixed-export-pg-dump`, `evelin-fixed-export-forgejo-tar`,
`evelin-fixed-export-forgejo-tar-validator` e `evelin-linux`. O último verifica
capacidades TCP comuns e executa benchmarks limitados em espaço de usuário;
não é módulo de kernel. Ter um probe não comprova sandbox de todo o processo.

Os arquivos incluem guias EN/pt-BR, man pages, avisos de licença e metadados.
Artefatos de fontes/licenças de terceiros acompanham o lançamento. Resultados
da API C entram onde realmente compilados, com header; não se presume biblioteca
C no Windows. Arquivos não Windows fornecem `bin/ev` apontando para
`evelin-client`, preservando o wrapper fish configurado separadamente.

## Compilação e validação

A toolchain de desenvolvimento é Rust 1.93.0 com lockfile versionado. Builds
nativos de distribuições registram seu próprio compilador suportado. O mínimo
declarado é 1.87, exigido pela versão corrigida de ctutils. Em GNU/Linux x86_64,
o workspace passou no `cargo check` com Rust 1.87.0, no perfil de release, com
o lockfile fixo, sem rede e com suporte a PTY habilitado. O perfil de compilação
do Debian 13 fixa Rust 1.96.1 de trixie-backports e os avisos de licença
das bibliotecas de runtime correspondentes. A instalação, atualização e
remoção dos pacotes ainda precisam de validação com esse perfil.
Selecione PTY explicitamente no build Linux:

```sh
cargo build --locked --release --workspace --features evelin-server/pty-shell
cargo test --locked --workspace --features evelin-server/pty-shell
cargo test --locked --release --workspace --features evelin-server/pty-shell
python3 scripts/tests/cli-compatibility.py --new-bin-dir target/release \
  --report /caminho/privado/absoluto/cli-validation.json
```

Use `--old-bin-dir` para testar uma versão instalada preservada independentemente.
O teste cria identidades isoladas e servidores loopback. Registra separadamente
a limitação conhecida de encerramento PTY do cliente 4.4.0; o cliente 4.5 deve
encerrar corretamente com ambos os servidores. Testa protocolo v1 e v2 opcional.
Isso não substitui testes de pacotes, hosts ou outras plataformas.

Builds cruzados exigem compilador/linker e SDK autorizado reais, além de
`rustup target add`. Android usa clang do NDK com API específica; FreeBSD
precisa de sysroot; ARM GNU, da libc pretendida; Windows, de MinGW. Desabilite
features padrão incompatíveis e compile apenas o conjunto declarado. Builds
Linux usados na implantação precisam manter PTY.

A compilação de desenvolvimento para Linux ARM64 usou Rust 1.93.0 e o
compilador cruzado GCC 12 do Debian 12 para AArch64. Com a glibc 2.36 do
Debian 12, o QEMU executou os dois programas do pacote cliente.
`evelin-client --version` retornou `evelin-client 4.5.0` e o validador
de tar do Forgejo aceitou o arquivo de teste do projeto, que contém três
entradas. Em um sistema de arquivos descartável do Debian 12 para ARM64,
o `dpkg --root` executado em amd64 atualizou o cliente publicado 4.4.0-1 para
o pacote de desenvolvimento 4.5.0-1, restaurou a 4.4.0-1 e removeu o pacote.
Após cada instalação, o QEMU executou os dois programas instalados. Os
arquivos de configuração de teste mantiveram conteúdo, dono e permissões
durante todo o ciclo. A validação de sessões autenticadas em hardware ARM64
nativo continua pendente.

Ao empacotar o cliente ARM64, use a variante `bookworm-arm64`. Ela mantém
o nome `evelin-client` e declara as versões mínimas da glibc e da biblioteca
de execução do GCC. Depois de compilar os dois executáveis conforme o
lockfile e gerar os avisos de licença, execute os comandos em um ambiente
Debian com as bibliotecas ARM64 e seus arquivos de símbolos instalados.

```sh
cargo deb -p evelin-client --variant bookworm-arm64 --no-build --no-strip \
  --locked --offline --target aarch64-unknown-linux-gnu --output evelin-client_4.5.0-1_arm64.deb
python3 scripts/tests/check_arm64_client_deb.py evelin-client_4.5.0-1_arm64.deb
```

A compilação de desenvolvimento para Windows x86-64 usou Rust 1.93.0, a
biblioteca padrão `x86_64-pc-windows-gnu` e o compilador
`x86_64-w64-mingw32-gcc-win32` do Debian na vinculação. O ambiente testado
usou GCC `12.2.0-14+deb12u1+25.2+b1`, os pacotes `mingw-w64-common` e
`mingw-w64-x86-64-dev` na versão `10.0.0-3` e binutils `2.40-2+10.4`. O
comando requer essas versões e as dependências do Cargo disponíveis localmente
conforme o lockfile.

```sh
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc-win32 \
  cargo build --release --locked --offline --target x86_64-pc-windows-gnu \
    --features evelin-server/pty-shell,evelin-session/pty-shell \
    --bins -p evelin-server -p evelin-client
```

O cliente, o servidor, o gerador de chaves e o verificador de assinaturas
produziram executáveis de console PE32+ para AMD64. Ao montar o arquivo
Windows, o empacotador usa o GNU objdump com suporte a PE para inspecionar
cada executável preparado. Ele registra as DLLs importadas diretamente em
`BUILD-INFO.json` e confere os nomes com as importações revisadas em
`packaging/release-manifest.json`. Uma dependência nova ou uma importação
com carregamento adiado exige revisão. A execução nativa, as DLLs carregadas
dinamicamente, a compatibilidade com cada versão do Windows e o confinamento
do servidor ainda precisam de testes em tempo de execução.
O Rust 1.93.0 estabelece Windows 10 e Windows Server 2016 como as versões
mínimas do sistema para esse alvo. [Requisitos do Rust](https://github.com/rust-lang/rust/blob/1.93.0/src/doc/rustc/src/platform-support.md).

Para um programa C vinculado à `libevelin.a` musl, use toolchain e biblioteca
de unwind musl correspondentes. O teste de desenvolvimento com Rust 1.93.0
colocou a `libunwind.a` do alvo logo após `libevelin.a`, antes das bibliotecas
implícitas do compilador: `musl-gcc -static -I/caminho/do/header programa.c
/caminho/libevelin.a
/caminho/rustlib/x86_64-unknown-linux-musl/lib/self-contained/libunwind.a
-ldl -lpthread -lm -o programa`. Sem isso, o wrapper musl GCC do Debian
selecionou a `libgcc_eh` GNU e falhou no símbolo glibc `_dl_find_object`.
O vínculo explícito com unwind musl passou nos testes de cabeçalho C,
ABI/versão e inicialização/encerramento do runtime. Os executáveis CLI
estáticos distribuídos não exigem biblioteca adicional em execução; esse
pré-requisito se aplica à vinculação de um consumidor C.

Para Android ARM64, a compilação de desenvolvimento gerou as seis ferramentas
de linha de comando, `libevelin.a` e `libevelin.so` com Rust 1.93.0. Foram
usados o Clang 14 do Debian, o LLD do Rust, as bibliotecas de ligação da
API 24 e os objetos de inicialização da Bionic compilados a partir das
fontes do AOSP na tag `ndk-r26d`. Os executáveis usam o carregador
`/system/bin/linker64`. Tanto os executáveis quanto a biblioteca compartilhada
declaram API 24 na nota ELF e têm segmentos de carga alinhados a 16 KiB.

Para vincular um programa C com a biblioteca estática, configure `CC` para
`aarch64-linux-android24` e inclua o diretório da `libunwind.a` do alvo no
caminho de busca de bibliotecas. A ordem abaixo resolveu os símbolos de
desempilhamento da biblioteca padrão do Rust em um programa que chamou
`evln_version_string()`.

```sh
"$CC" -Iinclude program.c lib/libevelin.a -lunwind -ldl -lm -llog \
  -Wl,-z,max-page-size=16384,-z,common-page-size=16384 -o program
```

Essas verificações cobrem a compilação e a vinculação. A execução em
dispositivos Android e o isolamento do servidor no Android ainda precisam
de validação.

A compilação cruzada atual para FreeBSD amd64 usou Rust 1.93.0, Clang 14,
objetos de inicialização e bibliotecas do FreeBSD 14.3-RELEASE. Ela produziu
seis executáveis, `libevelin.a` e `libevelin.so`. Os seis executáveis
declaram o carregador do FreeBSD `/libexec/ld-elf.so.1`. Em uma VM descartável com
FreeBSD 14.4-RELEASE amd64, sem interface de rede, os oito hashes SHA-256
corresponderam aos arquivos compilados, e os seis executáveis informaram a
versão `4.5.0`. Um programa em C compilado com o cabeçalho distribuído
verificou o número da ABI e a versão em tempo de execução, tanto com a
biblioteca compartilhada quanto com a estática. O nível `SMOKE_TESTED` se
aplica a esses executáveis e bibliotecas. Na mesma versão do FreeBSD, o `pkg` 2.5.1 criou, instalou e reinstalou o
pacote de desenvolvimento. As duas instalações passaram em `pkg check -s`.
A remoção eliminou os 860 caminhos registrados, preservou o arquivo de
configuração de teste do operador e suas permissões e manteve inalterado o
banco de dados de contas. Uma comparação independente confirmou que o conteúdo
do pacote corresponde ao usado na sua montagem. A atualização de uma instalação
4.4.0 existente e a operação de ponta a ponta com esses binários continuam
sem validação.

Uma versão anterior do pacote FreeBSD de desenvolvimento atingiu `END_TO_END_TESTED` em uma VM
descartável FreeBSD 14.4 amd64 com mídia oficial verificada, sem interface de
rede e com testes autenticados por loopback. Passaram `pkg create`, instalação
e verificação de integridade nativos, versões das seis ferramentas, consumidores
das bibliotecas C estática/dinâmica, exec/PTY/cópia autenticados, rejeição de
cliente não autorizado e compatibilidade com protocolo v1. Reinstalação/remoção
preservaram configuração do operador, estado de contas, atributos estendidos
e um processo em execução independente. Os resultados cobrem os binários e o
empacotamento de desenvolvimento testados; não validam FreeBSD 14.0/14.3 como
versão mínima de execução, paridade com sandbox Linux, confinamento Capsicum
em produção ou aceitação no FreeBSD Ports.

[O empacotador FreeBSD](../../scripts/package-freebsd.py) deriva o conteúdo do
arquivo de release selecionado e usa `pkg create` nativo no FreeBSD. Preserva
`evelin-4.5.0-freebsd14-amd64.pkg`, os metadados ABI FreeBSD 14 amd64, as seis
ferramentas, ambas as bibliotecas C e os avisos. Não instala identidades, contas,
configuração ativa nem scripts de serviço. Em outros hosts, `--stage-only`
produz entrada privada para montagem nativa, não um artefato de release.
A publicação exige o commit final revisado e argumentos correspondentes ao
compilador, perfil de avisos, ambiente de build e validação efetivamente obtida.

O `.pkg` 4.4.0 autêntico publicado falhou na instalação com `pkg` nativo 2.5.1
porque os caminhos do arquivo não correspondiam ao manifesto. Uma simulação
de atualização com um pacote 4.4.0 normalizado separadamente no formato nativo
preservou exatamente o conteúdo dos arquivos históricos e passou; isso não
torna válido o pacote 4.4.0 emitido nem comprova atualização a partir dele.
Preserve os arquivos instalados e o estado do operador e teste a instalação
real existente e seu rollback antes de atualizar.

O SDK macOS herdado em imagem Linux não estabelece um caminho autorizado.
O [contrato atual Xcode/SDK](https://www.apple.com/legal/sla/docs/xcode.pdf)
restringe o uso ao ambiente Apple autorizado. Os
[termos GitHub Actions](https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features#actions)
fornecem caminho autorizado para o software Apple em seus runners hospedados.
O espelho público tem Actions habilitado. O workflow manual nativo ainda exige
commit do candidato realmente revisado; nenhum build Mac hospedado foi
concluído. Registre imagem do runner, versão Xcode/SDK e proveniência da licença.
Não remova esses alvos, redistribua SDKs ou renomeie binários antigos para
completar a matriz.

O [workflow de artefatos de desenvolvimento do Forgejo](../../.forgejo/workflows/release.yml)
exclui intencionalmente os jobs Mac duplicados. Ambos os alvos Mac usam o
[workflow nativo com verificações](../../.github/workflows/macos-development.yml),
que seleciona Xcode 16.4/build 16F6 e SDK 15.5 por `macos-development.py`, confere
o commit revisado e a arquitetura nativa e registra as identidades reais de
clang/SDK. Um perfil de avisos `COLLECTED`, sozinho, não demonstra que um
runner Mac variável corresponda à cadeia de ferramentas Apple registrada. Os dois arquivos Mac e seus checksums
continuam obrigatórios no manifesto completo da versão; coleta, revisão e
build nativos ainda estão pendentes.

O coordenador nativo captura cada saída regular em arquivo privado antes da
inspeção, do cálculo do hash ou do teste de versão da CLI. Ele abre diretórios e
arquivos de origem sem seguir links simbólicos, copia pelo descritor aberto com
limite de 512 MiB por arquivo e rejeita mudanças de identidade, tamanho,
permissão ou datas durante a captura. Destinos existentes não são sobrescritos.
Os bits comuns de permissão e os bytes exatos são preservados; os bits de
privilégio são removidos. Saídas regulares do Cargo com hardlinks continuam
suportadas por meio de uma cópia independente.

O perfil de sandbox preparado permite leitura dessas cópias e do código-fonte
protegido do teste C API, mantendo as escritas restritas à saída do build. O
teste usa o cabeçalho e as bibliotecas retidos na linkedição e executa seu
binário capturado. Essa transferência não isola processos fora do sandbox com
o mesmo UID nem impõe prazo rígido para E/S do sistema de arquivos. Os testes
locais de arquivos não validam o sandbox Apple, execução Mach-O, assinaturas de
código ou a versão mínima do macOS; essas etapas nativas continuam pendentes.

Após revisão real, commit e tag local imutável do candidato, monte os resultados
concluídos usando valores efetivos:

```sh
python3 scripts/package-release.py \
  --vendor-dir vendor \
  --runtime-manifest packaging/runtime-profiles/upstream-linux-x86_64-musl.json \
  --runtime-dir "$EVELIN_RUNTIME_INPUT_ROOT/linux-x86_64-musl/files" \
  --rust-version 1.93.0 \
  --rust-commit 254b59607d4417e9dffbc307138ae5c86280fe4c \
  --bin-dir target/x86_64-unknown-linux-musl/release \
  --platform linux-x86_64-musl --out dist --toolchain rustc-1.93.0 \
  --source-commit "$CANDIDATE_COMMIT" \
  --build-environment "$PINNED_BUILD_ENVIRONMENT" \
  --validation END_TO_END_TESTED
```

O diretório de vendor deve corresponder aos pacotes de registro do `Cargo.lock`
principal. O arquivo inclui suas licenças e avisos, inclusive dependências de
desenvolvimento e de outras plataformas. Esse inventário é mais amplo que um
mapa do código vinculado a cada binário. Os componentes históricos da API C são
obrigatórios: biblioteca estática no Linux musl; bibliotecas estática e dinâmica
no Android, FreeBSD e nas duas arquiteturas Mac. O arquivo Windows contém o
cabeçalho sem biblioteca da API C. Arquivos de saída existentes nunca são
sobrescritos; use um novo diretório temporário para uma recompilação revisada.

A opção de validação registra evidências já obtidas; não executa testes nem
certifica os binários. Fontes de desenvolvimento sem commit não são candidato
imutável. Verifique todos os arquivos exigidos e downloads novos antes de
alterar links do site. Checksum sozinho não autentica o lançamento; identidades
de signatários fictícias não são válidas.

## Execução e atualizações

Evelin comum funciona em kernels padrão. Veja [integração Linux](linux-integration.md)
para medições e a decisão explícita de não implementar código de kernel.
Não exige módulo por CT, alteração de boot ou privilégio especial de kernel.

Respeite o gerenciador da instalação e preserve cliente anterior, identidade,
pins, configuração e overrides. Gerações Guix permitem rollback de perfil;
nunca edite `/gnu/store` manualmente. Quando o serviço é o acesso de administração,
valide primeiro rollback temporizado independente e endpoint restrito de teste
autenticado. Após a troca, confirme conexão nova e saúde da aplicação antes de
cancelar rollback. Veja [instalação](../../INSTALL.pt-BR.md) e
[empacotamento](../../packaging/README.pt-BR.md).

Exportação fixa é exclusiva de Linux, exceto Android, e exige política dedicada
Landlock antes do runtime, com sessões comuns desabilitadas. Instâncias com
shell pulam Landlock; seccomp após o runtime não restringe todos os workers já
criados. Permissões ancestrais da store Guix podem reprovar pinning estrito;
não enfraqueça essa verificação nem altere permissões da store. O produtor
PostgreSQL deve ser ELF no caminho compilado, não o wrapper Debian. Consulte
[exportação fixa](fixed-export.md).
