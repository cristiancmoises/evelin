# Pacotes de código-fonte para Alpine Linux

[English](README.md)

Esta receita local compila o **código de desenvolvimento 4.5.0**. Nenhum
mantenedor humano assumiu a responsabilidade
ou concluiu a revisão. Ela não é um aport Alpine, pacote aceito ou versão
estável publicada. A versão estável atual continua sendo 4.4.0. Não há envio
upstream nem assinatura DCO aqui.

O APKBUILD usa o snapshot verificado `source-development-4.5.0-r6.tar.gz`
(SHA-256 `7f55a75b28ed14a77100aede9a8312e9d5a9050000cd337893b6d669ff37bfb2`)
e o arquivo de dependências-fonte `arch-vendor-development-4.5.0.tar.gz`
(SHA-256 `dfe25348cd265fe18e5d41439351361ff5c38ba7a5066f2f191f89bd844151b5`).
Ambos são entradas locais de desenvolvimento, não URLs públicas de lançamento.
O snapshot contém alterações selecionadas ainda sem commit do worktree de
desenvolvimento; não é uma candidata assinada. O arquivo vendor contém as
269 fontes de registro fixadas no lockfile. Seu nome histórico não altera
a compilação no Alpine.

## Conteúdo dos pacotes

| Pacote | Conteúdo |
| --- | --- |
| `evelin` | Metapacote que depende dos quatro componentes |
| `evelin-client` | Cliente, link `ev`, validador fixed-export e completions |
| `evelin-server` | Servidor, ferramentas de chaves, probes, produtores de exportação, configuração de exemplo e diretório privado de estado |
| `evelin-agent` | Agente de identidade do cliente; nenhuma unidade systemd é instalada |
| `evelin-linux` | Diagnósticos das capacidades padrão do Linux |
| `evelin-doc` | Manuais e documentação bilíngue |
| `evelin-server-openrc` | Serviço OpenRC opcional e seus padrões de configuração |

O instalador nativo compartilhado prepara arquivos nas raízes dos pacotes.
Este perfil remove suas unidades systemd e fornece integração OpenRC. Não
empacota identidades privadas nem configuração ativa do servidor. O script
pre-install do servidor cria somente a conta/grupo dedicados quando ausentes;
a remoção não apaga essa conta nem identidades do operador. A instalação não
habilita nem inicia o serviço. Cada componente mantém seus próprios arquivos LICENSE/NOTICE e avisos de
dependências em `/usr/share/licenses/evelin-COMPONENT`, mesmo sem `evelin-doc`.
Esses avisos descrevem todo o conjunto de fontes fixadas, não um mapa exato
de vínculo binário nem uma
revisão jurídica concluída.

## Compilar e validar

Coloque os dois arquivos-fonte exatos junto do `APKBUILD` e use um ambiente
Alpine edge descartável com `alpine-sdk`, `cargo`, `cargo-auditable`, `python3`
e `atools`. Use um usuário de build sem privilégios e uma chave APK separada
de desenvolvimento; nunca use identidade de servidor, token do usuário ou chave
de lançamento de produção no build. Uma assinatura de integridade APK não é
DCO nem revisão humana.

```sh
apkbuild-lint APKBUILD
initd-lint evelin-server.initd
abuild validate
abuild -r
```

`prepare()` preserva a configuração upstream da pilha e configura o Cargo para
usar somente o diretório vendor verificado. Build e testes usam `--frozen`;
a preparação usa `--locked --offline`. Todos os testes do workspace continuam
habilitados, com seleção explícita de `evelin-server/pty-shell` no build e check. Não é necessária rede de build depois de disponibilizar as fontes
e ferramentas declaradas. `cargo auditable` incorpora informações de
dependências nos executáveis release. A receita declara somente x86_64;
outras arquiteturas exigem verificações próprias.

A validação local usa um contêiner Alpine edge descartável fixado, com usuário
sem privilégios e rede desconectada. Isso é diferente de executar com sucesso
`abuild rootbld` ou a CI oficial do Alpine. Os resultados exatos de compilador,
imagem, testes e artefatos são evidências externas de desenvolvimento; compilar
localmente não significa aceitação. O aviso de Maintainer ausente é intencional
até uma pessoa real aceitar a responsabilidade. O envio oficial ainda exige
as regras atuais de aports, revisão das fontes Rust e licenças, código publicado
imutável, revisão humana de proveniência/conta e merge request no GitLab.

## Primeiro início do serviço

Instale os componentes desejados e `evelin-doc` de um repositório local revisado
cuja chave pública APK tenha sido verificada de forma independente. Adicione
`evelin-server-openrc` apenas se usar OpenRC. Não confie em uma chave de teste
descartável em um sistema de produção.

Com `evelin-doc` instalado, leia
`/usr/share/doc/evelin-server/getting-started.pt-br.md`
(no checkout de fontes: `docs/pt-br/getting-started.md`) para criar uma
identidade única, configurar fingerprints autorizadas, escolher o endereço de
gerência e fixar a fingerprint do servidor de forma independente. Copie
`/etc/evelin/server.example.toml` para uma configuração ativa administrada pelo
operador; permita leitura da configuração/autorização pela conta `evelin` e
mantenha a identidade privada com modo `0600` e propriedade adequada ao serviço.

O serviço valida a configuração como sua conta sem privilégios antes de iniciar.
Não usa `--init`, não gera chaves nem oferece shell root. Seu diretório de
trabalho é `/var/lib/evelin`; opções pertencem a `/etc/conf.d/evelin-server`.
A saída de console usa `/var/log/evelin-console.log` por padrão. Um caminho
estruturado de auditoria exige diretório dedicado já existente com as
restrições da seção "Log estruturado de auditoria opcional" desse guia;
mantenha console, configuração e identidades fora desse diretório.

Após provisionar, o operador pode executar `rc-service evelin-server start`,
inspecionar `rc-service evelin-server status` e verificar operações autenticadas.
Somente `rc-update add evelin-server default` explícito habilita o início no boot.
Nenhum desses comandos é executado pela instalação dos pacotes.

Antes de atualizar ou remover, pare somente o serviço pretendido e preserve
identidade, configuração ativa, lista de autorização e fingerprint registrada
independentemente. Use a proteção de configuração do gerenciador e inspecione
arquivos `.apk-new`. Reverter restaura o pacote/configuração anteriores sem
rotacionar ou apagar identidades. Instâncias fixed-export rejeitam auditoria
estruturada não vazia e `--init`; os caminhos do produtor/validador ainda exigem
validação independente do operador.

O arquivo de desenvolvimento r6 precisa do `test-multicall-validators.patch` incluído, que contém apenas correções aprovadas dos auxiliares de teste. O `true` fornecido por um binário multicall não pode atuar como validador fixado com `--list`; esses ambientes de teste precisam de Cargo nativo, pertencente ao root, no `PATH` (um intermediário rustup não serve). O teste preserva a fixação do executável em produção e todas as verificações de prazo e rejeição.

## Avisos dos runtimes nativos

Este perfil local exige `native-runtime-native-alpine-edge-x86_64.tar.gz`
(SHA-256 `db15f5552b5a5dad6c19502517f9c9458db2706ea30638e1812db5371843e658`). O arquivo contém
`runtime-notices/manifest.json` e `runtime-notices/files/`; o manifesto é
idêntico a `packaging/runtime-profiles/native-alpine-edge-x86_64.json`
no checkout de fontes.
Coloque-o ao lado da receita com os demais arquivos-fonte declarados. Copie
também os arquivos revisados `scripts/install-native.py`,
`scripts/release_support.py` e `packaging/runtime-notice-targets.json` deste
checkout para o mesmo diretório. Seus hashes são entradas explícitas da receita:
essa atualização somente em Python equipa a fonte de desenvolvimento r6
congelada com o verificador de avisos e instalador atuais. Nenhuma fonte Rust
ou binário compilado muda. O candidato final deve incluir esses arquivos
revisados e passar por sua própria validação de compilação a partir da fonte.

A receita fixa as versões dos pacotes do compilador e dos provedores de CRT e
confere Rust `1.97.0`, alvo `x86_64-alpine-linux-musl` e o commit exato do compilador.
Uma mudança da cadeia de ferramentas exige coletar e revisar um perfil
correspondente primeiro. Cada componente binário possui
`third-party-runtime/RUNTIME-NOTICES.txt` e `RUNTIME-NOTICES.json` em
`/usr/share/licenses/evelin-COMPONENT`; os avisos não dependem da instalação
de documentação opcional ou de pacotes do compilador.

O inventário separado preserva os avisos exatos do Rust Project, das exceções
internas, das dependências da biblioteca padrão, de compiler-builtins e dos
objetos de inicialização/runtimes nativos. O escopo conservador da biblioteca
padrão abrange todo o workspace travado, incluindo dependências de compilação,
testes e outros alvos. Ele complementa o inventário inalterado de 269 crates
do Evelin; não é um mapa preciso da vinculação nem uma certificação jurídica.
A libc nativa é resolvida dinamicamente, embora objetos de inicialização
ainda possam fornecer bytes copiados estaticamente. O arquivo-fonte de avisos
não inclui binários de compiladores ou SDKs.
