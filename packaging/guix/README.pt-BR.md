# Empacotamento para GNU Guix

[English](README.md)

Este empacotamento local exige revisão e atestações do mantenedor humano
responsável, que continuam pendentes.

`source.scm` prepara o pacote nativo de código-fonte do Evelin 4.5.0. O arquivo
separado `evelin.scm` instala a versão pré-compilada publicada `evelin-bin`
4.5.1. Nenhuma receita representa aceitação no GNU Guix oficial. A receita de
código-fonte é uma candidata local, pendente de fonte congelada, resultados de
compilação nativa e revisão humana.

Compile a candidata sem alterar um perfil:

```sh
EVELIN_GUIX_RUNTIME_DIR=/caminho/absoluto/runtime-notices \
EVELIN_GUIX_SOURCE=/caminho/absoluto/fonte-congelada.tar \
  guix build -L packaging/guix -f packaging/guix/source.scm
guix lint -L packaging/guix --no-network \
  -e '(@ (evelin packages) evelin)'
```

Quando o código-fonte da 4.5.0 for publicado, verifique os metadados assinados
e o checksum. Teste e extraia o arquivo Zupt seguindo as
[instruções dos arquivos de release](../README.pt-BR.md#arquivos-de-release).
Defina `EVELIN_GUIX_SOURCE` com o caminho do arquivo `evelin-v4.5.0-source.tar`
extraído. O Guix pode extrair o conteúdo desse tar diretamente.

`EVELIN_GUIX_SOURCE` também pode indicar um diretório explícito de fontes.
Sem essa variável, a receita seleciona os arquivos rastreados deste checkout;
alterações não rastreadas ficam de fora. Uma candidata a lançamento deve usar
a fonte congelada explicitamente. Esta receita não contém hash de fonte
provisório nem baixa binários. Uma submissão oficial ainda precisa de uma
origem upstream estável e de seu hash verificado.

O pacote usa `cargo-build-system`, Rust 1.93 e origens de fontes das crates
importadas do lockfile do workspace. A receita seleciona o perfil release para
a compilação e os testes do workspace, sem rede e com `--locked`. Essas opções
não comprovam o sucesso de uma compilação nativa ou execução de testes.
Atualize as dependências quando o lockfile mudar:

```sh
guix import -i packaging/guix/evelin/cargo-inputs.scm \
  crate -f Cargo.lock evelin
```

O modelo do importador preserva os avisos de copyright do GNU Guix e de licença
GPL-3.0-or-later; [COPYING](COPYING) contém o texto dessa licença. Os módulos de
pacote e serviço usam AGPL-3.0-or-later, conforme seus cabeçalhos.

Antes e depois da fase padrão de configuração do Guix, a receita preserva os
bytes originais de `Cargo.lock` e instala esse arquivo em
`share/doc/evelin/Cargo.lock`. Após a adaptação dos checksums do vendor pelo
Guix, um auxiliar da mesma fonte associa o nome e a versão reais de cada crate
ao checksum do arquivo original de registro no lock. Fontes não suportadas,
identidades ausentes/extras/duplicadas e checksums de pacote conflitantes são
rejeitados antes de qualquer alteração dos metadados do vendor. O mapa `files`
existente é preservado; um mapa vazio não oferece integridade por arquivo.
Os checksums dos pacotes identificam arquivos originais do registro, não
diretórios de fontes transformadas; os hashes das origens e os snippets do Guix
registram separadamente a proveniência e as transformações das fontes.
`share/doc/evelin/third-party` contém avisos de licença e manifestos das crates
de toda a árvore de dependências, inclusive as de desenvolvimento e de outros
sistemas. Esse diretório não é um mapa preciso do código vinculado a cada
comando.

Os snippets das origens removem bibliotecas de importação e DLLs de teste do
Windows, além de objetos WASI encontrados nas dependências, pois este pacote
atende apenas Linux. As origens importadas ainda precisam de revisão das fontes
e bibliotecas incorporadas antes de uma submissão oficial. A compilação nativa,
o lint completo, os testes
de execução e as compilações repetidas para verificar a reprodutibilidade devem
passar; baixar dependências ou avaliar o módulo Scheme não comprova esses
resultados. Se o shell exportar caminhos Guile conflitantes, execute esta
invocação do Guix com `env -u GUILE_LOAD_PATH -u GUILE_LOAD_COMPILED_PATH`.

A compilação instala os comandos, a biblioteca e o cabeçalho C, os manuais,
a documentação bilíngue e os arquivos de autocompletar Bash/Fish. Caminhos do
store substituem as referências a `/bin/sh` na implementação. `guix build` não altera perfis,
configuração do sistema operacional, módulos do kernel ou serviços.

## Serviço Shepherd opcional

Inclua `packaging/guix` no caminho de módulos usado para avaliar a configuração
do sistema Guix e adicione explicitamente:

```scheme
(use-modules (evelin services))

(service evelin-service-type
         (evelin-configuration
          (config-file "/etc/evelin/server.toml")))
```

Provisione a configuração administrada pelo operador e as chaves públicas
autorizadas antes de iniciar o serviço. Uma configuração mínima, restrita ao
loopback, é:

```toml
bind = "127.0.0.1:2200"
identity_key = "/var/lib/evelin/identity.key"
authorized_keys = "/etc/evelin/authorized_keys"
log_format = "json"
log_level = "info"

[exec]
allow = []

[forward]
allow = []

[shell]
enable = false

[filecopy]
roots = []
allow_upload = false
allow_download = false
```

A configuração e o arquivo de chaves autorizadas devem permitir leitura pela
conta de serviço `evelin`. Identidades privadas devem permanecer fora do store.
A ativação cria apenas a conta dedicada e o diretório de estado com modo 0700;
ela não escreve a configuração nem gera chaves. A inicialização automática
fica desativada por padrão. Após o provisionamento, `herd start evelin` inicia
o servidor sem privilégios com `--init`, criando uma identidade nova somente
se a chave configurada não existir. Identidades existentes são preservadas.
Uma imagem de sistema não deve conter uma chave pré-gerada compartilhada.
Inspecione e fixe a impressão digital de cada servidor de forma independente.

Defina `(auto-start? #t)` somente se desejar iniciar o serviço no boot.
Use `(initialize-identity? #f)` quando o provisionamento das identidades for
feito separadamente. A conta padrão não oferece sessões shell como root;
alterar os requisitos de privilégio exige um projeto de serviço revisado
separadamente.

## Diretório de auditoria opcional

O `log-file` do Shepherd captura a saída de console; ele é separado do campo
opcional `[audit_log].path` no TOML. Para um servidor Linux sem shell, esse campo
exige um diretório dedicado já existente, de root/serviço, sem escrita pelo
grupo/outros, preferencialmente com modo `0700`. Prepare `/var/log/evelin` para
a conta `evelin` e defina `path = "/var/log/evelin/audit.log"` somente após revisar
os [requisitos completos](../../docs/pt-br/getting-started.md#log-estruturado-de-auditoria-opcional).
Não coloque ali o log de console do Shepherd, configuração, identidades ou
chaves autorizadas. A ativação não prepara esse diretório opcional de auditoria.

Transfira arquivos de auditoria de diretórios compartilhados de estado/configuração
antes de atualizar um servidor Linux auditado sem shell. Execute `--check` como
a conta do serviço; caminhos inseguros agora falham antes que `--init` crie uma
identidade. Fixed-export rejeita `audit_log.path` não vazio; use a saída de tracing.
A auditoria com shell habilitado ou fora do Linux permanece inalterada.

## Limitação do fixed-export

Os auxiliares de fixed-export mantêm as verificações estritas de propriedade
do executável e permissões dos diretórios ancestrais. Normalmente `/gnu/store`
permite escrita pelo grupo (`1775`), portanto um auxiliar ou validador nesse
local pode ser rejeitado. O auxiliar PostgreSQL também precisa de um caminho
canônico de `pg_dump` revisado e definido na compilação, com o digest
correspondente da definição do produtor. Esta candidata não enfraquece as
verificações nem altera as permissões do store e não declara suporte à
execução de fixed-export nesses caminhos. Um serviço dedicado de fixed-export
exige identidades provisionadas separadamente e
`(initialize-identity? #f)`; o servidor rejeita `--init` nesse modo.

O projeto mantém o canal SecurityOps. A política oficial do Guix exclui
contribuições escritas por um assistente de programação ou baseadas em código
produzido por ele. Esta receita, portanto, não pode ser submetida. Um pacote
oficial exigiria uma implementação independente que atendesse à política.
O Guix recebe contribuições elegíveis por pull requests no Codeberg.
[Manual de contribuição do Guix, seção Coding Assistants Policy](https://codeberg.org/guix/guix/raw/commit/37366ab7ec328626199665ff3794b3bd4d7060b4/doc/contributing.texi).

## Entrada de atribuição dos runtimes nativos

O pacote de fonte também exige `EVELIN_GUIX_RUNTIME_DIR` apontando para o
diretório revisado `runtime-notices/` extraído de
`native-runtime-native-guix193-x86_64.tar.gz` (SHA-256
`01e38fcd81daa101865259da2670814a26e60bd1531250af44c4235e214f329e`). Exporte essa variável para build e lint.
O perfil é [`native-guix193-x86_64.json`](../runtime-profiles/native-guix193-x86_64.json).
Antes de compilar, a receita compara o manifesto com esse perfil, verifica
cada hash de aviso e confere o commit real do Rust 1.93.0 e o alvo GNU x86_64.
Outros compiladores/arquiteturas nativos exigem um perfil coletado separado;
este perfil local declara atualmente apenas `x86_64-linux`.

O renderizador, verificador compartilhado, política de alvos e perfil do
compilador vêm da mesma fonte extraída usada para compilar a aplicação. Com
`EVELIN_GUIX_SOURCE`, mudanças no checkout ativo não substituem essas entradas
de verificação congeladas. Nenhum aviso ou ferramenta é obtido pela rede
durante o build. O pacote possui os dois arquivos
`share/doc/evelin/third-party-runtime/RUNTIME-NOTICES.{txt,json}`. Eles
complementam os avisos Cargo existentes com atribuições exatas do Rust Project,
Unicode, de todo o workspace travado da biblioteca padrão, compiler-builtins e
runtimes nativos GCC/glibc/LLVM. Entradas conservadoras de compilação, testes e
outros alvos são preservadas; não é um mapa preciso da vinculação nem uma
certificação jurídica.

O Guix substitui os checksums do lock instalado da std por hashes de conteúdo
vazio. Esses valores não autenticam arquivos. A entrada coletada verifica o
grafo idêntico de pacotes/dependências contra o lock da fonte Rust original e
seus checksums reais do registro; todos os 83 arquivos de licença presentes
coincidem com a origem exata da fonte Rust do Guix. Licenças omitidas pelos
crates publicados têm complementos explícitos de fontes fixadas. Esta receita
de fonte continua separada da receita estável `evelin-bin`, do canal SecurityOps
e da aceitação no Guix oficial. Um novo candidato final precisa de seu próprio
build limpo e revisão.
