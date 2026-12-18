# Empacotamento-fonte Ubuntu 26.04 — desenvolvimento

[English](README.md) · [Escopo do empacotamento](../README.pt-BR.md)

Este perfil amd64 do projeto compila fontes com a toolchain Rust 1.93.1 nativa
do Ubuntu 26.04. Gera quatro pacotes separados e reutiliza scripts de ciclo de
vida, notas operacionais e testes de pacote do perfil Debian revisado. Os
arquivos control, rules e changelog específicos do Ubuntu ficam aqui; preparar
a árvore Ubuntu não altera a receita Debian.

A compilação de desenvolvimento de setembro de 2026 (r13) gerou quatro pacotes
nativos a partir de fontes offline. Nessa revisão, passaram a inspeção do conteúdo, o lintian binário e o ciclo
de vida systemd em Ubuntu 26.04.1 descartável, incluindo exec/copy/PTY autenticados
e preservação de estado em reinstalação, remoção e atualização de pacotes 4.4
históricos. As alterações posteriores nas fontes e no Cargo.lock ainda precisam de nova
compilação nativa e de um teste de ciclo de vida. Não há alegação de aceitação no arquivo Ubuntu, upload-fonte assinado
ou lançamento público. A versão upstream é 4.5.1; a revisão local
`4.5.1-0ubuntu1~development1` permanece `UNRELEASED`. Os resultados da r13
acima são anteriores à 4.5.1. Cobertura PKCS#11 com hardware
e a revisão geral do lançamento continuam como etapas separadas de validação.

Use um builder Ubuntu 26.04 amd64 descartável com estas entradas nativas:

- `rustc` e `cargo`: `1.93.1ubuntu1`; `rustc-1.93`, `cargo-1.93` e
  `libstd-rust-1.93-dev`: `1.93.1+dfsg-0ubuntu6`.
- Commit do compilador Rust: `01f6ddf7588f42ae2d7eb0a2f21d44e8e96674cf`.
- GCC e desenvolvimento libgcc: `15.2.0-16ubuntu1`; desenvolvimento glibc:
  `2.43-2ubuntu2.3`.
- Fontes Cargo fixadas e o conjunto revisado de avisos
  `native-ubuntu2604-x86_64`, extraído em `runtime-notices/`, com manifesto
  idêntico ao perfil canônico.

A entrada coletada de desenvolvimento é
`native-runtime-native-ubuntu2604-x86_64.tar.gz`, SHA256
`64f2b79c1414cf93d2da2b289d131e170e4162595fc4c0403ace4431c422bf8b`.
Contém o inventário conservador upstream de 40 entradas da biblioteca padrão,
o subconjunto Ubuntu instalado de 19 entradas e atribuições de fontes e
inicialização nativas. Essa entrada externa ainda não é um download publicado.
A imagem de ferramentas parte da imagem oficial
`ubuntu@sha256:2260313b31c8c011cd2eebe728008efac1b3982be73eb71348ea2648d2c0e09b`;
o APT verifica índices de pacotes e fontes nativas com seu chaveiro do arquivo.

Outro compilador ou runtime exige novo perfil de avisos revisado. A receita
Rust Ubuntu desabilita builtins otimizados; a atribuição deve refletir suas
entradas nativas reais. O verificador compartilhado confere todos os avisos
antes de compilar. A revisão DEP-5 e das dependências da distribuição continua
separada desse inventário suplementar.

Na raiz das fontes extraídas, sem diretório `debian/` existente:

```sh
python3 packaging/ubuntu-source/prepare.py --source-root .
# Forneça vendor/ e runtime-notices/ com as entradas externas revisadas.
dpkg-buildpackage -us -uc -b
```

O preparo copia uma lista mantida de arquivos e informa hashes das fontes.
Publica o diretório completo com `renameat2` do Linux e preserva qualquer destino
existente. Após uma interrupção, repita o preparo se `debian/` estiver ausente.
Uma interrupção abrupta pode deixar um diretório temporário privado
`.evelin-ubuntu-*`. Exclua-o dos arquivos de distribuição. As regras compilam
e testam todo o workspace com PTY no servidor, `--offline --locked`, compilador
nativo e dois jobs Cargo. Não recebem binários upstream pré-compilados. Os
quatro pacotes preservam os avisos Cargo e o par TXT/JSON de runtime separado.
A instalação não gera identidades nem habilita o servidor; provisione estado
único e valide uma conexão autenticada antes da ativação explícita. Preserve
backups dos pacotes e do estado para rollback.

Na revisão do pacote-fonte, preserve os componentes upstream, vendor e runtime.
Compile em ambiente limpo do destino, inspecione `.deb` e execute lintian,
testes instalados e ciclo de vida real dos serviços. Teste de pacote em
container não equivale a teste de serviço systemd em sistema inicializado.
O perfil local vendorizado ainda exige dependências do registro da distribuição
e revisão DEP-5 completa antes de envio ao arquivo.

O [guia Ubuntu para novos pacotes](https://ubuntu.com/project/docs/contributors/new-package/create-a-new-package/)
geralmente recomenda começar pelo Debian. Caso contrário, um mantenedor real
precisa de [patrocinador](https://ubuntu.com/project/docs/contributors/uploading/find-a-sponsor/),
conta Launchpad/Ubuntu e chave registrada, além da revisão do arquivo. PPA é
um caminho de distribuição separado. Automação não fornece revisão humana,
verificação de política de contribuição nem acordos/assinaturas pessoais;
este perfil não faz upload, cadastro de conta ou submissão.
