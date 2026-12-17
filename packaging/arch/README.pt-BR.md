# Pacotes de código-fonte para Arch Linux

[English](README.md)

Este empacotamento local exige revisão e atestações do mantenedor humano
responsável, que continuam pendentes.

Esta receita local de desenvolvimento compila quatro pacotes a partir das
fontes: `evelin-client`, `evelin-server`, `evelin-agent` e `evelin-linux`. Ela não
foi enviada ao AUR nem aceita em um repositório oficial do Arch. Nenhum
mantenedor humano assumiu a responsabilidade; o aviso correspondente do namcap
é intencional.

O PKGBUILD fixa por SHA-256 a fonte de desenvolvimento e o arquivo completo das
dependências Cargo vendorizadas. Esses arquivos locais não são artefatos de um
lançamento publicado. Coloque os arquivos exatos de `source=()` ao lado do
PKGBUILD antes de executar:

```sh
makepkg --verifysource
makepkg --printsrcinfo > .SRCINFO
namcap PKGBUILD
makepkg --cleanbuild
namcap ./*.pkg.tar.zst
```

Execute makepkg como usuário sem privilégios. O arquivo de dependências contém
`vendor/` na raiz, gerado com `cargo vendor --locked --offline --versioned-dirs
vendor` a partir do lockfile correspondente. `prepare()` verifica as dependências
vendorizadas sem rede; a compilação e os testes do workspace usam `--frozen`.
Os recursos padrão do servidor incluem PTY. O suporte opcional a io_uring não
fica habilitado.

A compilação de desenvolvimento usa um contêiner Arch novo, com os requisitos de
compilação declarados e a rede desconectada após a preparação. Compilar em um
contêiner não substitui a verificação em chroot limpo do devtools. Registre os
resultados da compilação nativa, lint, instalação, atualização/remoção e execução
antes de marcar uma candidata como testada. Use `extra-x86_64-build` ou
`makechrootpkg` para a verificação separada em chroot limpo, em uma máquina Arch
apropriada para compilar pacotes.

O instalador nativo compartilhado prepara cada componente separadamente. Os
comandos usam `/usr/bin`, inclusive o servidor; cada pacote contém sua própria
documentação, manuais e avisos de licença das fontes das dependências. O servidor
é responsável pelos comandos de geração e consulta de chaves, verificação de
múltiplas assinaturas e produtores de exportação. O cliente contém o validador
Forgejo e o link `ev`. O agente e o comando de diagnóstico Linux possuem pacotes
próprios. A instalação conjunta não deve duplicar arquivos regulares.

A preparação preserva as diretivas de execução do modelo de serviço upstream.
O instalador ajusta esses caminhos para `/usr/bin` com `--sbindir`, mantendo
as demais configurações do serviço.

O pacote servidor fornece uma definição sysusers e um diretório de estado com
modo 0700 via tmpfiles. Ele distribui somente `server.example.toml`, marcado
para preservação como arquivo de configuração; não cria identidade, configuração
ativa nem lista de chaves autorizadas, e não habilita nem inicia o serviço.
Provisione esses itens deliberadamente antes da inicialização. Cada máquina
precisa de identidade privada própria, fingerprint do servidor verificado de
forma independente e chaves públicas autorizadas. Preserve identidades e estado
durante atualizações e remoções; nunca inclua uma chave privada compartilhada em
uma imagem.

Para publicação oficial, substitua as entradas de desenvolvimento por URLs
upstream estáveis e verificadas de fontes e dependências, repita a busca por
pacotes existentes e seus mantenedores, e conclua a revisão humana. Siga as
[regras atuais para Rust](https://manual.archlinux.page/package-guidelines/rust/)
e as [regras de submissão ao AUR](https://wiki.archlinux.org/title/AUR_submission_guidelines).
Publicar no AUR exige mantenedor humano responsável e autenticado; isso não
representa aceitação no repositório oficial. As declarações de proveniência,
revisão humana, assinatura DCO e concordância com termos de conta exigidas
devem ser fornecidas por esse mantenedor.

A regra tmpfiles atribui o modo `0700` e o usuário/grupo `evelin` apenas ao criar um diretório de estado novo. O modo e a propriedade escolhidos pelo operador para um diretório existente são preservados pelos hooks do pacote.

## Avisos dos runtimes nativos

Este perfil local exige `native-runtime-native-arch-x86_64.tar.gz`
(SHA-256 `6f28f75ea68d7165525e075239b527f1bdfbd49aa1677e032d4eb660bf2b96a4`). O arquivo contém
`runtime-notices/manifest.json` e `runtime-notices/files/`; o manifesto é
idêntico a [`native-arch-x86_64.json`](../runtime-profiles/native-arch-x86_64.json).
Coloque o arquivo ao lado da receita. O código-fonte da revisão de desenvolvimento
d61 inclui o instalador, o verificador e as regras de avisos de licença. As outras
entradas são o arquivo das dependências do Cargo e as definições de sysusers e tmpfiles.

A receita fixa as versões dos pacotes do compilador e dos provedores de CRT e
confere Rust `1.98.1`, alvo `x86_64-unknown-linux-gnu` e o commit exato do compilador.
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
