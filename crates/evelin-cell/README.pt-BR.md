# Extensão Cell do Evelin

[English](README.md)

`evelin-cell` é uma extensão pós-handshake com versionamento independente para
vincular a política de células do Security Ops OS a uma sessão Evelin
autenticada. A versão atual da extensão é 1; a versão do pacote da crate é 0.1.0.

Ela adiciona três objetos canônicos de tamanho limitado sem alterar o handshake
existente dos protocolos v1 ou v2 do Evelin:

- `CellSessionContext` registra o backend efetivo, o transporte, os hashes da
  política e do template, as gerações, o contador de rollback, as capacidades,
  as identidades e a finalidade do canal.
- `ContextBindingFrame` é uma assinatura ML-DSA-87 sobre o hash desse contexto
  com separação de domínio, o hash final do transcript do handshake Evelin, o
  papel direcional e as duas chaves públicas autenticadas exatas. As duas pontas
  devem enviar e verificar um frame antes de despachar operações de células.
- `DelegatedIdentityManifest` fornece à célula uma identidade com limites,
  assinada por uma única raiz de confiança ML-DSA configurada explicitamente.
  A verificação exige correspondência exata do sujeito e da política da célula,
  horário confiável fornecido pelo chamador, tempo máximo de validade, gerações
  e contador de rollback mínimos e um conjunto de revogação.

Toda decodificação limita o tamanho, recusa versões e valores de enumeração
desconhecidos, rejeita dados excedentes e aceita somente uma representação
canônica. As capacidades são únicas e estritamente ordenadas; curingas são
proibidos.

O hash do transcript do handshake não é secreto. Esta crate o usa somente como
entrada assinada de vínculo do canal. Ela não deriva chaves desse hash nem
fornece um exportador do plano de dados. Adicionar esse exportador exige uma
mudança separada dentro da fronteira da KDF secreta do Evelin.

Células Esquema compartilham o kernel Linux do host. Este vínculo de protocolo
não transforma um contêiner Esquema em uma fronteira de máquina virtual, e a
autenticação pós-quântica não protege um endpoint comprometido de seu próprio
texto em claro.

Execute as verificações da crate com:

```sh
cargo fmt -p evelin-cell -- --check
cargo check -p evelin-cell --all-targets
cargo clippy -p evelin-cell --all-targets -- -D warnings
cargo test -p evelin-cell
```
