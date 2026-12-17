# SDK Rust do Evelin

[English](README.md)

O SDK Rust nativo usa diretamente as crates de protocolo do Evelin com
async/await; ele não carrega a ABI C de `libevelin`. A versão do pacote é mantida
independentemente em **1.4.0**. O código atual usa a API do handshake e exige
fingerprints explícitos do servidor.

## Executar o exemplo

Na raiz do repositório, com uma identidade de cliente já autorizada no servidor
e o fingerprint do servidor verificado por um canal independente confiável:

```sh
cargo run --locked --manifest-path sdk/rust/Cargo.toml --example hello -- \
  /absolute/path/client.key 127.0.0.1 22000 REPLACE_WITH_64_HEX_DIGITS
```

Os argumentos são caminho da identidade, host, porta e **fingerprint obrigatório
do servidor com 64 dígitos hexadecimais**, nessa ordem. O fingerprint é SHA-256
da chave pública ML-DSA-87 codificada. O exemplo recusa fingerprint ausente,
malformado ou com tamanho incorreto e imprime o modo de uso sem conectar. No
sucesso, executa `echo Quantum-secured!`; o servidor deve permitir esse comando.

## Comportamento da fixação de identidade

Configure pelo menos um fingerprint esperado com `ClientBuilder::pin_fingerprint`
ou `ClientBuilder::pin_from_known_hosts` antes de chamar `build()` e
`Client::connect()`.

- Nenhum fingerprint configurado: `connect()` retorna `Error::Auth` antes de
  abrir um socket TCP. Não há confiança automática no primeiro servidor visto.
- Servidor fora da lista fixada: o handshake retorna erro de autenticação e
  nenhuma sessão utilizável é criada.
- Fingerprint correspondente: o handshake autenticado normal prossegue; o
  servidor também precisa autorizar a identidade do cliente.

`pin_fingerprint` recebe um fingerprint de 32 bytes. O `pin_from_known_hosts` do
SDK lê um fingerprint de 64 dígitos hexadecimais por linha, com comentários `#`
opcionais; esse formato é uma lista de fingerprints, não o formato `known_hosts`
do cliente CLI que relaciona endereço e fingerprint. Linhas inválidas são
ignoradas, e um arquivo sem fingerprints válidos continua causando a recusa da
conexão por padrão.

Este parser nativo continua ignorando linhas inválidas. O
`evln_client_known_hosts` da ABI C, por sua vez, recusa toda a lista malformada;
não presuma que esse parser mais estrito e o prazo que cobre todo o handshake
se aplicam a este SDK separado.

## Propriedade da sessão e dos canais

Descartar uma `Session` aborta sua tarefa de recusa de canais recebidos e libera
a referência dessa tarefa à conexão. Um `Channel` de streaming retornado por
`Session::open_exec` mantém sua própria referência à conexão e continua
utilizável depois que a `Session` é descartada. Descarte também os canais
restantes para liberar a última referência da aplicação ao transporte.

Depois que a última referência da aplicação é liberada, um transporte ocioso
encerra pelo mecanismo existente de tempo de vida do multiplexador. Mantenha o
runtime Tokio em execução para permitir a limpeza das tarefas. Isso não fornece
um prazo limitado de encerramento para envio ou flush de um registro que já
esteja bloqueado na E/S do transporte.

A API e outros exemplos estão documentados em [`src/lib.rs`](src/lib.rs).
Gere a documentação do SDK com:

```sh
cargo doc --locked --manifest-path sdk/rust/Cargo.toml --no-deps
```
