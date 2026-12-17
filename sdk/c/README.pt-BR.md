# SDK C do evelin

[English](README.md)

A ABI C é usada pelos bindings C, Python, Node.js, Go, Ruby, Java, Swift, .NET,
Elixir, OCaml e Guile. O [SDK Rust nativo](../rust/README.pt-BR.md) usa os crates
do protocolo diretamente e tem uma API separada.
O SDK *é* o header `include/evelin.h`; vincule o programa a `libevelin.so`
(ou `.dylib`/`.dll`) e chame as funções `evln_*` documentadas.

## Início rápido

```bash
# Supondo que libevelin.so esteja instalado em /usr/local/lib:
make EVELIN_PREFIX=/usr/local
make test

# Ou usando um build dentro da árvore do workspace:
make LIBDIR=$(realpath ../../target/release) INCDIR=$(realpath include)
```

## Contrato hello-evelin

A referência em C é `examples/hello.c`. Seus argumentos são uma identidade
existente do cliente, um arquivo obrigatório de fingerprints do servidor e,
opcionalmente, host e porta:

```sh
./examples/hello-evelin /caminho/absoluto/client.key \
  /caminho/absoluto/server-pins 127.0.0.1 22000
```

1. `evln_init()`
2. `evln_client_new()` + `evln_client_load_identity()` + `evln_client_known_hosts()`
3. `evln_connect(client, host, port, timeout_ms, &session)`
4. `evln_session_run("echo Quantum-secured!", out, cap, &written, &exit)`
5. Imprimir `Quantum-secured!` e o código de saída
6. `evln_session_free()` / `evln_client_free()` / `evln_shutdown()`

## Fingerprints obrigatórios do servidor

Obtenha o fingerprint esperado da identidade do servidor por um canal confiável
independente. Cada linha do arquivo UTF-8 que não seja comentário deve conter um
fingerprint com 64 dígitos hexadecimais (SHA-256 da chave pública ML-DSA-87
codificada). Linhas vazias, comentários `#` e comentários `#` ao fim da linha são
permitidos. Esse arquivo é uma lista de fingerprints autorizados, **não** o
arquivo `known_hosts` da CLI, que relaciona endereços e fingerprints. Restrinja a
lista ao par pretendido: as entradas não são associadas a hosts ou portas.

`evln_client_known_hosts` recusa listas vazias, malformadas ou que misturem
entradas válidas e inválidas com `EVLN_E_VERIFY`; uma atualização malsucedida
preserva a lista válida anterior. Arquivos ilegíveis retornam `EVLN_E_IO`.
Verifique o status retornado. `evln_connect` recusa a ausência de fingerprints
com `EVLN_E_VERIFY` antes de abrir a conexão e recusa um servidor fora da lista
durante a autenticação. Um fingerprint impresso após a conexão é um diagnóstico,
não substitui a configuração prévia de fingerprints verificados. O servidor
também deve autorizar a identidade do cliente.

Os wrappers existentes oferecem estes pontos de configuração:

| Binding | Configuração do arquivo obrigatório de fingerprints |
| --- | --- |
| C | `evln_client_known_hosts(client, path)` |
| Python | `Client(identity=identity, known_hosts=path)` |
| Node.js | `new Client(identity, { knownHosts: path })` |
| Go | `client.SetKnownHosts(path)` antes de `client.Connect(...)` |
| Ruby | `Client.new(identity: identity, known_hosts: path)` |
| Java | `new EvelinClient(identity, path)` |
| .NET | `new Client(identity, knownHostsPath: path)` |
| OCaml | `Client.create ~identity ~known_hosts:path ()` |
| Swift | Importe `CEvelin` e chame `evln_client_known_hosts` pela API C. |
| Elixir | `:ok = Evelin.client_known_hosts(client, path)` antes de `Evelin.connect(...)` |
| Guile | `(evelin-client-known-hosts! client path)` antes de `(evelin-connect ...)` |

O módulo Swift `CEvelin` expõe diretamente as funções C; não define um cliente
Swift de nível mais alto. Com um cliente já construído e sua identidade carregada,
carregue os fingerprints e verifique o status antes de chamar `evln_connect`:

```swift
import CEvelin

let status = "/caminho/absoluto/server-pins".withCString {
    evln_client_known_hosts(client, $0)
}
guard status == EVLN_OK else {
    fatalError("Não foi possível carregar os fingerprints obrigatórios")
}
```

## Prazos e saída de comandos

O `timeout_ms` da API C limita a resolução de nomes, a abertura da conexão TCP e
todo o handshake. Zero desativa esse prazo; ele não limita a execução de comandos.
O prazo padrão dos wrappers é 10 segundos, exceto Go, que recebe um
`time.Duration` explícito. Esses bindings síncronos bloqueiam a thread chamadora.

`evln_session_run` drena a saída do comando e recebe o código de saída remoto,
armazenando no máximo os `cap` bytes definidos pelo chamador. O excesso é
descartado silenciosamente. O sucesso da chamada e um código de saída não provam
que toda a saída foi capturada; a ABI preservada não indica truncamento. Use uma
capacidade suficiente ou a API C de leitura de canais quando precisar da saída
completa. O prazo e o parser de fingerprints do SDK Rust nativo são separados;
consulte seu README em vez de presumir que estas garantias da ABI C se aplicam.

## Cancelamento e vida útil dos handles

`evln_cancel` cancela permanentemente a sessão e todos os canais abertos por ela.
As operações pendentes e as chamadas posteriores de execução, abertura, leitura,
escrita e fechamento retornam `EVLN_E_CANCELLED` quando o cancelamento prevalece.
Conecte uma nova sessão para retomar a E/S; não existe reinicialização. Consultas
de fingerprint e as liberações correspondentes continuam válidas. Uma chamada
concluída antes do cancelamento pode ter sucesso. Bytes já enfileirados ou enviados
não são revertidos, e uma escrita que falhou não deve ser repetida automaticamente.

Serialize as operações comuns em cada handle. O cancelamento pode ocorrer junto
com operações da sessão ou de seus canais, mas aguarde todas as operações e
chamadas de cancelamento retornarem antes de liberar a sessão. Cada canal admite
um chamador por vez e só pode ser liberado após suas operações retornarem. Liberar
a sessão solicita o encerramento do transporte sem esperar; as alocações dos
canais continuam seguras para liberação, mas sua E/S é cancelada. Libere cada
handle alocado uma vez e chame `evln_shutdown` após encerrar todos os handles e
chamadas.

`evln_channel_close` descarta toda a saída padrão ainda não lida e aguarda o
encerramento do canal, mesmo quando o código de saída já está em cache. Leia até
EOF antes de fechar quando precisar da saída padrão completa. Um fechamento bem
sucedido preserva o código de saída para fechamentos posteriores; as leituras
seguintes retornam zero bytes. O fechamento não libera o handle.

## Versão da ABI

`evln_abi_version()` retorna `(major << 16) | minor`. SDKs devem recusar o
carregamento quando a versão major não corresponder àquela usada na compilação.

## Licença

AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial.
Licenciamento comercial: sac@securityops.co.

Quantum-secured!
