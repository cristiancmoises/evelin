<div lang="pt-BR">

# SDKs e bibliotecas

[English](../../sdk/overview.md)

O SDK nativo de Rust usa diretamente as crates do protocolo Evelin. O SDK de
C expõe as funções `evln_*` declaradas em `sdk/c/include/evelin.h`. As
integrações com Python, Go, Node.js, Ruby, Java, Swift, .NET, Elixir, OCaml e
Guile usam essa interface binária (ABI). A localização da biblioteca, o
empacotamento e as ferramentas de compilação dependem da linguagem e da
plataforma.

Para escrever um cliente em C, use o cabeçalho distribuído com a sua
biblioteca e confira a versão da ABI em tempo de execução com
`evln_abi_version()`. O exemplo em C fixa a identidade do servidor, abre uma
sessão e chama `evln_session_run()` com um buffer de saída de 4096 bytes.
Depois, imprime os bytes recebidos e o código de retorno e libera a sessão e
o cliente. Em Rust, siga a configuração e o tratamento de erros do SDK nativo.

| SDK | Português brasileiro, v4.4.0 | English, v4.4.0 |
| --- | --- | --- |
| C | [SDK C e exemplos](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/sdk/c/README.pt-BR.md) | [C SDK and examples](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/sdk/c/README.md) |
| Rust | [SDK Rust](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/sdk/rust/README.pt-BR.md) | [Rust SDK](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/sdk/rust/README.md) |

Para usar uma revisão em desenvolvimento, consulte esses mesmos arquivos na
árvore de fontes que você vai compilar.

</div>
