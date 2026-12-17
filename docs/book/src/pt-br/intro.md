<div lang="pt-BR">

# Evelin

[English](../intro.md)

O Evelin permite executar comandos remotos, abrir um terminal interativo e
transferir arquivos por uma conexão autenticada. O handshake usa ML-KEM-1024
para estabelecer as chaves e assinaturas ML-DSA-87 para autenticar as
identidades. A camada de registros protege os dados dos canais com uma chave
para cada sentido do tráfego. Antes da primeira conexão, o operador confere a
impressão digital do servidor por um canal de confiança, fixa esse valor no
cliente e autoriza a identidade pública de cada cliente no servidor.

O capítulo [Primeiros passos](quickstart.md) mostra como autorizar e executar
um comando. Em [SDKs e bibliotecas](sdk/overview.md), veja como usar a API
nativa de Rust e a interface binária em C que atende às outras linguagens.

## Documentação publicada

Os links da tabela apontam para a versão publicada 4.4.0. Na árvore de
desenvolvimento da 4.5.0, os guias correspondentes estão em `docs/pt-br/` e
`docs/en/`.

| Assunto | Português brasileiro | English |
| --- | --- | --- |
| Instalação, identidades e primeira conexão | [Primeiros passos](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/pt-br/getting-started.md) | [Getting started](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/en/getting-started.md) |
| Protocolo e limites de confiança | [Arquitetura](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/pt-br/architecture.md) | [Architecture](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/en/architecture.md) |
| Configuração e comandos | [Exemplos](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/pt-br/examples.md) | [Examples](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/en/examples.md) |
| Plataformas atendidas | [Compilações por plataforma](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/pt-br/PLATFORM_BUILDS.md) | [Platform builds](https://git.securityops.co/cristiancmoises/evelin/src/tag/v4.4.0/docs/PLATFORM_BUILDS.md) |

</div>
