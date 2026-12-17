<div lang="pt-BR">

# Primeiros passos

[English](../quickstart.md)

Este exemplo usa um cliente já instalado e um servidor que escuta na interface
de loopback. Em uma atualização, preserve as identidades e as impressões
digitais já verificadas. Em uma instalação nova, execute `evelin-keygen` em
cada ponta para gerar identidades distintas. Mantenha cada chave privada com
seu dono e confira as impressões digitais públicas por um canal de confiança.
Os [guias de instalação](intro.md#documentação-publicada) detalham a geração
de chaves, a proteção por senha, a propriedade dos arquivos e a inicialização
do serviço.

## Autorizar a operação

Configure o servidor para escutar em `127.0.0.1:2200`. A primeira linha de
`authorized_keys` deve conter `# evelin-authorized-keys v1`. Em uma linha
separada, coloque a impressão digital do cliente que você conferiu. Proteja o
arquivo com a permissão `0600`. Autorize também o comando no TOML do servidor.

```toml
[exec]
allow = ["uptime"]
```

No cliente, edite `~/.config/evelin/client.toml`. Em `identity_key`, use o
caminho absoluto da sua identidade. Em `server_fingerprint`, informe os 64
caracteres hexadecimais da impressão digital verificada do servidor.

```toml
server_addr = "127.0.0.1:2200"
identity_key = "/home/alice/.config/evelin/id.evelin"
server_fingerprint = "<verified server fingerprint>"
```

## Executar um comando

Com o servidor em execução, confira a saída e o código de retorno de `uptime`.

```sh
evelin-client --config ~/.config/evelin/client.toml exec uptime
```

A saída padrão contém o que o comando remoto escreveu. Para ver os diagnósticos
da conexão na saída de erro, use `-v`. O cliente em desenvolvimento da 4.5.0
registra separadamente o envio de `Finish` e o recebimento do primeiro
registro autenticado do servidor.

## Copiar um arquivo

O servidor precisa permitir a leitura do arquivo dentro do diretório
configurado para transferências. Indique o caminho absoluto do arquivo remoto
e o destino local.

```sh
evelin-client --config ~/.config/evelin/client.toml cp remote:/srv/data/report.pdf ./report.pdf
```

</div>
