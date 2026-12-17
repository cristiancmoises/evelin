# evelin-linux

[English](README.md)

Diagnóstico de recursos do Linux e testes limitados de desempenho da camada de
registros do Evelin. Funciona com o kernel padrão, sem módulo adicional nem
privilégios elevados. Abre sockets IPv4 de loopback em portas efêmeras; o ambiente
deve permitir conexões TCP locais. O pacote instala o comando e a documentação,
sem serviço ou alteração da configuração do sistema.

```sh
evelin-linux capabilities --json
evelin-linux bench --backend buffered --payload-bytes 65536 --records 256 --connections 1 --iterations 3 --json
evelin-linux bench --backend vectored --payload-bytes 65536 --records 256 --connections 1 --iterations 3 --json
```

`capabilities` verifica uma conexão real de loopback, TCP_NODELAY e o suporte do
socket a escrita vetorizada. `bench` seleciona a escrita com buffer existente ou
a escrita conjunta do prefixo e do texto cifrado. Ambas mantêm
ChaCha20-Poly1305, sequência de nonces e evolução das chaves no espaço de usuário,
com o mesmo formato de rede. Quando a escrita vetorizada não está disponível,
usa o backend com buffer; cada medição informa o backend efetivo. O cliente e o
servidor continuam usando o backend com buffer por padrão.

O teste mede a **camada de registros AEAD**, sem handshake pós-quântico,
autenticação do par, multiplexação de canais ou acesso a arquivos. Cada conexão
e repetição usa uma chave sintética nova. Todos os dados decifrados são
conferidos, e as chaves evoluem a cada 8 MiB. O comando não recebe identidade,
senha, arquivo de configuração nem destino de produção.

Os relatórios incluem compilador, kernel, CPU, vazão, percentis de duração das
chamadas de envio, escritas concluídas e observações de recursos. Esses percentis
não representam a latência de ida e volta da rede; escritas concluídas não são
um rastreamento direto de chamadas de sistema. O pico de RSS abrange o comando
inteiro; os contadores de trocas de contexto descrevem a thread principal.
Compare os backends com a mesma alocação de CPU, carga, concorrência e quantidade
de repetições. Inclua as falhas na comparação. Falhas no JSON acompanham um
código de saída diferente de zero.

Limites: 512 MiB no total, 1.000.000 de registros por conexão, 8 conexões
simultâneas, 10 repetições, 3 threads de execução e prazo total de 30 segundos.
Cada carga deve caber em um registro autenticado (1–1.048.560 bytes). O
cancelamento interrompe as tarefas de conexão pendentes; registros parcialmente
enviados nunca são reenviados automaticamente. Uma falha na sondagem de recursos
retorna erro. Em outros sistemas operacionais, o comando informa que não há
suporte.

Não há alegação de aceleração pelo kernel. kTLS usa o formato TLS e não substitui
o formato de registros do Evelin. io_uring e MSG_ZEROCOPY exigem evidências e
análise próprias de conclusão, duração dos buffers, cancelamento e sandbox antes
de qualquer adoção.

O código próprio mantém a licença do workspace:
`AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial`. O componente não contém patch
para o kernel nem declaração de sign-off para uma contribuição ao kernel.
