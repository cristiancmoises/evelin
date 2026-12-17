# Integração Linux do Evelin (4.5.0 em desenvolvimento)

[English](../en/linux-integration.md) · [Referência da CLI](../../crates/evelin-linux/README.pt-BR.md)

`evelin-linux` é um executável opcional de diagnóstico e medição em espaço de
usuário. Funciona em kernels Linux comuns, sem módulo, DKMS, alteração de boot,
privilégios especiais de contêiner ou ativação global de recursos. Autenticação,
identidades, frases secretas, políticas e criptografia continuam no Evelin
normal. Cliente e servidor mantêm o backend de sockets com buffer.

## Executar e interpretar

```sh
evelin-linux capabilities --json
evelin-linux bench --backend buffered --payload-bytes 65536 --records 256 \
  --connections 2 --iterations 3 --json
evelin-linux bench --backend vectored --payload-bytes 65536 --records 256 \
  --connections 2 --iterations 3 --json
```

A ferramenta abre somente sockets loopback efêmeros. Cada conexão usa chaves
sintéticas novas e verifica cada byte decifrado. O teste exercita registros AEAD
e ratcheting, sem handshake pós-quântico entre pares nem transferência de uma
aplicação. Limites de payload, conexões, iterações, bytes totais e tempo limitam
o trabalho. O relatório identifica backend efetivo, duração, latência das
chamadas de envio, escritas concluídas e contadores disponíveis, sem chaves.

`vectored` usa a interface existente `writev`/`AsyncWrite::write_vectored` para o
prefixo de tamanho e o texto cifrado. A capacidade é consultada no writer real.
Se a interface não existir, a operação com buffer é selecionada antes da saída;
conclusões parciais avançam no registro sem duplicar bytes. Falha ou cancelamento
de escrita inutiliza aquele remetente. Não há fallback para texto em claro nem
repetição automática. Não foi implementada migração de um fluxo criptográfico
ativo entre backends.

## Medições e custos

O teste preliminar registrado em 2026-10-02 usou Rust 1.93.0, Intel
i7-13700HX, Linux 7.2.8, três workers com afinidade às CPUs 0–2 e loopback
IPv4. As CPUs não foram reservadas contra outros processos. Cada execução
usou payloads de 64 KiB, 128 registros por conexão, quatro conexões
concorrentes e três iterações. A ordem foi buffered, vectored, vectored,
buffered.

| Execução | Mediana por conexão em MiB/s | Faixa por conexão | Escritas escalares / vetorizadas concluídas |
|---|---|---|---|
| Buffered 1 | 350.45 | 335.76–375.02 | 3073 / 0 |
| Vectored 1 | 383.22 | 355.02–582.90 | 32 / 1536 |
| Vectored 2 | 407.14 | 357.13–582.87 | 26 / 1536 |
| Buffered 2 | 375.26 | 360.16–440.51 | 3073 / 0 |

Cada execução verificou 96 MiB em 12 amostras de conexão, sem falhas ou
conexões incompletas relatadas. As taxas de conexões sobrepostas não podem
ser somadas como vazão agregada. A variação entre execuções e dentro delas
impede afirmar um ganho percentual fixo. Escritas concluídas são operações
AsyncWrite bem-sucedidas, não syscalls medidas.

[Amostras registradas e hashes das fontes](../../verification/benchmarks/linux-record-loopback-20261002.json)
incluem percentis de latência de envio, ticks de CPU do processo, pico de RSS
e trocas de contexto da thread principal. A latência exclui alocação e não é
a de ida e volta. Não houve medição de syscalls, contadores de hardware ou
alocações/cópias nesse teste de registros. A comparação separada com a 4.4.0
recompilada está abaixo; ainda faltam medições do candidato final imutável.
Esses resultados não demonstram desempenho em WAN, NIC, zero-copy ou produção.

### Comparação da camada de registros com a 4.4.0

Em 24 de novembro de 2026 (UTC), recompilamos a biblioteca de registros da
tag 4.4.0 e a versão em desenvolvimento com Rust 1.93.0 e as dependências
fixadas de cada versão. A tag não incluía o `evelin-linux`: usamos o medidor
atual com a escrita com buffer original. As duas compilações rodaram no mesmo
processador lógico (Core i5-8500T, Linux 7.0.14-25-pve), com um worker e chaves sintéticas novas para cada conexão.

Vazão mediana do processo em MiB/s (mínimo–máximo em seis execuções):

| Payload × registros × conexões | 4.4.0 com buffer | 4.5.0 dev com buffer | 4.5.0 dev vetorizada |
|---|---:|---:|---:|
| 1 KiB × 8192 × 1 | 106,2 (95,0–112,0) | 111,3 (67,6–113,3) | 109,9 (89,7–112,0) |
| 64 KiB × 256 × 1 | 340,8 (232,3–360,5) | 341,3 (268,6–367,3) | 348,1 (210,1–359,7) |
| 16 KiB × 512 × 4 | 317,6 (311,6–325,9) | 328,5 (318,1–332,5) | 321,5 (319,5–334,0) |
| 64 KiB × 128 × 4 | 329,9 (306,4–354,9) | 356,9 (271,4–364,6) | 352,2 (268,9–369,4) |

O tempo vai da criação ao término do processo e inclui a verificação dos bytes
recebidos. Após um aquecimento por caso, cada variante ocupou duas vezes cada
posição na ordem de execução. A vazão agrega as conexões simultâneas; os
números por conexão da tabela de outubro usam outro denominador.

Com registros de 1 e 16 KiB, até o modo vetorizado agrupou registros no buffer
de 64 KiB, sem completar escritas vetorizadas no socket. Com 64 KiB houve
escritas vetorizadas nos dois níveis de concorrência, mas as faixas de vazão
se sobrepuseram às da escrita com buffer. O cgroup não registrou limitação
pela cota de CPU durante as rodadas medidas. O escalonamento do host
compartilhado não foi controlado. Os dados sustentam manter a escrita com buffer
como padrão e não justificam um módulo de kernel.

[Amostras, uso de CPU, memória, latência, escritas e hashes das compilações](../../verification/benchmarks/linux-record-comparison-20261124.json).

Para recompilar o diagnóstico histórico, use o checkout da candidata que contém
este relatório e o [adaptador de medição](../../verification/benchmarks/v4.4.0-record-harness.patch).
O diretório temporário mantém o checkout intacto. A compilação usa a rede
apenas se as crates históricas ainda não estiverem disponíveis localmente:

```sh
project=$(git rev-parse --show-toplevel)
baseline=$(mktemp -d)
git -C "$project" archive v4.4.0 -o "$baseline/source.tar" &&
tar -xf "$baseline/source.tar" -C "$baseline" &&
cp -R "$project/crates/evelin-linux" "$baseline/crates/" &&
(cd "$baseline" &&
 git apply --check "$project/verification/benchmarks/v4.4.0-record-harness.patch" &&
 git apply "$project/verification/benchmarks/v4.4.0-record-harness.patch" &&
 cargo build --locked --release -p evelin-linux)
```

### Comparação entre CLI 4.4.0 recompilada e desenvolvimento

Uma comparação separada da CLI autenticada recompilou as duas versões com
Rust 1.93.0, suas dependências originais fixadas e perfis release. Ambas usaram
as mesmas três CPUs, dois workers no cliente/servidor, protocolo v1 e
armazenamento temporário. Dois blocos seguiram a ordem base, candidato,
candidato, base. Cada célula tem 12 grupos de cópia medidos, sem aquecimento.
Toda transferência verificou bytes, SHA256, saída silenciosa e conclusão.

| Payload | Direção | Conexões | Mediana 4.4.0 em MiB/s | Mediana em desenvolvimento em MiB/s |
|---|---|---|---|---|
| 64 KiB | Envio | 1 | 5.209 | 3.989 |
| 64 KiB | Envio | 2 | 10.710 | 7.236 |
| 64 KiB | Recebimento | 1 | 6.085 | 4.022 |
| 64 KiB | Recebimento | 2 | 11.346 | 7.497 |
| 2 MiB + 123 bytes | Envio | 1 | 77.455 | 79.065 |
| 2 MiB + 123 bytes | Envio | 2 | 163.466 | 149.332 |
| 2 MiB + 123 bytes | Recebimento | 1 | 80.510 | 83.582 |
| 2 MiB + 123 bytes | Recebimento | 2 | 154.922 | 179.937 |

As medianas de arquivos pequenos foram menores no candidato; os resultados
para arquivos maiores foram mistos. A mediana do comando autenticado foi
15.684 ms na 4.4.0 e 14.972 ms em desenvolvimento, com 40 amostras por versão.
O tempo inclui início do processo, carregamento de chaves e handshake. Variação
em CPUs compartilhadas e dependências diferentes impedem afirmar melhoria
geral ou atribuir o resultado a um backend específico.

[Distribuições, observações de CPU, identidades das fontes e limites](../../verification/benchmarks/linux-cli-baseline-20261002.json)
preservam faixas e percentis empíricos. Os contadores originais de pico de RSS
do wait4 incluem a vida útil do launcher durante fork/exec e não representam
memória residente estável do Evelin. Um diagnóstico separado, com amostragem
a cada 2 ms após exec, observou medianas de HWM de 8062 KiB e 8320 KiB em
28 clientes por versão; pode perder o pico final e seus tempos não entram na
comparação. Um diagnóstico separado com strace 7.0 contou syscalls em
28 clientes medidos por versão, com os mesmos privilégios do sandbox. Inclui
início do processo e handshake; seus tempos instrumentados não entram na
comparação. Essas contagens e a ausência de medições de alocações, cópias e
contadores de hardware não justificam uma API de kernel nova.

## Por que não há patch de kernel

As medições disponíveis não justificam uma nova API do kernel. Sockets com prontidão e escritas vetorizadas atendem à oportunidade
medida, mantendo chaves e estado autenticado em espaço de usuário. Não foram
concluídos implementação de kernel, teste de módulo, série RFC ou envio ao
upstream. O componente Linux é funcional em espaço de usuário, não um stub de
kernel renomeado.

kTLS implementa a semântica de registros TLS e não descarrega diretamente o
formato próprio do Evelin. eBPF/XDP não acelera inerentemente um fluxo TCP
autenticado. `io_uring` exigiria análise explícita de ordem das conclusões,
cancelamento, vida útil dos buffers, limites e sandbox. `MSG_ZEROCOPY` também
exigiria contabilização de páginas, buffers imutáveis até a conclusão, testes
de encerramento e medições em rede real; loopback usa cópias adiadas. Nenhum
desses backends foi implementado ou habilitado por este trabalho.

Chaves direcionais, contadores, unicidade de nonces, autenticação antes da
entrega, ratcheting e ownership ficam em `evelin-record`. Cancelar a recepção
preserva progresso limitado do enquadramento; erro de autenticação encerra a
recepção. Um writer e um reader do mux controlam o fluxo normal. Nenhum segredo
de sessão é exposto por status, tracing, debugfs ou ABI nova. A limpeza de
segredos existente não significa que todo temporário do compilador ou buffer
de texto em claro seja apagado.

Uma proposta futura ao kernel precisa de problema restante medido, subsistema e
árvore-base definidos, proveniência compatível com GPL-2.0-only, testes em VM
descartável e revisão, sign-off e envio humanos reais conforme a política vigente.
Código AGPL existente não pode ser copiado para o kernel e apenas relicenciado
pelo cabeçalho.

## Instalação e limites

O componente tem pacote Linux opcional separado e nenhum serviço. Pacotes
nativos e a definição Guix de código-fonte estão em desenvolvimento; veja
[empacotamento](../../packaging/README.pt-BR.md). CTs Proxmox usam o kernel do
host e não precisam de módulos ou capacidades elevadas para esta ferramenta.

Evelin normal e o diagnóstico são separados dos requisitos de exportação fixa.
A fixação de executáveis para exportação rejeita ancestrais graváveis por grupo,
como `/gnu/store`; não enfraqueça a verificação nem altere permissões do store.
Consulte o [guia de exportação fixa](fixed-export.md) para o modelo de serviço
dedicado e mantenha essa limitação até existir uma solução revisada.
