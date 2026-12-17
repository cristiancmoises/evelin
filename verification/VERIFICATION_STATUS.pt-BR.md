<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Estado da verificação formal

[English](VERIFICATION_STATUS.md)

**Todos os 15 lemas do modelo Tamarin principal e todos os 6 lemas v2 foram
verificados no desenvolvimento da 4.5.1** (Tamarin 1.10.0 com Maude 3.2,
`scripts/run-formal-models.sh tamarin` com código de saída 0). No ProVerif 2.05,
as 10 consultas principais e as 4 consultas v2 permanecem confirmadas (`true`).

O inventário acompanha os arquivos em `verification/tamarin/` e
`verification/proverif/`. O teste `formal_status_manifest_matches_model_files`
do pacote `evelin-core` compara as contagens. Os testes dos registros
conferem os resultados esperados e os hashes dos modelos e do script de
execução. As provas são executadas separadamente pelos verificadores.

## Como interpretar os resultados

- **PROVEN** identifica um lema ou consulta verificado com sucesso em uma
  execução de lançamento, com referência ao registro. A versão do modelo é
  parte do resultado.
- **STATED** identifica uma propriedade declarada para a qual falta um
  resultado completo de sucesso. Uma execução pode parar durante a análise
  do modelo, antes de examinar a propriedade.
- **ASPIRATIONAL-MODEL** identifica um modelo histórico que descrevia
  funcionalidades ausentes da versão distribuída. A retirada desses modelos
  está documentada abaixo.
- Nas tabelas da candidata, `verified`, `falsified`, `true` e `false`
  reproduzem os resultados das ferramentas. Em consultas de alcançabilidade,
  o ProVerif informa o valor da **negação** da condição consultada.

Até a v3.4, o README anunciava cinco de cinco lemas Tamarin verificados
e dez de dez consultas ProVerif provadas. Havia oito lemas no modelo
Tamarin principal, entre eles `secret_session_key`, `agreement_server`
e `agreement_client`. Os nomes e números publicados divergiam dos arquivos.
A v3.5 corrigiu a documentação. O registro da v0.2.1 identifica os cinco
lemas verificados na v0.1 e os três acrescentados depois. O arquivo histórico está no repositório Git em
`verification/runs/v0.2.1-formal-status.md`.

## Handshake principal no Tamarin

O [modelo principal](tamarin/evelin.spthy) descreve a troca autenticada de
três mensagens. Representa o ML-KEM-1024 por encapsulamento idealizado com
`aenc` e `adec` e o ML-DSA-87 pelas operações simbólicas de assinatura
do Tamarin. A construção modelada usa um KEM e uma assinatura, sem X25519.

| Lema | Estado histórico | Propriedade |
|---|---|---|
| `exec` | PROVEN na v0.1 | Existe uma execução que conclui o handshake |
| `secret_session_key` | PROVEN na v0.1 | Sigilo da chave de sessão perante o adversário de rede |
| `agreement_server` | PROVEN na v0.1 | A aceitação pelo servidor implica início pelo cliente |
| `agreement_client` | PROVEN na v0.1 | A aceitação pelo cliente implica início pelo servidor |
| `perfect_forward_secrecy` | PROVEN na v0.1 | Sigilo da chave anterior ao comprometimento das identidades |
| `v02_ratchet_forward_secrecy` | Verificado na 4.5.1 | Sigilo da chave anterior à atualização sem comprometimento prévio de identidade |
| `v02_agent_binding` | Verificado na 4.5.0 / 4.5.1 | Vínculo do canal do agente com a sessão |
| `v02_filecopy_content_integrity` | Verificado na 4.5.1 | Integridade do conteúdo copiado sem comprometimento prévio de identidade ou chave ativa |

A candidata acrescenta três controles de alcançabilidade aos oito lemas da
tabela. `v02_ratchet_exec`, `v02_agent_exec` e `v02_filecopy_exec` perguntam
se cada operação alcança os eventos exigidos pela respectiva propriedade.

O modelo distingue o envio de Finish, sua verificação e o recebimento do
primeiro registro autenticado do servidor. As chaves direcionais usam o
histórico que inclui a assinatura do cliente. Os lemas de sigilo da raiz
abrangem a etapa simbólica de extração. O modelo cobre uma atualização de
chave de envio por direção. O momento da troca, a sincronização do receptor
e o apagamento físico ficam fora do escopo. As regras do agente cobrem a
abertura e a aceitação de um canal reverso. As de cópia cobrem a conferência
do resumo de um único upload. As operações de E/S do sistema ficam fora dos
dois modelos de operação.

Em 24 de novembro de 2026 (UTC), o Tamarin 1.10.0 concluiu a teoria da 4.5.0
([registro histórico 4.5.0](tamarin/results-4.5.0-development.tsv)) retornando
`falsified` para `v02_ratchet_forward_secrecy` e
`v02_filecopy_content_integrity`. A análise dos contraexemplos perante o código
Rust (`crates/evelin-crypto/src/aead.rs` e `crates/evelin-session/src/filecopy.rs`)
confirmou ausência de hipóteses padrão de comprometimento nas fórmulas dos dois
lemas — comprometimento prévio da identidade (`Reveal_Ltk`) antes do handshake e
divulgação da chave de tráfego `c2s` ativa (`Reveal_Current_Epoch`) antes da
verificação — sem defeito de protocolo ou implementação.

Em 17 de dezembro de 2026 (UTC), os dois lemas foram corrigidos na 4.5.1 sem
alterar regras do protocolo, preservando a exposição posterior de identidades e
da chave pós-ratchet. Controles negativos confirmaram refutação quando o sigilo
do ratchet ou a proteção AEAD da cópia são removidos. O Tamarin 1.10.0 com Maude
3.2 (que emite aviso de versão) verificou os 15 lemas principais e os 6 lemas v2
com saída 0. O resultado simbólico não verifica os binários Rust nem o apagamento
físico de chaves.

Os dois lemas de diagnóstico exigem que cliente e servidor sejam distintos e
concluam o handshake com a mesma raiz de sessão. Em
`matched_ratchet_previous_key`, a chave de envio anterior permanece secreta se
ela própria nunca foi divulgada. A verificação cobre as duas direções e
permite a exposição da chave seguinte. Em `matched_upload_digest`, os
resumos do upload coincidem se a chave inicial de envio do cliente ficou
protegida até a conferência pelo servidor. O controle
`matched_server_ratchet_exec` verifica que a troca pelo servidor pode
ocorrer nas mesmas condições do controle existente para o cliente.
A gravação em disco e o apagamento físico das chaves ficam fora do modelo.

Nas primeiras execuções, a busca terminou antes do resumo. O lema auxiliar
`current_epoch_origin` estabelece que a divulgação da chave atual exige
sua criação anterior para a mesma parte, raiz de sessão e direção. As
onze fórmulas anteriores e as transições do protocolo foram preservadas.
[Medições individuais anteriores](tamarin/primary-lemmas-4.5.0-development.tsv).

[Registro do Tamarin 4.5.1](tamarin/results-4.5.1-development.tsv) ·
[Registro histórico 4.5.0](tamarin/results-4.5.0-development.tsv).

## Handshake principal no ProVerif

O [modelo principal](proverif/evelin.pv) declara dez consultas. As direções
`c2s` e `s2c` correspondem ao tráfego do cliente para o servidor e do
servidor para o cliente.

| Consultas | O que verificam | Resultado na candidata |
|---|---|---|
| Q1a, Q1b | Conhecimento das chaves direcionais pelo adversário ao concluir o cliente | Ambas `true` |
| Q2, Q3 | Correspondências entre eventos de autenticação | Ambas `true` |
| Q4, Q5 | Formas injetivas dessas correspondências | Ambas `true` |
| Q6, Q7 | Conhecimento das chaves direcionais pelo adversário na aceitação pelo servidor | Ambas `true` |
| Q8a, Q8b | Possibilidade de divergência entre as chaves quando os dois eventos ocorrem | Ambas `true` |

As primeiras oito consultas também foram verificadas na cerimônia da v0.1.
O ProVerif 2.05 respondeu `true` às dez na execução de 24 de novembro de 2026 (UTC).
O script do ProVerif retornou 0 para os dois modelos. O comentário ao
fim do modelo principal descreve trabalho futuro sobre atualização de chaves,
vínculo do agente e integridade da cópia de arquivos. O inventário inclui
apenas as dez consultas declaradas. [Registro do ProVerif](proverif/results-4.5.0-development.tsv).

## Negociação de capacidades no v2

O protocolo v2 opcional chegou na série `v4.0.0-dev.2` a `dev.4`. Com
`max_protocol_version = 2`, os pares podem negociar capacidades vinculadas
ao histórico assinado do handshake. Os testes
`tcp_v2_handshake_over_socket_negotiates`,
`tcp_v2_negotiated_frame_size_gates_record_layer` e
`any_byte_flip_changes_or_breaks_decode` exercitam aspectos distintos
dessa implementação.

Na v4.0, os quatro lemas e as três consultas tinham classificação **STATED**.
Na candidata, os modelos Tamarin usam as chaves públicas anunciadas. O servidor
v2 guarda a identidade autorizada e a chave de verificação do cliente desde
HelloClient até verificar Finish. Com Maude 3.1 e 3.2, os seis lemas v2
foram verificados e a teoria passou nas verificações de boa formação.
O Tamarin 1.10.0 emitiu um aviso sobre a versão 3.2 do Maude. O lema de
aceitação requer a verificação anterior de Finish para o mesmo cliente,
servidor, par de ofertas e chave direcional, ressalvado o comprometimento
prévio de uma das identidades.

| Ferramenta | Lema ou consulta | Resultado na candidata 4.5.0 |
|---|---|---|
| Tamarin | `v2_exec` | `verified` |
| Tamarin | `v2_caps_agreement` | `verified` |
| Tamarin | `v2_server_sees_client_caps` | `verified` |
| Tamarin | `v2_key_binds_caps` | `verified` |
| Tamarin | `v2_undelivered_finish` | `verified` |
| Tamarin | `v2_silent_server` | `verified` |
| ProVerif | A assinatura da mensagem inicial autentica o servidor e as duas ofertas (Q1) | `true` |
| ProVerif | `ServerAccepted ⇒ ClientOffered` (Q2) | `true` |
| ProVerif | `attacker(secretMsg)` (Q3, alcançabilidade negada) | `true` |
| ProVerif | Uma verificação distinta de Finish por primeiro registro autenticado, com o mesmo histórico e as mesmas ofertas (Q4) | `true` |

O cliente Rust informa o envio de Finish após a escrita e o flush. Nos
testes com v1 e v2, se o servidor encerrasse a conexão antes de ler Finish,
a abertura do canal falhava e o cliente ficava sem confirmação. Quando o
servidor verificava Finish e respondia, o cliente registrava a confirmação
uma única vez.

A antiga Q1 perguntava se preparar Finish implicava que o servidor já o
havia aceitado. O teste `python3 scripts/tests/test_proverif_cipher.py`
ainda exige que essa hipótese seja refutada. A Q1 atual verifica a chave
autorizada, o histórico parcial e as ofertas assinadas pelo servidor. A Q4
exige que cada confirmação corresponda a uma verificação distinta de Finish.
As ofertas podem variar ou se repetir entre sessões. O modelo as trata como
valores opacos. O Rust calcula a negociação a partir dos campos decodificados.

[Modelo Tamarin](tamarin/evelin-v2-negotiation.spthy) ·
[Modelo ProVerif](proverif/evelin-v2-negotiation.pv).

O modelo v2 agora permite decifrar a mensagem com a chave correspondente.
Q3 continuou retornando `true`: o observador da rede não conseguiu recuperar
`secretMsg` sob a chave de sessão do modelo. Em um teste separado da cifra,
foi possível recuperar a mensagem com a chave correta, mas não com uma chave
diferente. O teste considera uma cifra ideal; não verifica nonces dos registros,
dados associados, troca de chaves de tráfego nem a implementação em Rust.
[Resultados do Tamarin 4.5.1](tamarin/results-4.5.1-development.tsv) ·
[Resultados do ProVerif](proverif/results-4.5.0-development.tsv).

## Modelos de extensões retirados na v3.8

Versões antigas continham quatro arquivos para negociação de extensões que
não estava implementada ou para uma troca híbrida com X25519 ausente do
protocolo distribuído. Os nomes abaixo identificam arquivos históricos.

| Arquivo retirado | Inventário na época |
|---|---|
| `verification/tamarin/evelin-v1.5-extensions.spthy` | 10 lemas |
| `verification/tamarin/evelin-v1.8-extensions.spthy` | 3 lemas |
| `verification/proverif/evelin-v1.5-extensions.pv` | 10 consultas |
| `verification/proverif/evelin-v1.8-extensions.pv` | 3 consultas |

As correções das versões 3.3 a 3.5 retiraram as afirmações sobre esses
modelos. A v3.8 removeu os arquivos e o teste `formal_status` confere sua
ausência. Os modelos introduzidos na v4.0 descrevem a negociação de
capacidades implementada no v2.

## Executar as verificações

Na raiz do projeto, execute cada verificador com o script usado no CI.

```bash
# Tamarin 1.10 ou superior, com um locale UTF-8 disponível
LC_ALL=C.UTF-8 bash scripts/run-formal-models.sh tamarin

# ProVerif 2.05 ou superior
bash scripts/run-formal-models.sh proverif
```

O fluxo [formal-models.yaml](../.forgejo/workflows/formal-models.yaml)
instala os verificadores. Para atualizar um resultado, registre a versão
do modelo, os hashes de entrada, o resultado de cada propriedade e a
referência à execução. Uma propriedade passa a **PROVEN** quando houver
a evidência da execução de lançamento correspondente.
