<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Verificação

Este diretório contém os modelos de protocolo do Evelin, o status das
verificações e instruções para executar os verificadores simbólicos.
Esta página é a versão em português brasileiro do
[guia em inglês](README.md). O [inventário detalhado em português](VERIFICATION_STATUS.pt-BR.md)
traz os resultados por lema e consulta, com links para os registros de execução.

## O que os modelos cobrem

O modelo Tamarin principal mantém onze propriedades do protocolo e um lema auxiliar.
Dois lemas de diagnóstico e um controle de alcançabilidade no servidor
exigem que os dois pares concluam o mesmo handshake. Oito das onze propriedades
originais vêm das versões anteriores. As outras três perguntam se a atualização de chave, o canal do
agente e o upload conseguem chegar aos eventos usados nos respectivos lemas.
A verificação histórica dos cinco primeiros se aplica à teoria da v0.1.
[Inventário, escopo e resultados atuais](VERIFICATION_STATUS.pt-BR.md).

O modelo ProVerif principal declara dez consultas: Q1a e Q1b tratam do sigilo
das duas chaves nos eventos de conclusão do cliente; Q2 e Q3 verificam
correspondências de eventos de autenticação; Q4 e Q5 verificam as
correspondências injetivas; Q6 e Q7 consultam se o atacante conhece as chaves
nos eventos do servidor; Q8a e Q8b procuram divergência entre as chaves
calculadas pelos dois lados.

Em uma execução do candidato v4.5.0 em 24-11-2026 (UTC) com ProVerif 2.05, as dez
consultas do modelo principal retornaram `true`. Esse resultado vale para o
modelo simbólico e a entrada do candidato executada. Não verifica a
implementação Rust nem constitui auditoria independente. O
[registro legível por máquina](proverif/results-4.5.0-development.tsv) contém
a versão do ProVerif, os hashes exatos do modelo e do runner e os resultados
na ordem das consultas.

Nas consultas de alcançabilidade, `true` significa que o estado consultado
não foi alcançável no modelo; nas correspondências de eventos, significa que
a implicação declarada valeu para o modelo.

O arquivo ProVerif principal contém comentários sobre possíveis modelos
futuros de sigilo do ratchet, vínculo do agente e integridade de cópia de
arquivos, mas não declara consultas para essas propriedades. Elas não fazem
parte das dez consultas nem foram verificadas por esse modelo.

## Negociação v2

O ProVerif 2.05 retornou `true` para as quatro consultas v2. A mensagem
inicial do servidor vincula as duas ofertas e o mesmo histórico parcial à
chave autorizada. Cada primeiro registro autenticado corresponde a uma
verificação distinta de Finish na mesma sessão. As ofertas podem variar ou
se repetir entre conexões. [Resultados por consulta](proverif/results-4.5.0-development.tsv).

O teste `scripts/tests/test_proverif_cipher.py` preserva a antiga hipótese
de que preparar Finish implica a aceitação pelo servidor e exige o resultado
`false`. Se o servidor verificar Finish e não enviar um registro, o cliente
já autenticou a mensagem inicial e ainda aguarda confirmação. Use `-v` no
cliente Rust para observar as duas etapas.

O modelo v2 agora permite decifrar a mensagem com a chave correspondente.
Q3 continuou retornando `true`: o observador da rede não conseguiu recuperar
`secretMsg` sob a chave de sessão do modelo. Em um teste separado da cifra,
foi possível recuperar a mensagem com a chave correta, mas não com uma chave
diferente. O teste considera uma cifra ideal; não verifica nonces dos registros,
dados associados, troca de chaves de tráfego nem a implementação em Rust.
Execute o controle com `python3 scripts/tests/test_proverif_cipher.py`.

Em 17 de dezembro de 2026 (UTC), o Tamarin 1.10.0 com Maude 3.2 executou
`scripts/run-formal-models.sh tamarin` (saída 0) e verificou todos os 15 lemas
principais e os 6 lemas v2 após adicionar em `v02_ratchet_forward_secrecy` e
`v02_filecopy_content_integrity` as hipóteses explícitas de não comprometimento
prévio de identidades e não divulgação prévia da chave de tráfego ativa (sem
alterar nenhuma regra do protocolo). A execução histórica da 4.5.0
([results-4.5.0-development.tsv](tamarin/results-4.5.0-development.tsv)) havia
refutado esses dois lemas sem tais hipóteses.

Os testes v2 confirmam que, ao receber o primeiro registro autenticado, o
cliente confirma uma aceitação anterior para as mesmas identidades, ofertas e
chave direcional, além dos dois cenários de alcançabilidade sem essa confirmação.

[Resultados por modelo e hashes das entradas (4.5.1)](tamarin/results-4.5.1-development.tsv).

Antes da inclusão do lema auxiliar, as execuções individuais verificaram cinco propriedades. [Resultados, limites e hash do modelo](tamarin/primary-lemmas-4.5.0-development.tsv).

## Executar os modelos

Com Tamarin Prover 1.10 ou superior:

```bash
bash scripts/run-formal-models.sh tamarin
```

Com ProVerif 2.05 ou superior, use o harness canônico para executar os dois
modelos e validar contagens e resultados:

```bash
bash scripts/run-formal-models.sh proverif
```

Um resultado positivo se aplica apenas às declarações e abstrações do modelo
executado. A verificação simbólica não demonstra a correção da implementação
Rust, resistência a canais laterais ou segurança contra adversários quânticos.

## Abstrações e limites

- Os modelos representam ML-KEM por operações simbólicas e uma equação de
  decapsulamento ideal; não modelam a construção de reticulados, falhas de
  decapsulamento nem a segurança computacional concreta do algoritmo.
- As assinaturas são operações simbólicas; os modelos não verificam a
  implementação concreta do ML-DSA nem provam sua segurança computacional.
- A derivação de chaves é uma função abstrata sem teoria equacional em Tamarin
  e uma função unidirecional no modelo ProVerif. Isso não prova a
  implementação concreta do HKDF.
- O adversário de rede segue o modelo simbólico Dolev–Yao. Os modelos não
  analisam canais laterais, correção do código Rust ou adversários quânticos.

Consulte o [status detalhado](VERIFICATION_STATUS.pt-BR.md) e o
[modelo de ameaças](../docs/THREAT-MODEL.md) antes de interpretar esses
resultados.
