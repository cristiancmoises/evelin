# Política de segurança

[English](../../SECURITY.md)

## Relatar problemas

Envie relatos de vulnerabilidades para `sac@securityops.co`, com o prefixo
`[SECURITY]` no assunto. Inclua a versão ou commit afetado, a configuração
necessária para reproduzir, os comportamentos esperado e observado e um
reprodutor mínimo. Remova chaves privadas, tokens, fingerprints privados, dados
de clientes e detalhes de infraestrutura sem relação com o problema. Solicite
uma chave de criptografia autenticada antes de enviar detalhes sensíveis de
exploração. Não divulgue uma vulnerabilidade ainda sem correção em uma issue
ou pull request pública.

O código canônico está em <https://git.securityops.co/cristiancmoises/evelin>.
O espelho público conhecido no GitHub é
<https://github.com/cristiancmoises/evelin>. Um espelho é uma cópia de
distribuição; o projeto canônico coordena lançamentos e segurança.

## Divulgação e identificadores

O projeto adota uma janela de divulgação coordenada de 90 dias, contada a partir
do reconhecimento do relato. Extensões para correções upstream ou atualizações
coordenadas devem ser acordadas e registradas com quem relatou o problema.
Avisos públicos pertencem a `docs/advisories/` e ao changelog, com crédito quando
a pessoa autorizar.

Para problemas que justifiquem um CVE, coordene com uma CNA adequada. Esta
política não comprova registro como CNA, não promete prazo de atribuição e não
alega avaliação independente. Não há promessa de recompensa financeira.

## Implementação e limite de confiança

O Evelin implementa troca de chaves ML-KEM-1024, autenticação de identidade
ML-DSA-87 e registros ChaCha20-Poly1305 em espaço de usuário. Uma identidade
autorizada recebe as operações permitidas pela configuração do servidor. Uma
configuração de gerenciamento como root concede, portanto, autoridade elevada
a cada identidade autorizada a usá-la.

Clientes devem autenticar o servidor pretendido usando fingerprints já
confiáveis. Não há fallback em texto claro nem confiança automática na primeira
conexão. Preserve identidades, chaves autorizadas e fingerprints fixados nas
atualizações. Obtenha novos fingerprints por um canal independente confiável
antes de cadastrá-los.

O protocolo v1 continua sendo o padrão. A negociação de capacidades do protocolo
v2 é opcional e vinculada ao transcript; os limites de tamanho dos registros
devem ser negociados e aplicados. Exportações fixas usam um canal de aplicação
separado, desabilitado por padrão, que exige uma instância Linux dedicada e
Landlock ABI v3 efetivamente aplicado. Consulte o
[guia de exportações fixas](fixed-export.md) para requisitos de fixação do
produtor, limites de recursos, validação e durabilidade.

Criptografia, políticas, senhas e identidades permanecem em espaço de usuário.
A ferramenta opcional `evelin-linux` mede interfaces de sockets já existentes
no Linux; ela não é um módulo de kernel. Pacotes comuns não instalam componentes
experimentais de kernel. Compilar um servidor para outro sistema não comprova
sandbox equivalente nem validação de produção nessa plataforma.

## Problemas no escopo

- Bypass de autenticação, alteração de transcript, downgrade, replay, uso
  incorreto de nonce ou sequência, erros de ratchet/rekey e entrega de dados
  antes da autenticação.
- Exposição de identidades, senhas, chaves de sessão, texto claro ou segredos
  de tickets.
- Bypass de políticas em comandos, shells, cópias de arquivos, encaminhamento,
  agentes, exportações fixas, caminhos, fixação de backends e limites de recursos.
- Falhas com entrada malformada, amplificação de memória, deadlocks, erros de
  cancelamento, vazamentos de descritores/processos e sessões desconectadas que
  não terminam.
- Segurança de memória na ABI C e nas fronteiras explícitas de processos,
  descritores e helpers Linux. Módulos de protocolo proíbem Rust unsafe;
  isso não se aplica ao workspace inteiro.
- Verificação de lançamentos, substituição de artefatos, erros de dependências
  ou proveniência, propriedade de arquivos de pacotes e perda de confiança
  durante atualização ou rollback.

Ataques físicos e ações deliberadamente autorizadas pelo operador ficam fora
do limite de proteção do transporte. Defeitos de configuração e orientações
pouco claras continuam sendo relatos úteis; não devem ser descartados chamando
toda falha de erro do operador.

## Validação e limitações

Consulte os artefatos de validação, proveniência, SBOM e benchmark do lançamento
exato. Eles identificam código, toolchains, comandos, códigos de saída e
configurações realmente testados. Compilação cruzada e saída de versão não são
validação de ponta a ponta. Benchmarks valem somente nas condições registradas.

Revisão de desenvolvimento, análise de dependências, testes e verificação de
modelos têm escopos distintos. O projeto não alega auditoria criptográfica
independente, certificação FIPS ou prova formal da implementação implantada.
Modelos e relatórios históricos mantêm seu escopo original; sua presença não
certifica um commit mais recente.

No desenvolvimento da 4.5.1, o Tamarin 1.10.0 (Maude 3.2,
`scripts/run-formal-models.sh tamarin` com código de saída 0) verificou todos os
15 lemas principais e os 6 lemas v2 após explicitar as hipóteses de não
comprometimento prévio de identidades e não divulgação prévia da chave de
tráfego ativa em `v02_ratchet_forward_secrecy` e
`v02_filecopy_content_integrity` (sem alterar regras do protocolo; a análise dos
contraexemplos confirmou ausência de defeito na implementação Rust). O ProVerif
2.05 verificou todas as 10 consultas principais e as 4 consultas v2. A atualização
simétrica usa a chave existente, sem introduzir um novo segredo; após a
exposição de uma chave de tráfego ativa, a recuperação exige uma nova sessão
autenticada em sistemas recuperados, com identidades confiáveis.
[Modelo, resultados e hipóteses](../../verification/VERIFICATION_STATUS.pt-BR.md).

O cadastro de signatários contém identidades explicitamente marcadas como
placeholders. Elas não autenticam lançamentos. Um checksum, uma assinatura de
teste ou uma chave não verificada não comprova a identidade do publicador.
Os metadados devem declarar se uma identidade confiável estabelecida realmente
assinou os artefatos. O helper Ed25519 de SBOM é separado do mecanismo de
multissinatura ML-DSA-87. O wrapper de multissinatura exige o verificador
criptográfico e falha quando ele está indisponível.

## Compromissos de manutenção

Aplique às correções de segurança os mesmos requisitos documentados de revisão
e validação das demais mudanças. Preserve atribuição, relate verificações que
falharam ou não foram executadas e não invente aprovações, sign-offs legais,
auditorias ou certificações. Não processe pessoas que relatem problemas de
boa-fé conforme esta política e não exija NDA como condição para receber um
relato. As regras de contribuição e licenciamento estão em
[CONTRIBUTING.md](CONTRIBUTING.md) e [NOTICE](../../NOTICE).
