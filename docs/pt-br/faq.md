# Perguntas frequentes

Estas respostas descrevem a **4.5.0 em desenvolvimento (NÃO LANÇADA)** em
2026-09-06. O download estável publicado continua sendo a **4.4.0**. Consulte a
[política de segurança](SECURITY.md) para os limites das garantias.

## Geral

### O que é o Evelin?

Um túnel de acesso remoto autenticado escrito em Rust. O transporte usa
encapsulamento ML-KEM-1024, assinaturas ML-DSA-87, registros ChaCha20-Poly1305
e derivação de chaves HKDF-SHA-512. O workspace contém 21 crates, incluindo o
comando de diagnóstico Linux. Veja [arquitetura](architecture.md).

### É compatível com SSH? Devo substituir o OpenSSH?

O Evelin usa protocolo e identidades próprios. Clientes SSH, chaves SSH e SFTP
não são intercambiáveis com o Evelin. Nomes de comandos semelhantes não indicam
interoperabilidade ou igual maturidade operacional. Avalie os recursos e as
garantias necessários e preserve um caminho independente de recuperação.
O projeto não possui medição atual comparável que comprove ser mais rápido que
o OpenSSH. Veja a [comparação](../../COMPARISON.md).

### Por que autenticação pós-quântica?

O ML-DSA autentica os pares com assinaturas pós-quânticas, além de usar ML-KEM
para estabelecer chaves. O Evelin usa ML-KEM puro, sem uma alternativa clássica
híbrida. Uma quebra desse esquema de estabelecimento de chaves representa,
portanto, um risco relevante; escolher algoritmos não comprova a segurança da
implementação. Veja o [modelo de ameaças](../THREAT-MODEL.md).

## Protocolo e confiança

### O que são os protocolos v1 e v2?

O padrão é v1. Defina `max_protocol_version = 2` nos dois pares para habilitar
negociação de capacidades vinculada ao transcript. A v2 negocia frames entre
16 KiB e 1 MiB; o padrão de compilação da v1 distribuída é 1 MiB.
`max_frame_kib` ajusta a oferta v2 e deve ser potência de dois nesse intervalo.
Atualize o servidor primeiro: um servidor v2 aceita clientes v1, enquanto um
cliente v2 exige servidor v2. `REKEY` é reservado; negociar seu bit não executa
rekey assimétrico. Veja [extensões](extensions.md).

### O que ratcheting e retomada oferecem?

A camada de registros deriva e substitui chaves direcionais com um ratchet
HKDF unidirecional após seu limite de bytes. Isso não adiciona entropia nova de
ML-KEM nem recupera a segurança após o comprometimento de uma chave direcional
atual. Primitivas de tickets e retomada também existem na árvore; sua existência
não comprova um fluxo completo de reconexão em produção. O fluxo de conexão
distribuído continua realizando seu handshake autenticado. Dados de aplicação
0-RTT não estão habilitados. Veja [arquitetura](architecture.md) e a
[avaliação de 0-RTT](../THREAT_MODEL_0RTT.md).

### Existe confiança automática no primeiro uso?

Não. Verifique a fingerprint do servidor independentemente e fixe-a na
configuração do cliente ou no known-hosts antes de conectar. `evelin-keyscan`
apenas informa a identidade observada na rede; não autentica essa observação.
O servidor autoriza fingerprints de clientes por `authorized_keys`. A fingerprint
é o SHA-256 da chave pública ML-DSA-87 codificada, com 64 caracteres hexadecimais.
Veja [primeiros passos](getting-started.md).

### O exec interpreta argumentos entre aspas? O stderr é separado?

O servidor separa por espaços em branco e compara o `argv[0]` resultante com
uma lista exata de executáveis autorizados. Não interpreta aspas, escapes,
pipelines nem substituições de shell. O stdout e o stderr remotos compartilham
o canal e saem pelo stdout do cliente. Os logs próprios do cliente usam stderr.
Por exemplo, aspas dentro da string de comando remoto não preservam um argumento
que contém espaços. Veja `crates/evelin-session/src/exec.rs`.

### O que acontece quando uma sessão é cancelada?

Na 4.5.0, cancelar send/flush de registros inutiliza o remetente; novos envios
e flushes falham, e o transporte deve ser descartado. Essa proteção não fecha
o socket por si só nem retoma um registro parcialmente escrito. Fechar o shell
remoto interrompe o encaminhamento assíncrono da entrada e restaura o terminal;
o CLI pode sair mesmo se sua thread dedicada de leitura de stdin continuar
bloqueada. O mux encerra canais pendentes. No Linux, a limpeza
PTY do servidor usa pidfds para os membros daquela sessão PTY, incluindo jobs
em grupos de processos separados. Ela não promete terminar descendentes
arbitrários que criem outra sessão deliberadamente. A limpeza do encaminhamento
de agente também revoga conexões encaminhadas já estabelecidas.

## Segurança

### A implementação completa foi auditada ou certificada por terceiros?

As evidências verificadas no repositório não estabelecem auditoria independente
concluída ou certificação da implementação atual completa. Revisões internas,
testes, padrões dos primitivos e diagnósticos são evidências distintas e de
escopo mais restrito. Consulte [SECURITY.md](SECURITY.md).

### O Evelin é formalmente verificado?

O repositório inclui modelos formais e documentos de status. Uma asserção de
modelo não prova todo o código de produção, e afirmações históricas exigem as
versões de ferramentas, entradas e recibos de verificação correspondentes.
Não deduza resultados atuais verificados por máquina a partir de uma contagem
de lemas ou de notas antigas. Veja o
[status de verificação](../../verification/VERIFICATION_STATUS.pt-BR.md).

### Contra o que o Evelin não protege?

Endpoints comprometidos podem expor texto claro e chaves de assinatura. O
protocolo não oculta tamanhos ou horários do tráfego com preenchimento ou tráfego
de cobertura. Limites de taxa não eliminam negação de serviço. Segurança de
memória e bibliotecas criptográficas não comprovam resistência a canais laterais
no programa completo. Plataforma e configuração afetam o sandbox. Veja o
[modelo de ameaças](../THREAT-MODEL.md) e [integração Linux](linux-integration.md).

### Como reportar uma vulnerabilidade?

Siga [SECURITY.md](SECURITY.md); o contato do projeto é `sac@securityops.co`.
Não use documentação antiga como garantia de prazos de resposta, recompensas,
janelas de divulgação ou fingerprint de uma chave de assinatura.

## Plataformas e instalação

### Quais plataformas possuem artefatos publicados?

A estável 4.4.0 fornece artefatos Linux, Android, FreeBSD, macOS e Windows com
conjuntos de comandos e limites de validação diferentes. Compilar para outra
plataforma não comprova execução testada nem sandbox equivalente. Exportações
fixas são específicas do Linux. Veja a [matriz de plataformas](PLATFORM_BUILDS.md)
para disponibilidade exata e status dos builds da 4.5.0 em desenvolvimento.

### O Evelin já foi aceito nos repositórios das distribuições?

As receitas nativas do projeto são trabalho local de desenvolvimento. Compilar
um pacote, publicar um canal do projeto ou enviar um fork não comprova aceitação
oficial. Consulte os status e requisitos de revisão humana na
[documentação de empacotamento](../../packaging/README.pt-BR.md). A receita Guix
`evelin-bin` instala o arquivo estável pré-compilado; a nova [receita de fonte e
serviço Shepherd](../../packaging/guix/README.pt-BR.md) é separada.

### O pacote Guix de fonte suporta todas as operações de exportação fixa?

Não. A fixação estrita do executável produtor rejeita ancestrais graváveis,
incluindo um `/gnu/store` típico com modo 1775. Essa operação opcional falha de
forma fechada nesse ambiente; não altere as permissões do store nem enfraqueça
a verificação. Cliente, servidor e serviço Shepherd comuns são separados dessa
limitação. Veja [empacotamento GNU Guix](../../packaging/guix/README.pt-BR.md).

### O evelin-linux habilita aceleração do kernel?

Não. Ele testa TCP em loopback, TCP_NODELAY e capacidades de escrita vetorizada
do AsyncWrite e informa o status da implementação. Não testa aplicação de
Landlock/seccomp nem disponibilidade de offload no kernel.
Não instala módulos, altera configurações globais nem incorpora AF_ALG, kTLS,
XDP ou io_uring ao transporte apenas porque o kernel os expõe. Verificar uma
capacidade não demonstra ganho de desempenho. Veja
[integração Linux](linux-integration.md).

### Posso receber um backup fixo sem permitir exec remoto?

Sim. A estável 4.4.0 introduziu `fixed-export`, exclusivo do Linux, desabilitado
por padrão e servido por instância dedicada. Suporta dumps PostgreSQL custom
e um arquivo pax restrito do Forgejo. Os dois lados exigem Landlock aplicado
antes do runtime; o receptor verifica e confirma um arquivo temporário privado
antes da publicação. Um arquivo de dados Forgejo isolado não é backup completo.
Veja [exportações fixas](fixed-export.md) para política, descritores, limites e
recuperação.

## Chaves, SDKs e contribuições

### Posso manter identidades em um agente ou dispositivo de hardware?

O agente carrega identidades protegidas por passphrase e fornece assinaturas
para clientes por socket Unix. A interface atual `evelin-hsm` não fornece
assinatura ML-DSA para o transporte; assinatura de lançamentos é outra interface.
O template Ed25519 solicita explicitamente objetos privados, sensíveis e não
extraíveis no token, e o teste SoftHSM verifica que uma sessão anônima não os
encontra após o logout. Esse teste de assinatura de release não demonstra
suporte de HSM no transporte nem validação com hardware.

### Quais SDKs existem?

A árvore `sdk/` contém interfaces Rust e C e bindings para várias linguagens.
Sua maturidade e seu versionamento diferem do CLI. Consulte o README e os testes
do componente. O exemplo hello Rust exige fingerprint de servidor verificada
independentemente e falha de forma fechada se estiver ausente ou inválida; veja
o [SDK Rust](../../sdk/rust/README.pt-BR.md). Um manifesto ou compilação cruzada
bem-sucedida não comprova, por si só, uma integração funcional.

### Quais licenças e regras de contribuição se aplicam?

Leia [LICENSE-AGPL-3.0](../../LICENSE-AGPL-3.0), [NOTICE](../../NOTICE) e
[CONTRIBUTING.md](CONTRIBUTING.md) para os termos e o DCO exigido. Dependências
e arquivos de empacotamento importados podem ter avisos adicionais. O
contribuidor responsável deve fornecer a revisão humana e a atestação exigidas;
automação não pode assinar seu DCO nem inventar aprovação. As distribuições
podem impor restrições adicionais a contribuições automatizadas.
