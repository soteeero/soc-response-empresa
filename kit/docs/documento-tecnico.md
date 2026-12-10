# SOC Response Actions for Microsoft Defender: documento técnico

| | |
|---|---|
| **Para** | Arquitetos de Splunk e de Active Directory (controladores de domínio) |
| **Produto** | SOC Response Actions for Microsoft Defender, app `soc_response_defender` 1.0.0 (build 7), com o agente `ApprovedResponseAgent.ps1` 1.0.0 |
| **Estado** | Homologado em laboratório em 8 e 9/12/2026: os 12 testes de aceite passaram, e o AppInspect não teve reprovações. Ainda não foi testado na infraestrutura da empresa (ver a [seção 13](#13-o-que-ainda-não-foi-testado)) |
| **Pedido** | Revisão de arquitetura e de segurança, e aprovação para a homologação no ambiente da empresa |
| **Documentos de apoio** | [Manual do app](../produto/soc_response_defender/app/soc_response_defender/README.pt-BR.md) · [README do agente](../produto/soc_response_defender/agent/README.md) · [Guia de implantação na empresa](implantacao-empresa.md) · [Roadmap](roadmap-ambiente-real.md) |

## Sumário

1. [Resumo](#1-resumo)
2. [Escopo](#2-escopo)
3. [Arquitetura](#3-arquitetura)
4. [Fluxo de uma ação, passo a passo](#4-fluxo-de-uma-ação-passo-a-passo)
5. [Identidades e permissões](#5-identidades-e-permissões)
6. [Pontos para o arquiteto de Splunk](#6-pontos-para-o-arquiteto-de-splunk)
7. [Pontos para o arquiteto de Active Directory](#7-pontos-para-o-arquiteto-de-active-directory)
8. [Modelo de segurança e ameaças](#8-modelo-de-segurança-e-ameaças)
9. [Rede e requisitos](#9-rede-e-requisitos)
10. [Implantação](#10-implantação)
11. [Operação](#11-operação)
12. [Testes de aceite e evidências](#12-testes-de-aceite-e-evidências)
13. [O que ainda não foi testado](#13-o-que-ainda-não-foi-testado)
14. [Limitações e riscos residuais](#14-limitações-e-riscos-residuais)
15. [Como os próximos apps se encaixam](#15-como-os-próximos-apps-se-encaixam)
16. [Decisões pedidas aos arquitetos](#16-decisões-pedidas-aos-arquitetos)
17. [Glossário](#17-glossário)

## 1. Resumo

O app acrescenta ao **Splunk Enterprise Security (ES 8.x)** quatro ações de resposta que o analista roda no finding: desativar e reativar um usuário do AD, e pôr em quarentena e restaurar um arquivo num computador Windows.

- **Rodar a ação é a aprovação humana.** Só quem tem o papel `approved_response_analyst` consegue aprovar.
- **O Splunk não executa nada nas máquinas.** Ele só grava um pedido numa fila do KV Store.
- **Um agente na máquina alvo** (PowerShell, tarefa agendada a cada minuto) busca na fila os pedidos endereçados a ele. Ele confere tudo de novo com as próprias travas, executa e devolve o resultado ao Splunk pelo HEC.
- **O resultado vira nota** no finding e na investigation, com o login de quem aprovou e a conta que executou. Um painel de auditoria junta tudo.

Princípios do desenho:
- **Pull, não push.** O Splunk não guarda senha de administrador e não abre conexão para as máquinas. Toda conexão sai do agente, em HTTPS.
- **Aprovação obrigatória.** A fila só aceita gravação do papel de aprovador, e o agente só executa o que vem da fila.
- **Menor privilégio.** Há uma identidade por função e por máquina. A conta do AD só altera o `userAccountControl` dos usuários das OUs permitidas.
- **Travas dos dois lados.** A ação valida o alvo antes de gravar o pedido, e o agente valida de novo com a lista dele. O agente recusa contas privilegiadas mesmo que a OU esteja liberada.
- **Rastreável.** Cada passo vira evento indexado, e o próprio AD confirma a mudança com os eventos 4722 e 4725.

## 2. Escopo

| Ação no ES | O que faz | Quem executa | Desfaz com |
|---|---|---|---|
| SOC Response: disable AD user | Desativa a conta (`Disable-ADAccount`) | Agente de identidade (gMSA) | enable AD user |
| SOC Response: enable AD user | Reativa a conta (`Enable-ADAccount`) | Agente de identidade (gMSA) | disable AD user |
| SOC Response: quarantine file | Pede ao Defender Antivirus que examine o arquivo (`Start-MpScan`). Se o Defender não remover o arquivo, o agente o move para a quarentena dele, com o SHA-256 | Agente do computador (SYSTEM) | restore file |
| SOC Response: restore file from quarantine | Devolve um arquivo que o próprio agente pôs em quarentena, conferindo o SHA-256 e sem sobrescrever nada | Agente do computador (SYSTEM) | quarantine file |

**Fora do escopo desta versão:**
- a API do Microsoft Defender for Endpoint (isolar máquina, indicadores, Live Response): depende de tenant, ver a [seção 15](#15-como-os-próximos-apps-se-encaixam);
- trocar senha, mexer em grupos ou apagar contas;
- apagar arquivos;
- agentes para Linux e macOS;
- ações automáticas sem pessoa: toda ação nasce de um analista rodando a ação no finding.

## 3. Arquitetura

```
                        SPLUNK (search heads do ES)
  ┌──────────────────────────────────────────────────────────────────────┐
  │  Analista (papel approved_response_analyst)                          │
  │     │ 1. "SOC Response: ..." no finding  (= aprovação)               │
  │     ▼                                                                │
  │  Alert action (Python, app soc_response_defender)                    │
  │     │ 2. valida o alvo e descobre o aprovador (sessão do analista)   │
  │     ├──► 3. PEDIDO na fila: KV Store approved_response_requests      │
  │     ├──► cópia de auditoria no índice approved_response              │
  │     ├──► nota "request sent" no finding e na investigation           │
  │     │                                                                │
  │     └── 7. espera o resultado (até 150 s) ──► nota com o resultado   │
  └───────────────▲──────────────────────────────────▲───────────────────┘
       8089 HTTPS │ 4. lê os pedidos (só leitura)    │ 6. RESULTADO (HEC 8088 HTTPS)
                  │                                  │
  ┌───────────────┴──────────────────────────────────┴───────────────────┐
  │  AGENTE (tarefa agendada a cada minuto)                              │
  │   Identity: servidor de gerência com RSAT, roda com uma gMSA         │
  │             └─► 5. AD: Disable/Enable-ADAccount (userAccountControl) │
  │   Endpoint: cada Windows escolhido, roda como SYSTEM                 │
  │             └─► 5. Defender (Start-MpScan) e quarentena local        │
  └──────────────────────────────────────────────────────────────────────┘
```

| Componente | Onde fica | Tecnologia | Função |
|---|---|---|---|
| App `soc_response_defender` | Search heads do ES (pelo deployer, em cluster) | 4 alert actions em Python 3 (`splunk.rest`), página de configuração, painel, papéis, coleção do KV Store, `indexes.conf` | Recebe a aprovação, grava o pedido, anota o caso, espera e registra o resultado |
| Fila `approved_response_requests` | KV Store dos search heads | Coleção com permissão de escrita só para os aprovadores | É a única fonte de pedidos que os agentes executam |
| Índice `approved_response` | Indexadores | Índice de eventos (retenção padrão de 1 ano) | Resultados dos agentes, cópia de auditoria dos pedidos e marcas de nota |
| HEC | Indexadores ou heavy forwarder | HTTP Event Collector em HTTPS | Recebe os resultados, com um token por agente |
| Agente de identidade | Servidor de gerência com o módulo AD do RSAT (de preferência fora do DC) | PowerShell 5.1, tarefa agendada, gMSA | Desativa e reativa contas dentro das OUs permitidas |
| Agente do computador | Cada estação Windows escolhida | PowerShell 5.1, tarefa agendada como SYSTEM | Quarentena e restauração de arquivos nos caminhos permitidos |
| Painel Response audit | App, nos search heads | Dashboard (Simple XML) | Pedido → resultado, quem aprovou, máquina, conta, tempo, notas e confirmação pelo AD |

Objetos que o app cria:
- as macros `approved_response_index` e `approved_response_ad_events`;
- os papéis `approved_response_agent` e `approved_response_analyst`;
- a coleção do KV Store `approved_response_requests`;
- o índice `approved_response` (só no search head; em ambiente distribuído, o índice também é criado nos indexadores);
- 4 alert actions e os formulários delas;
- os painéis *Response audit* e *Configuration*.

O app **não** cria buscas agendadas, inputs nem lookups, e não envia dados para fora do Splunk.

## 4. Fluxo de uma ação, passo a passo

| # | Quem | Faz o quê | API ou mecanismo | Identidade |
|---|---|---|---|---|
| 1 | Analista | Abre o finding e escolhe *Run adaptive response actions* → "SOC Response: ...". Com o formulário vazio, a ação usa os campos do finding (`user`, `file_path`, `dest`) | Splunk Web (ES) | Sessão do analista |
| 2 | ES | Monta `\| rest /services/public/v2/findings finding_ids="..." \| sendalert <ação>` e roda a alert action | Mecanismo de adaptive response | Sessão do analista |
| 3 | Ação | Relê o finding com uma janela de tempo que o contém (a busca do ES volta vazia), tira dele o alvo, o alerta e a investigation, e valida: nome de conta simples, caminho dentro de `file_path_regex`, formato da investigation | `/services/search/jobs`, `/services/public/v2/findings` | Sessão do analista |
| 4 | Ação | Descobre o aprovador pelo login da sessão (não pelo formulário) | `/services/authentication/current-context` | Sessão do analista |
| 5 | Ação | Grava o **pedido** na fila: `request_id` aleatório (`rsp-` + 12 hexadecimais), ação, alvo, agente de destino, aprovador, finding, investigation e `created`. Sem o papel de aprovador, o KV Store responde 403 ou 404: a ação para com "refused" e nada é gravado | `POST /servicesNS/nobody/soc_response_defender/storage/collections/data/approved_response_requests` | Sessão do analista |
| 6 | Ação | Grava a cópia de auditoria no índice (se falhar, só registra um aviso) e a nota "request sent" | `receivers/simple`, `/services/notable_update`, API de notas da investigation | Sessão do analista |
| 7 | Agente | A cada minuto: entra no Splunk e lê os pedidos **endereçados ao nome da própria máquina**, dos últimos 30 dias, ordenados por `created` | `POST /services/auth/login`; `GET` na coleção com `query={"agent": <máquina>, "created": {"$gt": ...}}` | Usuário do Splunk do agente (só leitura) |
| 8 | Agente | Descarta os pedidos já respondidos (o `done.txt` local e os resultados no índice) e os que não são do seu papel. Depois aplica as travas da [seção 8.1](#81-controles) | `search/jobs/export` no índice | Usuário do agente |
| 9 | Agente | Executa a ação: identidade, com `Disable-ADAccount`/`Enable-ADAccount`, confere em seguida se o estado mudou; computador, com `Start-MpScan` → quarentena própria, com SHA-256 | Módulo ActiveDirectory; Defender; sistema de arquivos | gMSA ou SYSTEM |
| 10 | Agente | Envia o **resultado**: `Completed`, `Rejected` (com o motivo) ou `Failed` (com o erro), mais a conta que executou e a versão do agente. Registra o pedido no `done.txt` | `POST /services/collector/event` (sourcetype `approved_response:result`) | Token HEC do agente |
| 11 | Ação | Procura o resultado a cada 10 s, até `wait_seconds` (150 s por padrão). Grava a nota com o resultado no finding e na investigation; sem resultado, anota "waiting for the agent" (o resultado continua chegando ao painel) | Busca no índice; notas | Sessão do analista |

**Tempo típico:** 30 a 90 segundos entre a aprovação e o resultado. O limite é o intervalo de 1 minuto da tarefa agendada.

## 5. Identidades e permissões

Cada função tem a sua identidade, e cada máquina tem as suas credenciais. Assim, uma credencial roubada expõe o mínimo possível.

| Identidade | Onde vive | Pode | Não pode |
|---|---|---|---|
| **Aprovador**: papel `approved_response_analyst` (herdado pelos papéis do ES de quem pode aprovar) | Splunk | Gravar na fila do KV Store; buscar no índice `approved_response` | Nenhuma capability. As 5 que o Splunk dá a todo papel novo vêm desligadas, e o papel não tem `edit_tcp` |
| **Usuário do agente**: um por máquina (ou por grupo de distribuição), só com o papel `approved_response_agent` | Splunk | `search`, só no índice `approved_response` (até 2 buscas ao mesmo tempo, 300 s cada); **só leitura** na fila | Gravar ou apagar na fila (403); ver outros índices; `run_collect`, `run_mcollect`, agendar buscas, editar objetos |
| **Token HEC do agente**: um por máquina | Splunk (HEC) | Gravar eventos, só no índice `approved_response` | Ler qualquer coisa |
| **gMSA do agente de identidade** (por exemplo `gmsa-resp-ad$`) | AD | Ler e gravar `userAccountControl` de objetos *user* nas OUs permitidas (`RPWP;userAccountControl;user`, herdado); logon em lote no servidor do agente | Trocar senha, mexer em grupos, apagar ou criar objetos, agir fora das OUs. A senha é gerida pelo AD, e só o servidor do agente a recupera |
| **SYSTEM** no computador | Estação Windows | Ler os `Downloads` dos usuários, pedir varredura ao Defender, mover arquivos para a quarentena local | Nada no domínio além da conta do computador |
| **Administrador do Splunk** | Splunk | Instalar e configurar o app | Não é usado em nenhum passo do fluxo |

**Credenciais na máquina do agente:**
- o usuário, a senha e o token ficam em `C:\ProgramData\ApprovedResponse\agent.cred`, cifrados com DPAPI no escopo da máquina;
- a pasta tem a herança cortada, com acesso só para SYSTEM, os administradores locais e a conta da tarefa;
- na instalação em massa, o `-CredentialFile` (JSON) é lido, cifrado e apagado na hora, mesmo se der erro.

O Splunk não guarda nenhuma credencial das máquinas.

## 6. Pontos para o arquiteto de Splunk

### 6.1 Onde instalar

| Topologia | App | Índice | HEC |
|---|---|---|---|
| Instância única | Na instância | O `indexes.conf` do app cria o índice | Na instância |
| Search head do ES + indexadores | Search head do ES | Criar `approved_response` nos indexadores (bundle do cluster manager) | Indexadores ou heavy forwarder |
| Cluster de search heads | Deployer (`shcluster/apps`, `apply shcluster-bundle`) | Igual | Igual; os agentes usam a URL do balanceador para a porta 8089 |
| Splunk Cloud | Pelo Splunkbase ou pelo suporte | Admin Config Service | HEC do Cloud |

- O app não tem inputs. Ele não vai para indexadores nem para forwarders.
- O `server.conf` do app inclui o `approved_response.conf` na replicação de configuração do cluster de search heads (`conf_replication_include`).
- A coleção do KV Store é replicada entre os membros do cluster pelo próprio KV Store. O `replicate = false` da coleção só evita que ela vá para os indexadores como lookup.

### 6.2 Fila no KV Store, e não no índice (decisão de segurança)

Nos testes de aceite de 8/12/2026, um usuário **sem** o papel de aprovador gravou um evento de pedido direto no índice. Ele usou `POST /services/receivers/simple?index=...`, que o Splunk aceita sem a capability `edit_tcp`, e o agente executou o pedido.

A correção: a fila virou uma coleção do KV Store, com ACL no `metadata/default.meta`:

```
[collections/approved_response_requests]
access = read : [ admin, sc_admin, approved_response_analyst, approved_response_agent ], write : [ admin, sc_admin, approved_response_analyst ]
export = none
```

- **Quem não tem um desses papéis nem enxerga a coleção** (404).
- **O agente lê, mas não grava nem apaga** (403).
- **A ação grava no namespace `nobody` do app.** Registros gravados no namespace de um usuário ficariam invisíveis para o agente.
- **O índice ficou só como trilha de auditoria.** O agente não executa nada que venha dele. Isso foi provado com um evento forjado (teste 12).
- **Retenção da fila:** a ação apaga os pedidos com mais de 90 dias (`created`), e o agente só considera os últimos 30.

### 6.3 Papéis (`default/authorize.conf`)

```
[role_approved_response_agent]
search = enabled
edit_own_objects = disabled
list_all_objects = disabled
run_collect = disabled
run_mcollect = disabled
schedule_rtsearch = disabled
srchIndexesAllowed = approved_response
srchIndexesDefault = approved_response
srchMaxTime = 300
srchJobsQuota = 2
rtSrchJobsQuota = 0
srchDiskQuota = 10

[role_approved_response_analyst]
edit_own_objects = disabled
list_all_objects = disabled
run_collect = disabled
run_mcollect = disabled
schedule_rtsearch = disabled
srchIndexesAllowed = approved_response
```

- **As 5 capabilities padrão vêm desligadas de propósito.** Sem isso, um agente com a credencial roubada poderia, por exemplo, gravar resultados falsos com `| collect`.
- **Verificado no laboratório:** o papel do agente ficou só com `search`, e o do analista sem nenhuma capability.
- **Como dar o papel de aprovador:** por herança, nos papéis do ES de quem aprova (por exemplo, um papel `soc_aprovador` que herda `ess_analyst` e `approved_response_analyst`). O `ess_analyst` sozinho não aprova.

### 6.4 Índice, volume e retenção

- **Volume:** de 1 a 3 eventos pequenos (JSON, menos de 2 KB) por ação. Não pesa na licença.
- **Retenção padrão:** 1 ano (`frozenTimePeriodInSecs = 31536000`). Ajuste à política de auditoria da empresa.
- **Sourcetypes:** `approved_response:request`, `approved_response:result` e `approved_response:note`, com `KV_MODE = json`.
- **Outro nome de índice:** defina na página Configuration (a macro é atualizada junto), nos papéis (`local/authorize.conf`) e em cada agente (`-Index`).

### 6.5 Comportamentos do ES que o app trata

- **O finding chega vazio.** Na execução ad hoc, o ES monta uma busca `| rest /services/public/v2/findings` com uma janela de 1 segundo, que volta vazia. A ação relê o finding com uma janela que o contém.
- **O `sendalert` roda mesmo com zero resultados.** Por isso a ação valida o alvo e o aprovador antes de gravar qualquer coisa.
- **A ação roda no finding, não na investigation.** No ES 8.8 não há adaptive response na investigation, e as tarefas dos response templates não disparam ações sem o Splunk SOAR.
- **Logs:** `index=_internal sourcetype=splunkd component=sendmodalert action="approved_response_*"` e o `search.log` do job.

### 6.6 Qualidade do pacote

- **Splunk AppInspect:** 0 reprovações, nos testes de nuvem e em todos os outros, em Windows e em Linux.
- **Python:** `python.required = 3.13, 3.14`, com `python.version = python3` para versões antigas.
- **Sem bibliotecas de terceiros.** O app usa só o `splunk.rest` e a biblioteca padrão.
- **Certificado:** o app verifica o certificado (`verify_ssl = 1`), e o agente também, por padrão.
- **Cache dos arquivos estáticos:** o `[install] build` sobe a cada pacote, porque o Splunk guarda esses arquivos em cache por build.

## 7. Pontos para o arquiteto de Active Directory

### 7.1 Onde roda o agente de identidade

O recomendado é um **servidor de gerência** (membro do domínio, com o módulo AD do RSAT), não um controlador de domínio. O agente fala com os DCs pelo AD Web Services (9389). No laboratório ele rodou no próprio DC01, por falta de outro servidor.

### 7.2 O que o `Prepare-IdentityAgent.ps1` faz

O script é rodado uma vez, por um administrador do domínio.

1. **Chave KDS raiz.** Só é criada se a floresta não tiver uma e o administrador passar `-CreateKdsRootKey`. Ela vale depois da replicação do AD.
2. **gMSA.** O script roda `New-ADServiceAccount -PrincipalsAllowedToRetrieveManagedPassword <servidor do agente>`, na OU de contas de serviço indicada.
3. **Delegação mínima,** em cada OU permitida:
   ```
   dsacls "<OU permitida>" /I:S /G "<DOMINIO>\gmsa-resp-ad$:RPWP;userAccountControl;user"
   ```
   É só ler e gravar o atributo `userAccountControl` dos objetos *user* das OUs abaixo, por herança.
4. **O que fica para o administrador:** pôr o SID da gMSA em *Log on as a batch job*, na GPO do servidor do agente, e depois rodar `Install-ADServiceAccount` e `Test-ADServiceAccount` no servidor.

**Como desfazer:** `dsacls "<OU>" /R "<DOMINIO>\gmsa-resp-ad$"` e apagar a gMSA.

### 7.3 Travas do agente de identidade

Elas valem **mesmo que a OU esteja liberada**, nesta ordem:

| Trava | Regra |
|---|---|
| Nome | Só `^[A-Za-z0-9_.-]{1,64}$` (sem DN, sem curinga) |
| Contas embutidas | Recusa os RIDs 500, 501, 502 e 503 e a `krbtgt` |
| Contas protegidas | Recusa os padrões de `-ProtectedAccount` (por exemplo `adm.*`, `svc.*`), definidos com o time de AD |
| `adminCount=1` | Recusa contas que já foram de grupos protegidos (AdminSDHolder) |
| OU | Só contas cujo DN termina numa das `-AllowedOu` |
| Grupos privilegiados | Recusa membros, **inclusive aninhados**, conferidos pelo SID no `tokenGroups` (independe do idioma): Domain Admins (512), Domain Controllers (516), Schema Admins (518), Enterprise Admins (519), Group Policy Creator Owners (520), Read-only DCs (521), Enterprise Read-only DCs (498), Key Admins (526), Enterprise Key Admins (527), Administrators (S-1-5-32-544), Account, Server, Print e Backup Operators (548 a 551) e Replicator (552) |
| Confirmação | Depois do `Disable-ADAccount`, relê a conta. Se ela continuar ativa, o resultado é `Failed` |

- **Se a gMSA não conseguir ler o `tokenGroups`,** o agente usa os grupos diretos e registra o aviso no log. Para manter a checagem de grupos aninhados, ponha a gMSA no *Windows Authorization Access Group*.
- **Cada ação gera no DC o 4725 (desativada) ou o 4722 (reativada),** com a gMSA como autora. O painel cruza esses eventos com o pedido; ajuste a macro `approved_response_ad_events` para o índice de Segurança dos DCs.

### 7.4 Travas do agente do computador

- **Caminho:** só os caminhos de `-AllowedPathRegex`. O padrão é `C:\Users\<usuário>\Downloads\<arquivo>`, e `..` nunca é aceito.
- **Defender primeiro:** se o Defender detectar e remover o arquivo, vale a quarentena dele. A restauração nunca mexe na quarentena do Defender.
- **Quarentena própria:** `C:\ProgramData\ApprovedResponse\Quarantine\<request_id>`, com o SHA-256 registrado.
- **Restauração:** só de um arquivo que o próprio agente pôs em quarentena, com o SHA-256 conferido, e nunca por cima de um arquivo existente.

## 8. Modelo de segurança e ameaças

### 8.1 Controles

| Controle | Implementação |
|---|---|
| Aprovação humana obrigatória | Só a ação, rodada por uma pessoa com o papel `approved_response_analyst`, grava na fila; o agente só executa o que vem da fila |
| Aprovador verdadeiro | O login vem da sessão (`current-context`), não do formulário |
| Validação dupla | A ação valida o alvo antes de gravar; o agente valida de novo com a lista dele |
| Separação de funções | Quem aprova (Splunk) ≠ quem executa (agente) ≠ quem altera o AD (gMSA) |
| Endereçamento | O agente só executa pedidos com o nome da própria máquina e só as ações do seu papel (Identity ou Endpoint) |
| Sem repetição | O `done.txt` local e os resultados no índice; reprocessar o finding gera um pedido novo, mas nunca repete o anterior |
| Transporte | HTTPS com TLS 1.2 e verificação do certificado; `-SkipCertificateCheck` só em laboratório |
| Segredos | DPAPI no escopo da máquina, pasta restrita, nada no Splunk |
| Auditoria independente | Eventos no índice, `_audit` do Splunk (cada chamada REST) e 4722/4725 no AD |

### 8.2 Ameaças consideradas

| Cenário | Resultado |
|---|---|
| Analista sem o papel roda a ação | "refused", nada é gravado (teste 9) |
| Usuário do Splunk grava um pedido falso no índice (`receivers/simple`) | Ignorado: o agente só lê a fila (teste 12) |
| Credencial do agente roubada | Lê os pedidos daquela máquina e grava resultados com o token dela. **Não cria pedidos** (403 na fila), não lê outros índices, não usa `collect`. Revogação: desativar o usuário e o token daquela máquina |
| Pedido contra um administrador, conta de serviço ou conta fora da OU | Rejected pelo agente (testes 3, 4 e 5), mesmo com a delegação da OU |
| Caminho de arquivo fora do permitido ou com `..` | Recusado pela ação (teste 8) e, de novo, pelo agente |
| Mesmo finding reprocessado | Novo pedido com novo ID; o anterior não roda de novo (teste 10) |
| Agente fora do ar | Nota "waiting for the agent"; o pedido fica na fila e é executado quando o agente volta, dentro de 30 dias (teste 11) |
| Interceptação na rede | TLS com verificação do certificado |
| Servidor do agente de identidade comprometido | É o ativo mais sensível: quem controla o servidor usa a gMSA. Mesmo assim, a gMSA só desativa e reativa usuários das OUs permitidas. Trate o servidor como de nível 1 (acesso administrativo restrito, sem uso interativo) |

## 9. Rede e requisitos

| De | Para | Porta | Sentido |
|---|---|---|---|
| Máquina do agente | Search head (ou balanceador do cluster) | 8089 TCP (HTTPS) | Só saída |
| Máquina do agente | HEC (indexadores ou heavy forwarder) | 8088 TCP (HTTPS) | Só saída |
| Agente de identidade | Controladores de domínio | 9389 (AD Web Services), 88 (Kerberos), 389 (LDAP) | Já liberado na rede interna, em geral |

Nenhuma porta de entrada é aberta nas máquinas dos agentes.

| Componente | Requisito | Testado |
|---|---|---|
| Splunk Enterprise | 9.1 ou mais novo | 10.4.4 |
| Splunk ES | 8.x | 8.8.0 |
| KV Store | Ligado nos search heads (o ES já exige) | Sim |
| Agente | Windows PowerShell 5.1; Windows 10/11 ou Windows Server 2016+ | Windows 11 Enterprise, Windows Server 2025 |
| Agente de identidade | Módulo AD do RSAT; domínio com suporte a gMSA (2012+) | Domínio Windows Server 2025 |
| Agente do computador | Defender Antivirus (opcional) | Windows 11 |

## 10. Implantação

O passo a passo completo, com os pedidos para cada time e a validação de cada passo, está no [guia de implantação](implantacao-empresa.md). Resumo:

| # | Passo | Responsável | Validação |
|---|---|---|---|
| 1 | Gerar o pacote (`build.py`) e conferir o SHA-256 do `.tgz` e dos `.ps1` | SOC | AppInspect com 0 reprovações |
| 2 | Instalar o app nos search heads do ES e criar o índice nos indexadores | Splunk | O app aparece; `\| eventcount index=approved_response` não dá erro |
| 3 | Página Configuration: índice e *Identity agent host* | Splunk | "Saved" |
| 4 | Usuários e tokens HEC dos agentes; o papel de aprovador para o grupo certo | Splunk | Cada usuário só com `approved_response_agent`; cada token só com o índice |
| 5 | `Prepare-IdentityAgent.ps1`, logon em lote, `Install-ADServiceAccount` | AD | `Test-ADServiceAccount` devolve `True` |
| 6 | Agente de identidade (`-Install -Role Identity -AllowedOu ... -ProtectedAccount ...`) | AD/Servidores | `agent.log` sem erro |
| 7 | Agente do computador pelo SCCM/Intune (`-CredentialFile`) em 1 ou 2 estações | Estações | Regra de detecção: `config.json` com `"version": "1.0.0"`; `agent.log` sem erro |
| 8 | Os 12 testes de aceite (seção 12) com um analista com o papel e outro sem | SOC | Todos passam |
| 9 | Produção gradual: uma OU e um grupo pequeno de estações; ampliar com nova mudança | Todos | Painel e `agent.log` acompanhados por algumas semanas |

**Instalação em massa do agente do computador (SCCM/Intune):**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ApprovedResponseAgent.ps1 -Install -Role Endpoint `
    -SplunkApiUrl https://<search head>:8089 -HecUrl https://<hec>:8088 -CredentialFile .\agent-cred.json
# agent-cred.json: {"user": "...", "password": "...", "hec": "..."}; apagado pelo instalador
# Detecção: C:\ProgramData\ApprovedResponse\config.json existe e contém "version": "1.0.0"
# Atualização: o mesmo pacote com o script novo e o comando -Upgrade
```

**Granularidade das credenciais:** a decisão é da segurança.
- **Uma por máquina:** menor privilégio.
- **Uma por grupo de distribuição:** menos objetos para criar e trocar. O custo é que uma credencial roubada lê os pedidos do grupo e grava resultados em nome das máquinas dele. Mesmo assim, ela nunca cria pedidos.

## 11. Operação

| Tema | Como |
|---|---|
| Acompanhar | Painel **Response audit**; `C:\ProgramData\ApprovedResponse\agent.log` em cada máquina; `_internal` (`sendmodalert`) |
| Parar tudo na hora | Desativar a tarefa "Approved Response Agent" ou o usuário do agente no Splunk. Os pedidos continuam sendo gravados, mas ninguém executa |
| Desfazer uma ação | enable AD user, ou restore file from quarantine |
| Atualizar o app | Instalar o pacote novo com *Upgrade app* (ou pelo deployer); o `local/` é mantido |
| Atualizar o agente | `ApprovedResponseAgent.ps1 -Upgrade`: reaproveita a configuração, a conta da tarefa e a credencial |
| Trocar credenciais | Nova senha e novo token no Splunk; reinstalar o agente com a credencial nova (`-CredentialFile`) |
| Revisões periódicas | Quem tem o papel de aprovador; a lista de contas protegidas; as OUs e os caminhos permitidos |
| Remover | `-Uninstall` em cada máquina (antes, restaurar os arquivos em quarentena), desinstalar o app, apagar os usuários, os tokens, a gMSA e a delegação |

## 12. Testes de aceite e evidências

**Ambiente:** laboratório isolado com Splunk Enterprise 10.4.4, ES 8.8.0, domínio Windows Server 2025 (DC01) e Windows 11 Enterprise com o Defender Antivirus.

**Execução:**
- as ações foram disparadas pelo mesmo caminho da tela do ES (`modaction_adhoc` num finding real);
- foram usados dois analistas de teste: `analista_aprova` (`ess_analyst` + `approved_response_analyst`) e `analista_sem` (só `ess_analyst`), nunca o admin;
- o agente do DC01 foi atualizado com `-Upgrade`, e o do Windows 11 com `-CredentialFile`.

| # | Teste | Resultado (8 e 9/12/2026) |
|---|---|---|
| 1 | Desativar um usuário de teste da OU permitida | **Passou:** Completed; nota no finding e na investigation |
| 2 | Reativar o mesmo usuário | **Passou:** Completed; conta ativa |
| 3 | Desativar o administrador do laboratório | **Passou:** Rejected (conta protegida) |
| 4 | Desativar uma conta de serviço fora da OU permitida | **Passou:** Rejected (fora das OUs permitidas) |
| 5 | Desativar uma conta administrativa da lista de protegidas | **Passou:** Rejected (conta protegida) |
| 6 | Quarentena de um arquivo inofensivo em Downloads | **Passou:** Completed, com o SHA-256 |
| 7 | Restaurar o mesmo arquivo | **Passou:** Completed, com o SHA-256 conferido |
| 8 | Quarentena de um arquivo fora de Downloads | **Passou:** recusado pela ação; nada foi para a fila |
| 9 | Analista sem o papel roda a ação | **Passou:** "refused ... needs the approved_response_analyst role"; nada gravado |
| 10 | Repetir a mesma ação no mesmo finding | **Passou:** um pedido e um resultado novos a cada vez; nenhum resultado duplicado |
| 11 | Agente parado | **Passou:** "no result in 150 s"; ao religar a tarefa, o resultado chegou sozinho |
| 12 | Pedido forjado no índice por um usuário sem o papel | **Passou:** ignorado pelos agentes |

**Lacuna do teste 3:** a conta usada também estava na lista de protegidas, então o teste não isola a trava de grupos privilegiados. Na homologação da empresa, use uma conta de teste que esteja num grupo privilegiado **e** dentro da OU permitida, fora da lista de protegidas.

## 13. O que ainda não foi testado

| Item | Por quê | Onde validar |
|---|---|---|
| Cluster de search heads (deployer, KV Store replicado, balanceador na 8089) | O laboratório tem um search head só | Homologação da empresa |
| Indexadores e HEC separados do search head | Idem | Homologação |
| Certificado da empresa, sem `-SkipCertificateCheck` | O laboratório usa o certificado autoassinado do Splunk | Homologação |
| Distribuição real pelo SCCM/Intune | O `-CredentialFile` foi testado numa máquina, rodado à mão | Homologação (passo 7) |
| Agente de identidade num servidor de gerência (fora do DC) | O laboratório não tem esse servidor | Homologação |
| Trava de grupos privilegiados isolada | Ver a lacuna do teste 3 | Homologação |
| Splunk Cloud | Não usado | Só se a empresa usar |
| Volume e concorrência (muitos agentes ao mesmo tempo) | 2 agentes no laboratório | Piloto em produção |

## 14. Limitações e riscos residuais

- **Os aprovadores conseguem gravar na fila direto pela API REST** (é assim que a ação grava). Eles já são autorizados, as travas do agente continuam valendo e o `_audit` registra a chamada. Por isso o papel deve ficar só com o grupo de aprovadores.
- **Um usuário que grave no índice pode gravar um resultado falso** (`approved_response:result`) com o ID de um pedido pendente. Para isso ele precisa conhecer o ID, que é aleatório e só aparece para quem tem acesso ao índice. Nesse caso, o agente pula o pedido. O efeito é **negar** uma ação, nunca executar uma ação não aprovada. Mitigação: o índice fica restrito aos papéis de analista e de agente (só eles o buscam), e o `_audit` do Splunk registra quem gravou. Os eventos 4722/4725 do AD mostram se a mudança aconteceu de fato.
- **O resultado leva de 1 a 2 minutos,** por causa do intervalo da tarefa agendada.
- **A cópia de auditoria do pedido no índice é feita quando possível.** Se a sessão do analista não puder gravar pelo `receivers/simple`, o pedido funciona do mesmo jeito, e o resultado traz o aprovador.
- **Só há agente para Windows.** Não há isolamento de máquina, indicadores nem Live Response (dependem da API do Defender for Endpoint).
- **O servidor do agente de identidade concentra o poder da gMSA** (ver a [seção 8.2](#82-ameaças-consideradas)).

## 15. Como os próximos apps se encaixam

Este app é a base de uma família de apps de resposta. Cada app novo segue o mesmo contrato, para que a revisão de arquitetura e de segurança seja feita uma vez e reaproveitada:

```
ação no ES (= aprovação, papel do aprovador)
   → valida o alvo e grava o pedido numa fila do KV Store que só aprovadores gravam
   → executor com identidade própria e menor privilégio lê a fila (pull), revalida e executa
   → resultado no índice de auditoria → nota no finding e na investigation → painel
```

**Checklist de um app novo:**
1. **Papéis próprios** (`<app>_analyst` e `<app>_agent`), com as 5 capabilities padrão desligadas.
2. **Fila no KV Store,** com ACL de escrita só para o aprovador. Nunca usar um índice como fila.
3. **Travas no executor:** listas permitidas, contas e máquinas protegidas, nada de alvo livre.
4. **Uma identidade por função e por máquina,** com segredos fora do Splunk ou num cofre.
5. **Resultado com status** (`Completed`, `Rejected`, `Failed`), conta que executou e confirmação independente sempre que existir.
6. **Os mesmos testes de aceite:** sem papel, pedido forjado, alvo protegido, repetição, executor parado.
7. **AppInspect sem reprovações** e documentação no padrão do Splunkbase.

**Próximos candidatos** (ver o [roadmap](roadmap-ambiente-real.md)):
- **Defender for Endpoint pela API** (isolar e liberar máquina, indicadores de hash, IP, domínio e URL, Live Response com scripts aprovados). Nesse caso, o executor fica num servidor e chama a API com um app do Entra ID, com permissões por ação. Depende do tenant e da aprovação das permissões (`Machine.Isolate`, `Ti.ReadWrite.All`, `Machine.LiveResponse`).
- **Ações de identidade complementares:** forçar a troca de senha no próximo logon, revogar sessões do Entra ID. Cada uma traz uma nova delegação mínima para o time de AD avaliar.
- **Preenchimento dos custom fields da investigation no servidor** (hoje é um script no PC do laboratório).

## 16. Decisões pedidas aos arquitetos

**Splunk**
1. Topologia de homologação: qual search head do ES, quais indexadores e qual HEC (e se há balanceador para a 8089).
2. Retenção do índice `approved_response` (padrão de 1 ano).
3. Nome do papel de aprovador da empresa que vai herdar o `approved_response_analyst`, e quem entra nele.
4. Padrão de nomes dos usuários e dos tokens dos agentes, e a política de troca.
5. Certificado: qual CA os agentes devem confiar para a 8089 e para a 8088.

**Active Directory**
1. Servidor de gerência para o agente de identidade (e o nível dele no modelo de camadas).
2. OUs permitidas, primeiro a de teste e depois a de produção.
3. Lista de contas protegidas (serviço, VIP, emergência), além das que o agente já recusa sozinho.
4. A GPO que vai conceder *Log on as a batch job* à gMSA.
5. Se a gMSA entra no *Windows Authorization Access Group* (para a checagem de grupos aninhados).

**Segurança e estações**
1. Granularidade das credenciais do agente do computador: por máquina ou por grupo.
2. Quais estações recebem o agente do computador e quais caminhos podem ir para a quarentena.

## 17. Glossário

| Termo | Significado |
|---|---|
| Finding | Alerta do ES 8 (antigo *notable event*) |
| Investigation | Caso do ES 8 que agrupa findings |
| Adaptive response | Ação que o ES roda a partir de um finding |
| KV Store | Banco de dados de documentos embutido no Splunk (MongoDB), usado aqui como fila com controle de acesso |
| HEC | HTTP Event Collector: entrada de eventos do Splunk por HTTPS, com token |
| gMSA | Group Managed Service Account: conta de serviço do AD com senha trocada pelo próprio AD |
| DPAPI | Proteção de dados do Windows; no escopo da máquina, só aquela máquina decifra |
| `userAccountControl` | Atributo do AD que guarda, entre outras coisas, se a conta está ativa |
| 4722 / 4725 | Eventos de Segurança do Windows: conta reativada / conta desativada |
