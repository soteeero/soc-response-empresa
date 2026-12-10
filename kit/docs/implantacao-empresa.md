# Implantação do produto no ambiente da empresa

Guia prático para instalar o **SOC Response Actions for Microsoft Defender** (`produto/soc_response_defender`) no Splunk da empresa: primeiro em **homologação**, depois em **produção**. A visão para os arquitetos (arquitetura, identidades, segurança, testes e decisões pendentes) está no [documento técnico](documento-tecnico.md). O manual técnico completo do app, no padrão do Splunkbase, é o [README do app](../produto/soc_response_defender/app/soc_response_defender/README.pt-BR.md). O agente tem o [README próprio](../produto/soc_response_defender/agent/README.md). O plano maior, com coleta, detecções e Defender pela API, é o [roadmap](roadmap-ambiente-real.md); este guia cobre a parte de resposta das Fases 5 a 9.

> **O que já está provado:** no laboratório (Splunk 10.4.4, ES 8.8.0, um search head, domínio de teste), as 4 ações funcionaram de ponta a ponta, com notas no finding e na investigation, e os testes de aceite da seção 4 foram rodados com analistas de teste de verdade (um com o papel `approved_response_analyst`, outro sem), não com o admin. Em 8/12/2026 esses testes acharam uma falha (qualquer usuário do Splunk conseguia criar um pedido gravando no índice), corrigida com a **fila de pedidos no KV Store**: só o papel de aprovador grava, o agente só lê. **O que ainda não foi testado:** cluster de search heads, indexadores separados, Splunk Cloud, certificado da empresa e a distribuição pelo SCCM/Intune de verdade (o `-CredentialFile` foi testado numa máquina). Por isso, comece em homologação.

## 1. O que vai para cada lugar

| Onde | O que | Quem instala |
|---|---|---|
| Search heads do ES (ou o deployer do cluster) | O app `soc_response_defender-1.0.0.tgz` | Time do Splunk |
| Indexadores | O índice `approved_response` (pelo cluster manager) | Time do Splunk |
| Instância do HEC (indexadores ou heavy forwarder) | HEC ligado em HTTPS e um token por agente | Time do Splunk |
| Servidor de gerência com RSAT (de preferência, não o DC) | Agente de identidade, rodando com gMSA | Time de AD/servidores |
| Computadores Windows escolhidos | Agente do computador, rodando como SYSTEM | Time de estações |
| AD | gMSA e delegação só de `userAccountControl` nas OUs permitidas | Time de AD |

## 2. Pedidos para cada time (antes de começar)

Leve esta lista para a reunião de mudança. Cada item segue o menor privilégio: uma identidade por função e por máquina.

**Time do Splunk**
- [ ] Instalar o app nos search heads do ES (pelo deployer, se houver cluster).
- [ ] Criar o índice `approved_response` nos indexadores (retenção sugerida: 1 ano; volume mínimo).
- [ ] Ligar o HEC em HTTPS e criar **um token por agente** (`resp-agente-<máquina>`), com `approved_response` como único índice permitido e como índice padrão.
- [ ] Criar **um usuário por agente** (`resp_agente_<máquina>`), só com o papel `approved_response_agent`, sem o papel `user` e sem "trocar senha no próximo login".
- [ ] Dar o papel `approved_response_analyst` (por herança) **só** ao grupo de analistas que pode aprovar resposta. Ele não dá nenhuma capability: só a escrita na fila de pedidos (KV Store) e a busca no índice. **Sem ele, ninguém aprova.**
- [ ] Confirmar que o KV Store está ligado nos search heads do ES (o ES já depende dele).
- [ ] Ajustar a macro `approved_response_ad_events` para o índice de Segurança dos DCs.
- [ ] Informar a URL da API (8089 do search head ou do balanceador do cluster) e a URL do HEC (8088).

**Time de AD**
- [ ] Criar a **OU de teste** com usuários de teste (homologação) e decidir as **OUs permitidas** de produção.
- [ ] Rodar o `Prepare-IdentityAgent.ps1` (cria a gMSA `gmsa-resp-ad` e delega só `userAccountControl` de usuários nas OUs permitidas).
- [ ] Pôr o SID da gMSA em *Log on as a batch job* na GPO do servidor do agente.
- [ ] Definir a lista de **contas protegidas** além das que o agente já recusa sozinho (administradores, `adminCount=1`, grupos privilegiados, contas embutidas): contas de serviço, contas VIP, contas de emergência.

**Time de estações (SCCM/Intune)**
- [ ] Criar o pacote do agente do computador: o `ApprovedResponseAgent.ps1` (vem dentro do app, em `agent/`) e o `agent-cred.json` (usuário, senha e token HEC daquele grupo ou máquina). Comando de instalação e regra de detecção no [README do agente](../produto/soc_response_defender/agent/README.md). O instalador apaga o `agent-cred.json` logo depois de ler.
- [ ] Deixar o pacote legível só pelos administradores da distribuição.
- [ ] Atualizações: o mesmo pacote com o script novo e o comando `-Upgrade`.

**Time de rede**
- [ ] Liberar, só de saída a partir das máquinas dos agentes: HTTPS para o search head (8089) e para o HEC (8088). Nenhuma porta de entrada.
- [ ] Do servidor do agente de identidade para os DCs: AD Web Services (9389), LDAP e Kerberos (normalmente já liberados na rede interna).

**Segurança da informação e mudanças**
- [ ] Aprovar quem pode aprovar resposta (papel `approved_response_analyst`).
- [ ] Aprovar as OUs, os caminhos de arquivo e as contas protegidas.
- [ ] Decidir a granularidade das credenciais do agente do computador: um usuário e um token por máquina (menor privilégio) ou por grupo de distribuição (mais fácil; ver o README do agente).
- [ ] Aprovar a troca periódica das senhas dos usuários dos agentes e dos tokens HEC.

## 3. Homologação, passo a passo

Cada passo tem como validar. Não avance sem a validação.

1. **Pacote:** gerar com `python produto/soc_response_defender/build.py` (sai em `produto/soc_response_defender/dist/`, com o AppInspect rodando junto) e conferir o SHA-256 do `.tgz` e dos `.ps1` antes de entregar ao time do Splunk e aos servidores.
   *Validação:* AppInspect com 0 reprovações.
2. **App e índice:** instalar o app nos search heads e criar o índice nos indexadores.
   *Validação:* *Apps* lista "SOC Response for Defender"; `| eventcount index=approved_response` não dá erro.
3. **Configuração:** abrir o app → página **Configuration** → índice `approved_response` e *Identity agent host* = nome do servidor do agente de identidade.
   *Validação:* a página mostra "Saved".
4. **Usuários, tokens e papéis** (seção 2).
   *Validação:* em *Settings → Users*, cada usuário de agente tem só o papel `approved_response_agent`; em *HTTP Event Collector*, cada token só tem o índice `approved_response`. O login de verdade é validado no passo 6 (o `agent.log` não pode ter 401).
5. **AD:** `Prepare-IdentityAgent.ps1`; no servidor do agente, `Install-ADServiceAccount gmsa-resp-ad` e `Test-ADServiceAccount gmsa-resp-ad`.
   *Validação:* `Test-ADServiceAccount` devolve `True`.
6. **Agente de identidade:** instalar com `-Role Identity`, `-AllowedOu` = OU de teste e `-ProtectedAccount` (lista do AD). Sem `-SkipCertificateCheck`: se o certificado não for confiável, instalar a CA da empresa no servidor.
   *Validação:* depois de 1 minuto, o `agent.log` não mostra erro.
7. **Agente do computador:** instalar com `-Role Endpoint` em 1 ou 2 estações de teste, já pelo SCCM/Intune com o `-CredentialFile` (o mesmo jeito que vai para produção).
   *Validação:* `agent.log` sem erro.
8. **Testes de aceite** (seção 4).
9. **Registrar** o resultado (o que passou, o que falhou, versões) e pedir a aprovação para produção.

## 4. Testes de aceite

Rode com um analista que tem o `approved_response_analyst` e outro que **não** tem.

| # | Teste | Resultado esperado |
|---|---|---|
| 1 | Desativar um usuário de teste da OU permitida, pelo finding, com o formulário vazio | Nota "request sent" e depois **Completed** no finding e na investigation; o AD registra o 4725 feito pela gMSA; o painel mostra quem aprovou |
| 2 | Reativar o mesmo usuário | **Completed**; o AD registra o 4722 |
| 3 | Desativar uma conta administrativa | **Rejected** (privileged group ou adminCount=1); a conta continua ativa |
| 4 | Desativar uma conta fora da OU permitida | **Rejected** (outside the allowed OUs) |
| 5 | Desativar uma conta de `-ProtectedAccount` | **Rejected** (protected account) |
| 6 | Quarentena de um arquivo inofensivo em `Downloads` da estação de teste | **Completed**; o arquivo vai para `C:\ProgramData\ApprovedResponse\Quarantine\<pedido>` |
| 7 | Restaurar o mesmo arquivo | **Completed**, com o SHA-256 conferido |
| 8 | Quarentena de um arquivo fora de `Downloads` | Recusada pela ação ("file outside the allowed paths") |
| 9 | Analista **sem** o papel roda uma ação | A ação falha com "refused: ... needs the approved_response_analyst role"; nada é gravado na fila e nada chega ao agente |
| 10 | Rodar de novo a mesma ação no mesmo finding | Novo pedido, novo resultado; o agente não repete o pedido anterior |
| 11 | Agente parado (tarefa desativada) | Nota "waiting for the agent"; ao religar, o resultado aparece no painel |
| 12 | Um usuário qualquer grava um evento `approved_response:request` direto no índice (pela API `receivers/simple`) | O agente **ignora**: ele só lê a fila do KV Store |

## 5. Produção gradual

1. **Começo restrito:** uma OU de usuários comuns e um grupo pequeno de estações; poucos aprovadores.
2. **Acompanhar** por algumas semanas: painel *Response audit*, `agent.log`, eventos 4722/4725.
3. **Ampliar** as OUs e as estações só com nova aprovação de mudança.
4. **Rotina:** trocar senhas e tokens dos agentes; revisar quem tem o `approved_response_analyst`; revisar a lista de contas protegidas.

## 6. Como voltar atrás

- **Parar tudo na hora:** desativar a tarefa agendada "Approved Response Agent" nos servidores (ou desativar os usuários dos agentes no Splunk). As ações continuam gravando pedidos, mas ninguém executa.
- **Desfazer uma ação:** *enable AD user* e *restore file from quarantine*. Arquivos que o Defender pôs em quarentena são restaurados pelo próprio Defender.
- **Remover:** `ApprovedResponseAgent.ps1 -Uninstall` em cada máquina (restaurar antes os arquivos em quarentena), desinstalar o app, apagar usuários, tokens, a gMSA e a delegação (`dsacls <OU> /R <conta>`).

## 7. Diferenças em relação ao laboratório

| Laboratório | Empresa |
|---|---|
| Um search head, que também indexa e recebe o HEC | Search heads, indexadores e HEC separados: índice criado nos indexadores, URL da API ≠ URL do HEC |
| Certificado autoassinado (`-SkipCertificateCheck` em alguns testes) | Certificado da empresa; **nunca** `-SkipCertificateCheck` |
| Agente de identidade no próprio DC | De preferência, num servidor de gerência com RSAT |
| Senhas digitadas na VM pelo dono do laboratório | Credenciais dos agentes sob o processo de cofre de senhas da empresa |

## 8. Pendências conhecidas

- Aprovadores conseguem gravar na fila direto pela API (é assim que a ação grava). Eles já são autorizados, as travas do agente valem e o `_audit` do Splunk registra; por isso o papel deve ficar só com o grupo de aprovadores.
- Ações do **Defender for Endpoint pela API** (isolar, indicadores, Live Response): dependem do tenant (Fase 4 do roadmap).
- Instalação em massa: o `-CredentialFile` e o `-Upgrade` foram testados no laboratório, mas não por um SCCM/Intune de verdade; a homologação valida isso.
- Quem consegue gravar no índice (o `receivers/simple` aceita qualquer usuário) pode forjar um **resultado** com o ID de um pedido pendente e fazer o agente pular esse pedido. Isso só **nega** a ação, nunca executa algo não aprovado, e o ID é aleatório e só é visto por quem busca no índice (analistas e agentes). Os eventos 4722/4725 do AD mostram se a mudança aconteceu de fato.
- O teste 3 do laboratório não isolou a trava de grupos privilegiados (a conta também estava na lista de protegidas). Na homologação, use uma conta de teste que esteja num grupo privilegiado **e** dentro da OU permitida, fora da lista de protegidas.

## Anexo A. Como fazer cada configuração (referência)

Use os nomes da empresa no lugar dos exemplos (`resp_agente_ws01`, `gmsa-resp-ad`, `MGMT01`). Senhas e tokens são digitados na tela ou guardados no cofre da empresa: nunca em arquivos, chamados ou e-mail.

### A.1 Splunk

| O quê | Pela tela (Splunk Web) | Conferir |
|---|---|---|
| Papel de aprovador | *Settings → Roles → New Role* (por exemplo `soc_aprovador`) → aba *1. Inheritance*: marcar o papel do ES do analista (por exemplo `ess_analyst`) **e** `approved_response_analyst`. Dar esse papel só ao grupo de aprovadores | O analista aprova, e quem não está no grupo recebe "refused" (teste 9) |
| Usuário de cada agente | *Settings → Users → New User*: nome `resp_agente_<máquina>`, **só** o papel `approved_response_agent` (desmarcar `user`), **desmarcar** *Require password change on first login* | O usuário entra pela API: `agent.log` sem 401 |
| Token HEC de cada agente | *Settings → Data inputs → HTTP Event Collector → New Token*: nome `resp-agente-<máquina>`; em *Input Settings*, índice permitido **só** `approved_response`, e ele também como índice padrão | `agent.log` sem 403 no HEC |
| HEC ligado em HTTPS | *Settings → Data inputs → HTTP Event Collector → Global Settings*: *All Tokens* = Enabled, *Enable SSL* marcado | `https://<hec>:8088/services/collector/health` responde |
| Configuração do app | Abrir o app **SOC Response for Defender** → *Configuration*: índice e *Identity agent host* | "Saved" |
| Eventos do AD no painel | *Settings → Advanced search → Search macros* → `approved_response_ad_events`: trocar `index=*` pelo índice de Segurança dos DCs | O painel mostra os 4722/4725 |

Conferência pela busca (como admin):

```
| rest /services/authorization/roles splunk_server=local
| search title=approved_response_*
| table title capabilities imported_capabilities srchIndexesAllowed
```

O `approved_response_agent` deve mostrar só `search`, e o `approved_response_analyst`, nenhuma capability.

```
| rest /services/authentication/users splunk_server=local
| search roles=approved_response_agent
| table title roles
```

Cada usuário de agente deve ter **só** o papel `approved_response_agent`.

### A.2 Active Directory (servidor de gerência `MGMT01`)

```powershell
# 1. Como administrador do domínio (num DC ou numa máquina com RSAT), uma vez
.\Prepare-IdentityAgent.ps1 -AgentComputer MGMT01 `
    -AllowedOu 'OU=Usuarios Teste,DC=empresa,DC=local' `
    -ServiceAccountOu 'OU=Contas de Servico,DC=empresa,DC=local'
#    Mostra o SID da gMSA. Se a floresta não tiver chave KDS: -CreateKdsRootKey (e esperar a replicação)

# 2. GPO do MGMT01: Computer Configuration > Policies > Windows Settings > Security Settings >
#    Local Policies > User Rights Assignment > "Log on as a batch job" -> acrescentar a gMSA

# 3. No MGMT01, como administrador
Install-ADServiceAccount gmsa-resp-ad
Test-ADServiceAccount gmsa-resp-ad          # precisa devolver True

# 4. Conferir a delegação (só userAccountControl de objetos user)
dsacls 'OU=Usuarios Teste,DC=empresa,DC=local' | Select-String gmsa-resp-ad
```

Opcional: para o agente conferir os grupos aninhados pelo `tokenGroups`, ponha a gMSA no grupo *Windows Authorization Access Group*.

### A.3 Agentes

```powershell
# Agente de identidade, no MGMT01 (pede usuário, senha e token)
.\ApprovedResponseAgent.ps1 -Install -Role Identity `
    -SplunkApiUrl https://<search head ou balanceador>:8089 -HecUrl https://<hec>:8088 `
    -AllowedOu 'OU=Usuarios Teste,DC=empresa,DC=local' -RunAs 'EMPRESA\gmsa-resp-ad$' `
    -ProtectedAccount 'adm.*','svc.*','break.glass*'

# Conferir depois de 1 a 2 minutos
Get-ScheduledTask 'Approved Response Agent' | Select-Object TaskName, State
Get-Content C:\ProgramData\ApprovedResponse\agent.log -Tail 20
Get-Content C:\ProgramData\ApprovedResponse\config.json
```

O comando do SCCM/Intune para o agente do computador, a regra de detecção e o `-Upgrade` estão no [README do agente](../produto/soc_response_defender/agent/README.md#unattended-install-and-upgrade-sccm-intune-gpo).
