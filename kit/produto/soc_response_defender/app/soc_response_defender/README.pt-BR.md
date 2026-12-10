# SOC Response Actions for Microsoft Defender

Versão 1.0.0 · Autor SOTEEERO · Licença Apache 2.0 · English: [README.md](README.md)

Microsoft e Microsoft Defender são marcas do grupo Microsoft. Este app não tem ligação com a Microsoft nem é endossado por ela.

## Sumário

1. [Visão geral](#visão-geral)
2. [Compatibilidade](#compatibilidade)
3. [Arquitetura](#arquitetura)
4. [Instalação](#instalação)
5. [Configuração](#configuração)
6. [Agente de resposta](#agente-de-resposta)
7. [Como usar as ações](#como-usar-as-ações)
8. [Modelo de segurança](#modelo-de-segurança)
9. [Dados gravados](#dados-gravados)
10. [Solução de problemas](#solução-de-problemas)
11. [Atualizar e desinstalar](#atualizar-e-desinstalar)
12. [Limitações conhecidas](#limitações-conhecidas)
13. [Notas da versão](#notas-da-versão)
14. [Suporte e licença](#suporte-e-licença)

## Visão geral

O SOC Response Actions for Microsoft Defender acrescenta quatro **ações de adaptive response** ao **Splunk Enterprise Security** (ES 8.x, findings e investigations). O analista **aprova** a resposta no finding, e um **agente** pequeno na máquina alvo executa a ação com as próprias travas. É o agente que vai buscar os pedidos no Splunk. O resultado volta como **nota no finding e na investigation**, e cada passo aparece num painel de auditoria.

| Ação | O que faz | Onde roda | Como desfazer |
|---|---|---|---|
| **SOC Response: disable AD user** | Desativa uma conta de usuário do Active Directory | Agente de identidade (servidor de gerência com RSAT ou controlador de domínio) | enable AD user |
| **SOC Response: enable AD user** | Reativa a conta | Agente de identidade | — |
| **SOC Response: quarantine file** | Pede ao Microsoft Defender Antivirus que examine o arquivo; se o Defender não o remover, move o arquivo para a pasta de quarentena do agente | Agente do computador (Windows) | restore file |
| **SOC Response: restore file from quarantine** | Devolve um arquivo que o próprio agente pôs em quarentena, depois de conferir o SHA-256 | Agente do computador | — |

O que o diferencia:

- **Aprovação humana registrada.** Rodar a ação já é a aprovação. O usuário do Splunk do analista fica gravado no pedido, nas notas e no painel.
- **O Splunk nunca entra nas máquinas** e não guarda senha de administrador. Os agentes buscam os próprios pedidos por HTTPS.
- **Travas dos dois lados.** A ação confere o alvo antes de gravar o pedido. O agente confere de novo com a própria lista permitida (OUs, caminhos, contas protegidas e privilegiadas) e recusa o que estiver fora dela.
- **Menor privilégio desde o desenho.** Um usuário do Splunk e um token HEC por agente, presos a um único índice. No agente de identidade, uma gMSA que só pode alterar o `userAccountControl` das OUs permitidas.
- **Sem repetição.** O agente nunca executa o mesmo pedido duas vezes, mesmo que o finding seja reprocessado.

**Onde entra o Microsoft Defender:** as ações de arquivo rodam em computadores Windows protegidos pelo **Microsoft Defender Antivirus**. Antes da quarentena, o agente pede ao Defender que examine o arquivo (`Start-MpScan`). Se o Defender detectar a ameaça, vale a quarentena do próprio Defender, e a restauração nunca mexe em arquivos que o Defender pôs em quarentena. Esta versão **não** chama a API do Microsoft Defender for Endpoint (isolamento de máquina, indicadores, Live Response).

## Compatibilidade

| Componente | Suportado | Testado |
|---|---|---|
| Splunk Enterprise | 9.1 ou mais novo | 10.4.4 |
| Splunk Enterprise Security | 8.x (findings e investigations do Mission Control) | 8.8.0 |
| Splunk Cloud Platform | Deve funcionar (o app passa nas checagens de nuvem do AppInspect) | Não testado |
| Implantação | Search head único, busca distribuída, cluster de search heads | Search head único |
| Python | Python 3 (`python.required = 3.13, 3.14`, com `python.version = python3` para versões antigas do Splunk) | 3.13 (Splunk 10.4) |
| Agente de resposta | Windows PowerShell 5.1 no Windows 10/11 e no Windows Server 2016 ou mais novo | Windows 11 Enterprise, Windows Server 2025 |
| Agente de identidade | Módulo Active Directory do RSAT; qualquer nível funcional de domínio com suporte a gMSA | Domínio Windows Server 2025 |
| Agente do computador | Microsoft Defender Antivirus (opcional: sem ele, o arquivo só é movido para a quarentena) | Defender Antivirus no Windows 11 |
| Navegador | Qualquer navegador suportado pelo Splunk Web | — |

Instale o app **só nos search heads**. Ele não tem inputs, então não precisa estar nos indexadores, nos heavy forwarders nem nos universal forwarders. O único índice que ele usa precisa existir nos indexadores (veja [Instalação](#instalação)).

## Arquitetura

```
 Analista (Splunk ES)                    Splunk                                Máquina alvo
 ────────────────────                    ──────                                ────────────
 1. Roda "SOC Response: ..."  ──►  2. A ação confere o alvo,
    num finding (= aprovação)          grava o PEDIDO na fila do KV
                                       Store (só aprovadores gravam)
                                       e anota "pedido enviado"
                                                                  ◄── 3. O agente (a cada minuto) lê
                                                                         os próprios pedidos da fila
                                                                         (só leitura)
                                                                      4. Aplica as travas e executa
                                                                         a ação (AD ou arquivo)
                                   5. O RESULTADO chega ao índice ◄──    e envia o resultado com o
                                                                         próprio token HEC
 6. Nota do resultado no      ◄──  A ação (esperando até
    finding e na investigation      wait_seconds) grava a nota
```

Fluxos de rede (todos abertos pelo agente, em HTTPS):

| De | Para | Porta | Para quê |
|---|---|---|---|
| Máquina do agente | Search head (ou o balanceador do cluster de search heads) | 8089 (gerência) | Entrar, ler os próprios pedidos (KV Store) e conferir os já respondidos |
| Máquina do agente | HEC (indexadores ou heavy forwarder) | 8088 (HEC) | Gravar o resultado |
| Agente de identidade | Controladores de domínio | LDAP/Kerberos (AD Web Services 9389) | Ler e alterar a conta |

Não é preciso abrir nenhuma conexão de entrada nas máquinas dos agentes.

## Instalação

### 1. Instalar o app nos search heads

- **Splunk Enterprise com um search head:** *Apps → Find more apps* e procure o app, ou *Apps → Manage Apps → Install app from file* com o pacote do Splunkbase. Não precisa reiniciar.
- **Cluster de search heads:** coloque o app em `$SPLUNK_HOME/etc/shcluster/apps/` no deployer e rode `splunk apply shcluster-bundle`. A configuração do app (`approved_response.conf`) é replicada no cluster.
- **Splunk Cloud Platform:** instale por *Apps → Find more apps* ou peça ao suporte da Splunk.

### 2. Criar o índice da caixa de correio

O app usa um índice, por padrão `approved_response`, para os resultados, a cópia de auditoria dos pedidos e as marcas de nota (a fila de pedidos em si é uma coleção do KV Store que vem com o app). O volume é mínimo: um ou dois eventos pequenos por ação.

- **Splunk Enterprise com uma instância só:** o app traz o `indexes.conf`, então o índice é criado na instalação.
- **Implantação distribuída:** crie o mesmo índice nos indexadores (pelo bundle do cluster manager ou por `indexes.conf` em cada indexador). O `indexes.conf` do app só cria o índice no search head.
- **Splunk Cloud Platform:** crie o índice pelo Admin Config Service ou em *Settings → Indexes*.

Dá para usar outro nome: configure-o na página Configuration (passo 5) e em cada agente (`-Index`).

### 3. Dar aos analistas permissão de rodar as ações

O app cria o papel **`approved_response_analyst`**. Acrescente esse papel (por herança) aos papéis dos analistas que podem aprovar respostas. Ele dá só:

- escrita na fila de pedidos, a coleção do KV Store `approved_response_requests` (definida no `metadata/default.meta` do app). **É isso que torna a aprovação obrigatória:** os agentes só leem pedidos dessa coleção, e só esse papel e os administradores gravam nela;
- busca no índice da caixa de correio, para a ação esperar o resultado do agente.

Ele não dá nenhuma capability (as capabilities que o Splunk dá por padrão a papéis novos vêm desligadas). Quem não tem esse papel ainda vê as ações, mas a ação para com "refused: ... needs the approved_response_analyst role" e nada chega a nenhum agente. Se usar outro nome de índice, acrescente-o aos índices permitidos do papel.

### 4. Ligar o HTTP Event Collector

Ligue o HEC (*Settings → Data inputs → HTTP Event Collector → Global Settings*) na instância que vai receber os resultados dos agentes (indexadores, heavy forwarder ou a instância única). Use HTTPS, com um certificado em que as máquinas dos agentes confiem.

### 5. Configurar o app

Abra o app (**SOC Response for Defender**). Na primeira vez, o Splunk abre a página **Configuration**. Veja [Configuração](#configuração).

### 6. Instalar os agentes de resposta

Veja [Agente de resposta](#agente-de-resposta).

## Configuração

Página **Configuration** (só `admin` e `sc_admin` salvam; os valores vão para `local/approved_response.conf`):

| Opção | Padrão | Descrição |
|---|---|---|
| Mailbox index | `approved_response` | Índice dos pedidos e dos resultados. Precisa existir, e todos os agentes precisam usar o mesmo nome. Ao salvar, a macro `approved_response_index`, usada pelo painel, também é atualizada |
| Identity agent host | (vazio) | Nome da máquina do agente que executa as ações do Active Directory. Obrigatório para desativar e reativar usuário, a não ser que o analista preencha o campo *Agent* |
| Wait for the agent (seconds) | `150` | Quanto tempo a ação espera o resultado antes de anotar "aguardando" (0 a 600). O agente consulta a cada minuto, então mantenha acima de 60 |
| Allowed file paths | `C:\Users\<usuário>\Downloads\<arquivo>` | Expressão regular dos arquivos que a quarentena e a restauração aceitam. O agente confere a própria lista de novo |
| Investigation ID format | `^[A-Z]{1,10}-\d{1,10}$` | Formato aceito no campo opcional *Investigation* |

Opcional, em *Settings → Advanced search → Search macros*:

- `approved_response_ad_events`: eventos de Segurança do Windows 4722 (reativada) e 4725 (desativada), usados pelo painel para confirmar o que o AD registrou. Troque o `index=*` pelo índice com os logs de Segurança dos seus controladores de domínio. Funciona com o Splunk Add-on for Microsoft Windows e com eventos em XML.

A lista completa das opções está em `README/approved_response.conf.spec`.

## Agente de resposta

O agente é um script PowerShell só, o `ApprovedResponseAgent.ps1`, que roda como tarefa agendada a cada minuto. Ele vem dentro do pacote do app, em `$SPLUNK_HOME/etc/apps/soc_response_defender/agent/` (copie de lá para cada máquina do agente), junto com o `Prepare-IdentityAgent.ps1` (preparação do AD) e um README próprio.

| Papel | Ações | Roda como | Precisa de |
|---|---|---|---|
| `Identity` | disable_user, enable_user | Uma gMSA que só pode gravar o `userAccountControl` dos usuários das OUs permitidas | Módulo Active Directory do RSAT; a máquina configurada em *Identity agent host* |
| `Endpoint` | quarantine_file, restore_file | SYSTEM | Microsoft Defender Antivirus (opcional) |

Para cada máquina com agente:

1. No Splunk, crie um **usuário** só com o papel `approved_response_agent` (só busca, só no índice da caixa de correio; tire o papel padrão `user`). Não exija a troca de senha no primeiro login: o agente entra pela API.
2. Crie um **token HEC** para esse agente, com o índice da caixa de correio como único índice permitido e como índice padrão.
3. Só no papel Identity: rode uma vez o `Prepare-IdentityAgent.ps1` como administrador do domínio, para criar a gMSA e a delegação mínima, e ponha a gMSA em *Log on as a batch job* na máquina do agente.
4. Instale o agente como administrador na máquina. Ele pede o usuário do Splunk, a senha e o token HEC (ou lê de um `-CredentialFile`, na instalação sem perguntas) e guarda tudo criptografado com DPAPI (escopo da máquina) em `C:\ProgramData\ApprovedResponse`, pasta que só SYSTEM, os administradores e a conta da tarefa leem.

```powershell
# Agente de identidade (servidor de gerência com RSAT)
.\ApprovedResponseAgent.ps1 -Install -Role Identity `
    -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://hec.example.com:8088 `
    -AllowedOu 'OU=Users,OU=Corp,DC=example,DC=com' -RunAs 'EXAMPLE\gmsa-resp-ad$'

# Agente do computador (cada computador Windows)
.\ApprovedResponseAgent.ps1 -Install -Role Endpoint `
    -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://hec.example.com:8088
```

Confira o `C:\ProgramData\ApprovedResponse\agent.log` depois de um minuto. Todas as opções estão no README do agente.

**Muitos computadores (SCCM, Intune, GPO):** a ferramenta de distribuição roda a instalação como SYSTEM, sem ninguém na tela; use o `-CredentialFile`, um arquivo JSON `{"user": "...", "password": "...", "hec": "..."}` que o instalador lê, protege com DPAPI e apaga na hora (mesmo se der erro). Deixe esse arquivo só dentro do pacote de distribuição, que só os administradores da distribuição leem. Decida a granularidade com a segurança: um usuário do Splunk e um token HEC por máquina é o menor privilégio; um por grupo de distribuição (site, coleção) é mais fácil de manter, mas uma credencial roubada leria os pedidos daquele grupo e poderia gravar resultados em nome das máquinas dele (nunca criar pedidos: o agente não grava na fila). Atualizações: `.\ApprovedResponseAgent.ps1 -Upgrade` reaproveita a configuração, a conta da tarefa e a credencial instaladas.

```powershell
# Comando de instalação do app Win32 do Intune / do SCCM (o pacote traz o script e o agent-cred.json)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ApprovedResponseAgent.ps1 -Install -Role Endpoint `
    -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://hec.example.com:8088 -CredentialFile .\agent-cred.json
# Regra de detecção: o arquivo C:\ProgramData\ApprovedResponse\config.json existe (e contém "version": "1.0.0")
```

## Como usar as ações

1. No ES, abra um finding (no *Analyst queue* ou dentro de uma investigation) e escolha **Run adaptive response actions**. No ES 8.8, as ações rodam no finding, não na investigation.
2. Escolha uma ação **SOC Response**. Deixe o formulário **vazio** para usar os campos do próprio finding:

| Campo | Vazio significa | Preencha para |
|---|---|---|
| User (ações de usuário) | o campo `user` do finding (aceita `DOMINIO\usuario` e `usuario@dominio`) | agir sobre outra conta; um aviso entra na nota |
| File (ações de arquivo) | o campo `file_path` do finding | agir sobre outro arquivo; um aviso entra na nota |
| Agent | ações de usuário: a opção *Identity agent host*; ações de arquivo: o campo `dest` do finding | mandar o pedido para outro agente |
| Investigation | a investigation do finding | anotar também numa investigation à qual o finding não está ligado |

3. Na hora, o finding recebe a nota **"request sent to the agent"**, com quem aprovou.
4. Em um ou dois minutos, a nota do resultado chega ao finding e à investigation: **Completed**, **Rejected** (uma trava recusou, com o motivo) ou **Failed** (com o erro), mais a conta que executou na máquina.

O painel **Response audit** (menu do app) lista cada pedido com o resultado, quem aprovou, a origem, a máquina, a conta que executou, o tempo até o resultado, se a nota foi gravada, os avisos e a confirmação pelo AD (4722/4725 e se foi a conta do agente).

## Modelo de segurança

| Controle | Como funciona |
|---|---|
| Aprovação humana | Só uma pessoa rodando a ação cria um pedido. O aprovador é o usuário do Splunk da sessão; não dá para digitá-lo no formulário |
| Quem aprova | Só papéis que herdam o `approved_response_analyst` gravam na fila de pedidos (coleção do KV Store `approved_response_requests`), e os agentes só leem pedidos dali. Eventos gravados no índice (qualquer um com acesso ao `receivers/simple` grava eventos) nunca são executados. Use os papéis do Splunk para separar quem investiga de quem aprova |
| Listas permitidas | A ação limita caminhos de arquivo e formatos de ID. O agente limita OUs e caminhos e recusa contas embutidas (RID 500/501/502/503, krbtgt), `adminCount=1`, membros de grupos privilegiados (conferidos pelo SID, inclusive grupos aninhados, em qualquer idioma) e as contas de `-ProtectedAccount` |
| Menor privilégio | Agente: papel do Splunk só com `search` num índice (as capabilities padrão do Splunk, como `run_collect`, vêm desligadas) e só leitura na fila; um usuário e um token HEC por máquina (ou por grupo de distribuição). Identidade: gMSA só com `userAccountControl` nos usuários das OUs permitidas, sem troca de senha e sem mexer em grupos. O Splunk não guarda credencial das máquinas |
| Papel por agente | O agente só executa as ações do próprio papel, e só pedidos endereçados ao nome da própria máquina |
| Sem repetição | O agente pula pedidos já respondidos (o `done.txt` local e os resultados no índice) |
| Transporte | HTTPS; o agente verifica o certificado por padrão. `-SkipCertificateCheck` é só para laboratório |
| Credenciais | Guardadas na máquina do agente com DPAPI (escopo da máquina), numa pasta restrita a SYSTEM, administradores e a conta da tarefa. Nada fica no Splunk nem no app |
| Auditoria | Pedido (cópia de auditoria), resultado e marca de nota são eventos indexados; a fila guarda cada pedido por 90 dias; o `_audit` do Splunk registra cada chamada REST; os eventos 4722/4725 do AD confirmam a mudança de forma independente |

Recomendações para produção: deixe o índice da caixa de correio restrito aos papéis de analista e de agente; troque periodicamente as senhas dos agentes e os tokens HEC; acompanhe o `agent.log` e o painel; nunca instale o agente do computador em máquinas que não devem receber ações de arquivo.

## Dados gravados

Índice: `approved_response` (configurável). Os campos são extraídos do JSON (`KV_MODE = json`).

| Sourcetype | Quem grava | Campos principais |
|---|---|---|
| `approved_response:request` | a ação, com a sessão do analista (cópia de auditoria, quando der: a fila é o KV Store) | `request_id`, `action`, `target`, `agent`, `approved_by`, `approved_by_name`, `approved_at`, `alert_id`, `finding_id`, `investigation`, `investigation_guid`, `warning`, `origin` |
| `approved_response:result` | o agente, com o token HEC dele | `request_id`, `status` (Completed, Rejected, Failed), `detail`, `action`, `target`, `approved_by`, `agent`, `account`, `agent_version` |
| `approved_response:note` | a ação | `request_id`, `notes` (onde a nota do resultado foi gravada) |

Exemplo: todas as ações dos últimos 7 dias, com o resultado.

```
`approved_response_index` sourcetype="approved_response:*" earliest=-7d
| stats values(action) as action values(target) as target values(approved_by) as approved_by
        values(status) as status values(account) as account by request_id
```

Coleção do KV Store `approved_response_requests` (a fila de pedidos): os mesmos campos do `approved_response:request`, mais o `created` (epoch). A ação apaga os pedidos com mais de 90 dias.

Objetos que o app traz: as macros `approved_response_index` e `approved_response_ad_events`; os painéis *Response audit* e *Configuration*; os papéis `approved_response_agent` e `approved_response_analyst`; a coleção do KV Store; 4 alert actions e os formulários delas. Sem buscas agendadas, sem inputs e sem lookups.

## Solução de problemas

| Sintoma | Causa provável e correção |
|---|---|
| As ações não aparecem no finding | O app não está instalado naquele search head, ou está desativado. Em cluster, confira o bundle do deployer |
| Nota "waiting for the agent" | O agente não respondeu dentro do *wait_seconds*. Veja o `agent.log` na máquina; o resultado ainda aparece no painel. Causas comuns: nome da máquina diferente do pedido (campo `agent`), tarefa agendada parada, firewall para 8089/8088 |
| A ação falha com "refused: ... needs the approved_response_analyst role" | Os papéis do analista não herdam o `approved_response_analyst`, então a sessão não grava na fila de pedidos |
| `agent.log`: 403 ou 404 ao ler a fila | O usuário do agente não tem o papel `approved_response_agent`, ou o KV Store está desligado no search head |
| "no identity agent" | Configure *Identity agent host* na página Configuration ou preencha o campo *Agent* |
| "file outside the allowed paths" | O caminho não bate com *Allowed file paths*; ajuste a expressão regular se o caminho for legítimo |
| Resultado **Rejected** | Uma trava recusou o alvo; o motivo está na nota (conta protegida, fora das OUs, grupo privilegiado, caminho não permitido, ação fora do papel do agente) |
| `agent.log`: 401 no login | Usuário ou senha errados, o usuário ainda com "trocar senha no próximo login", ou sem o papel `approved_response_agent`. Reinstale sem `-KeepCredential` para digitar de novo |
| `agent.log`: 403 no HEC | O token não pode gravar no índice da caixa de correio |
| `agent.log`: erro de certificado | Instale a CA do Splunk na máquina. Use `-SkipCertificateCheck` só em laboratório |
| `agent.log`: "tokenGroups not readable" | A gMSA não lê o `tokenGroups`; o agente passa a usar os grupos diretos. Dê leitura ou ponha a conta no *Windows Authorization Access Group* |
| Agente de identidade: "Access is denied" ao desativar | A gMSA não tem permissão de gravar o `userAccountControl` naquela OU; rode o `Prepare-IdentityAgent.ps1` para ela |
| As notas não aparecem na investigation | O finding não está ligado a uma investigation; preencha o campo *Investigation* |

Logs: a ação grava em `index=_internal sourcetype=splunkd component=sendmodalert action="approved_response_*"` e no search log da ação; o agente grava em `C:\ProgramData\ApprovedResponse\agent.log`.

## Atualizar e desinstalar

- **Atualizar o app:** instale o pacote novo marcando *Upgrade app* (ou troque no deployer). A configuração em `local/` é mantida.
- **Atualizar o agente:** rode o script novo com `-Upgrade` (reaproveita a configuração instalada, a conta da tarefa e a credencial criptografada).
- **Desinstalar o agente:** `.\ApprovedResponseAgent.ps1 -Uninstall` remove a tarefa agendada e a credencial e mantém o log e a pasta de quarentena (restaure antes os arquivos em quarentena).
- **Desinstalar o app:** remova em *Manage Apps* ou de `etc/apps`. O índice e os dados ficam até você apagá-los; apague os usuários dos agentes, os tokens HEC e a gMSA se não forem mais usados.

## Limitações conhecidas

- Aprovadores conseguem gravar na fila direto pela API REST (é assim que a ação grava). Eles já são aprovadores autorizados, as travas do agente continuam valendo e o `_audit` registra a chamada; dê o `approved_response_analyst` só a quem pode aprovar respostas.
- A cópia de auditoria do pedido no índice é feita quando der: se o ambiente não deixar a sessão do analista gravar pelo `receivers/simple`, o pedido funciona do mesmo jeito e o resultado do agente traz o aprovador.
- O resultado chega em um ou dois minutos (o agente consulta a cada minuto).
- Só há agente para Windows. Linux e macOS não são suportados.
- Não chama a API do Microsoft Defender for Endpoint (isolamento, indicadores, Live Response); fica para uma versão futura.
- Os response templates (aba *Response* da investigation) descrevem os passos, mas só o Splunk SOAR roda uma ação a partir de uma tarefa do template.

## Notas da versão

### 1.0.0

- Primeira versão pública: quatro ações de adaptive response (desativar e reativar usuário do AD, quarentena e restauração de arquivo), página Configuration, painel *Response audit*, papéis `approved_response_agent` e `approved_response_analyst`.
- Agente de resposta genérico (papéis Identity e Endpoint) e script de preparação do AD com gMSA e delegação mínima.
- Fila de pedidos numa coleção do KV Store que só aprovadores gravam (o agente nunca executa eventos do índice), instalação do agente sem perguntas (`-CredentialFile`) e `-Upgrade`.
- Passa no Splunk AppInspect (modo precert, checagens de nuvem e todas as outras) sem reprovações.

## Suporte e licença

- Autor: SOTEEERO. Suporte por melhor esforço, pelo contato da página do app no Splunkbase.
- Copyright 2026 SOTEEERO. Licença Apache 2.0 ([LICENSE.txt](LICENSE.txt)).
- O app não envia dados para fora da sua implantação do Splunk e não coleta telemetria.
