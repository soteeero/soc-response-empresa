# Roadmap: do laboratório KIRO ao ambiente real

Plano para levar ao ambiente da empresa o que foi validado no laboratório: detecções no Splunk ES (endpoint e identidade), findings virando investigations com custom fields, e **resposta disparada de dentro do ES**, com aprovação humana, menor privilégio, notas automáticas e auditoria. Revisado em 15/11/2026, com o laboratório funcionando de ponta a ponta para identidade (AD) e arquivo.

Cada fase termina com um **critério de pronto**. Não avance para a próxima sem ele.

**Para instalar o app de resposta (`produto/soc_response_defender`) na empresa**, siga o guia prático [`implantacao-empresa.md`](implantacao-empresa.md): pedidos para cada time, homologação passo a passo, testes de aceite e como voltar atrás.

## O que o laboratório provou e como isso vira no ambiente real

| No laboratório | No ambiente real |
|---|---|
| Logs do Defender Antivirus e do PowerShell pelo Universal Forwarder (`kiro_win`) | Alertas e incidentes do **Defender for Endpoint pela API da nuvem** (add-on oficial). Forwarder só para logs do Windows que a empresa já coleta |
| Log de Segurança do DC pelo forwarder (`kiro_ad`), com auditoria de falhas ligada | Mesmo desenho nos DCs da empresa (ou o que já existe), **conferindo a auditoria de falhas** (Kerberos e validação de credenciais) |
| 7 detecções KIRO (Defender, script em Downloads, força bruta, Kerberoasting, grupo privilegiado) | Mesmas ideias, com limites e listas de exceção de produção, sobre os dados reais |
| Todo finding vira investigation; regra de agregação por `alert_id` | Igual, mais regras por usuário e por arquivo onde fizer sentido |
| Custom fields preenchidos por um script no PC | Preenchimento **no servidor**, agendado, com credencial de serviço própria |
| Produto `soc_response_defender` (substituiu o `kiro_resposta` em 9/12/2026): a adaptive response no finding **é a aprovação**, grava o pedido e as notas | **O mesmo padrão**, em app próprio (ou SOAR/add-on oficial): ação = aprovação + pedido + notas + auditoria |
| Agente nas VMs executa: desativar/reativar usuário no AD, quarentena/restauração de arquivo | **Endpoint:** a API do Defender executa (isolar, parar e pôr em quarentena, indicadores, Live Response). **Identidade:** um executor com gMSA e delegação mínima (ou conector do SOAR) desativa e reativa contas |
| Splunk como fila (coleção do KV Store que só aprovadores gravam), um usuário e um token por agente | Fila no KV Store (nunca num índice, onde qualquer usuário consegue gravar) **ou** chamada direta à API pelo executor; identidades separadas por função e por máquina |
| Notas "pedido enviado" e "resultado" no finding e na investigation, com quem aprovou | Igual: é o que o analista e a auditoria precisam ver |
| Painel de auditoria (quem aprovou, o que executou, confirmação pelo AD) | Igual, mais a confirmação pelo Defender (estado da ação na API) |
| Response templates na aba Response (guiam, sem SOAR não disparam) | Igual; com SOAR, as tarefas podem chamar ações e playbooks |

## Visão geral

| Fase | Objetivo | Depende de | Duração estimada |
|---|---|---|---|
| 0 | Alinhamento, governança e acessos | Arquitetos, segurança, mudanças | 1 a 3 semanas |
| 1 | Coleta: Defender (API) e AD | Fase 0 | 1 a 2 semanas |
| 2 | Detecções de endpoint e de identidade | Fase 1 | 1 a 2 semanas |
| 3 | Investigations e custom fields | Fase 2 | 1 semana |
| 4 | Resposta no endpoint pelo Defender | Fases 0 e 3 | 2 a 4 semanas |
| 5 | Resposta de identidade (AD / Entra ID) | Fases 0 e 3 | 2 a 3 semanas |
| 6 | Processo do analista: templates, notas e auditoria | Fases 4 e 5 | 1 semana |
| 7 | Segurança da própria automação | Em paralelo, desde a Fase 0 | Contínuo |
| 8 | Testes em homologação | Fases 1 a 7 | 1 a 2 semanas |
| 9 | Produção gradual | Fase 8 | Contínuo |

As durações são referência e dependem das aprovações internas.

---

## Fase 0: Alinhamento, governança e acessos

**Objetivo:** saber como a empresa faz hoje e ter acessos e aprovações antes de mexer em qualquer coisa.

- [ ] Fechar as respostas de [`perguntas-arquitetos.md`](perguntas-arquitetos.md). Já decidido (12/11/2026): a resposta no endpoint vai pela **API do Defender com tenant**, não pelo forwarder.
- [ ] Decidir o **caminho da resposta**: Splunk SOAR (conector do Defender e do AD), add-on com ações prontas, ou app próprio no padrão do produto `soc_response_defender`. Ver Fases 4 e 5.
- [ ] Conseguir o **tenant de homologação** do Defender for Endpoint, com máquinas de teste integradas, e uma **OU de teste** no AD de homologação.
- [ ] Definir a **matriz de identidades** (menor privilégio, uma identidade por função e por máquina), no formato da tabela de `docs/arquitetura.md`:
  - app do Entra ID para **coleta** (só leitura de alertas e incidentes);
  - app do Entra ID para **resposta**, só com as permissões das ações aprovadas (por exemplo `Machine.Isolate`, `Machine.StopAndQuarantine`, `Ti.ReadWrite.All`, `Machine.LiveResponse`), autenticação por **certificado**;
  - **gMSA** do executor de identidade, com delegação só em `userAccountControl` das OUs permitidas;
  - papel do Splunk para quem **pode rodar** cada ação de resposta.
- [ ] Definir a **governança**:
  - quais ações exigem aprovação humana (recomendado: todas no começo);
  - quem aprova cada tipo de ação;
  - **alvos proibidos**: controladores de domínio, servidores críticos, estações administrativas, contas administrativas e de serviço, contas protegidas pelo AdminSDHolder;
  - validade padrão de indicadores (por exemplo, 30 dias);
  - como desfazer cada ação.
- [ ] Abrir a **requisição de mudança** e definir o repositório interno para o código e as configurações.

**Critério de pronto:** caminho de coleta e de resposta decididos por escrito, tenant e OU de teste disponíveis, matriz de identidades e governança aprovadas pela segurança.

---

## Fase 1: Coleta — Defender pela API e AD pelos DCs

**Objetivo:** os dados chegando ao Splunk de forma confiável, com os campos que as detecções e as ações precisam.

- [ ] **Defender:** add-on oficial lendo a **API da nuvem** (alertas, incidentes e, se aprovado, Advanced Hunting). Credencial do app de coleta no armazenamento seguro do Splunk.
- [ ] **AD:** log de Segurança dos DCs (forwarder em XML ou o que já existe). Conferir a **auditoria de falhas** de *Kerberos Authentication Service*, *Kerberos Service Ticket Operations* e *Credential Validation* (o padrão do Windows Server grava só sucessos).
- [ ] **Índices** separados por fonte e por finalidade (alertas do Defender, segurança do AD, fila e auditoria da resposta), com retenção definida.
- [ ] **Campos-chave** em todos os eventos: nome e **ID do dispositivo no Defender**, usuário, hash, caminho, IP, domínio, ID do alerta. Padronizar o nome do dispositivo (maiúsculas e minúsculas).
- [ ] Validar o **CIM** (Malware, Endpoint, Authentication, Alerts).
- [ ] Monitorar a saúde da coleta: atraso, erros e limite de chamadas da API. No laboratório um forwarder parou por horas sem aviso.

**Critério de pronto:** um alerta de teste no Defender e uma falha de login no AD de homologação aparecem no Splunk em poucos minutos, com os campos-chave.

---

## Fase 2: Detecções de endpoint e de identidade

**Objetivo:** detecções que geram findings úteis, com os campos que as fases seguintes usam.

- [ ] **Endpoint:** partir dos alertas do Defender (ele já detectou; o ES correlaciona e prioriza) e de execução suspeita (script em pasta de usuário).
- [ ] **Identidade** (validadas no laboratório): força bruta e password spraying (4771/4768 com `0x18`, 4625), Kerberoasting (4769 para contas de usuário com SPN; atenção à cifra RC4 `0x17`), entrada em grupo privilegiado (4728/4732/4756). Ajustar limites e criar **listas de exceção** (contas de serviço em uso, scanners).
- [ ] Cada detecção grava no finding: `alert_id` estável, dispositivo, usuário, arquivo/IOC e os valores dos custom fields; supressão por `alert_id`; MITRE ATT&CK.
- [ ] Versionar as detecções em arquivo e aplicar por script (padrão `splunk/aplicar_deteccoes.py`), sempre pelo **caminho global**.

**Critério de pronto:** cada detecção gera **um** finding com todos os campos, a partir da **execução agendada**.

---

## Fase 3: Investigations e custom fields

**Objetivo:** o analista trabalha em investigations que já chegam completas.

- [ ] Ligar **Investigation Aggregation** e criar as regras: por `alert_id` (repetições), e, conforme o caso, por **usuário** ou por **arquivo** (vários alertas do mesmo malware ou da mesma conta). Vale só para findings novos; cuidado com campos muito comuns.
- [ ] Definir as **filas por time**.
- [ ] Catálogo de **custom fields** com o time (no laboratório: seleção, texto, IP, número, Yes/No, True/False, somente leitura).
- [ ] **Preenchimento no servidor:** o ES 8.8 não copia os valores do finding. Rodar o preenchimento agendado, com credencial de serviço própria (não num PC), ou pelo SOAR. Nunca sobrescrever o que o analista preencheu.

**Critério de pronto:** todo finding novo vira ou entra numa investigation em segundos, com os custom fields certos em até 1 minuto.

---

## Fase 4: Resposta no endpoint pelo Defender

**Objetivo:** do finding, o analista aprova e o **Defender** executa no dispositivo.

**Padrão validado no laboratório** (vale qualquer que seja o caminho): a adaptive response no finding é a **aprovação**; ela grava o **pedido** (com quem aprovou), escreve a nota "pedido enviado", um executor chama a API, e o **resultado** volta como nota no finding e na investigation e como evento de auditoria. A ação acha o próprio finding pela busca (`finding_ids`), porque na execução ad hoc o ES entrega o resultado vazio.

**Caminhos** (decididos na Fase 0):

| Caminho | Como fica |
|---|---|
| **Splunk SOAR** | Conector oficial do Defender; a adaptive response ou a tarefa do response template dispara o playbook |
| **Add-on com ações prontas** | Se existir um suportado com as ações necessárias |
| **App próprio** (padrão do produto `soc_response_defender`) | A ação grava o pedido; um **executor no servidor** (serviço com identidade própria) chama a API do Defender com o app de resposta, acompanha o estado da ação e grava o resultado |

**Ações, da menos para a mais invasiva:**

| Ação | No laboratório | No Defender |
|---|---|---|
| Coletar contexto do dispositivo e do alerta | — | Consulta à API (só leitura) |
| Quarentena de arquivo | Agente movia o arquivo; restaurava conferindo o SHA-256 | **Stop and Quarantine File** (o Defender põe em quarentena e restaura) — não usar o "mover arquivo" do laboratório |
| Bloquear / desbloquear indicador | — (bloqueado no laboratório, ver `acoes-bloqueadas.md`) | Indicadores (hash, IP, domínio, URL), sempre com validade |
| Varredura antivírus | O agente pedia `Start-MpScan` | Run AV Scan |
| Coletar pacote de investigação | — | Collect Investigation Package |
| Isolar / liberar | Não testado (a única máquina era a estação administrativa) | Isolate / Release |
| Live Response | Simulado | Scripts aprovados na biblioteca do Defender |

**Requisitos de cada ação:** aprovação e registro de quem aprovou; travas (alvos proibidos da Fase 0, IPs internos, domínios da empresa); deduplicação; estados reais da API (pendente, em andamento, sucesso, falha, tempo esgotado, cancelada); credencial só no armazenamento seguro; rodar o checklist do agent `revisor-acao-real` antes do primeiro envio real.

**Critério de pronto:** cada ação testada em homologação com sucesso, com falha (dispositivo offline, indicador inválido) e com recusa (alvo proibido), tudo registrado no ES.

---

## Fase 5: Resposta de identidade (AD / Entra ID)

**Objetivo:** do finding de identidade, o analista aprova e a conta é desativada (e depois reativada) com menor privilégio.

- [ ] **Executor** (validado no laboratório): processo agendado com **gMSA**, num **servidor de gerenciamento** (no laboratório ficou no DC; no real, evitar DCs), com delegação **só** em `userAccountControl` das OUs permitidas. Travas no código: OU permitida, nunca membros de grupos privilegiados, lista de contas protegidas. Alternativa: conector de AD do SOAR.
- [ ] **Ações:** desativar e reativar conta (validadas). Troca de senha **fora** da automação (processo do helpdesk), registrada só como "trocada por quem".
- [ ] **Entra ID** (se o ambiente for híbrido): bloquear o login e **revogar as sessões** pela API, com permissões mínimas, porque desativar no AD não derruba sessões já abertas na nuvem.
- [ ] **Confirmação pelo próprio AD:** os eventos 4725 (desativada) e 4722 (reativada) feitos pela identidade do executor entram na auditoria.
- [ ] Mostrar na nota quando o alvo escolhido for **diferente** do usuário do finding.

**Critério de pronto:** desativar e reativar uma conta de teste pela ação do ES, com notas, 4725/4722 pela identidade do executor e recusa em conta protegida.

---

## Fase 6: Processo do analista — templates, notas e auditoria

**Objetivo:** o analista sabe o que fazer e tudo fica registrado.

- [ ] **Response templates** na aba Response da investigation, um por tipo de caso (no laboratório: "Força bruta / conta comprometida" e "Arquivo suspeito / malware"), com fases, tarefas, nota obrigatória e buscas sugeridas. Versionar e aplicar por script (padrão `splunk/aplicar_templates.py`).
- [ ] **Quem pode rodar cada ação:** permissão das adaptive response actions por papel do Splunk (no app, `metadata`), separando quem só investiga de quem aprova resposta.
- [ ] **Painel de auditoria** (padrão do painel Response audit do produto): pedido → resultado, quem aprovou, origem, alvo, conta que executou, tempo, notas, confirmação pelo AD e pelo Defender.
- [ ] **Runbooks** e **treinamento**: quando usar cada ação, como desfazer, o que nunca fazer.

**Critério de pronto:** um analista do time responde a um caso de teste só seguindo o template, e o painel de auditoria mostra tudo.

---

## Fase 7: Segurança da própria automação

**Objetivo:** a automação não pode virar o caminho mais fácil para um atacante.

- [ ] **Menor privilégio** em todas as identidades da Fase 0; revisão periódica.
- [ ] **Segredos:** certificado do app no armazenamento seguro; gMSA no lugar de senha; nada em arquivo, script ou variável compartilhada.
- [ ] **Botão de parada:** desativar o executor, revogar o token ou o certificado do app, e desabilitar as ações no ES, em minutos.
- [ ] **Limites:** número máximo de ações por hora e por analista; alerta quando estourar.
- [ ] **Monitorar a resposta:** executor parado, pedido sem resultado, falhas da API, ação recusada.
- [ ] **Revisão de código** e de permissões antes de cada mudança.

**Critério de pronto:** teste do botão de parada e dos limites feito em homologação; revisão de segurança aprovada.

---

## Fase 8: Testes em homologação

**Objetivo:** provar o fluxo completo antes da produção.

- [ ] Casos de teste, todos inofensivos: arquivo **EICAR**; script de teste em pasta de usuário; força bruta numa conta de teste (`Start-Process -Credential` com senha errada); indicador de teste (hash do EICAR ou domínio fictício); isolamento e liberação de uma máquina de teste (nunca a estação administrativa).
- [ ] Para cada caso: alerta → finding → investigation → custom fields → template → ação → notas → auditoria → **desfazer**.
- [ ] Casos de **recusa**: alvo proibido, conta protegida, arquivo fora da pasta permitida, alvo diferente do finding.
- [ ] Casos de **falha**: executor parado, dispositivo offline, API indisponível, pedido repetido (não pode executar duas vezes).
- [ ] **Ponto de volta:** backup da configuração do ES, das detecções e dos templates antes de cada mudança.

**Critério de pronto:** todos os casos passam de ponta a ponta, sem passo manual além da aprovação.

---

## Fase 9: Produção gradual

- [ ] **Piloto:** poucas detecções e ações de baixo impacto (contexto, indicadores, desativar conta comum), num grupo pequeno.
- [ ] Só aprovação humana no começo; automação apenas para casos de baixo risco e depois de métricas boas.
- [ ] **Métricas:** tempo até a resposta, número de ações, recusas, falsos positivos (`falso_positivo`).
- [ ] Ampliar aos poucos: mais detecções, depois isolamento e Live Response.
- [ ] Revisão periódica de indicadores (validade), permissões e listas de exceção.

**Critério de pronto:** o piloto roda pelo período combinado sem incidentes causados pela automação.

---

## O que é só do laboratório (não levar para produção)

| No laboratório | Por quê não |
|---|---|
| GPO "Sem bloqueio de tela" (`ad/gpo-sem-bloqueio-laboratorio.ps1`) | Em produção o certo é o contrário: bloqueio por inatividade |
| Agente como **SYSTEM** no endpoint movendo arquivos | No real, quem age no endpoint é o **Defender** (Stop and Quarantine) |
| Executor de identidade **no DC** e direito de logon em lote na Default Domain Controllers Policy | Usar servidor de gerenciamento e GPO própria e revisada |
| Credenciais dos agentes com DPAPI da máquina | Usar gMSA e certificado no armazenamento seguro |
| Token de admin do Splunk no PC (`SPLUNK_TOKEN`) e scripts rodando no PC | Credenciais de serviço próprias, processos no servidor |
| Comandos digitados no console da VM | Implantação por ferramenta de gestão (GPO, SCCM/Intune, pipeline) |
| Licença de desenvolvedor do Splunk e avaliações do Windows | Licenças da empresa |

## O que reaproveitar do repositório

| Artefato | Como usar no real |
|---|---|
| `splunk/deteccoes-identidade.json`, `splunk/deteccoes-teste.json` | Base das detecções (ajustar índices, limites e exceções) |
| `splunk/aplicar_deteccoes.py`, `splunk/aplicar_templates.py` | Versionar e aplicar detecções e templates por script |
| `produto/soc_response_defender/` | Modelo de adaptive response: aprovação pela fila do KV Store, busca do finding, pedido, notas, aviso de alvo diferente, agente com instalação em massa |
| `splunk/response-templates.json` | Base dos roteiros de resposta |
| Painel Response audit do produto e `splunk/dashboards/kiro_ad_eventos.xml` | Base dos painéis de auditoria e de identidade |
| `live-response-lab/agente/` | Modelo do executor de identidade (travas, idempotência, gMSA) |
| `live-response-lab/preencher_custom_fields.py` | Lógica do preenchimento dos custom fields, para rodar no servidor |
| `docs/arquitetura.md` (tabela de identidades) | Modelo da matriz de identidades da Fase 0 |

## Lições do laboratório

| Lição | Fase |
|---|---|
| Coleta do Defender pela API da nuvem, não pelo forwarder; resposta pela API com tenant | 1, 4 |
| Logs do Windows em XML evitam problemas com o idioma do sistema | 1 |
| O DC só audita sucessos de Kerberos e de validação de credenciais por padrão | 1 |
| Padronizar o nome do dispositivo (maiúsculas e minúsculas) | 1, 3 |
| Editar detecções globais pelo caminho `nobody`; testar com a execução agendada; disparo manual não registra a supressão | 2 |
| Não usar `detection_id` como campo próprio (o ES 8 usa para a regra) | 2 |
| Investigation Aggregation precisa ser ligada; regras por campo valem só para findings novos | 3 |
| O ES 8.8 não copia valores do finding para os custom fields | 3 |
| Na adaptive response ad hoc, o ES entrega o finding vazio: a ação deve achar o finding pela própria busca | 4, 5 |
| Sem formulário (`data/ui/alerts/*.html`) a ação não aceita parâmetros | 4, 5 |
| `spath` duplica campos de eventos JSON já extraídos | 4, 5 |
| Na investigation do ES 8.8 não há opção de rodar adaptive response; tarefas de template só disparam ações com SOAR | 6 |
| gMSA em tarefa agendada precisa do direito de logon em lote | 5 |
| O formulário vence o finding: avisar quando o alvo for outro | 5 |
| Um papel novo no Splunk ganha capacidades extras por padrão: tirar o que não for preciso | 7 |
| Logo depois de reiniciar, o Splunk recusa tokens por cerca de 1 minuto | 8 |
| Falha de login de teste: `Start-Process -Credential` funciona; confirmar no DC (4771) | 8 |
