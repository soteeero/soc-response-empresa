# Página do app no Splunkbase e envio

Texto pronto para os campos da página do **SOC Response Actions for Microsoft Defender** no Splunkbase, em inglês (idioma do Splunkbase), e o checklist do envio. O manual completo vai dentro do pacote ([README.md](../soc_response_defender/app/soc_response_defender/README.md)).

## Campos do cadastro

| Campo | Valor |
|---|---|
| App name | SOC Response Actions for Microsoft Defender |
| App ID (pasta) | `soc_response_defender` (conferir no envio se está livre) |
| Version | 1.0.0 |
| Author / publisher | SOTEEERO (conta splunk.com do usuário) |
| License | Apache License 2.0 |
| Categories | Security, Fraud & Compliance |
| Products | Splunk Enterprise Security |
| Splunk versions | 9.1, 9.2, 9.3, 9.4, 10.x (marcar só as testadas ou suportadas) |
| CIM | Não se aplica |
| Deployment | Search head (standalone, distributed, search head cluster); Splunk Cloud: só se passar na revisão de nuvem |
| Support | Developer supported, best effort; contato: **(definir)** |
| Documentation link | **(definir: página pública ou o README do pacote)** |

## Short description (até ~250 caracteres)

> Analyst-approved response actions for Splunk Enterprise Security: disable or enable AD users and quarantine or restore files on Windows endpoints with Microsoft Defender Antivirus, executed by pull-based agents with least privilege.

## Overview (aba "Overview")

> **Approve a response in Splunk ES. Let a least-privilege agent execute it. Get the result back on the finding.**
>
> SOC Response Actions for Microsoft Defender adds four adaptive response actions to Splunk Enterprise Security 8.x:
>
> - **Disable AD user** / **Enable AD user**: an identity agent running as a gMSA, delegated only `userAccountControl` on the allowed OUs, changes the account.
> - **Quarantine file** / **Restore file from quarantine**: an endpoint agent asks Microsoft Defender Antivirus to scan the file and, if Defender does not remove it, moves it to a quarantine folder; restores check the SHA-256 and never overwrite.
>
> Running the action is the approval: the analyst's Splunk user is recorded, and only users with the `approved_response_analyst` role can create requests (the request queue is a KV Store collection that only approvers can write and agents can only read). Splunk never connects to your hosts and stores no host credentials: each agent pulls only its own requests over HTTPS, with its own Splunk user (search only, one index) and its own HEC token. Agents apply their own allow lists and refuse built-in, protected and privileged accounts. Requests and results go to a dedicated index; notes are added to the finding and the investigation; the *Response audit* dashboard shows who approved what, where it ran, as which account, and the matching Active Directory events.
>
> This app does not call the Microsoft Defender for Endpoint API. Microsoft and Microsoft Defender are trademarks of the Microsoft group of companies; this app is not affiliated with or endorsed by Microsoft.

## Details (aba "Details")

Usar as seções do README: Compatibility, Architecture, Security model, Data reference e Known limitations.

## Installation (aba "Installation")

Usar a seção *Installation* do README (passos 1 a 6) e o link para o README do agente.

## Troubleshooting (aba "Troubleshooting")

Usar a tabela *Troubleshooting* do README.

## Release notes

Usar a seção *Release notes* do README (1.0.0).

## Capturas de tela (a fazer, no laboratório, sem dados reais)

Sem nomes de pessoas reais, sem domínio da empresa e sem IPs internos: usar o laboratório.

1. Finding no Mission Control com o menu *Run adaptive response actions* mostrando as 4 ações SOC Response.
2. Formulário de uma ação (campos User/Agent/Investigation).
3. Notas "request sent" e "Completed" no finding.
4. Nota na investigation.
5. Painel *Response audit*.
6. Página *Configuration*.

Formato: PNG, até 2 MB cada, largura a partir de 1280 px.

## Checklist do envio

- [x] AppInspect (`--mode precert`, cloud e todos): 0 reprovações, em Windows e em Linux (6/12/2026).
- [x] Licença (`LICENSE.txt`), `app.manifest`, `[id]`, `[launcher]`, ícones 36/72 px, README em inglês com seções de instalação, configuração, solução de problemas, notas da versão e suporte.
- [x] Sem senhas, tokens, IPs ou nomes do laboratório no pacote.
- [x] Papel `approved_response_analyst` testado no laboratório com analistas de verdade (8/12, fila no KV Store).
- [ ] Definir o contato de suporte e o link de documentação.
- [x] Agente dentro do pacote (`agent/`), desde 8/12 (ver abaixo).
- [ ] Capturas de tela.
- [x] `check_for_updates = 1` está certo para app do Splunkbase (o aviso do AppInspect só vale para app privado).
- [ ] Subir o `[install] build` a cada pacote novo (hoje 7).
- [ ] Enviar em *splunkbase.splunk.com → Submit an app*, com o pacote gerado pelo `build.py`, e acompanhar a revisão (o Splunk roda o AppInspect de novo e, para nuvem, uma revisão manual).

## Distribuição do agente (decidido em 8/12: dentro do pacote)

Desde 8/12/2026 o `build.py` coloca o agente dentro do pacote, em `agent/`, e o README do app explica que ele fica em `$SPLUNK_HOME/etc/apps/soc_response_defender/agent/`. O repositório do projeto continua privado. Opções avaliadas:

| Opção | Prós | Contras |
|---|---|---|
| **Dentro do pacote do app** (pasta `agent/`) | Uma entrega só, versão casada com o app. **Testado em 6/12/2026: o AppInspect continua com 0 reprovações** | O administrador copia os `.ps1` do servidor do Splunk para as máquinas |
| Repositório público só com o agente | Fácil de baixar e de auditar | Mais um lugar para manter |
| Arquivo extra na página do Splunkbase | Sem repositório público | O Splunkbase aceita só um pacote por versão; teria de ir dentro do `.tgz` de qualquer forma |

Recomendação: **dentro do pacote do app**.
