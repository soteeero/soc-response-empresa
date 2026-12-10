# Detecções de varredura de borda e autenticação (prompt para o Kiro da empresa)

Prompt pronto para pedir ao Kiro do ambiente da empresa as searches do Splunk ES 8 contra varreduras de borda e ataques de autenticação, no estilo do ARTEX. O prompt **não leva dado da empresa**: ele pede ao Kiro que descubra os índices e campos reais em vez de inventar, e tudo é somente leitura, revisado antes de habilitar.

- **Estado:** só o prompt. Nada disso foi montado nem testado no laboratório ainda.
- **Próximo passo:** quando o laboratório for usado para validar, montar uma "borda" falsa no Windows 11 (log do Windows Firewall no `Network_Traffic` e IIS com uma API de mentira no `Web`) e atacar pelo Kali: `nmap`, `ffuf`, `nuclei`, spray no AD e, por fim, o ARTEX.

## Por que assim

- **O ARTEX:** framework de código aberto de pentest autônomo com IA. Um agente planeja e outros executam `nmap`, `curl` e Impacket. Ataca apps web (upload anônimo, SSRF, especificações OpenAPI) e faz password spraying, em velocidade de máquina. Fonte: post da Microsoft "Como se defender do ARTEX com o Microsoft Perception" (1/12/2026).
- **RBA (Risk-Based Alerting):** a borda é varrida o tempo todo. Por isso cada varredura só **soma risco** ao IP de origem, e o alerta sai quando a varredura **acha uma abertura**: porta liberada fora do esperado, 2xx em caminho sensível, ou login certo de quem varreu.
- **CIM** (`Network_Traffic`, `Web`, `Authentication`): a mesma search funciona em qualquer marca de firewall ou WAF.
- **Entra ID:** os códigos 50074, 50076 e 50079 ("MFA exigido") significam que a senha estava certa. Para o spray, contam como sucesso.

## Como usar

1. Cole o prompt abaixo no Kiro da empresa.
2. Ele devolve primeiro as searches de **descoberta**. Rode, confira e mande de volta só a **estrutura** (nomes de data model, sourcetypes, campos preenchidos), nunca os valores.
3. Revise cada detecção, rode em janela histórica, ajuste os limites e só então habilite.

## O prompt

```text
Contexto: sou analista de SOC. Usamos Splunk Enterprise Security 8 (recebe logs de toda a empresa: firewall de borda, WAF/proxy reverso, VPN, AD, Microsoft Entra ID, EDR Microsoft Defender for Endpoint). Não temos Microsoft Sentinel. Estamos recebendo muitas varreduras na borda (internet) buscando aberturas, no estilo do ARTEX (framework de pentest autônomo com IA: nmap, curl, Impacket, varredura de apps web, exploração de upload anônimo e SSRF, coleta de especificações OpenAPI, password spraying, tudo em velocidade de máquina).

Objetivo: gerar searches SPL para detectar varredura de borda e ataques de autenticação, usando Risk-Based Alerting (RBA) do ES 8. As varreduras sozinhas só somam risco ao IP de origem; alerta (finding) só quando a varredura encontra uma abertura ou há correlação forte.

Regras:
1. Não invente nomes de índice, sourcetype ou campo. Comece me entregando searches de DESCOBERTA (somente leitura) para eu rodar e te devolver o resultado: quais data models CIM estão populados e acelerados (Network_Traffic, Web, Authentication, Intrusion_Detection), quais sourcetypes alimentam cada um e se os campos principais (src, dest, dest_port, action, uri_path, status, http_method, http_user_agent, user, app) vêm preenchidos.
2. Escreva as detecções sobre o CIM com | tstats summariesonly=true sempre que possível, com uma alternativa em SPL bruto caso o data model não esteja acelerado.
3. Todo limite (quantidade de portas, de 404, de contas) deve ser um parâmetro ou macro fácil de ajustar, com sugestão de valor inicial e explicação de como calibrar pela linha de base.
4. Exclua IPs internos (RFC1918) e os scanners autorizados da empresa por um lookup (ex.: scanners_autorizados.csv) e mantenha um lookup de serviços publicados na borda (servicos_borda_publicados.csv: dest, dest_port, dono, descricao).
5. Para cada detecção entregue: nome, objetivo, técnica MITRE ATT&CK, SPL, agendamento (cron e janela), objeto de risco e pontuação (risk_object=src, tipo system/user), campos para supressão/throttling, falsos positivos esperados e como testar.
6. Explique cada search em português, em linguagem simples.
7. Nada pode bloquear, alterar ou responder automaticamente; são só searches. Eu reviso antes de habilitar.

Detecções que quero:

A) Varredura (só somam risco):
1. Varredura vertical: um IP externo testando muitas portas de um mesmo destino em pouco tempo (Network_Traffic).
2. Varredura horizontal: um IP externo testando a mesma porta em muitos destinos.
3. Varredura lenta/distribuída: mesmos critérios em janela de 24h e agrupando a origem por /24.
4. Descoberta de conteúdo web: muitos 404 e muitos uri_path distintos por origem (Web).
5. Caminhos sensíveis: /.env, /.git/, swagger, openapi.json, api-docs, actuator, phpmyadmin, server-status, upload, backup; mais pontos se a resposta for 2xx.
6. Tentativa de SSRF: parâmetros ou URI contendo 169.254.169.254, metadata, localhost, 127.0.0.1, file://, gopher://.
7. User-agent de ferramenta (nmap, nuclei, sqlmap, ffuf, gobuster, nikto, curl, python-requests, go-http-client): apenas aumenta a pontuação, nunca alerta sozinho.

B) Varredura que achou abertura (geram finding):
8. IP que varreu teve tráfego PERMITIDO para porta/destino fora do lookup de serviços publicados.
9. IP que varreu recebeu 2xx em caminho sensível ou fez POST/PUT em endpoint de upload.
10. IP que varreu teve autenticação bem-sucedida depois (VPN, portal web, Entra ID).
11. Regra de limite de risco: IP com risco acumulado acima de X em 24h ou com detecções de 3 ou mais fontes diferentes.

C) Autenticação:
12. Password spraying: um IP com muitas contas distintas e poucas falhas por conta; considerar intervalo regular de cerca de 1 segundo entre tentativas.
13. Spray seguido de sucesso pelo mesmo IP.
14. No Entra ID, tratar os códigos 50074, 50076 e 50079 (MFA exigido) como SENHA CORRETA, ou seja, sucesso para fins de spray; 50126 = senha errada; 50053 = bloqueio por smart lockout.
15. Força bruta em uma conta só (muitas falhas, mesma conta) e bloqueios em massa (4740 no AD).
16. Login bem-sucedido de IP que já está no risco por varredura.

Formato da entrega:
- Primeiro: as searches de descoberta (item 1 das regras).
- Depois: cada detecção no formato do item 5, em ordem de prioridade (comece por 8, 9, 10, 13 e 14, que indicam abertura real).
- Por fim: os lookups e macros necessários e um checklist para validar cada detecção antes de habilitar (rodar em janela histórica, contar resultados e ajustar limites).
```

## Cuidados

- Nenhum dado da empresa (IP interno, usuário, hostname, log) entra neste repositório nem no chat.
- Varrer a própria borda da empresa para achar aberturas exige autorização formal (pentest ou EASM contratado).
