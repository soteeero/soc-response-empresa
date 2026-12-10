# Alinhamento com os arquitetos de Splunk

Mensagem para os arquitetos de Splunk da empresa, para que o laboratório siga o mesmo padrão do ambiente real. Respostas no fim deste arquivo.

## Mensagem

**Assunto: Laboratório de automação Splunk ES + Microsoft Defender: alinhamento de arquitetura**

Olá, pessoal,

Estou montando um laboratório de homologação para automatizar a resposta a incidentes entre o **Splunk Enterprise Security** e o **Microsoft Defender for Endpoint**, e queria alinhar com vocês como isso é feito hoje na empresa, para o laboratório seguir o mesmo padrão.

**O que já temos funcionando no laboratório:**

- Splunk Enterprise 10.4 com **ES 8.8**, com licença de desenvolvedor.
- Um endpoint Windows com **Defender Antivirus** (sem tenant do Defender for Endpoint ainda) e **Universal Forwarder** enviando os logs do Defender e do PowerShell.
- **Detecções no ES** gerando findings a partir de eventos reais, como a detecção de malware pelo Defender e um script executado a partir de Downloads.
- **Todo finding virando investigation** automaticamente, pela *Investigation Aggregation* do ES.
- Um fluxo de resposta **simulado**: o analista aprova a ação, e o resultado volta como nota no finding e na investigation.

**O que queremos chegar:** o analista, dentro do ES (finding ou investigation), executar ações no Defender sem precisar acessar o portal da Microsoft, com aprovação e registro de tudo no Splunk:

- bloquear um IOC (hash, IP, domínio, URL);
- isolar e liberar uma máquina;
- coletar informações de um arquivo suspeito e decidir se ele deve ser removido.

**Perguntas para vocês:**

1. **Coleta:** como os dados do Defender chegam ao Splunk hoje? Qual add-on usamos, e quais dados ele traz (alertas, incidentes, Advanced Hunting)?
2. **Resposta:** existe hoje alguma ação de resposta no Defender disparada a partir do Splunk? Por qual caminho: SOAR, add-on com ações, ação customizada (Add-on Builder) ou script interno?
3. **Padrão interno:** se formos criar ações próprias no ES, há algum padrão ou framework da empresa? Por exemplo, onde guardar as credenciais do app do Entra ID, revisão de código e aprovação de mudanças.
4. **Permissões:** quem aprova a criação de um app no Entra ID com permissões no Defender (`Ti.ReadWrite.All`, `Machine.Isolate`, `Machine.LiveResponse`)? Existe um processo para isso?
5. **Tenant de homologação:** temos um tenant do Defender for Endpoint para homologação que o laboratório possa usar, com algumas máquinas de teste?
6. **Governança:** quais ações podem ser automáticas e quais exigem aprovação humana? Há restrições, como nunca isolar servidores ou estações administrativas?

Com essas respostas, ajusto o laboratório para refletir o nosso ambiente real antes de pensar em produção.

Obrigado!

## Respostas

*Preencher depois da conversa (data, quem respondeu, o que foi decidido).*

| # | Pergunta | Resposta | Impacto no laboratório |
|---|---|---|---|
| 1 | Coleta (add-on e dados) | | |
| 2 | Resposta (caminho atual) | 12/11/2026, arquitetos: o caminho pelo Universal Forwarder (script local no endpoint) pode funcionar, mas não é o correto. Manter a ideia do tenant. | A resposta real vai pela API do Defender for Endpoint, com tenant. Nada de executar ações pelo forwarder. |
| 3 | Padrão interno para ações próprias | | |
| 4 | Permissões no Entra ID | | |
| 5 | Tenant de homologação | | |
| 6 | Governança (automático × aprovação) | | |
