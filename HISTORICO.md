# Histórico

Uma entrada por versão do kit trazida do projeto de homologação, a mais recente no topo.

## 2026-12-09 — Claude — vídeos no repositório

- **Mudou:** pedido do usuário: os dois vídeos de demonstração (`soc-response-demo.mp4` e `soc-response-uso-splunk.mp4`) passam a ficar também no Git, em `videos/`. Conferidos antes: só dados do laboratório, sem e-mail da licença nem dado corporativo.

## 2026-12-09 — Claude — vídeo de uso real no Splunk

- **Mudou:** o `.zip` do kit traz também `soc-response-uso-splunk.mp4` (78 s), gravado na tela do Splunk ES do laboratório. O pacote foi gerado de novo (mesmo código; muda só o hash do `.tgz`, registrado no `kit/README.md`).
- **Testado (no laboratório):** o fluxo mostrado no vídeo rodou de verdade no laboratório em 9/12.

## 2026-12-09 — Claude — slides no kit

- **Origem:** `kiro-inicio`, commit `88c8a1a`.
- **Mudou:** o kit traz a apresentação para os arquitetos em PDF (`kit/apresentacao/`, 16 páginas). O `.zip` passou a se chamar `kit-soc-response-<data>.zip` e traz também o vídeo de demonstração (68 s, fora do Git). O app e o agente não mudaram.
- **Testado:** o script do kit conferiu os links e não achou segredos.

## 2026-12-09 — Claude — primeira versão do kit

- **Origem:** `kiro-inicio`, commit `aa3a7ef` (o mesmo conteúdo do `51072b6`, mais o script `scripts/gerar-kit-empresa.py`).
- **Conteúdo:** app `soc_response_defender` 1.0.0 (build 7), agente 1.0.0, documento técnico, guia de implantação na empresa (com o Anexo A), roadmap, perguntas para os arquitetos, prompt das detecções de borda e modelos do ES. 52 arquivos.
- **Testado (no laboratório):** os 12 testes de aceite (8 e 9/12), AppInspect sem reprovações, 10 testes do `build_request`. O script do kit conferiu os links e não achou segredos.
- **Não testado:** nada ainda na infraestrutura da empresa.
