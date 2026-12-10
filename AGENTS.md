# Instruções para agentes (Claude Code, Codex e Kiro)

## O projeto

Guarda a versão do app *SOC Response Actions for Microsoft Defender* que vai para o ambiente da empresa: pacote, agente, documentação e modelos. O desenvolvimento e os testes acontecem no projeto de homologação `C:\Users\STR\Projetos\kiro-inicio` (repositório privado `soteeero/kiro-inicio`). Comece lendo o `README.md` deste projeto e o `kit/README.md`.

## Regras

- **`kit/` é cópia gerada.** Não edite nada em `kit/` aqui. Corrija no `kiro-inicio` e rode lá `python scripts/gerar-kit-empresa.py --projeto soc-response --destino C:\Users\STR\Projetos\soc-response-empresa`. O script confere links e procura segredos antes de copiar.
- **Nada da empresa entra aqui.** Este repositório fica na conta pessoal do usuário. Nunca grave senhas, tokens, nomes de servidores, OUs, IPs, e-mails ou qualquer dado corporativo, nem em repositório privado. Decisões tomadas com a empresa entram como texto genérico, sem os dados.
- **Menor privilégio sempre**, como no projeto de homologação: uma identidade por função e por máquina.
- Cada versão nova do kit ganha uma entrada no topo do `HISTORICO.md` (data, quem fez, de qual commit do `kiro-inicio` veio, o que mudou, o que foi testado) e atualiza o "Estado" do `README.md`.

## Git

- Commit sempre local (branch `main`) e depois `git push` para o repositório **privado** `origin`. Nunca torne o repositório público, nunca use `push --force`, nunca apague branch ou tag no GitHub.
- Antes de começar: `git status` e `git pull --ff-only`. Se houver mudanças sem commit de outro agente, avise o usuário.
- Antes de cada commit: nenhum segredo nem dado corporativo; README e HISTORICO atualizados.
- Mensagens com o nome do agente: `Claude: ...`, `Codex: ...`, `Kiro: ...`.
- Responda em português.
