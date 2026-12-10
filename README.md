# SOC Response Actions para a empresa

## Em 1 minuto

Este repositório guarda **o que vai para o ambiente da empresa** do app *SOC Response Actions for Microsoft Defender*: o pacote do Splunk, o agente de resposta, a documentação para os arquitetos e para a implantação, e modelos de configuração do ES.

- **De onde vem:** do projeto de homologação [`kiro-inicio`](https://github.com/soteeero/kiro-inicio) (laboratório pessoal, privado). Lá se desenvolve e se testa; aqui fica só a versão pronta para levar.
- **Como é atualizado:** pelo script `scripts/gerar-kit-empresa.py --projeto soc-response` do `kiro-inicio`, com `--destino` apontando para esta pasta. Ele copia o kit para `kit/` sem apagar nada daqui. Não edite os arquivos de `kit/` aqui: corrija no `kiro-inicio` e gere de novo.
- **Estado (2026-12-09):** app 1.0.0 (build 7) homologado no laboratório, com os 12 testes de aceite e o AppInspect sem reprovações. Ainda não testado na infraestrutura da empresa.
- **Próximo passo:** apresentar aos arquitetos de Splunk e de AD (documento técnico e slides) e pedir a homologação no ambiente da empresa.
- **Para frente:** cada novo teste levado à empresa e o projeto final entram aqui, como versões novas do kit.

## Como usar

Para levar à empresa, use o `.zip` gerado no `kiro-inicio` (`work/kit-soc-response-<data>.zip`, que também traz os vídeos: o resumo e o uso real na tela do Splunk, `soc-response-uso-splunk.mp4`, 78 s) ou esta pasta `kit/`. Comece por [kit/README.md](kit/README.md), que traz a ordem de leitura e o SHA-256 do pacote e dos scripts do agente.

Para atualizar este repositório depois de uma mudança no laboratório (na pasta do `kiro-inicio`):

```powershell
python scripts/gerar-kit-empresa.py --projeto soc-response --build --destino C:\Users\STR\Projetos\soc-response-empresa
```

Depois, aqui: conferir o `git diff`, registrar no `HISTORICO.md`, commit e push.

## Estrutura

| Caminho | O que é |
|---|---|
| `kit/README.md` | Porta de entrada do kit: ordem de leitura, conteúdo e SHA-256 |
| `kit/pacote/` | Pacote do app para instalar no Splunk (`.tgz`) |
| `kit/produto/soc_response_defender/` | Código do app, do agente (`agent/`), testes e `build.py` |
| `kit/produto/splunkbase/` | Texto da página do Splunkbase (publicação não decidida) |
| `kit/docs/` | Documento técnico, guia de implantação na empresa, roadmap, perguntas para os arquitetos, prompt das detecções de borda |
| `kit/apresentacao/` | Slides em PDF para os arquitetos (16 páginas) |
| `videos/` | Vídeos de demonstração: `soc-response-demo.mp4` (resumo em telas) e `soc-response-uso-splunk.mp4` (uso real na tela do Splunk do laboratório) |
| `kit/splunk/` | Modelos de response templates e de detecções de identidade, com os scripts que os aplicam. Usam nomes e índices do laboratório: ajustar antes |
| `AGENTS.md`, `CLAUDE.md` | Instruções para os agentes (Claude, Codex, Kiro) |
| `HISTORICO.md` | Registro de cada versão do kit trazida para cá |

## Requisitos

Os do app e do agente: Splunk Enterprise 9.1+ com ES 8.x e KV Store; Windows PowerShell 5.1 nos agentes; módulo AD do RSAT e domínio com gMSA para o agente de identidade. Detalhes em [kit/docs/documento-tecnico.md](kit/docs/documento-tecnico.md#9-rede-e-requisitos).

## Fora do Git

Nada de senha, token, chave ou dado corporativo, nunca, nem neste repositório privado: as credenciais dos agentes são criadas na empresa e digitadas na hora. Os dois vídeos curtos de demonstração ficam em `videos/` (exceção no `.gitignore` só para essa pasta); outros vídeos e o `IDEIAS.md` (se existir) ficam só no PC.

## GitHub

Repositório **privado**: https://github.com/soteeero/soc-response-empresa (Git local desde 2026-12-09, branch `main`).
