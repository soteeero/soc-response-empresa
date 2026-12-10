# Kit para a empresa: SOC Response Actions for Microsoft Defender

Gerado em 2026-12-09 a partir do projeto de homologação (laboratório). Contém só o que serve no ambiente
da empresa: o app, o agente, a documentação para os arquitetos e para a implantação, e modelos.

## Por onde começar

1. [Documento técnico](docs/documento-tecnico.md): arquitetura, segurança, testes e decisões pedidas aos arquitetos.
2. [Guia de implantação na empresa](docs/implantacao-empresa.md): passo a passo, com o Anexo A (como fazer cada configuração).
3. [Manual do app](produto/soc_response_defender/app/soc_response_defender/README.pt-BR.md) e [README do agente](produto/soc_response_defender/agent/README.md).
4. [Roadmap](docs/roadmap-ambiente-real.md) e [perguntas para os arquitetos](docs/perguntas-arquitetos.md).

## Conteúdo

| Caminho | O que é |
|---|---|
| `pacote/soc_response_defender-1.0.0.tgz` | Pacote do app para instalar no Splunk (AppInspect sem reprovações) |
| `produto/soc_response_defender/app/` | Código-fonte do app |
| `produto/soc_response_defender/agent/` | Agente de resposta (`ApprovedResponseAgent.ps1`) e preparo da gMSA (`Prepare-IdentityAgent.ps1`) |
| `produto/soc_response_defender/build.py`, `tests/` | Gera o pacote de novo e roda os testes |
| `produto/splunkbase/pagina-splunkbase.md` | Texto da página do Splunkbase (publicação ainda não decidida) |
| `docs/` | Documento técnico, guia de implantação, roadmap, perguntas e o prompt das detecções de borda |
| `splunk/` | **Modelos** de response templates e de detecções de identidade, com os scripts que os aplicam no ES. Usam os nomes e índices do laboratório: ajuste antes de aplicar |

## Conferência dos arquivos (SHA-256)

| Arquivo | SHA-256 |
|---|---|
| `pacote/soc_response_defender-1.0.0.tgz` | `2d015984ebeac9cff5a00b4a789cb0fc31a64ba9b810da4b0f14f18c87f9d07c` |
| `produto/soc_response_defender/agent/ApprovedResponseAgent.ps1` | `5b7034e22d53b1580f8dbafe91ad16ad1d2029445ae0a5e5922d9038bc2e75fd` |
| `produto/soc_response_defender/agent/Prepare-IdentityAgent.ps1` | `afceba874a5ee0e76f44fd57ff7cb3880bfb9cf9fa24d06cc7bc53b8e2498ff7` |

## O que não está aqui

Tudo o que é só do laboratório: scripts das VMs e do domínio de teste, simulador do Defender,
instaladores dos forwarders do laboratório e o histórico de status. Nenhuma senha, token ou
dado corporativo está no kit: as credenciais são criadas na empresa e digitadas na hora.
