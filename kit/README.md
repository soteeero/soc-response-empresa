# Kit para a empresa: SOC Response Actions for Microsoft Defender

Gerado em 2026-12-09 a partir do projeto de homologação (laboratório). Contém só o que serve no ambiente da empresa.

## Por onde começar

1. [Documento técnico](docs/documento-tecnico.md): arquitetura, segurança, testes e decisões pedidas aos arquitetos.
2. [Guia de implantação na empresa](docs/implantacao-empresa.md): passo a passo, com o Anexo A (como fazer cada configuração).
3. [Manual do app](produto/soc_response_defender/app/soc_response_defender/README.pt-BR.md)
4. [README do agente](produto/soc_response_defender/agent/README.md)
5. [Roadmap](docs/roadmap-ambiente-real.md)
6. Apresentação: pasta `apresentacao/` (soc-response-demo.mp4, soc-response-uso-splunk.mp4, soc-response-apresentacao.pdf).

## Conteúdo

| Caminho | O que é |
|---|---|
| `pacote/` | Pacote do app para instalar no Splunk (AppInspect sem reprovações) |
| `produto/soc_response_defender/` | Código do app e do agente, testes e build.py |
| `produto/splunkbase/` | Texto da página do Splunkbase (publicação ainda não decidida) |
| `docs/` | Documento técnico, guia de implantação, roadmap, perguntas e o prompt das detecções de borda |
| `splunk/` | **Modelos** de response templates e de detecções de identidade, com os scripts que os aplicam. Usam nomes e índices do laboratório: ajuste antes de aplicar |
| `apresentacao/` | Slides e vídeo de demonstração |

## Conferência dos arquivos (SHA-256)

| Arquivo | SHA-256 |
|---|---|
| `pacote/soc_response_defender-1.0.0.tgz` | `0f2b68ced9fec03883659ecd5af9fd58b96459e1246141b6fdef14111c8f20f5` |
| `produto/soc_response_defender/agent/ApprovedResponseAgent.ps1` | `5b7034e22d53b1580f8dbafe91ad16ad1d2029445ae0a5e5922d9038bc2e75fd` |
| `produto/soc_response_defender/agent/Prepare-IdentityAgent.ps1` | `afceba874a5ee0e76f44fd57ff7cb3880bfb9cf9fa24d06cc7bc53b8e2498ff7` |
| `apresentacao/soc-response-demo.mp4` | `eb10dde84c4c65c11f0c5052115bbcae5373ee7dbe0a35356a79e45972f2fc4c` |
| `apresentacao/soc-response-uso-splunk.mp4` | `417a6e3220650c409e5ea570407be7cf4219332028be61e38bf15e835da1c1da` |
| `apresentacao/soc-response-apresentacao.pdf` | `f3a4a80f4b94f52e8c27992817e88a803cce14a93e5836943025b48dbeb3bc26` |

## O que não está aqui

Tudo o que é só do laboratório: scripts das VMs e do domínio de teste, simulador, instaladores do laboratório e o histórico de status. Nenhuma senha, token ou dado corporativo está no kit: as credenciais são criadas na empresa e digitadas na hora.
