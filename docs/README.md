# Documentação do relatório (Parte I e 6.4)

Secções do relatório pela ordem do Anexo I do enunciado. Cada ficheiro pode ser colado no template do Moodle.

| Secção | Ficheiro | Notas |
|---|---|---|
| Resumo executivo | [0-resumo-executivo.md](0-resumo-executivo.md) | |
| 1.1, 1.2 Objetivos e apresentação do linkding | - | **por escrever** |
| 1.3 Change Request atribuído | [1.3-change-request.md](1.3-change-request.md) | Requisitos CR04-R1…R5 |
| 2.1–2.3 Contexto funcional, arquitetura AS-IS, componentes, atores e trust boundaries | - | **por escrever**; o catálogo de elementos está em `dfd/dfd-as-is.elementos.md` |
| 2.4 DFD AS-IS | `dfd/dfd-as-is.*` | Imagens níveis 0 e 1, catálogo de elementos; falta o texto da secção |
| 2.5 Arquitetura TO-BE | [2.5-arquitetura-to-be.md](2.5-arquitetura-to-be.md) | |
| 2.6 DFD TO-BE | [2.6-dfd-to-be.md](2.6-dfd-to-be.md) | Imagens e fontes em `dfd/` |
| 2.7 Architecture Delta | [2.7-architecture-delta.md](2.7-architecture-delta.md) | |
| 3.1 STRIDE AS-IS | [3.1-stride-as-is.md](3.1-stride-as-is.md) | **gerado** |
| 3.2 STRIDE do CR | [3.2-stride-cr.md](3.2-stride-cr.md) | **gerado** |
| 3.3 Threat Register consolidado | [3.3-threat-register.md](3.3-threat-register.md) | **gerado**; CSV em `threats/threat-register.csv` |
| 4.1 Avaliação dos riscos (escala + AS-IS) | [4.1-risco-as-is.md](4.1-risco-as-is.md) | **gerado**; técnica e escala justificadas |
| 4.1 Avaliação dos riscos (CR) | [4.1-risco-cr.md](4.1-risco-cr.md) | **gerado** |
| 4.2 Priorização dos riscos | [4.2-priorizacao.md](4.2-priorizacao.md) | **gerado** |
| 5 Mitigações (AS-IS) | [5-mitigacoes-as-is.md](5-mitigacoes-as-is.md) | **gerado** |
| 5 Mitigações (CR) | [5-mitigacoes-cr.md](5-mitigacoes-cr.md) | **gerado** |
| 6.1–6.3 Resultados, impacto do CR, limitações; responsible disclosure | [6-avaliacao-conclusoes.md](6-avaliacao-conclusoes.md) | |
| 6.4 Implicações para a Parte II | [6.4-implicacoes-parte-ii.md](6.4-implicacoes-parte-ii.md) | |
| 7 Referências | - | **por escrever** |
| Registo de uso de IA | - | **por escrever** (guia do ISCTE de 21/04/2026) |

**Evidências:** [`evidencias/`](evidencias/README.md) tem os artefactos de três builds reais no Jenkins (main e as
duas demonstrações do gate a falhar, 2026-12-20), com o resultado de cada um e o ambiente em que correram.

**Gerados:** as secções 3.1 a 5 saem de `threats/as-is.yaml` (AS-IS) e `threats/cr04.yaml` (CR-04 e escala). Para mudar
uma ameaça, um risco ou uma mitigação, edita-se o YAML e corre-se:

```bash
python3 docs/threats/gen_threats.py   # escreve 3.1, 3.2, 3.3, 4.1, 4.2, 5 e os CSV do registo
python3 docs/dfd/gen_dfd.py           # DFDs (precisa de Graphviz)
```

O gerador falha se uma ameaça apontar para um elemento que não existe no DFD certo (AS-IS ou TO-BE), se uma mitigação
não tratar nenhuma ameaça, se uma ameaça de risco Alto/Crítico ficar sem mitigação ou se o risco residual for maior que
o inerente.
