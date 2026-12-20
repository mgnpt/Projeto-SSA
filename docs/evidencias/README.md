# Evidências: relatórios reais do pipeline no Jenkins (linkding v1.46.2)

Estas pastas são os artefactos (`reports/`) de três builds do job `linkding-devsecops-local`, a 2026-12-20, no
Jenkins do `docker-compose.yml` (dind, JCasC) com o `Jenkinsfile` do projeto: estágios todos
executados, incluindo o build da imagem, o `trivy image` e o Semgrep com `p/python` e `p/django`. Não ficam em
`reports/` porque o pipeline apaga essa pasta no início ("Preparar ambiente") e porque está no `.gitignore`. Os
testes do gate (`gates/tests/test_gates.py`, classe `RealExampleReports`) correm sobre estas pastas em cada build.

| Pasta | Build | `DEMO_FAIL` | Resultado do gate | FAIL |
|---|---|---|---|---|
| `reports-main/` | #15 | `none` | **FAIL** (exit 1) | 44: pacotes Debian 13.1 da imagem com correção (3 Critical, 41 High) |
| `reports-demo-gate-falha-secret/` | #16 | `secret` | **FAIL** (exit 1) | os 44 da imagem + Gitleaks `linkding-preview-api-key` + Semgrep `cr04-api-key-no-codigo` em `bookmarks/settings/preview_provider_local.py:3` |
| `reports-demo-gate-falha-dependencia/` | #17 | `vulnerable-dep` | **FAIL** (exit 1) | os 44 da imagem + pip-audit PYSEC-2021-142 (`pyyaml==5.3.1`, correção 5.4) |

Nos três builds: 0 erros, 0 avisos, 591 achados para análise (UNSTABLE) e 115 riscos aceites (`gates/exceptions.yaml`).
O resumo legível de cada execução está no `gate-summary.md` da pasta. A key da demo `secret` é gerada no momento e
aparece como `REDACTED` nos relatórios.

## Porque é que o `main` dá FAIL

Os 44 FAIL são vulnerabilidades Critical/High com correção publicada em pacotes da base Debian 13.1 da imagem
(`perl-base`, `util-linux` e bibliotecas associadas, `libsqlite3-0`, `apt`, `gzip`, `passwd`, `libcap2`, `libzstd1`,
`zlib1g`). Não vêm do código do linkding e corrigem-se reconstruindo a imagem sobre uma base atualizada, por isso não
são risco aceitável e não têm exceção (decisão J-07 em `PENDENTES.md`). As vulnerabilidades dos pacotes Python
fixados pelo `uv.lock` do linkding v1.46.2 estão aceites (EX-010–015 no pip-audit, EX-040–045 no Trivy image),
porque o enunciado impõe a versão.

Nas demos, o contraste com o `main` está no FAIL que cada uma acrescenta.

## O que cada pasta tem

Os relatórios de todas as ferramentas, com os nomes do Jenkinsfile: `gitleaks-*`, `semgrep*.json`, `bandit.json`,
`pip-audit.json`, `npm-audit.json`, `hadolint-linkding.json`, `trivy-config-linkding.json`, `trivy-image.json`,
`zap/zap.json` e `zap/zap.html`, mais `gate-summary.md`/`.json`. Só o `main` guarda também os SBOM
(`sbom-linkding.cdx.json`, `sbom-image.cdx.json`), o `junit-tests.xml` dos testes do linkding e o log do container;
nas demos são iguais e foram retirados para o repositório não crescer (por isso o gate, corrido sobre as pastas das
demos fora do Jenkins, avisa que não há SBOM).

## Ambiente

| Item | Valor |
|---|---|
| Jenkins | 2.580.3 (imagem do `jenkins/Dockerfile`), Docker Engine 28.5.2 no dind |
| linkding | tag `v1.46.2`, commit `f279015767b734c8f9a17c402adaa68bcd9f8d90` |
| Análise de código | imagem `ssa-scanners:1` (`tools/Dockerfile.scanners`): Gitleaks 8.28.0, Semgrep 1.188.0, Bandit 1.9.4, pip-audit 2.10.1, Syft 1.33.0 |
| Imagem, IaC e DAST | Hadolint 2.12.0, Trivy 0.58.2 (`aquasec/trivy:0.58.2` do Docker Hub), ZAP `stable` (`zap-baseline.py -m 2`) |
| Máquina | Windows com Docker Desktop (limite de disco subido para 64 GiB: com ~12 GiB o Syft ficava sem espaço ao desempacotar a imagem) |

Os relatórios de 2026-12-04, que tinham sido gerados fora do Jenkins e sem `trivy image`, foram substituídos por estes.
