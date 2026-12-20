# SCA (Software Composition Analysis)

| Ecossistema | Ficheiro do linkding | Ferramenta | Relatório |
|---|---|---|---|
| Python | `uv.lock` (exportado com `uv export`) | pip-audit (vuln service PyPI/OSV) | `reports/pip-audit.json` |
| Python (alternativa) | `uv.lock` | OSV-Scanner `scan source -L uv.lock` | `reports/osv-scanner.json` |
| JavaScript | `package-lock.json` | `npm audit --package-lock-only` | `reports/npm-audit.json` |

O linkding v1.46.2 usa uv (`pyproject.toml` + `uv.lock`), não `requirements.txt`. O script
`tools/run_code_scans.sh` exporta o lock para `reports/requirements-linkding.txt` com:

    uv export --frozen --no-dev --no-hashes --no-emit-project --format requirements-txt

e passa esse ficheiro ao pip-audit com `--no-deps --disable-pip` (as versões já estão todas fixadas no lock,
não é preciso instalar nada).

O pip-audit não devolve severidade. O gate trata cada vulnerabilidade do pip-audit como HIGH
(conservador); se houver correção (`fix_versions`) é FAIL, senão UNSTABLE. O OSV-Scanner devolve
`max_severity` (CVSS) por grupo de vulnerabilidades: se `reports/osv-scanner.json` existir, o gate
usa-o e a severidade passa a ser a real. Os dois podem coexistir; o OSV-Scanner precisa de acesso a
`api.osv.dev`.

`npm audit` devolve severidades `critical/high/moderate/low/info`; o gate trata `moderate` como MEDIUM.
As dependências npm do linkding são ferramentas de build (rollup, postcss, cssnano): o bundle final é
estático. Isto está nas exceções (`gates/exceptions.yaml`) e é discutido em `docs/6.4-implicacoes-parte-ii.md`.
