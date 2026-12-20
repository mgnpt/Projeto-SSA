# SSA: Pipeline DevSecOps do linkding v1.46.2

Trabalho da UC Segurança de Software e Aplicacional (LTDSI, ISCTE). Parte I: threat modelling do linkding (relatório em `docs/`). Parte II: pipeline Jenkins com controlos de segurança sobre o linkding v1.46.2.

## Instalação e execução

### Pré-requisitos
- Docker Desktop (Windows/macOS, com WSL 2 no Windows) ou Docker Engine + Compose v2 (Linux).
- Git.
- 8 GB de RAM livres e cerca de 15 GB de disco (imagens do Jenkins, do linkding, do Trivy e do ZAP).
- Acesso à Internet: Docker Hub, `ghcr.io`, GitHub e PyPI.

### 1. Obter o repositório
```
git clone <URL-deste-repositório>
cd <pasta-do-repositório>
```

### 2. Definir a password do Jenkins
```
cp .env.example .env          # Windows (cmd): copy .env.example .env
```
Edita o `.env` e muda `JENKINS_ADMIN_PASSWORD`. O ficheiro `.env` não é versionado.
Opcional: põe em `PIPELINE_REPO_URL` o URL do repositório onde está este projeto (o mesmo de onde o clonaste,
por exemplo `https://github.com/<utilizador>/<repositorio>.git`) para o Jenkins criar o job `linkding-devsecops`,
ligado ao GitHub. Num repositório público não é preciso mais nada. Num repositório privado, usa um token do GitHub
só de leitura (fine-grained, permissão *Contents: Read-only* nesse repositório) no próprio URL:
`https://<utilizador>:<token>@github.com/<utilizador>/<repositorio>.git`. O token fica só no `.env`, que não é
versionado. O job `linkding-devsecops-local` não usa o GitHub e funciona sempre.

### 3. Arrancar o Jenkins
```
docker compose up -d --build
```
A primeira vez demora alguns minutos, porque descarrega o Jenkins e instala os plugins de `jenkins/plugins.txt`. Para confirmar que está pronto:
```
docker compose ps                 # serviços "docker" e "jenkins" em execução
docker compose logs -f jenkins    # esperar por "Jenkins is fully up and running" (Ctrl+C para sair)
```

### 4. Entrar no Jenkins
Abre http://localhost:8080 e entra com o utilizador `admin` e a password do `.env`. Não há assistente de configuração: o Jenkins é configurado no arranque por Configuration as Code (`jenkins/casc.yaml`), que cria estes jobs:

| Job | Para que serve |
|---|---|
| `pipeline-vazio` | Teste rápido: confirma que o Jenkins executa pipelines |
| `linkding-devsecops-local` | Pipeline completo a partir do `Jenkinsfile` local (não precisa de GitHub) |
| `linkding-devsecops` | Pipeline completo a partir do GitHub (só aparece se `PIPELINE_REPO_URL` estiver definido) |

### 5. Correr o pipeline
Abre `linkding-devsecops-local` (ou `linkding-devsecops`) e carrega em **Build Now**. A primeira execução demora 10 a 20 minutos (build da imagem do linkding e download da base de dados do Trivy); as seguintes são mais rápidas.

Estágios: Checkout (linkding na tag `v1.46.2`) → Preparar ambiente → Testes (pytest) → Hadolint → Trivy config → Build da imagem → Trivy image → DAST (ZAP baseline).

### 6. Ver os resultados
- **Artefactos do build**: pasta `reports/`, com `junit-tests.xml`, `hadolint-*.json`, `trivy-config-*.json`, `trivy-image.json`, `zap/zap.json` e `zap/zap.html`.
- **Test Result**: resultados dos testes do projeto.
- **ZAP baseline**: relatório HTML do ZAP no menu do build.

### Alterar o pipeline
- Job local: edita o `Jenkinsfile` e corre `docker compose restart jenkins`, para o JCasC recarregar o job (o
  `Jenkinsfile` é montado como ficheiro único e no Docker Desktop para Windows só é relido depois de reiniciar o
  container). As pastas `gates/`, `tools/` e `docs/` são recopiadas do repositório em cada build, por isso
  alterações às exceções ou aos scripts não precisam de reinício.
- Job do GitHub: faz commit e push; o build seguinte usa a versão nova.

### Parar e limpar
```
docker compose down       # para o Jenkins e mantém dados e histórico
docker compose down -v    # apaga também os volumes (jobs, builds, cache do Trivy)
```

### Arquitetura da infraestrutura (e porquê)
- **Docker-in-Docker** (serviço `docker`): os containers do pipeline correm num daemon Docker próprio. Montar `/var/run/docker.sock` no Jenkins daria acesso de root ao host. O dind precisa de `privileged`, um risco aceite porque fica restrito a este ambiente de CI.
- **TLS entre o Jenkins e o dind**: certificados gerados automaticamente no volume `docker-certs`.
- **Porta 8080 presa a 127.0.0.1**: o Jenkins só é acessível a partir da própria máquina.
- **Configuration as Code e `plugins.txt`**: configuração reprodutível e versionada, sem cliques.
- **Password fora do repositório**: está em `.env`, que está no `.gitignore`.

### Problemas comuns
| Sintoma | Solução |
|---|---|
| Login falha depois de mudar a password no `.env` | `docker compose up -d --force-recreate jenkins` |
| `Cannot connect to the Docker daemon` num estágio | Confirmar que o serviço `docker` está a correr: `docker compose ps` |
| `429 Too Many Requests` ao descarregar imagens | Limite do Docker Hub; esperar ou fazer `docker login` |

## Estágios do pipeline

Checkout → Preparar ambiente (constrói `ssa-scanners:1`) → Demo: injetar falha → Testes →
Secrets, SAST, SCA, SBOM → Hadolint → Trivy config → Build da imagem → Trivy image (+ SBOM da imagem) →
DAST - ZAP baseline → Security Gates

Tudo corre com `docker run` no daemon dind, com `-v "$WORKSPACE:/ws"` (o volume `jenkins-home` está montado no
mesmo caminho nos dois containers), e os containers devolvem a posse dos ficheiros no fim (`trap chown`). Não é
preciso nenhum plugin além dos de `jenkins/plugins.txt`: `unstable()` e `error()` são passos base.

## Ferramentas

Cada ferramenta justifica-se por ameaças concretas do linkding e do CR-04 (detalhe em [`docs/6.4-implicacoes-parte-ii.md`](docs/6.4-implicacoes-parte-ii.md)).

| Ferramenta | Versão | Corre sobre | Relatório | Porquê (ameaças) | Não apanha |
|---|---|---|---|---|---|
| **Gitleaks** | 8.28.0 | histórico completo do linkding (o script desfaz o `--depth 1` do Checkout), árvore de trabalho do linkding e **este repositório** | `gitleaks-linkding-git.json`, `gitleaks-linkding-dir.json`, `gitleaks-self.json` | Secrets no código e no histórico; API key do fornecedor (T-CR-02) com a regra custom `linkding-preview-api-key` | Segredos guardados na BD ou em logs em runtime |
| **Semgrep** | 1.188.0 | código do linkding e **este repositório** | `semgrep.json`, `semgrep-self.json` | `p/python` + `p/django` + 6 regras custom do CR-04: pedidos sem timeout (T-CR-08), SSRF (T-CR-06), `verify=False` (T-CR-07), `mark_safe`/`|safe` em dados do fornecedor (T-CR-03), segredos em logs e no código (T-CR-02) | Taint entre funções (OSS); JS do frontend; comportamento em runtime |
| **Bandit** (opcional) | 1.9.4 | `linkding/bookmarks` | `bandit.json` | Comparação com o Semgrep: B113, B501, B602, B703 | Contexto (muitos falsos positivos) |
| **pip-audit** | 2.10.1 | `uv.lock` do linkding (exportado com `uv export`) | `pip-audit.json` | Dependências Python com CVE, incluindo o stack HTTP do CR (requests, urllib3, certifi) | Severidade (o gate trata como HIGH) |
| OSV-Scanner (alternativa) | 2.2.3 | `uv.lock`, `package-lock.json` | `osv-scanner.json` | Igual, com CVSS real | Precisa de `api.osv.dev` |
| **npm audit** | npm 10 | `package-lock.json` | `npm-audit.json` | Dependências do frontend/build | Distinguir build de runtime (feito nas exceções) |
| **Syft** | 1.33.0 | código do linkding e imagem construída (`app-image.tar`) | `sbom-linkding.cdx.json`, `sbom-image.cdx.json` (CycloneDX 1.6) | Inventário arquivado (T-CR-16) | Não decide nada no gate |

Relatórios dos outros estágios que o gate também lê, com os nomes do Jenkinsfile: `trivy-image.json`,
`trivy-config-*.json`, `hadolint-*.json` e `zap/zap.json`.

Correr só a análise de código, fora do Jenkins (com as ferramentas no `PATH` ou dentro de `ssa-scanners:1`):

```bash
git clone --branch v1.46.2 https://github.com/sissbruecker/linkding.git linkding
bash tools/run_code_scans.sh --target linkding --reports reports --self .
python3 gates/gates.py --reports reports --skip trivy-image,trivy-config,hadolint,zap   # sem os relatórios de imagem, IaC e DAST
python3 -m unittest discover -s gates/tests -v && semgrep --test tools/semgrep/rules/
```

## Security Gates

`gates/gates.py` lê todos os JSON de `reports/`, incluindo `reports/zap/`. Os vários ficheiros de uma
ferramenta somam-se e os duplicados contam uma vez. A decisão é esta:

| Decisão | Quando | Jenkins |
|---|---|---|
| **FAIL** (exit 1) | qualquer **secret** (Gitleaks, Trivy) · SAST **ERROR** (Semgrep) ou Bandit HIGH com confiança ≥ MEDIUM · vulnerabilidade **Critical/High com correção** (pip-audit, OSV, npm audit, Trivy image) · alerta **ZAP High** · relatório obrigatório em falta, ferramenta que rebentou (`scan-errors.txt`), JSON inválido ou exceção mal escrita | `error()`: build vermelho |
| **UNSTABLE** (exit 2) | **Medium** (SCA, imagem, ZAP) · Critical/High **sem correção** · Semgrep WARNING · Bandit MEDIUM · misconfiguração Critical/High/Medium (Trivy config) · Hadolint `error`: requer análise e aceitação de risco | `unstable()`: build amarelo |
| **PASS** (exit 0) | só Low/Info ou achados cobertos por exceções válidas | verde |

Grupos obrigatórios (se faltar um, é FAIL): secrets (Gitleaks), SAST (Semgrep), SCA Python (pip-audit ou OSV),
SCA npm, imagem (`trivy-image.json`), IaC (`trivy-config-*` ou `hadolint-*`) e DAST (`zap/zap.json`).
`--skip <ferramenta>` só se usa conscientemente e fica registado no resumo.

Decisões de política:

* **Misconfigurações são UNSTABLE, não FAIL.** O plano não as põe na lista de FAIL e o Trivy classifica como HIGH
  coisas de higiene (ex.: `--no-install-recommends`, DS-0029) nos Dockerfiles do linkding, que não podemos alterar.
* O **pip-audit** não dá severidade: cada vulnerabilidade conta como HIGH (conservador).
* npm `moderate` = Medium. Alertas ZAP com `confidence: 0` são ignorados.

Saídas: `reports/gate-summary.md` (arquivado como artefacto) e `reports/gate-summary.json`.

**Resultado no linkding v1.46.2** (build #15 do job `linkding-devsecops-local`, 2026-12-20;
`docs/evidencias/reports-main/gate-summary.md`): **FAIL**, com 44 FAIL, 591 achados para análise e 115 riscos aceites.

Os 44 FAIL são todos pacotes **Debian 13.1 da imagem** com correção publicada (3 Critical e 41 High): `perl-base`
(7 CVE, 3 Critical), `util-linux` e as bibliotecas que vêm com ele (`bsdutils`, `libblkid1`, `libmount1`, `libuuid1`,
`login`, `mount`...), `libsqlite3-0`, `apt`, `gzip`, `passwd`/`login.defs`, `libcap2`, `libzstd1` e `zlib1g`. Não têm
exceção porque se corrigem reconstruindo a imagem sobre uma base Debian atualizada, sem mexer no código do linkding.
É o gate a fazer o que deve: o linkding v1.46.2, tal como é publicado, não passa.

Os achados para análise (UNSTABLE) são:

* 563 vulnerabilidades Medium ou sem correção em pacotes Debian da imagem e 5 no `pip` da imagem (Trivy image);
* 2 pedidos sem timeout (Semgrep `cr04-requests-sem-timeout`);
* 5 formulários sem `{% csrf_token %}` e 2 usos de MD5 (Semgrep `p/django`/`p/python`);
* 3 `mark_safe` (Bandit B703);
* 5 dependências npm *moderate*;
* 5 misconfigurações no `default.Dockerfile` (Trivy config DS002 e DS029);
* a CSP em falta (ZAP 10038).

Sem exceções, o resultado seria **FAIL** também por 18 vulnerabilidades Python da imagem e pelo `shell=True`
do `monolith.py` (Semgrep).

## Exceções

As exceções ficam em `gates/exceptions.yaml`, versionado. Cada uma tem:

| Campo | Obrigatório | Notas |
|---|---|---|
| `id` | sim | `EX-nnn`, único |
| `tool` | sim | `gitleaks`, `semgrep`, `bandit`, `pip-audit`, `osv-scanner`, `npm-audit`, `trivy-image`, `trivy-config`, `hadolint`, `zap` |
| `rule` / `path` / `package` | pelo menos um | `path` é prefixo ou lista de prefixos; `rule: '*'` só com `path` ou `package`; nunca uma ferramenta inteira |
| `justification` | sim (≥ 20 caracteres) | porque é falso positivo ou porque o risco é aceite |
| `owner` | sim | responsável |
| `expires` | sim | `AAAA-MM-DD`; depois desta data o achado volta a contar |
| `refs` | não | ameaças/mitigações relacionadas |

O gate avisa quando uma exceção expira dentro de 14 dias, quando dura mais de 120 dias e quando já não cobre nenhum
achado. Os achados cobertos continuam no resumo, em "Riscos aceites".

**Afinação vs. aceitação de risco:** regras ruidosas ou duplicadas desligam-se na configuração da ferramenta, com
comentário (`tools/bandit/bandit.yaml`, `tools/semgrep/excludes*.txt`). Achados concretos que não se corrigem vão
sempre para `exceptions.yaml`.

| ID | O quê | Tipo |
|---|---|---|
| EX-001 | Gitleaks: chave privada e client secret no setup de teste OIDC do linkding (`scripts/unsecure-test-setups/`, hoje `scripts/test-environments/`) | falso positivo de contexto |
| EX-002 | Semgrep: SSRF no `preview_image_loader.py` (og:image descarregado pelo servidor) | risco AS-IS aceite (funcionalidade desligada por omissão) |
| EX-003 | Bandit B324: MD5 para nomes de ficheiro | falso positivo |
| EX-004 | Bandit B602: `shell=True` em `monolith.py` | código morto |
| EX-005 | Semgrep `subprocess-shell-true`: o mesmo `monolith.py` | código morto (só os testes o chamam) |
| EX-010–015 | pip-audit: django, djangorestframework, pyjwt, urllib3, soupsieve, certifi | versão imposta pelo enunciado; risco aceite e visível |
| EX-040–045 | Trivy image: os mesmos 6 pacotes Python, vistos dentro da imagem | mesma razão do EX-010–015 |
| EX-020–024 | npm audit: HIGH em ferramentas de build | não chegam ao runtime |
| EX-030 | Trivy config: `linkding/docker/alpine.Dockerfile` | não é construído pelo pipeline |

Sem exceção, de propósito: os pacotes Debian da imagem com correção (ver o resultado acima).

## Como ver o gate falhar

Há duas formas. Nenhuma commita um secret: a key de demonstração é gerada na própria execução do pipeline.

**1. Branch de demonstração (job `linkding-devsecops`, ligado ao GitHub):**

```bash
bash tools/demo/criar-branch-demo.sh secret --push
bash tools/demo/criar-branch-demo.sh vulnerable-dep --push
```

Cada branch de demonstração só acrescenta `tools/demo/DEMO_FAIL` com o modo. Para o correr: no `.env`,
`PIPELINE_BRANCH=demo/gate-falha-secret` → `docker compose up -d --force-recreate jenkins` → job
`linkding-devsecops` → **Build Now**.

**2. Parâmetro (qualquer job):** **Build with Parameters** → `DEMO_FAIL = secret` ou `vulnerable-dep`.

O que acontece:

| Modo | O estágio "Demo: injetar falha" faz | Quem apanha | Resultado |
|---|---|---|---|
| `secret` | cria `linkding/bookmarks/settings/preview_provider_local.py` com `LD_PREVIEW_API_KEY = "pk_live_…"` gerada no momento | Gitleaks `linkding-preview-api-key` + Semgrep `cr04-api-key-no-codigo` | **FAIL** |
| `vulnerable-dep` | cria `linkding/requirements-demo.txt` com `pyyaml==5.3.1` (PYSEC-2021-142 / CVE-2020-14343, corrigido em 5.4) | pip-audit, vulnerabilidade com correção | **FAIL** |

O build fica vermelho no estágio **Security Gates** com `Security Gates: FAIL`. O artefacto
`reports/gate-summary.md` mostra a regra, o ficheiro e a linha (o secret aparece como `REDACTED`). O `main`
também dá FAIL, mas só pelos pacotes Debian da imagem: em cada demo aparece, além desses, o FAIL da falha injetada.

Resultados reais destas três execuções no Jenkins (main, `DEMO_FAIL=secret` e `DEMO_FAIL=vulnerable-dep`):
`docs/evidencias/`. Os testes `test_secret_is_fail`, `test_vulnerable_dependency_with_fix_is_fail` e
`test_demo_branches_add_their_own_fail` repetem a verificação em cada build.
