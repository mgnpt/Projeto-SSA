#!/usr/bin/env bash
# Cria um branch de demonstração que faz o Security Gate falhar.
#
#   bash tools/demo/criar-branch-demo.sh <secret|vulnerable-dep|both> [--push]
#
# O branch "demo/gate-falha-<modo>" tem um único commit: o ficheiro tools/demo/DEMO_FAIL com o modo.
# O estágio "Demo: injetar falha" do Jenkinsfile lê esse ficheiro e corre tools/demo/inject_failure.sh
# sobre o checkout do linkding. Nenhum secret é commitado: a key é gerada na execução do pipeline,
# por isso o Gitleaks sobre este repositório continua limpo em todos os branches.
#
# Correr o branch no Jenkins (job ligado ao GitHub, criado pelo JCasC):
#   PIPELINE_BRANCH=demo/gate-falha-secret no .env  ->  docker compose up -d --force-recreate jenkins
#   ->  linkding-devsecops  ->  Build Now  ->  build vermelho no estágio "Security Gates".
set -euo pipefail
MODE="${1:-}"; PUSH="${2:-}"
case "$MODE" in secret|vulnerable-dep|both) ;; *) sed -n 2,13p "$0"; exit 64 ;; esac
NAME="demo/gate-falha-$MODE"
cd "$(git rev-parse --show-toplevel)"
[[ -z "$(git status --porcelain)" ]] || { echo "há alterações por commitar; faz commit ou stash primeiro" >&2; exit 1; }
BASE="$(git rev-parse --abbrev-ref HEAD)"
git checkout -q -b "$NAME"
printf '%s\n' "$MODE" > tools/demo/DEMO_FAIL
git add tools/demo/DEMO_FAIL
git commit -q -m "Demo: o Security Gate tem de falhar ($MODE)"
echo "branch $NAME criado a partir de $BASE"
if [[ "$PUSH" == "--push" ]]; then git push -u origin "$NAME"; fi
git checkout -q "$BASE"
