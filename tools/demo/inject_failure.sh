#!/usr/bin/env bash
# Demonstração de que o gate bloqueia: altera o CHECKOUT do linkding (nunca este repositório)
# para introduzir um problema que tem de fazer o pipeline falhar.
#
#   tools/demo/inject_failure.sh <secret|vulnerable-dep|both> <checkout do linkding>
#
#   secret          -> cria bookmarks/settings/preview_provider_local.py com uma API key do fornecedor
#                      de previews gerada no momento (o valor não existe em lado nenhum do repo, por isso
#                      o Gitleaks deste repositório não o vê). Esperado: Gitleaks (dir) + Semgrep
#                      cr04-api-key-no-codigo -> FAIL.
#   vulnerable-dep  -> cria requirements-demo.txt com PyYAML 5.3.1 (CVE-2020-14343, corrigido em 5.4).
#                      Esperado: pip-audit com correção disponível -> FAIL.
#
# No Jenkins: parâmetro DEMO_FAIL (none | secret | vulnerable-dep | both) ou o ficheiro tools/demo/DEMO_FAIL
# de um branch de demonstração (tools/demo/criar-branch-demo.sh); ver o estágio "Demo: injetar falha" do Jenkinsfile.
set -euo pipefail
MODE="${1:-}"; TARGET="${2:-}"
[[ -n "$MODE" && -d "$TARGET" ]] || { sed -n 2,14p "$0"; exit 64; }

inject_secret() {
  local key
  key="pk_live_$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
  cat > "$TARGET/bookmarks/settings/preview_provider_local.py" <<EOF
# DEMO DO GATE (tools/demo/inject_failure.sh): key gerada no momento, não é real.
LD_PREVIEW_API_URL = "https://api.previews.example/v1/preview"
LD_PREVIEW_API_KEY = "$key"
EOF
  echo "demo: secret injetado em bookmarks/settings/preview_provider_local.py (****${key: -4})"
}

inject_dep() {
  printf '# DEMO DO GATE: dependência com vulnerabilidade conhecida e correção disponível\npyyaml==5.3.1\n' \
    > "$TARGET/requirements-demo.txt"
  echo "demo: requirements-demo.txt com pyyaml==5.3.1"
}

case "$MODE" in
  secret) inject_secret ;;
  vulnerable-dep) inject_dep ;;
  both) inject_secret; inject_dep ;;
  none) echo "demo: nada a injetar" ;;
  *) echo "modo desconhecido: $MODE" >&2; exit 64 ;;
esac
