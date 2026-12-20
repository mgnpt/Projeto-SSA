#!/usr/bin/env bash
# Corre as ferramentas de análise de código e escreve os relatórios JSON em reports/.
#
#   tools/run_code_scans.sh --target <checkout linkding> [--reports reports] [--self .] [--only a,b]
#
# Ferramentas: gitleaks, semgrep, bandit, pip-audit, npm-audit, sbom   (osv-scanner é opcional: --only osv-scanner)
#
# Regras:
#  * Nenhuma ferramenta falha o script por ENCONTRAR problemas: quem decide é gates/gates.py.
#  * Se uma ferramenta REBENTA (sem JSON válido), o relatório não é escrito e o erro vai para
#    reports/scan-errors.txt. O gate lê esse ficheiro e falha (fail closed).
#  * Variáveis: SEMGREP_CONFIGS (por defeito "p/python p/django" + regras custom),
#               SEMGREP_OFFLINE=1 (só regras custom, sem semgrep.dev), SBOM_IMAGE=<imagem:tag>.
#
# No Jenkins corre dentro da imagem tools/Dockerfile.scanners (ver o Jenkinsfile).
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
TARGET=""; REPORTS="$ROOT/reports"; SELF="$ROOT"; ONLY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)  TARGET="$2"; shift 2 ;;
    --reports) REPORTS="$2"; shift 2 ;;
    --self)    SELF="$2"; shift 2 ;;
    --only)    ONLY="$2"; shift 2 ;;
    -h|--help) sed -n 2,16p "$0"; exit 0 ;;
    *) echo "argumento desconhecido: $1" >&2; exit 64 ;;
  esac
done
[[ -n "$TARGET" && -d "$TARGET" ]] || { echo "--target <checkout do linkding> é obrigatório" >&2; exit 64; }
TARGET="$(cd "$TARGET" && pwd)"
mkdir -p "$REPORTS"; REPORTS="$(cd "$REPORTS" && pwd)"
ERRLOG="$REPORTS/scan-errors.txt"; : > "$ERRLOG"

want() { [[ -z "$ONLY" && "$1" != "osv-scanner" ]] || [[ ",$ONLY," == *",$1,"* ]]; }
log()  { printf '\n==> %s\n' "$*"; }
err()  { echo "[$1] $2" | tee -a "$ERRLOG" >&2; }

# Aceita o relatório só se for JSON válido; senão apaga-o e regista erro.
keep_json() {  # keep_json <tool> <ficheiro> <exit code da ferramenta> <exit codes aceites...>
  local tool="$1" file="$2" rc="$3"; shift 3
  local ok=0; for c in "$@"; do [[ "$rc" == "$c" ]] && ok=1; done
  if [[ $ok -eq 1 ]] && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$file" 2>/dev/null; then
    echo "    ok -> ${file#$ROOT/}"
  else
    rm -f "$file"; err "$tool" "falhou (exit $rc) ou JSON inválido: $(basename "$file")"
  fi
}

# ---------------------------------------------------------------- Gitleaks
if want gitleaks; then
  CFG="$ROOT/tools/gitleaks/gitleaks.toml"
  # O Jenkinsfile clona o linkding com --depth 1: sem isto o Gitleaks só veria o último commit.
  if [[ "$(git -C "$TARGET" rev-parse --is-shallow-repository 2>/dev/null)" == "true" ]]; then
    log "Gitleaks: a obter o histórico completo do linkding (clone raso)"
    git -C "$TARGET" fetch -q --unshallow || err gitleaks "não consegui obter o histórico completo (git fetch --unshallow)"
  fi
  log "Gitleaks: histórico do linkding"
  gitleaks git "$TARGET" --config "$CFG" --redact --no-banner --exit-code 0 \
    -f json -r "$REPORTS/gitleaks-linkding-git.json"; keep_json gitleaks "$REPORTS/gitleaks-linkding-git.json" $? 0
  log "Gitleaks: árvore de trabalho do linkding"
  (cd "$TARGET" && gitleaks dir . --config "$CFG" --redact --no-banner --exit-code 0 \
    -f json -r "$REPORTS/gitleaks-linkding-dir.json"); keep_json gitleaks "$REPORTS/gitleaks-linkding-dir.json" $? 0
  log "Gitleaks: este repositório"
  if [[ -d "$SELF/.git" ]]; then MODE=git; else MODE=dir; fi
  (cd "$SELF" && gitleaks "$MODE" . --config "$CFG" --redact --no-banner --exit-code 0 \
    -f json -r "$REPORTS/gitleaks-self.json"); keep_json gitleaks "$REPORTS/gitleaks-self.json" $? 0
fi

# ---------------------------------------------------------------- Semgrep
if want semgrep; then
  log "Semgrep"
  ARGS=(--metrics=off --json -q -o "$REPORTS/semgrep.json")
  if [[ "${SEMGREP_OFFLINE:-0}" == "1" ]]; then
    CONFIGS=()
  else
    read -r -a CONFIGS <<< "${SEMGREP_CONFIGS:-p/python p/django}"
  fi
  CONFIGS+=("$ROOT/tools/semgrep/rules/cr04-python.yaml" "$ROOT/tools/semgrep/rules/cr04-templates.yaml")
  for c in "${CONFIGS[@]}"; do ARGS+=(--config "$c"); done
  while read -r ex; do [[ -z "$ex" || "$ex" == \#* ]] || ARGS+=(--exclude "$ex"); done < "$ROOT/tools/semgrep/excludes.txt"
  (cd "$TARGET" && semgrep scan "${ARGS[@]}" .); keep_json semgrep "$REPORTS/semgrep.json" $? 0

  log "Semgrep: este repositório (gates, geradores, scripts)"
  SARGS=(--metrics=off --json -q -o "$REPORTS/semgrep-self.json")
  for c in "${CONFIGS[@]}"; do SARGS+=(--config "$c"); done
  while read -r ex; do [[ -z "$ex" || "$ex" == \#* ]] || SARGS+=(--exclude "$ex"); done < "$ROOT/tools/semgrep/excludes-self.txt"
  (cd "$SELF" && semgrep scan "${SARGS[@]}" .); keep_json semgrep "$REPORTS/semgrep-self.json" $? 0
fi

# ---------------------------------------------------------------- Bandit (opcional)
if want bandit; then
  log "Bandit"
  (cd "$TARGET" && bandit -q -r bookmarks -c "$ROOT/tools/bandit/bandit.yaml" -f json -o "$REPORTS/bandit.json")
  keep_json bandit "$REPORTS/bandit.json" $? 0 1
fi

# ---------------------------------------------------------------- SCA Python
if want pip-audit; then
  log "pip-audit (uv.lock exportado)"
  REQ="$REPORTS/requirements-linkding.txt"
  if [[ -f "$TARGET/uv.lock" ]]; then
    (cd "$TARGET" && uv export --frozen --no-dev --no-hashes --no-emit-project --format requirements-txt -q) > "$REQ"
  elif [[ -f "$TARGET/requirements.txt" ]]; then
    cp "$TARGET/requirements.txt" "$REQ"
  else
    err pip-audit "não encontrei uv.lock nem requirements.txt em $TARGET"; REQ=""
  fi
  if [[ -n "$REQ" ]]; then
    RARGS=(-r "$REQ")
    # requirements-demo.txt é criado por tools/demo/inject_failure.sh vulnerable-dep
    for extra in "$TARGET"/requirements-demo.txt; do [[ -f "$extra" ]] && RARGS+=(-r "$extra"); done
    pip-audit "${RARGS[@]}" --no-deps --disable-pip --progress-spinner off -f json -o "$REPORTS/pip-audit.json" 2>>"$REPORTS/pip-audit.log"
    keep_json pip-audit "$REPORTS/pip-audit.json" $? 0 1
  fi
fi

if want osv-scanner; then
  log "OSV-Scanner (opcional, dá severidade CVSS)"
  osv-scanner scan source --format json --output "$REPORTS/osv-scanner.json" -L "$TARGET/uv.lock" -L "$TARGET/package-lock.json"
  keep_json osv-scanner "$REPORTS/osv-scanner.json" $? 0 1
fi

# ---------------------------------------------------------------- SCA npm
if want npm-audit; then
  log "npm audit (package-lock.json, sem instalar)"
  (cd "$TARGET" && npm audit --package-lock-only --json > "$REPORTS/npm-audit.json" 2>>"$REPORTS/npm-audit.log")
  keep_json npm-audit "$REPORTS/npm-audit.json" $? 0 1
fi

# ---------------------------------------------------------------- SBOM
if want sbom; then
  log "Syft: SBOM CycloneDX do código-fonte"
  syft "dir:$TARGET" -q -o "cyclonedx-json=$REPORTS/sbom-linkding.cdx.json"
  keep_json sbom "$REPORTS/sbom-linkding.cdx.json" $? 0
  if [[ -n "${SBOM_IMAGE:-}" ]]; then
    log "Syft: SBOM da imagem $SBOM_IMAGE"
    syft "docker:$SBOM_IMAGE" -q -o "cyclonedx-json=$REPORTS/sbom-image.cdx.json"
    keep_json sbom "$REPORTS/sbom-image.cdx.json" $? 0
  fi
fi

if [[ -s "$ERRLOG" ]]; then
  printf '\nAVISO: houve ferramentas que falharam (ver %s). O gate vai falhar.\n' "${ERRLOG#$ROOT/}"
else
  rm -f "$ERRLOG"; printf '\nTodos os relatórios escritos em %s\n' "${REPORTS#$ROOT/}"
fi
exit 0
