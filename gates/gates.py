#!/usr/bin/env python3
"""Security Gates do pipeline SSA (linkding v1.46.2 + CR-04).

Lê todos os relatórios JSON em reports/ e decide:

  FAIL     -> qualquer secret (Gitleaks, Trivy secret)
              SAST de severidade ERROR (Semgrep) / HIGH com confiança >= MEDIUM (Bandit)
              vulnerabilidade Critical/High COM correção (pip-audit, OSV-Scanner, npm audit, Trivy)
              alerta ZAP High
  UNSTABLE -> Medium (SCA, imagem, ZAP), Critical/High SEM correção, SAST WARNING,
              misconfiguração Critical/High/Medium (Trivy config), Hadolint "error":
              requer análise e aceitação de risco
  PASS     -> o resto

Uma exceção válida (gates/exceptions.yaml) retira o achado da decisão, mas ele continua listado
como "risco aceite". Exceções expiradas deixam de valer.
Relatório obrigatório em falta, JSON inválido ou exceção mal escrita -> FAIL (fail closed).

Exit code: 0 = PASS, 2 = UNSTABLE, 1 = FAIL.
Uso: python3 gates/gates.py --reports reports [--exceptions gates/exceptions.yaml] [--skip trivy-image]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import sys
from dataclasses import asdict, dataclass, field
from typing import Optional

import yaml

PASS, UNSTABLE, FAIL = "PASS", "UNSTABLE", "FAIL"
EXIT_CODE = {PASS: 0, UNSTABLE: 2, FAIL: 1}
RANK = {PASS: 0, UNSTABLE: 1, FAIL: 2}

# Ferramenta -> padrões de ficheiro em reports/ (vários ficheiros por ferramenta são somados).
# Nomes usados pelo Jenkinsfile: hadolint-*.json, trivy-config-*.json,
# trivy-image.json e zap/zap.json (o ZAP escreve numa subpasta).
REPORT_GLOBS = {
    "gitleaks": ["gitleaks*.json"],
    "semgrep": ["semgrep*.json"],
    "bandit": ["bandit*.json"],
    "pip-audit": ["pip-audit*.json"],
    "osv-scanner": ["osv-scanner*.json"],
    "npm-audit": ["npm-audit*.json"],
    "trivy-image": ["trivy-image*.json"],
    "trivy-config": ["trivy-config*.json"],
    "hadolint": ["hadolint*.json"],
    "zap": ["zap*.json", "zap/zap*.json"],
}
# Cada grupo obrigatório precisa de pelo menos um relatório de uma das ferramentas listadas.
REQUIRED_GROUPS = {
    "secrets": ["gitleaks"],
    "sast": ["semgrep"],
    "sca-python": ["pip-audit", "osv-scanner"],
    "sca-npm": ["npm-audit"],
    "imagem": ["trivy-image"],
    "iac": ["trivy-config", "hadolint"],
    "dast": ["zap"],
}
# Dockerfile analisado por cada relatório do Hadolint (o Jenkinsfile passa-o por stdin)
HADOLINT_SOURCES = {
    "hadolint-linkding.json": "linkding/docker/default.Dockerfile",
    "hadolint-jenkins.json": "jenkins/Dockerfile",
}
EXCEPTION_MAX_DAYS = 120       # exceções mais longas geram aviso
EXPIRING_SOON_DAYS = 14


@dataclass
class Finding:
    tool: str
    rule: str
    level: str                 # FAIL | UNSTABLE | PASS (decidido pelas regras abaixo)
    severity: str              # severidade original normalizada
    location: str              # ficheiro:linha, pacote ou URI
    message: str = ""
    package: Optional[str] = None
    fix: Optional[bool] = None
    excepted_by: Optional[str] = None

    def __post_init__(self):
        while self.location.startswith("./"):
            self.location = self.location[2:]

    def key(self):
        return (self.tool, self.rule, self.location, self.package)


@dataclass
class GateException:
    id: str
    tool: str
    justification: str
    owner: str
    expires: dt.date
    rule: Optional[str] = None
    path: Optional[list] = None          # um ou mais prefixos
    package: Optional[str] = None
    refs: list = field(default_factory=list)
    used: int = 0

    def covers(self, f: Finding) -> bool:
        if self.tool != f.tool:
            return False
        if self.rule and self.rule != "*" and self.rule != f.rule:
            return False
        if self.path and not any(f.location.startswith(p) for p in self.path):
            return False
        if self.package and (f.package or "").lower() != self.package.lower():
            return False
        return True


class ConfigError(Exception):
    pass


# ------------------------------------------------------------------ regras de severidade

def norm(sev) -> str:
    s = str(sev or "").strip().upper()
    return {"MODERATE": "MEDIUM", "INFORMATIONAL": "INFO", "NEGLIGIBLE": "LOW"}.get(s, s or "UNKNOWN")


def level_for_vuln(severity: str, fixable: bool) -> str:
    sev = norm(severity)
    if sev in ("CRITICAL", "HIGH"):
        return FAIL if fixable else UNSTABLE
    if sev == "MEDIUM":
        return UNSTABLE
    return PASS


def level_for_semgrep(severity: str) -> str:
    return {"ERROR": FAIL, "CRITICAL": FAIL, "HIGH": FAIL,
            "WARNING": UNSTABLE, "MEDIUM": UNSTABLE}.get(norm(severity), PASS)


def level_for_bandit(severity: str, confidence: str) -> str:
    sev, conf = norm(severity), norm(confidence)
    confident = conf in ("MEDIUM", "HIGH")
    if sev == "HIGH":
        return FAIL if confident else UNSTABLE
    if sev == "MEDIUM" and confident:
        return UNSTABLE
    return PASS


def level_for_zap(riskcode, confidence) -> str:
    if str(confidence) == "0":          # ZAP marcou como falso positivo
        return PASS
    return {"3": FAIL, "2": UNSTABLE}.get(str(riskcode), PASS)


def cvss_to_severity(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    return "LOW" if s > 0 else "UNKNOWN"


# ------------------------------------------------------------------ parsers (um por ferramenta)

def parse_gitleaks(data) -> list[Finding]:
    return [Finding("gitleaks", x.get("RuleID", "?"), FAIL, "SECRET",
                    f'{x.get("File", "?")}:{x.get("StartLine", "?")}',
                    f'secret detetado{" (commit " + x["Commit"][:8] + ")" if x.get("Commit") else ""}')
            for x in (data or [])]


def parse_semgrep(data) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        sev = r.get("extra", {}).get("severity")
        rule = r.get("check_id", "?").split(".")[-1]
        out.append(Finding("semgrep", rule, level_for_semgrep(sev), norm(sev),
                           f'{r.get("path", "?")}:{r.get("start", {}).get("line", "?")}',
                           (r.get("extra", {}).get("message") or "").split(".")[0]))
    return out


def parse_bandit(data) -> list[Finding]:
    return [Finding("bandit", r.get("test_id", "?"),
                    level_for_bandit(r.get("issue_severity"), r.get("issue_confidence")),
                    f'{norm(r.get("issue_severity"))}/{norm(r.get("issue_confidence"))}',
                    f'{r.get("filename", "?")}:{r.get("line_number", "?")}', r.get("issue_text", ""))
            for r in data.get("results", [])]


def parse_pip_audit(data) -> list[Finding]:
    # O pip-audit não dá severidade: trata-se como HIGH (conservador). A correção decide FAIL/UNSTABLE.
    out = []
    for dep in data.get("dependencies", []):
        for v in dep.get("vulns", []):
            fix = bool(v.get("fix_versions"))
            name = dep.get("name", "?")
            out.append(Finding("pip-audit", v.get("id", "?"), level_for_vuln("HIGH", fix), "UNKNOWN->HIGH",
                               f'{name}=={dep.get("version")}',
                               f'correção: {", ".join(v.get("fix_versions") or []) or "nenhuma"}',
                               package=name, fix=fix))
    return out


def parse_osv_scanner(data) -> list[Finding]:
    out = []
    for res in data.get("results") or []:
        for p in res.get("packages") or []:
            pkg = p.get("package", {})
            vulns = {v.get("id"): v for v in p.get("vulnerabilities") or []}
            groups = p.get("groups") or [{"ids": [i], "max_severity": ""} for i in vulns]
            for g in groups:
                ids = g.get("ids") or ["?"]
                fix = any(ev.get("fixed")
                          for i in ids for a in (vulns.get(i) or {}).get("affected", [])
                          for r in a.get("ranges", []) for ev in r.get("events", []))
                sev = cvss_to_severity(g.get("max_severity"))
                eff = "HIGH" if sev == "UNKNOWN" else sev
                out.append(Finding("osv-scanner", ids[0], level_for_vuln(eff, fix), sev,
                                   f'{pkg.get("name")}=={pkg.get("version")}',
                                   f'{pkg.get("ecosystem", "")} CVSS {g.get("max_severity") or "?"}',
                                   package=pkg.get("name"), fix=fix))
    return out


def parse_npm_audit(data) -> list[Finding]:
    out = []
    for name, v in (data.get("vulnerabilities") or {}).items():
        fix = bool(v.get("fixAvailable"))
        via = [x.get("title") for x in v.get("via", []) if isinstance(x, dict)]
        out.append(Finding("npm-audit", name, level_for_vuln(v.get("severity"), fix), norm(v.get("severity")),
                           name, (via[0] if via else f'via {", ".join(map(str, v.get("via", [])))}')[:120],
                           package=name, fix=fix))
    return out


def level_for_misconfig(severity: str) -> str:
    # O plano não põe misconfigurações na lista de FAIL. Ficam para análise (UNSTABLE).
    return UNSTABLE if norm(severity) in ("CRITICAL", "HIGH", "MEDIUM") else PASS


def _trivy(tool: str, data) -> list[Finding]:
    out = []
    artifact = str(data.get("ArtifactName") or "").rstrip("/")
    for res in data.get("Results") or []:
        target = res.get("Target", "?")
        # trivy config: ArtifactName = pasta analisada (ex.: linkding/docker) -> local = caminho no repositório
        where = f"{artifact}/{target}" if tool == "trivy-config" and artifact and artifact != "." else target
        for v in res.get("Vulnerabilities") or []:
            fix = bool(v.get("FixedVersion"))
            out.append(Finding(tool, v.get("VulnerabilityID", "?"), level_for_vuln(v.get("Severity"), fix),
                               norm(v.get("Severity")), f'{where}:{v.get("PkgName")}',
                               f'{v.get("PkgName")} {v.get("InstalledVersion", "")} -> {v.get("FixedVersion") or "sem correção"}',
                               package=v.get("PkgName"), fix=fix))
        for m in res.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            out.append(Finding(tool, m.get("ID") or m.get("AVDID", "?"), level_for_misconfig(m.get("Severity")),
                               norm(m.get("Severity")), f"{where}:{line}" if line else where, m.get("Title", "")))
        for s in res.get("Secrets") or []:
            out.append(Finding(tool, s.get("RuleID", "secret"), FAIL, "SECRET",
                               f'{where}:{s.get("StartLine", "?")}', s.get("Title", "secret")))
    return out


def parse_trivy_image(data) -> list[Finding]:
    return _trivy("trivy-image", data)


def parse_trivy_config(data) -> list[Finding]:
    return _trivy("trivy-config", data)


def parse_hadolint(data, source: str = "") -> list[Finding]:
    # O Jenkinsfile passa o Dockerfile por stdin, por isso "file" vem como "-": usa-se o nome do relatório.
    lv = {"error": UNSTABLE}
    out = []
    for x in data or []:
        f = x.get("file", "?")
        if f in ("-", "", "?") and source:
            f = source
        out.append(Finding("hadolint", x.get("code", "?"), lv.get(x.get("level"), PASS), norm(x.get("level")),
                           f'{f}:{x.get("line", "?")}', x.get("message", "")))
    return out


def parse_zap(data) -> list[Finding]:
    out = []
    for site in data.get("site", []):
        for a in site.get("alerts", []):
            uri = (a.get("instances") or [{}])[0].get("uri", site.get("@name", "?"))
            out.append(Finding("zap", str(a.get("pluginid", "?")), level_for_zap(a.get("riskcode"), a.get("confidence")),
                               {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}.get(str(a.get("riskcode")), "?"),
                               uri, a.get("alert", a.get("name", ""))))
    return out


PARSERS = {
    "gitleaks": parse_gitleaks, "semgrep": parse_semgrep, "bandit": parse_bandit,
    "pip-audit": parse_pip_audit, "osv-scanner": parse_osv_scanner, "npm-audit": parse_npm_audit,
    "trivy-image": parse_trivy_image, "trivy-config": parse_trivy_config,
    "hadolint": parse_hadolint, "zap": parse_zap,
}


def is_placeholder(data) -> bool:
    return isinstance(data, dict) and bool(data.get("_placeholder"))


# ------------------------------------------------------------------ exceções

def load_exceptions(path: pathlib.Path, today: dt.date) -> tuple[list[GateException], list[str]]:
    warnings = []
    if not path.exists():
        return [], [f"ficheiro de exceções não existe: {path}"]
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out, seen = [], set()
    for e in raw.get("exceptions") or []:
        eid = e.get("id", "?")
        missing = [k for k in ("id", "tool", "justification", "owner", "expires") if not e.get(k)]
        if missing:
            raise ConfigError(f"exceção {eid} sem campos obrigatórios: {', '.join(missing)}")
        if eid in seen:
            raise ConfigError(f"id de exceção repetido: {eid}")
        seen.add(eid)
        if e["tool"] not in PARSERS:
            raise ConfigError(f"exceção {eid}: ferramenta desconhecida '{e['tool']}'")
        if not any(e.get(k) for k in ("rule", "path", "package")):
            raise ConfigError(f"exceção {eid}: indicar pelo menos rule, path ou package (não se aceita uma ferramenta inteira)")
        if e.get("rule") == "*" and not (e.get("path") or e.get("package")):
            raise ConfigError(f"exceção {eid}: rule '*' só é permitido com path ou package")
        if len(str(e["justification"]).strip()) < 20:
            raise ConfigError(f"exceção {eid}: justificação demasiado curta")
        exp = e["expires"]
        exp = exp if isinstance(exp, dt.date) else dt.date.fromisoformat(str(exp))
        if (exp - today).days > EXCEPTION_MAX_DAYS:
            warnings.append(f"{eid} expira a mais de {EXCEPTION_MAX_DAYS} dias ({exp}): rever a justificação")
        elif 0 <= (exp - today).days <= EXPIRING_SOON_DAYS:
            warnings.append(f"{eid} expira em breve ({exp}), responsável: {e['owner']}")
        paths = e.get("path")
        paths = [paths] if isinstance(paths, str) else (list(paths) if paths else None)
        out.append(GateException(eid, e["tool"], str(e["justification"]).strip(), str(e["owner"]), exp,
                                 str(e["rule"]) if e.get("rule") else None, paths, e.get("package"),
                                 list(e.get("refs") or [])))
    return out, warnings


def apply_exceptions(findings: list[Finding], exceptions: list[GateException], today: dt.date) -> list[str]:
    expired_hits = []
    for f in findings:
        if f.level == PASS:
            continue
        for ex in exceptions:
            if ex.covers(f):
                if ex.expires >= today:
                    f.excepted_by = ex.id
                    ex.used += 1
                    break
                expired_hits.append(f"{ex.id} expirou em {ex.expires}: {f.tool} {f.rule} ({f.location}) volta a contar")
    return expired_hits


# ------------------------------------------------------------------ núcleo

def run(reports_dir: pathlib.Path, exceptions_path: pathlib.Path, skip: set[str], today: dt.date) -> dict:
    errors, warnings, findings, loaded, placeholders = [], [], [], {}, []
    for tool, patterns in REPORT_GLOBS.items():
        if tool in skip:
            continue
        paths = sorted({p for pat in patterns for p in reports_dir.glob(pat)})
        for path in paths:
            rel = path.relative_to(reports_dir).as_posix()
            try:
                data = json.loads(path.read_text(encoding="utf-8") or "null")
                if is_placeholder(data):
                    placeholders.append(f"{rel}: {data.get('_placeholder')}")
                if tool == "hadolint":
                    findings += parse_hadolint(data, HADOLINT_SOURCES.get(path.name, path.stem))
                else:
                    findings += PARSERS[tool](data)
                loaded.setdefault(tool, []).append(rel)
            except (json.JSONDecodeError, AttributeError, TypeError, KeyError) as exc:
                errors.append(f"relatório inválido {path.name}: {exc}")

    scan_errors = reports_dir / "scan-errors.txt"     # escrito por tools/run_code_scans.sh
    if scan_errors.exists():
        errors += [f"ferramenta falhou: {l.strip()}" for l in scan_errors.read_text(encoding="utf-8").splitlines() if l.strip()]

    for group, tools in REQUIRED_GROUPS.items():
        if all(t in skip for t in tools):
            continue
        if not any(t in loaded for t in tools):
            errors.append(f"relatório obrigatório em falta ({group}): {' ou '.join(REPORT_GLOBS[t][0] for t in tools)}")

    if not list(reports_dir.glob("sbom*.cdx.json")):
        warnings.append("nenhum SBOM (sbom*.cdx.json) em reports/: não vai ficar arquivado")

    # duplicados (ex.: o mesmo secret no histórico e na árvore de trabalho)
    uniq = {}
    for f in findings:
        uniq.setdefault(f.key(), f)
    findings = list(uniq.values())

    try:
        exceptions, exc_warnings = load_exceptions(exceptions_path, today)
        warnings += exc_warnings
    except (ConfigError, yaml.YAMLError, ValueError) as exc:
        errors.append(f"ficheiro de exceções inválido: {exc}")
        exceptions = []

    expired = apply_exceptions(findings, exceptions, today)
    for ex in exceptions:
        if ex.used == 0 and ex.expires >= today and ex.tool not in skip and ex.tool in loaded:
            warnings.append(f"{ex.id} não cobre nenhum achado atual: remover se já não for precisa")

    active = sorted((f for f in findings if f.level != PASS and not f.excepted_by),
                    key=lambda f: (-RANK[f.level], f.tool, f.rule))
    accepted = [f for f in findings if f.excepted_by]
    info = [f for f in findings if f.level == PASS]

    decision = max((f.level for f in active), key=RANK.get, default=PASS)
    if errors:
        decision = FAIL

    counts = {}
    for f in findings:
        c = counts.setdefault(f.tool, {"FAIL": 0, "UNSTABLE": 0, "PASS": 0, "aceites": 0})
        if f.excepted_by:
            c["aceites"] += 1
        else:
            c[f.level] += 1

    exc_by_id = {e.id: e for e in exceptions}
    return {
        "decision": decision,
        "exit_code": EXIT_CODE[decision],
        "date": today.isoformat(),
        "reports": loaded,
        "skipped": sorted(skip),
        "placeholders": placeholders,
        "errors": errors,
        "warnings": warnings,
        "expired_exceptions": expired,
        "counts": counts,
        "active": [asdict(f) for f in active],
        "accepted": [dict(asdict(f), owner=exc_by_id[f.excepted_by].owner,
                          expires=exc_by_id[f.excepted_by].expires.isoformat()) for f in accepted],
        "info_count": len(info),
    }


def _cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(s: dict) -> str:
    L = [f"# Security Gates: **{s['decision']}** (exit {s['exit_code']})", "",
         f"Data: {s['date']}  ", "Relatórios: " + (", ".join(f"{t} ({len(v)})" for t, v in s["reports"].items()) or "nenhum")]
    if s["skipped"]:
        L.append(f"  \nIgnorados com --skip: {', '.join(s['skipped'])}")
    if s["placeholders"]:
        L += ["", "> **Atenção:** há relatórios PLACEHOLDER. A decisão não é final.", ""]
        L += [f"> - {p}" for p in s["placeholders"]]
    for title, key in (("Erros (forçam FAIL)", "errors"), ("Exceções expiradas", "expired_exceptions"), ("Avisos", "warnings")):
        if s[key]:
            L += ["", f"## {title}", ""] + [f"- {x}" for x in s[key]]
    L += ["", "## Resumo por ferramenta", "", "| Ferramenta | FAIL | UNSTABLE | Informativo | Aceites |", "|---|---|---|---|---|"]
    L += [f"| {t} | {c['FAIL']} | {c['UNSTABLE']} | {c['PASS']} | {c['aceites']} |" for t, c in s["counts"].items()]
    if s["active"]:
        L += ["", "## Achados que decidem o gate", "", "| Nível | Ferramenta | Regra | Severidade | Local | Nota |", "|---|---|---|---|---|---|"]
        L += [f"| {f['level']} | {f['tool']} | {_cell(f['rule'])} | {f['severity']} | {_cell(f['location'])} | {_cell(f['message'])[:100]} |"
              for f in s["active"]]
    if s["accepted"]:
        L += ["", "## Riscos aceites (gates/exceptions.yaml)", "", "| Exceção | Ferramenta | Regra | Local | Responsável | Expira |", "|---|---|---|---|---|---|"]
        L += [f"| {f['excepted_by']} | {f['tool']} | {_cell(f['rule'])} | {_cell(f['location'])} | {f['owner']} | {f['expires']} |"
              for f in s["accepted"]]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    here = pathlib.Path(__file__).resolve().parent
    ap.add_argument("--reports", default="reports", type=pathlib.Path, help="pasta com os JSON das ferramentas")
    ap.add_argument("--exceptions", default=here / "exceptions.yaml", type=pathlib.Path)
    ap.add_argument("--out", default=None, type=pathlib.Path, help="onde escrever gate-summary.{json,md} (por defeito --reports)")
    ap.add_argument("--skip", default="", help="ferramentas a ignorar, ex.: trivy-image (fica registado no resumo)")
    ap.add_argument("--today", default=None, help="AAAA-MM-DD (para testes reprodutíveis)")
    args = ap.parse_args(argv)

    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    unknown = skip - set(REPORT_GLOBS)
    if unknown:
        print(f"ferramentas desconhecidas em --skip: {', '.join(sorted(unknown))}", file=sys.stderr)
        return EXIT_CODE[FAIL]
    if not args.reports.is_dir():
        print(f"pasta de relatórios não existe: {args.reports}", file=sys.stderr)
        return EXIT_CODE[FAIL]

    summary = run(args.reports, args.exceptions, skip, today)
    out = args.out or args.reports
    out.mkdir(parents=True, exist_ok=True)
    (out / "gate-summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    md = to_markdown(summary)
    (out / "gate-summary.md").write_text(md, encoding="utf-8")
    print(md)
    return summary["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
