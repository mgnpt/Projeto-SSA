"""Testes dos Security Gates (stdlib unittest + PyYAML).

Correr a partir da raiz do repositório:
    python3 -m unittest discover -s gates/tests -v

Cenários com JSON de exemplo em gates/tests/fixtures/<cenário>/ (formatos reais das ferramentas).
"""
import contextlib
import datetime as dt
import io
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
import gates  # noqa: E402

FIX = HERE / "fixtures"
EVID = ROOT / "docs" / "evidencias"   # relatórios reais (reports/ é apagado pelo pipeline e está no .gitignore)
TODAY = dt.date(2026, 12, 4)
NO_EXC = "exceptions: []\n"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.rep = self.tmp / "reports"
        self.exc = self.tmp / "exceptions.yaml"
        self.exc.write_text(NO_EXC, encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def use(self, scenario: str):
        shutil.copytree(FIX / scenario, self.rep)

    def add(self, scenario: str, name: str):
        shutil.copy(FIX / scenario / name, self.rep / name)

    def write(self, name, data):
        (self.rep / name).write_text(json.dumps(data), encoding="utf-8")

    def exceptions(self, text):
        self.exc.write_text(text, encoding="utf-8")

    def decide(self, skip=()):
        s = gates.run(self.rep, self.exc, set(skip), TODAY)
        return s["decision"], s


class Scenarios(Base):
    """Os cenários pedidos no plano: PASS, FAIL por secret, FAIL por dependência vulnerável, UNSTABLE."""

    def test_clean_is_pass(self):
        self.use("clean")
        d, s = self.decide()
        self.assertEqual(d, gates.PASS)
        self.assertEqual(s["exit_code"], 0)

    def test_secret_is_fail(self):
        self.use("fail-secret")
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)
        self.assertEqual(s["exit_code"], 1)
        self.assertEqual(s["active"][0]["tool"], "gitleaks")
        self.assertEqual(s["active"][0]["rule"], "linkding-preview-api-key")

    def test_vulnerable_dependency_with_fix_is_fail(self):
        self.use("fail-dep-vuln")
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)
        self.assertEqual(s["active"][0]["package"], "pyyaml")

    def test_medium_is_unstable(self):
        self.use("unstable-medium")
        d, s = self.decide()
        self.assertEqual(d, gates.UNSTABLE)
        self.assertEqual(s["exit_code"], 2)
        tools = {f["tool"] for f in s["active"]}
        self.assertEqual(tools, {"npm-audit", "trivy-image", "zap", "semgrep"})
        self.assertEqual(s["counts"]["npm-audit"]["PASS"], 1)  # o "low" é só informativo

    def test_high_without_fix_is_unstable(self):
        self.use("high-sem-correcao")
        self.assertEqual(self.decide()[0], gates.UNSTABLE)

    def test_high_with_fix_is_fail(self):
        self.use("high-sem-correcao")
        data = json.loads((self.rep / "trivy-image.json").read_text())
        data["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = "1.1"
        self.write("trivy-image.json", data)
        self.assertEqual(self.decide()[0], gates.FAIL)

    def test_sast_error_is_fail(self):
        self.use("fail-sast-error")
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)
        self.assertEqual(s["active"][0]["rule"], "cr04-requests-verify-false")

    def test_zap_high_is_fail_and_false_positive_is_ignored(self):
        self.use("fail-zap-high")
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)
        self.assertEqual([f["rule"] for f in s["active"]], ["40012"])  # confidence 0 = FP do ZAP


class SeverityRules(unittest.TestCase):
    def test_npm_moderate_counts_as_medium(self):
        self.assertEqual(gates.level_for_vuln("moderate", True), gates.UNSTABLE)

    def test_low_is_pass(self):
        self.assertEqual(gates.level_for_vuln("LOW", True), gates.PASS)

    def test_semgrep_levels(self):
        self.assertEqual(gates.level_for_semgrep("ERROR"), gates.FAIL)
        self.assertEqual(gates.level_for_semgrep("WARNING"), gates.UNSTABLE)
        self.assertEqual(gates.level_for_semgrep("INFO"), gates.PASS)

    def test_bandit_confidence_matters(self):
        self.assertEqual(gates.level_for_bandit("HIGH", "HIGH"), gates.FAIL)
        self.assertEqual(gates.level_for_bandit("HIGH", "LOW"), gates.UNSTABLE)
        self.assertEqual(gates.level_for_bandit("MEDIUM", "LOW"), gates.PASS)

    def test_cvss_bands(self):
        self.assertEqual(gates.cvss_to_severity("9.8"), "CRITICAL")
        self.assertEqual(gates.cvss_to_severity("7.5"), "HIGH")
        self.assertEqual(gates.cvss_to_severity("5.3"), "MEDIUM")
        self.assertEqual(gates.cvss_to_severity(""), "UNKNOWN")


class OtherFormats(Base):
    def test_osv_scanner_uses_real_severity(self):
        self.use("clean")
        (self.rep / "pip-audit.json").unlink()            # OSV substitui o pip-audit no grupo sca-python
        self.add("formatos", "osv-scanner.json")
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)                  # HIGH (7.5) com correção
        levels = {f["rule"]: f["level"] for f in s["active"]}
        self.assertEqual(levels, {"GHSA-aaaa-bbbb-cccc": gates.FAIL, "GHSA-dddd-eeee-ffff": gates.UNSTABLE})

    def test_hadolint_error_is_unstable_warning_is_info(self):
        self.use("clean")
        self.add("formatos", "hadolint-linkding.json")
        d, s = self.decide()
        self.assertEqual(d, gates.UNSTABLE)
        self.assertEqual(s["counts"]["hadolint"], {"FAIL": 0, "UNSTABLE": 1, "PASS": 1, "aceites": 0})
        # o Jenkinsfile passa o Dockerfile por stdin ("file": "-"); o gate usa o caminho real
        self.assertEqual(s["active"][0]["location"], "linkding/docker/default.Dockerfile:20")

    def test_trivy_misconfig_is_unstable_and_secret_is_fail(self):
        self.use("clean")
        self.add("formatos", "trivy-config-linkding.json")
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)                               # por causa do secret
        levels = {f["rule"]: f["level"] for f in s["active"]}
        self.assertEqual(levels, {"DS-EXEMPLO-01": gates.UNSTABLE, "generic-api-key": gates.FAIL})  # Status PASS não conta
        self.assertIn("linkding/docker/default.Dockerfile", [f["location"] for f in s["active"]])

    def test_misconfig_alone_is_unstable(self):
        self.use("clean")
        data = json.loads((FIX / "formatos" / "trivy-config-linkding.json").read_text())
        data["Results"] = [r for r in data["Results"] if not r.get("Secrets")]
        self.write("trivy-config-linkding.json", data)
        self.assertEqual(self.decide()[0], gates.UNSTABLE)

    def test_several_files_per_tool_and_duplicates(self):
        self.use("fail-secret")
        shutil.copy(self.rep / "gitleaks.json", self.rep / "gitleaks-self.json")
        d, s = self.decide()
        self.assertEqual(len(s["reports"]["gitleaks"]), 2)
        self.assertEqual(len(s["active"]), 1)            # o mesmo achado nos dois ficheiros conta uma vez

    def test_placeholder_is_reported(self):
        self.use("clean")
        data = json.loads((self.rep / "zap" / "zap.json").read_text())
        data["_placeholder"] = "relatório de exemplo"
        self.write("zap/zap.json", data)
        d, s = self.decide()
        self.assertEqual(d, gates.PASS)
        self.assertTrue(s["placeholders"])


class Exceptions(Base):
    EX = ("exceptions:\n  - id: EX-001\n    tool: pip-audit\n    package: pyyaml\n"
          "    justification: risco aceite para o teste, correção agendada\n    owner: Tomás\n    expires: {exp}\n")

    def test_valid_exception_accepts_finding(self):
        self.use("fail-dep-vuln")
        self.exceptions(self.EX.format(exp="2027-01-15"))
        d, s = self.decide()
        self.assertEqual(d, gates.PASS)
        self.assertEqual(s["accepted"][0]["excepted_by"], "EX-001")
        self.assertEqual(s["accepted"][0]["owner"], "Tomás")

    def test_expired_exception_does_not_accept(self):
        self.use("fail-dep-vuln")
        self.exceptions(self.EX.format(exp="2026-12-01"))
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)
        self.assertTrue(s["expired_exceptions"])

    def test_exception_expiring_soon_warns(self):
        self.use("fail-dep-vuln")
        self.exceptions(self.EX.format(exp="2026-12-10"))
        d, s = self.decide()
        self.assertEqual(d, gates.PASS)
        self.assertTrue(any("expira em breve" in w for w in s["warnings"]))

    def test_unused_exception_warns(self):
        self.use("clean")
        self.exceptions(self.EX.format(exp="2027-01-15"))
        d, s = self.decide()
        self.assertTrue(any("não cobre nenhum achado" in w for w in s["warnings"]))

    def test_path_prefix_list(self):
        self.use("fail-secret")
        self.exceptions("exceptions:\n  - id: EX-002\n    tool: gitleaks\n    path: [tests/, bookmarks/settings/]\n"
                        "    justification: só para o teste do prefixo de caminho\n    owner: Tomás\n    expires: 2027-01-15\n")
        self.assertEqual(self.decide()[0], gates.PASS)

    def test_exception_must_have_owner(self):
        self.use("clean")
        self.exceptions("exceptions:\n  - id: EX-003\n    tool: trivy-image\n    rule: CVE-1\n"
                        "    justification: falta o responsável nesta exceção\n    expires: 2027-01-15\n")
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)
        self.assertTrue(any("owner" in e for e in s["errors"]))

    def test_whole_tool_exception_is_rejected(self):
        self.use("clean")
        self.exceptions("exceptions:\n  - id: EX-004\n    tool: gitleaks\n    rule: '*'\n"
                        "    justification: tentar desligar a ferramenta inteira\n    owner: Tomás\n    expires: 2027-01-15\n")
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)

    def test_short_justification_is_rejected(self):
        self.use("clean")
        self.exceptions("exceptions:\n  - id: EX-005\n    tool: zap\n    rule: '10038'\n"
                        "    justification: ok\n    owner: Tomás\n    expires: 2027-01-15\n")
        self.assertEqual(self.decide()[0], gates.FAIL)


class FailClosed(Base):
    def test_missing_required_report_is_fail(self):
        self.use("clean")
        (self.rep / "zap" / "zap.json").unlink()
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)
        self.assertTrue(any("dast" in e for e in s["errors"]))

    def test_missing_iac_reports_is_fail(self):
        self.use("clean")
        (self.rep / "trivy-config-linkding.json").unlink()
        (self.rep / "hadolint-linkding.json").unlink()
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)
        self.assertTrue(any("iac" in e for e in s["errors"]))

    def test_skip_is_recorded_and_allows_missing_report(self):
        self.use("clean")
        (self.rep / "zap" / "zap.json").unlink()
        (self.rep / "trivy-image.json").unlink()
        d, s = self.decide(skip={"zap", "trivy-image"})
        self.assertEqual(d, gates.PASS)
        self.assertEqual(s["skipped"], ["trivy-image", "zap"])

    def test_tool_crash_recorded_by_scan_script_is_fail(self):
        self.use("clean")
        (self.rep / "scan-errors.txt").write_text("[semgrep] falhou (exit 2) ou JSON inválido: semgrep.json\n", encoding="utf-8")
        d, s = self.decide()
        self.assertEqual(d, gates.FAIL)
        self.assertTrue(any("ferramenta falhou" in e for e in s["errors"]))

    def test_invalid_json_is_fail(self):
        self.use("clean")
        (self.rep / "semgrep.json").write_text("{not json", encoding="utf-8")
        self.assertEqual(self.decide()[0], gates.FAIL)


class Cli(Base):
    def run_cli(self, scenario, *extra):
        self.use(scenario)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return gates.main(["--reports", str(self.rep), "--exceptions", str(self.exc), "--today", "2026-12-04", *extra])

    def test_exit_codes(self):
        self.assertEqual(self.run_cli("fail-secret"), 1)
        shutil.rmtree(self.rep)
        self.assertEqual(self.run_cli("unstable-medium"), 2)
        shutil.rmtree(self.rep)
        self.assertEqual(self.run_cli("clean"), 0)
        self.assertTrue((self.rep / "gate-summary.md").exists())
        self.assertTrue((self.rep / "gate-summary.json").exists())

    def test_unknown_skip_is_fail(self):
        self.assertEqual(self.run_cli("clean", "--skip", "nada"), 1)


class RealExampleReports(unittest.TestCase):
    """Relatórios reais (docs/evidencias/): artefactos dos builds do job linkding-devsecops-local no
    Jenkins do docker-compose.yml, linkding v1.46.2."""

    def run_on(self, d, exc=ROOT / "gates" / "exceptions.yaml"):
        return gates.run(EVID / d, exc, set(), TODAY)

    def test_main_fails_only_on_debian_packages_of_the_image(self):
        # Os pacotes Debian com correção não têm exceção (exceptions.yaml): a main dá FAIL por eles
        # e por mais nada. Tudo o resto ou é UNSTABLE ou é risco aceite com responsável e data.
        s = self.run_on("reports-main")
        self.assertEqual(s["errors"], [])
        self.assertEqual(s["decision"], gates.FAIL)
        fails = [f for f in s["active"] if f["level"] == gates.FAIL]
        self.assertTrue(fails)
        self.assertEqual({f["tool"] for f in fails}, {"trivy-image"})
        self.assertFalse([f for f in fails if f["location"].startswith("Python")])
        self.assertIn("zap/zap.json", s["reports"]["zap"])
        self.assertIn("trivy-image", s["reports"])

    def test_main_without_exceptions_has_more_fails(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "e.yaml"
            p.write_text(NO_EXC, encoding="utf-8")
            sem = self.run_on("reports-main", p)
        com = self.run_on("reports-main")
        n = lambda s: sum(1 for f in s["active"] if f["level"] == gates.FAIL)
        self.assertEqual(sem["decision"], gates.FAIL)
        self.assertGreater(n(sem), n(com))
        self.assertIn("semgrep", {f["tool"] for f in sem["active"] if f["level"] == gates.FAIL})

    def test_demo_branches_add_their_own_fail(self):
        for demo, tool in (("reports-demo-gate-falha-secret", "gitleaks"),
                           ("reports-demo-gate-falha-dependencia", "pip-audit")):
            with self.subTest(demo=demo):
                s = self.run_on(demo)
                self.assertEqual(s["decision"], gates.FAIL)
                self.assertIn(tool, {f["tool"] for f in s["active"] if f["level"] == gates.FAIL})


if __name__ == "__main__":
    unittest.main()
