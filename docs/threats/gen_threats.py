#!/usr/bin/env python3
"""Gera as secções 3.1, 3.2, 3.3, 4.1, 4.2 e 5 (AS-IS e CR-04) e o CSV do Threat Register consolidado.

    python3 docs/threats/gen_threats.py

Fontes: docs/threats/as-is.yaml (AS-IS) e docs/threats/cr04.yaml (CR-04 e escala de risco).
Valida também a coerência, em cada uma das partes:
  * cada mitigação referida existe e cada mitigação trata pelo menos uma ameaça
  * nenhuma ameaça de risco Alto/Crítico fica sem mitigação
  * o risco residual nunca é maior que o inerente
  * cada elemento DFD referido existe no DFD certo (AS-IS em docs/dfd/dfd-as-is.yaml, CR no TO-BE)
"""
from __future__ import annotations

import csv
import pathlib
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
DOCS = HERE.parent
sys.path.insert(0, str(DOCS / "dfd"))
from gen_dfd import load_model  # noqa: E402

STRIDE = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure",
          "D": "Denial of service", "E": "Elevation of privilege"}
TREAT = {"Baixo": "aceitar e monitorizar", "Médio": "mitigar quando possível, ou aceitar com justificação",
         "Alto": "mitigar antes de ir para produção", "Crítico": "bloqueia a entrega até estar mitigado"}


def header(src):
    return f"<!-- Gerado por docs/threats/gen_threats.py a partir de docs/threats/{src}. Não editar à mão. -->\n\n"


def level(score, scale):
    for lo, hi, name in scale["levels"]:
        if lo <= score <= hi:
            return name
    raise ValueError(score)


def load_part(name, dfd_file, origin, scale, errors):
    data = yaml.safe_load((HERE / name).read_text(encoding="utf-8"))
    mit = {m["id"]: m for m in data["mitigations"]}
    dfd = load_model(DOCS / "dfd" / dfd_file)
    known = {x["id"] for c in ("zones", "elements", "flows") for x in dfd[c]}
    for t in data["threats"]:
        t["origin"] = origin
        t.setdefault("requirement", "-")
        t["r"] = t["p"] * t["i"]
        t["lvl"] = level(t["r"], scale)
        t["r_res"] = t["p_res"] * t["i_res"]
        t["lvl_res"] = level(t["r_res"], scale)
        for m in t["mitigations"]:
            if m not in mit:
                errors.append(f"{t['id']}: mitigação inexistente {m}")
        for e in t["dfd"]:
            if e not in known:
                errors.append(f"{t['id']}: elemento DFD {e} não existe em {dfd_file}")
        if t["lvl"] in ("Alto", "Crítico") and not t["mitigations"]:
            errors.append(f"{t['id']}: risco {t['lvl']} sem mitigação")
        if t["r_res"] > t["r"]:
            errors.append(f"{t['id']}: risco residual maior que o inerente")
    for m in mit.values():
        m["threats"] = [t["id"] for t in data["threats"] if m["id"] in t["mitigations"]]
        if not m["threats"]:
            errors.append(f"{m['id']} não trata nenhuma ameaça")
    return data, mit


def load():
    cr_raw = yaml.safe_load((HERE / "cr04.yaml").read_text(encoding="utf-8"))
    sc = cr_raw["scale"]
    errors = []
    asis, mit_as = load_part("as-is.yaml", "dfd-as-is.yaml", "AS-IS", sc, errors)
    cr, mit_cr = load_part("cr04.yaml", "dfd-to-be.yaml", "CR-04", sc, errors)
    if errors:
        raise SystemExit("Erros de coerência:\n  " + "\n  ".join(errors))
    return asis, mit_as, cr, mit_cr, sc


def stride_table(T):
    L = ["| Categoria | Ameaças |", "|---|---|"]
    for k, name in STRIDE.items():
        ids = [t["id"] for t in T if t["stride"] == k]
        L.append(f"| **{k}** {name} | {', '.join(ids) or '-'} |")
    return L


def matrix(T, sc, prefix):
    L = ["| Impacto ↓ / Probabilidade → | 1 | 2 | 3 | 4 | 5 |", "|---|---|---|---|---|---|"]
    for i in range(5, 0, -1):
        row = [", ".join(t["id"].replace(prefix, "") for t in T if t["p"] == p and t["i"] == i) for p in range(1, 6)]
        L.append(f"| **{i}** {sc['impact'][i][0]} | " + " | ".join(r or "·" for r in row) + " |")
    return L


def risk_table(T):
    L = ["| ID | Ameaça | P | I | Risco inerente | Mitigações | P res. | I res. | Risco residual |",
         "|---|---|---|---|---|---|---|---|---|"]
    for t in sorted(T, key=lambda t: (-t["r"], t["id"])):
        L.append(f"| {t['id']} | {t['title']} | {t['p']} | {t['i']} | **{t['lvl']}** ({t['r']}) | {', '.join(t['mitigations'])} | "
                 f"{t['p_res']} | {t['i_res']} | {t['lvl_res']} ({t['r_res']}) |")
    return L


def top5(T):
    return sorted(T, key=lambda t: (-t["r"], -t["i"], t["id"]))[:5]


# ------------------------------------------------------------------ AS-IS

def sec_3_1(data, mit):
    T = data["threats"]
    L = [header("as-is.yaml"), "# 3.1 Identificação de ameaças na arquitetura AS-IS", "",
         "Ameaças da aplicação tal como está na v1.46.2, sem o CR-04. Cada uma parte de um elemento do DFD AS-IS (2.4) e",
         "descreve um cenário confirmado no código. Não se aplicou cada categoria STRIDE a cada elemento: ficaram só os",
         "cenários plausíveis para esta arquitetura. O risco está em 4.1 e as mitigações em 5.", "",
         "## Cobertura STRIDE", ""] + stride_table(T)
    L += ["", "## Resumo", "", "| ID | STRIDE | Ameaça | Elementos DFD | Risco |", "|---|---|---|---|---|"]
    for t in T:
        L.append(f"| {t['id']} | {t['stride']} | {t['title']} | {', '.join(t['dfd'])} | {t['lvl']} ({t['r']}) |")
    L += ["", "## Detalhe das ameaças", ""]
    for t in T:
        L += [f"### {t['id']} · {STRIDE[t['stride']]} · {t['title']}", "",
              f"* **Elementos DFD:** {', '.join(t['dfd'])}",
              f"* **Cenário:** {t['scenario'].strip()}",
              f"* **Controlos existentes:** {t['existing']}",
              f"* **Risco inerente:** {t['lvl']} (P{t['p']} × I{t['i']} = {t['r']}) · "
              f"**residual:** {t['lvl_res']} ({t['r_res']})",
              "* **Mitigações:** " + ", ".join(m + " (" + mit[m]["title"] + ")" for m in t["mitigations"]), ""]
    return "\n".join(L)


def sec_4_1_asis(data, sc):
    T = data["threats"]
    L = [header("as-is.yaml e docs/threats/cr04.yaml"), "# 4.1 Avaliação dos riscos identificados", "",
         "## Técnica e escala", "",
         f"**{sc['name']}.** Risco = Probabilidade × Impacto, de 1 a 25, com a mesma escala para o AS-IS e para o CR-04.",
         "O enunciado pede a técnica e a escala estudadas na UC \"ou outra, convenientemente justificada\". Os slides de",
         "threat modelling da UC pedem que os riscos sejam quantificados mas não fixam uma escala, por isso usou-se",
         "Probabilidade × Impacto pelos seguintes motivos:", "",
         "* tem só dois fatores, cada um com critérios escritos, o que torna a classificação repetível e fácil de discutir;",
         "* os critérios de probabilidade descrevem quem consegue explorar (qualquer utilizador, um admin descuidado, um",
         "  fornecedor comprometido), que é a informação que o DFD e o STRIDE já dão;",
         "* separa risco inerente e residual, o que mostra o efeito de cada mitigação da secção 5.", "",
         "| Nível | Probabilidade | Critério |", "|---|---|---|"]
    L += [f"| {k} | {v[0]} | {v[1]} |" for k, v in sc["probability"].items()]
    L += ["", "| Nível | Impacto | Critério |", "|---|---|---|"]
    L += [f"| {k} | {v[0]} | {v[1]} |" for k, v in sc["impact"].items()]
    L += ["", "| Risco (P × I) | Classificação | Tratamento esperado |", "|---|---|---|"]
    L += [f"| {lo}–{hi} | {n} | {TREAT[n]} |" for lo, hi, n in sc["levels"]]
    L += ["", "**Risco inerente** = a aplicação com os controlos que já tem. **Risco residual** = depois das mitigações da secção 5.",
          "No AS-IS, as funcionalidades opcionais (auth proxy, OIDC, snapshots) foram avaliadas no cenário em que estão ligadas;",
          "a probabilidade já reflete o facto de virem desligadas por omissão.", "",
          "As ameaças do CR-04 estão avaliadas em `4.1-risco-cr.md`, com a mesma escala.", "",
          "## Ameaças AS-IS: matriz (risco inerente)", ""] + matrix(T, sc, "T-AS-")
    L += ["", "_(números = T-AS-xx)_", "", "## Ameaças AS-IS: tabela de risco", ""] + risk_table(T)
    L += ["", "## Top 5 do AS-IS", ""]
    L += [f"{n}. **{t['id']}** {t['title']}: {t['lvl']} ({t['r']})" for n, t in enumerate(top5(T), 1)]
    L += ["", "Justificação das notas mais discutíveis:", "",
          "* **T-AS-06 e T-AS-09 (P4):** basta uma conta normal e um pedido à API; não há nenhuma pré-condição além de estar autenticado.",
          "* **T-AS-02, T-AS-03 e T-AS-07 (P2, I5):** dependem de uma opção que vem desligada e de um erro de configuração",
          "  (porta exposta, IdP sem verificação de email, imagem plus), mas quando acontecem dão a conta de admin ou credenciais da cloud.",
          "* **T-AS-13 (P3):** as vulnerabilidades existem (relatórios do pipeline); a probabilidade fica em 3 porque explorá-las",
          "  depende de cada CVE ser alcançável a partir dos endpoints do linkding.",
          "* **T-AS-11 (I2):** a falta de logs não causa dano sozinha, mas atrasa a deteção de T-AS-01 e T-AS-06."]
    return "\n".join(L) + "\n"


def sec_5_asis(data, mit):
    L = [header("as-is.yaml"), "# 5. Prevenção e contenção: mitigações da arquitetura AS-IS", "",
         "Cada mitigação aponta para as ameaças que trata (3.1) e diz como se verifica. Tipos: prevenção, contenção (limita",
         "o impacto) e deteção. As mitigações do CR-04 estão em `5-mitigacoes-cr.md`; a M-AS-07 e a M-CR-06 são a mesma",
         "proteção SSRF e devem ser implementadas uma vez, num cliente HTTP comum.", "",
         "## Resumo", "", "| ID | Tipo | Mitigação | Ameaças | Verificação |", "|---|---|---|---|---|"]
    for m in mit.values():
        L.append(f"| {m['id']} | {m['type']} | {m['title']} | {', '.join(m['threats'])} | {m['verify']} |")
    ids = list(mit)
    L += ["", "## Matriz ameaça × mitigação", "",
          "| Ameaça | " + " | ".join(i.replace("M-AS-", "") for i in ids) + " |", "|---|" + "---|" * len(ids)]
    for t in data["threats"]:
        L.append(f"| {t['id']} | " + " | ".join("●" if i in t["mitigations"] else "" for i in ids) + " |")
    L += ["", "_(colunas = M-AS-xx)_", "", "## Detalhe", ""]
    for m in mit.values():
        L += [f"### {m['id']} · {m['title']}", "", f"* **Tipo:** {m['type']}", f"* **Trata:** {', '.join(m['threats'])}",
              f"* **O que fazer:** {m['detail'].strip()}", f"* **Como verificar:** {m['verify']}", ""]
    return "\n".join(L)


# ------------------------------------------------------------------ CR-04 (inalterado, exceto o texto da escala)

def sec_3_2(data, mit):
    T = data["threats"]
    L = [header("cr04.yaml"), "# 3.2 STRIDE do Change Request (CR-04)", "",
         "Ameaças introduzidas pelo CR-04, separadas das do AS-IS (3.1). Os elementos referem o DFD TO-BE (2.6).",
         "O risco de cada ameaça está em 4.1 e as mitigações em 5.", "",
         "## Cobertura STRIDE", ""] + stride_table(T)
    L += ["", "Cenários pedidos no guião e onde estão cobertos:", "",
          "| Cenário | Ameaça |", "|---|---|",
          "| Fuga de URLs privados/internos para o terceiro | T-CR-01 |",
          "| Exposição da API key | T-CR-02 |",
          "| XSS armazenado vindo da resposta | T-CR-03 |",
          "| URL de imagem malicioso (javascript:, IP interno, tracking) | T-CR-04, T-CR-05 |",
          "| SSRF se o servidor descarregar a imagem | T-CR-06 |",
          "| MITM / spoofing do fornecedor | T-CR-07 |",
          "| DoS por respostas lentas ou enormes | T-CR-08, T-CR-09 |",
          "| Esgotar quota / custo | T-CR-10 |",
          "| Não-admin a alterar a key | T-CR-11 |",
          "| Falta de logs | T-CR-13 |", "",
          "## Resumo", "", "| ID | STRIDE | Ameaça | Elementos DFD | Requisito | Risco |", "|---|---|---|---|---|---|"]
    for t in T:
        L.append(f"| {t['id']} | {t['stride']} | {t['title']} | {', '.join(t['dfd'])} | {t['requirement']} | {t['lvl']} ({t['r']}) |")
    L += ["", "## Detalhe das ameaças", ""]
    for t in T:
        L += [f"### {t['id']} · {STRIDE[t['stride']]} · {t['title']}", "",
              f"* **Elementos DFD:** {', '.join(t['dfd'])}",
              f"* **Requisito do CR:** {t['requirement']}",
              f"* **Cenário:** {t['scenario'].strip()}",
              f"* **Controlos já existentes no AS-IS:** {t['existing']}",
              f"* **Risco inerente:** {t['lvl']} (P{t['p']} × I{t['i']} = {t['r']}) · "
              f"**residual:** {t['lvl_res']} ({t['r_res']})",
              "* **Mitigações:** " + ", ".join(m + " (" + mit[m]["title"] + ")" for m in t["mitigations"]), ""]
    return "\n".join(L)


def sec_4_1_cr(data, sc):
    T = data["threats"]
    L = [header("cr04.yaml"), "# 4.1 Análise de risco: ameaças do CR-04", "",
         "Mesma técnica e escala do AS-IS (Probabilidade × Impacto, 1–25), definidas e justificadas em `4.1-risco-as-is.md`.",
         "**Risco inerente** = o TO-BE tal como o CR o descreve (2.5), com os controlos que o linkding já tem (ex.: autoescape do Django).",
         "**Risco residual** = depois das mitigações M-CR-xx da secção 5.", "",
         "## Matriz (risco inerente)", ""] + matrix(T, sc, "T-CR-")
    L += ["", "_(números = T-CR-xx)_", "", "## Tabela de risco", ""] + risk_table(T)
    L += ["", "## Top 5 do CR-04", ""]
    L += [f"{n}. **{t['id']}** {t['title']}: {t['lvl']} ({t['r']})" for n, t in enumerate(top5(T), 1)]
    L += ["", "Justificação das notas mais discutíveis:", "",
          "* **T-CR-05 (P5):** na opção A, o tracking acontece sempre que alguém abre a lista; não depende de nenhum atacante.",
          "  O impacto fica em 2 porque o Referrer-Policy do Django já esconde o hostname da instância.",
          "* **T-CR-06 e T-CR-03 (P4/P3):** o fornecedor muitas vezes reutiliza o `<title>`/`og:image` da página, por isso o dono de qualquer",
          "  site que um utilizador guarde controla indiretamente a resposta. Não é preciso comprometer o fornecedor.",
          "* **T-CR-11 (P2, I5):** o controlo já existe no AS-IS (is_superuser); a probabilidade vem de um erro na implementação nova,",
          "  e o impacto é máximo porque redireciona os URLs de todos os utilizadores.",
          "* **T-CR-01 (residual Médio):** mesmo com filtros, o fornecedor continua a receber URLs públicos. O risco que sobra é aceite",
          "  pelo opt-in informado do utilizador (M-CR-12)."]
    return "\n".join(L) + "\n"


def sec_5_cr(data, mit):
    L = [header("cr04.yaml"), "# 5. Mitigações do CR-04", "",
         "Cada mitigação aponta para as ameaças que trata (3.2) e diz como se verifica (ligação à Parte II em 6.4).",
         "Tipos: prevenção, contenção (limita o impacto) e deteção.", "",
         "## Resumo", "", "| ID | Tipo | Mitigação | Ameaças | Verificação |", "|---|---|---|---|---|"]
    for m in mit.values():
        L.append(f"| {m['id']} | {m['type']} | {m['title']} | {', '.join(m['threats'])} | {m['verify']} |")
    L += ["", "## Matriz ameaça × mitigação", ""]
    ids = list(mit)
    L += ["| Ameaça | " + " | ".join(i.replace("M-CR-", "") for i in ids) + " |", "|---|" + "---|" * len(ids)]
    for t in data["threats"]:
        L.append(f"| {t['id']} | " + " | ".join("●" if i in t["mitigations"] else "" for i in ids) + " |")
    L += ["", "_(colunas = M-CR-xx)_", "", "## Detalhe", ""]
    for m in mit.values():
        L += [f"### {m['id']} · {m['title']}", "", f"* **Tipo:** {m['type']}", f"* **Trata:** {', '.join(m['threats'])}",
              f"* **O que fazer:** {m['detail'].strip()}", f"* **Como verificar:** {m['verify']}", ""]
    L += ["## Decisão de desenho recomendada", "",
          "A combinação **M-CR-06 + M-CR-07** (opção B: o servidor descarrega a imagem com proteção SSRF e o linkding serve-a na mesma origem,",
          "com CSP `img-src 'self'`) elimina T-CR-05, reduz T-CR-04 e transforma o risco da imagem num único ponto de controlo (P7), que se",
          "testa no pipeline. A opção A só deve ser escolhida se não for possível manter a proteção SSRF; nesse caso, M-CR-05 e M-CR-07",
          "(Referrer-Policy no-referrer) passam a ser obrigatórias."]
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------ consolidado

def sec_3_3(T):
    L = [header("as-is.yaml e docs/threats/cr04.yaml"), "# 3.3 Threat Register consolidado", "",
         f"Todas as ameaças identificadas ({len(T)}): {sum(t['origin'] == 'AS-IS' for t in T)} da arquitetura AS-IS (3.1) e",
         f"{sum(t['origin'] == 'CR-04' for t in T)} introduzidas pelo Change Request (3.2). A coluna **Origem** separa as duas.",
         "Os elementos DFD das ameaças AS-IS referem o DFD AS-IS (2.4); os das ameaças do CR referem o DFD TO-BE (2.6), que",
         "mantém os IDs do AS-IS. A versão em CSV está em `docs/threats/threat-register.csv`.", "",
         "| ID | Origem | STRIDE | Ameaça | Elementos DFD | P | I | Risco inerente | Mitigações | Risco residual |",
         "|---|---|---|---|---|---|---|---|---|---|"]
    for t in T:
        L.append(f"| {t['id']} | {t['origin']} | {t['stride']} | {t['title']} | {', '.join(t['dfd'])} | {t['p']} | {t['i']} | "
                 f"**{t['lvl']}** ({t['r']}) | {', '.join(t['mitigations'])} | {t['lvl_res']} ({t['r_res']}) |")
    L += ["", "## Distribuição", "", "| | " + " | ".join(STRIDE) + " | Total |", "|---|" + "---|" * 7]
    for o in ("AS-IS", "CR-04"):
        row = [sum(t["origin"] == o and t["stride"] == k for t in T) for k in STRIDE]
        L.append(f"| {o} | " + " | ".join(map(str, row)) + f" | {sum(row)} |")
    return "\n".join(L) + "\n"


def sec_4_2(T, sc):
    order = sorted(T, key=lambda t: (-t["r"], -t["i"], t["origin"], t["id"]))
    names = [n for *_, n in sc["levels"]][::-1]
    L = [header("as-is.yaml e docs/threats/cr04.yaml"), "# 4.2 Priorização dos riscos", "",
         "Ordenação de todas as ameaças (AS-IS e CR-04) pelo risco inerente; em empate, primeiro a de maior impacto.",
         "O nível define o tratamento (tabela de 4.1). As mitigações de cada nível fazem-se antes das do nível seguinte.", "",
         "## Contagem por nível", "", "| Nível | AS-IS | CR-04 | Total | Residual (total) |", "|---|---|---|---|---|"]
    for n in names:
        a = sum(t["lvl"] == n and t["origin"] == "AS-IS" for t in T)
        c = sum(t["lvl"] == n and t["origin"] == "CR-04" for t in T)
        L.append(f"| {n} | {a} | {c} | {a + c} | {sum(t['lvl_res'] == n for t in T)} |")
    L += ["", "## Lista priorizada", "", "| # | ID | Origem | Ameaça | Risco inerente | Tratamento | Mitigações | Risco residual |",
          "|---|---|---|---|---|---|---|---|"]
    for k, t in enumerate(order, 1):
        L.append(f"| {k} | {t['id']} | {t['origin']} | {t['title']} | **{t['lvl']}** ({t['r']}) | {TREAT[t['lvl']]} | "
                 f"{', '.join(t['mitigations'])} | {t['lvl_res']} ({t['r_res']}) |")
    asis = [t for t in T if t["origin"] == "AS-IS"]
    cr = [t for t in T if t["origin"] == "CR-04"]
    L += ["", "## Top 5 por origem", "", "| AS-IS | CR-04 |", "|---|---|"]
    for a, c in zip(top5(asis), top5(cr)):
        L.append(f"| {a['id']} {a['title']} ({a['lvl']}, {a['r']}) | {c['id']} {c['title']} ({c['lvl']}, {c['r']}) |")
    still = [t for t in T if t["lvl_res"] in ("Médio", "Alto", "Crítico")]
    L += ["", "## Riscos residuais que ficam acima de Baixo", "",
          "Depois das mitigações, estas ameaças continuam acima de Baixo. Ficam como risco aceite e monitorizado; o detalhe de cada uma (3.1 ou 3.2) explica o que sobra:", ""]
    for t in sorted(still, key=lambda t: (-t["r_res"], t["id"])):
        L.append(f"* **{t['id']}** {t['title']}: {t['lvl_res']} ({t['r_res']})")
    return "\n".join(L) + "\n"


def register_csv(T, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "origem", "stride", "ameaca", "elementos_dfd", "requisito", "p", "i", "risco", "nivel",
                    "mitigacoes", "p_residual", "i_residual", "risco_residual", "nivel_residual"])
        for t in T:
            w.writerow([t["id"], t["origin"], t["stride"], t["title"], " ".join(t["dfd"]), t["requirement"], t["p"], t["i"],
                        t["r"], t["lvl"], " ".join(t["mitigations"]), t["p_res"], t["i_res"], t["r_res"], t["lvl_res"]])


def main():
    asis, mit_as, cr, mit_cr, sc = load()
    out = {
        "3.1-stride-as-is.md": sec_3_1(asis, mit_as),
        "3.2-stride-cr.md": sec_3_2(cr, mit_cr),
        "4.1-risco-as-is.md": sec_4_1_asis(asis, sc),
        "4.1-risco-cr.md": sec_4_1_cr(cr, sc),
        "5-mitigacoes-as-is.md": sec_5_asis(asis, mit_as),
        "5-mitigacoes-cr.md": sec_5_cr(cr, mit_cr),
    }
    T = asis["threats"] + cr["threats"]
    out["3.3-threat-register.md"] = sec_3_3(T)
    out["4.2-priorizacao.md"] = sec_4_2(T, sc)
    for name, text in out.items():
        (DOCS / name).write_text(text, encoding="utf-8")
    register_csv(T, HERE / "threat-register.csv")
    register_csv(cr["threats"], HERE / "threat-register-cr04.csv")
    for label, part, mit in (("AS-IS", asis, mit_as), ("CR-04", cr, mit_cr)):
        P = part["threats"]
        print(f"{label}: {len(P)} ameaças, {len(mit)} mitigações; inerente: "
              + ", ".join(f"{n}={sum(t['lvl'] == n for t in P)}" for *_, n in sc["levels"])
              + "; residual: " + ", ".join(f"{n}={sum(t['lvl_res'] == n for t in P)}" for *_, n in sc["levels"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
