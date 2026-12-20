#!/usr/bin/env python3
"""Gera os DFDs (nível 0 e nível 1) a partir dos modelos YAML desta pasta.

    python3 docs/dfd/gen_dfd.py            # precisa de Graphviz (dot) e PyYAML

Para cada modelo (dfd-as-is.yaml, dfd-to-be.yaml) escreve:
    <nome>.drawio             ficheiro fonte editável no draw.io (2 páginas: Nível 0 e Nível 1)
    <nome>.nivel{0,1}.svg/.png  imagens para o relatório
    build/<nome>.nivel{0,1}.dot  fonte Graphviz
    <nome>.elementos.md       catálogo de elementos e fluxos (com estado novo/alterado)

Cores: preto = existente, verde = novo (CR-04), laranja = alterado; tracejado = fluxo alternativo.
"""
from __future__ import annotations

import copy
import html
import json
import pathlib
import subprocess
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
MODELS = ["dfd-as-is.yaml", "dfd-to-be.yaml"]
COLORS = {  # stroke, fill
    "existing": ("#333333", "#ffffff"),
    "new": ("#1b7f3b", "#e3f4e8"),
    "altered": ("#c25e00", "#fff0dd"),
}
TB_COLOR = "#c62828"
FONT = "DejaVu Sans"


# ------------------------------------------------------------------ modelo

def load_model(path: pathlib.Path) -> dict:
    m = yaml.safe_load(path.read_text(encoding="utf-8"))
    if "base" not in m:
        for coll in ("zones", "elements", "flows"):
            for x in m.get(coll, []):
                x.setdefault("status", "existing")
        return m
    base = load_model(path.parent / m["base"])
    out = copy.deepcopy(base)
    out["title"] = m["title"]
    out["note"] = None
    out["base_title"] = base["title"]
    out["base_note"] = base.get("note")
    add, alter = m.get("add", {}), m.get("alter", {})
    for coll in ("zones", "elements", "flows"):
        ids = {x["id"] for x in out.get(coll, [])}
        for x in add.get(coll, []):
            if x["id"] in ids:
                raise SystemExit(f"{path.name}: id {x['id']} já existe na base")
            out.setdefault(coll, []).append(dict(x, status="new"))
    for coll in ("elements", "flows"):
        index = {x["id"]: x for x in out[coll]}
        for i, note in (alter.get(coll) or {}).items():
            if i not in index:
                raise SystemExit(f"{path.name}: 'alter' refere {i}, que não existe na base")
            index[i]["status"] = "altered"
            index[i]["change"] = note
    validate(out, path.name)
    return out


def validate(m: dict, name: str):
    ids = [x["id"] for c in ("zones", "elements", "flows") for x in m.get(c, [])]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise SystemExit(f"{name}: IDs repetidos {dup}")
    prefixes = {"ee": "EE", "p": "P", "ds": "DS"}
    for e in m["elements"]:
        if not e["id"].startswith(prefixes[e["kind"]]):
            raise SystemExit(f"{name}: {e['id']} não segue o padrão {prefixes[e['kind']]}n")
    zones = {z["id"] for z in m["zones"]}
    for z in m["zones"]:
        assert z["id"].startswith("TB"), z["id"]
    elems = {e["id"] for e in m["elements"]}
    for e in m["elements"]:
        if e.get("zone") and e["zone"] not in zones:
            raise SystemExit(f"{name}: {e['id']} numa zona inexistente {e['zone']}")
    for f in m["flows"]:
        if not f["id"].startswith("DF"):
            raise SystemExit(f"{name}: fluxo {f['id']} não segue DFn")
        for k in ("src", "dst"):
            if f[k] not in elems:
                raise SystemExit(f"{name}: {f['id']} refere {f[k]} inexistente")


def zone_chain(m, zid):
    zones = {z["id"]: z for z in m["zones"]}
    chain = []
    while zid:
        chain.append(zid)
        zid = zones[zid].get("parent")
    return chain


def level0(m: dict) -> dict:
    """Colapsa tudo o que está dentro de TB1 num único processo P0."""
    inside = {e["id"] for e in m["elements"] if e.get("zone") and "TB1" in zone_chain(m, e["zone"])}
    changed = any(e["status"] != "existing" for e in m["elements"] if e["id"] in inside)
    out = {"title": m["title"].replace("DFD", "DFD nível 0", 1), "note": m.get("note"),
           "zones": [z for z in m["zones"] if "TB1" not in zone_chain(m, z["id"])],
           "elements": [e for e in m["elements"] if e["id"] not in inside]}
    out["elements"].append({"id": "P0", "kind": "p", "name": "linkding", "detail": "aplicação completa (TB1)",
                            "status": "altered" if changed else "existing",
                            "change": "inclui os elementos novos/alterados do nível 1" if changed else None})
    merged = {}
    for f in m["flows"]:
        s = "P0" if f["src"] in inside else f["src"]
        d = "P0" if f["dst"] in inside else f["dst"]
        if s == d:
            continue
        k = (s, d)
        g = merged.setdefault(k, {"ids": [], "labels": [], "status": set(), "alt": True, "bi": False})
        g["ids"].append(f["id"]); g["labels"].append(f["label"]); g["status"].add(f["status"])
        g["alt"] &= bool(f.get("alternative")); g["bi"] |= bool(f.get("bidirectional"))
    flows = []
    for (s, d), g in merged.items():
        st = "new" if g["status"] == {"new"} else ("existing" if g["status"] == {"existing"} else "altered")
        flows.append({"id": ", ".join(g["ids"]), "src": s, "dst": d, "status": st,
                      "label": g["labels"][0] if len(g["labels"]) == 1 else f"{len(g['labels'])} fluxos",
                      "alternative": g["alt"], "bidirectional": g["bi"]})
    # fluxos opostos entre o mesmo par -> uma aresta bidirecional (evita rótulos sobrepostos)
    by = {(f["src"], f["dst"]): f for f in flows}
    final, done = [], set()
    for f in flows:
        k, r = (f["src"], f["dst"]), (f["dst"], f["src"])
        if k in done:
            continue
        g = by.get(r)
        if g and r not in done:
            sts = {f["status"], g["status"]}
            f = dict(f, id=f'{f["id"]} / {g["id"]}', bidirectional=True,
                     alternative=f["alternative"] and g["alternative"],
                     status="new" if sts == {"new"} else ("existing" if sts == {"existing"} else "altered"))
            done.add(r)
        done.add(k)
        final.append(f)
    out["flows"] = final
    return out


# ------------------------------------------------------------------ Graphviz

def node_dot(e: dict) -> str:
    stroke, fill = COLORS[e["status"]]
    name = html.escape(e["name"])
    det = f'<BR/><FONT POINT-SIZE="9">{html.escape(e["detail"])}</FONT>' if e.get("detail") else ""
    tag = {"new": "  [NOVO]", "altered": "  [ALTERADO]"}.get(e["status"], "")
    head = f'<B>{e["id"]}</B>' + (f'<FONT POINT-SIZE="9" COLOR="{stroke}">{tag}</FONT>' if tag else "")
    pw = 2 if e["status"] != "existing" else 1
    if e["kind"] == "ds":
        lbl = (f'<<TABLE BORDER="0" CELLBORDER="{pw}" CELLSPACING="0" CELLPADDING="6" COLOR="{stroke}">'
               f'<TR><TD SIDES="TB" BGCOLOR="{fill}">{head}<BR/>{name}{det}</TD></TR></TABLE>>')
        return f'  "{e["id"]}" [shape=plain, label={lbl}];'
    shape = "box" if e["kind"] == "ee" else "ellipse"
    return (f'  "{e["id"]}" [shape={shape}, style="filled", fillcolor="{fill}", color="{stroke}", penwidth={pw}, '
            f'label=<{head}<BR/>{name}{det}>];')


def to_dot(m: dict) -> str:
    prov = f'<BR/><FONT COLOR="#555555">{html.escape(m["note"])}</FONT>' if m.get("note") else ""
    L = ["digraph DFD {", f'  graph [rankdir=LR, fontname="{FONT}", fontsize=11, nodesep=0.35, ranksep=0.9, '
         f'labelloc=t, label=<<B>{html.escape(m["title"])}</B>{prov}'
         f'<BR/><FONT POINT-SIZE="9">preto = existente · verde = novo (CR-04) · laranja = alterado · tracejado = alternativa · '
         f'vermelho tracejado = trust boundary</FONT>>];',
         f'  node [fontname="{FONT}", fontsize=10, margin="0.12,0.06"];',
         f'  edge [fontname="{FONT}", fontsize=8];']
    zones = {z["id"]: z for z in m["zones"]}
    children = {}
    for z in m["zones"]:
        children.setdefault(z.get("parent"), []).append(z["id"])
    members = {}
    for e in m["elements"]:
        members.setdefault(e.get("zone"), []).append(e)

    def emit_zone(zid, ind):
        z = zones[zid]
        stroke = COLORS["new"][0] if z["status"] == "new" else TB_COLOR
        tag = " [NOVA]" if z["status"] == "new" else ""
        L.append(f'{ind}subgraph "cluster_{zid}" {{')
        L.append(f'{ind}  label=<<B>{zid}{tag}</B> {html.escape(z["name"])}>; labeljust=l; style="dashed,rounded"; '
                 f'color="{stroke}"; penwidth=2; fontcolor="{stroke}";')
        for e in members.get(zid, []):
            L.append(ind + node_dot(e))
        for c in children.get(zid, []):
            emit_zone(c, ind + "  ")
        L.append(f"{ind}}}")

    for e in members.get(None, []):
        L.append(node_dot(e))
    for zid in children.get(None, []):
        emit_zone(zid, "  ")
    for f in m["flows"]:
        stroke = COLORS[f["status"]][0]
        attrs = [f'color="{stroke}"', f'fontcolor="{stroke}"',
                 f'label="{f["id"]}: {f["label"]}"' if len(f["id"]) < 8 else f'label="{f["id"]}"']
        if f["status"] != "existing":
            attrs.append("penwidth=2")
        if f.get("alternative"):
            attrs.append('style=dashed')
        if f.get("bidirectional"):
            attrs.append("dir=both")
        L.append(f'  "{f["src"]}" -> "{f["dst"]}" [{", ".join(attrs)}];')
    L.append("}")
    return "\n".join(L) + "\n"


def run_dot(dot_src: str, fmt: str) -> bytes:
    return subprocess.run(["dot", f"-T{fmt}"], input=dot_src.encode(), capture_output=True, check=True).stdout


# ------------------------------------------------------------------ draw.io

def drawio_page(m: dict, dot_src: str, name: str, pid: str) -> str:
    lay = json.loads(run_dot(dot_src, "json0"))
    H = float(lay["bb"].split(",")[3])
    cells = ['<mxCell id="0"/>', '<mxCell id="1" parent="0"/>']
    esc = lambda s: html.escape(s, quote=True)  # noqa: E731
    title = m["title"] + (f" ({m['note']})" if m.get("note") else "")
    cells.append(f'<mxCell id="{pid}-title" value="{esc("<b>" + html.escape(title) + "</b><br>preto = existente · verde = novo · laranja = alterado · tracejado = alternativa")}" '
                 f'style="text;html=1;align=left;verticalAlign=top;fontSize=13;" vertex="1" parent="1">'
                 f'<mxGeometry x="0" y="-60" width="900" height="50" as="geometry"/></mxCell>')
    zones = {z["id"]: z for z in m["zones"]}
    elems = {e["id"]: e for e in m["elements"]}
    objs = lay.get("objects", [])
    # zonas primeiro (ficam atrás)
    for o in objs:
        if o.get("name", "").startswith("cluster_"):
            zid = o["name"][8:]
            z = zones[zid]
            x0, y0, x1, y1 = map(float, o["bb"].split(","))
            stroke = COLORS["new"][0] if z["status"] == "new" else TB_COLOR
            label = f"<b>{zid}{' [NOVA]' if z['status'] == 'new' else ''}</b> {html.escape(z['name'])}"
            cells.append(f'<mxCell id="{pid}-{zid}" value="{esc(label)}" style="rounded=1;dashed=1;html=1;fillColor=none;'
                         f'strokeColor={stroke};strokeWidth=2;fontColor={stroke};verticalAlign=top;align=left;spacingLeft=6;'
                         f'arcSize=3;" vertex="1" parent="1"><mxGeometry x="{x0:.0f}" y="{H - y1:.0f}" '
                         f'width="{x1 - x0:.0f}" height="{y1 - y0:.0f}" as="geometry"/></mxCell>')
    for o in objs:
        if o.get("name") in elems:
            e = elems[o["name"]]
            x, y = map(float, o["pos"].split(","))
            w, h = float(o["width"]) * 72, float(o["height"]) * 72
            stroke, fill = COLORS[e["status"]]
            tag = {"new": " [NOVO]", "altered": " [ALTERADO]"}.get(e["status"], "")
            val = f"<b>{e['id']}</b>{tag}<br>{html.escape(e['name'])}"
            if e.get("detail"):
                val += f"<br><font style='font-size:9px'>{html.escape(e['detail'])}</font>"
            if e.get("change"):
                val += f"<br><font style='font-size:9px' color='{stroke}'>{html.escape(e['change'])}</font>"
                h += 24
            shape = {"ee": "rounded=0;", "p": "ellipse;",
                     "ds": "shape=partialRectangle;left=0;right=0;top=1;bottom=1;"}[e["kind"]]
            sw = 2 if e["status"] != "existing" else 1
            cells.append(f'<mxCell id="{pid}-{e["id"]}" value="{esc(val)}" style="{shape}whiteSpace=wrap;html=1;'
                         f'fillColor={fill};strokeColor={stroke};strokeWidth={sw};fontSize=11;" vertex="1" parent="1">'
                         f'<mxGeometry x="{x - w / 2:.0f}" y="{H - y - h / 2:.0f}" width="{w:.0f}" height="{h:.0f}" as="geometry"/></mxCell>')
    for i, f in enumerate(m["flows"]):
        stroke = COLORS[f["status"]][0]
        style = (f"edgeStyle=none;curved=1;html=1;strokeColor={stroke};fontColor={stroke};fontSize=9;"
                 f"strokeWidth={2 if f['status'] != 'existing' else 1};labelBackgroundColor=#ffffff;")
        if f.get("alternative"):
            style += "dashed=1;"
        if f.get("bidirectional"):
            style += "startArrow=classic;"
        lbl = f'{f["id"]}: {f["label"]}' if len(f["id"]) < 8 else f["id"]
        if f.get("change"):
            lbl += f" ({f['change']})"
        cells.append(f'<mxCell id="{pid}-e{i}" value="{esc(lbl)}" style="{style}" edge="1" parent="1" '
                     f'source="{pid}-{f["src"]}" target="{pid}-{f["dst"]}"><mxGeometry relative="1" as="geometry"/></mxCell>')
    return (f'<diagram id="{pid}" name="{esc(name)}"><mxGraphModel dx="1400" dy="900" grid="1" gridSize="10" '
            f'page="0" math="0" shadow="0"><root>{"".join(cells)}</root></mxGraphModel></diagram>')


# ------------------------------------------------------------------ catálogo

def catalog(m: dict) -> str:
    st = {"existing": "existente", "new": "**NOVO**", "altered": "**ALTERADO**"}
    kinds = {"ee": "Entidade externa", "p": "Processo", "ds": "Data store"}
    L = [f"# Catálogo de elementos: {m['title']}", "",
         "_Gerado por `docs/dfd/gen_dfd.py` a partir do modelo YAML. Não editar à mão._", ""]
    if m.get("note") or m.get("base_note"):
        L += [f"> {m.get('note') or 'Base AS-IS: ' + m['base_note']}.", ""]
    L += ["## Trust boundaries", "", "| ID | Estado | Nome | Descrição |", "|---|---|---|---|"]
    L += [f"| {z['id']} | {st[z['status']]} | {z['name']} | {z.get('detail', '')} |" for z in m["zones"]]
    L += ["", "## Elementos", "", "| ID | Tipo | Estado | Nome | Detalhe | Zona | Alteração |", "|---|---|---|---|---|---|---|"]
    L += [f"| {e['id']} | {kinds[e['kind']]} | {st[e['status']]} | {e['name']} | {e.get('detail', '')} | "
          f"{e.get('zone') or 'fora (utilizadores)'} | {e.get('change') or ''} |" for e in m["elements"]]
    L += ["", "## Fluxos de dados", "", "| ID | De | Para | Dados | Estado | Notas |", "|---|---|---|---|---|---|"]
    for f in m["flows"]:
        notes = "; ".join(x for x in [("bidirecional" if f.get("bidirectional") else ""),
                                      ("alternativa" if f.get("alternative") else ""), f.get("change") or ""] if x)
        L.append(f"| {f['id']} | {f['src']} | {f['dst']} | {f['label']} | {st[f['status']]} | {notes} |")
    return "\n".join(L) + "\n"


def main():
    build = HERE / "build"
    build.mkdir(exist_ok=True)
    for name in MODELS:
        m = load_model(HERE / name)
        stem = name.removesuffix(".yaml")
        pages = []
        for lvl, model in (("0", level0(m)), ("1", m)):
            dot_src = to_dot(model)
            (build / f"{stem}.nivel{lvl}.dot").write_text(dot_src, encoding="utf-8")
            (HERE / f"{stem}.nivel{lvl}.svg").write_bytes(run_dot(dot_src, "svg"))
            (HERE / f"{stem}.nivel{lvl}.png").write_bytes(run_dot(dot_src.replace("digraph DFD {", "digraph DFD {\n  dpi=110;", 1), "png"))
            pages.append(drawio_page(model, dot_src, f"Nível {lvl}", f"n{lvl}"))
        (HERE / f"{stem}.drawio").write_text(
            f'<mxfile host="gen_dfd.py" type="device">{"".join(pages)}</mxfile>\n', encoding="utf-8")
        (HERE / f"{stem}.elementos.md").write_text(catalog(m), encoding="utf-8")
        n = {s: sum(1 for c in ("zones", "elements", "flows") for x in m[c] if x["status"] == s) for s in COLORS}
        print(f"{stem}: {len(m['elements'])} elementos, {len(m['flows'])} fluxos, {len(m['zones'])} TB  {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
