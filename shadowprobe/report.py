"""Exportación del reporte a JSON y Markdown."""

from __future__ import annotations

import json
from pathlib import Path

VIEWER_TEMPLATE = Path(__file__).with_name("viewer.html")
REPORT_SLOT = '<script type="application/json" id="datosReporte">null</script>'
SAMPLE_SLOT = '<script type="application/json" id="datosEjemplo">null</script>'


def to_json(reports: list[dict]) -> str:
    return json.dumps({"reports": reports}, indent=2, ensure_ascii=False)


def _json_for_script(data) -> str:
    # "<" escapado evita que un valor del sitio escaneado cierre el <script> (</script>).
    return (
        json.dumps(data, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_viewer(reports: list[dict] | None = None, sample: dict | None = None) -> str:
    """Devuelve el visor HTML autocontenido, con el reporte y/o el ejemplo incrustados."""
    html = VIEWER_TEMPLATE.read_text(encoding="utf-8")
    if reports is not None:
        html = html.replace(
            REPORT_SLOT,
            REPORT_SLOT.replace(">null<", ">" + _json_for_script({"reports": reports}) + "<"),
        )
    if sample is not None:
        html = html.replace(
            SAMPLE_SLOT, SAMPLE_SLOT.replace(">null<", ">" + _json_for_script(sample) + "<")
        )
    return html


def to_html(reports: list[dict]) -> str:
    return render_viewer(reports=reports)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|")


TAG_LABEL = {"open-redirect": "open redirect", "ssrf": "SSRF", "xss-reflected": "reflejado (XSS)"}


def _discovery_md(d: dict) -> list[str]:
    out = ["### Descubrimiento", ""]
    out.append(
        f"- Páginas crawleadas: {d['pages_crawled']} · endpoints: {len(d['endpoints'])} · "
        f"parámetros: {len(d['parameters'])} · requests: {d['requests_sent']}"
    )
    robots = d.get("robots") or {}
    if robots.get("disallow") is not None:
        out.append(f"- robots.txt: {len(robots.get('disallow', []))} rutas Disallow")
    sec = d.get("security_txt") or {}
    if sec.get("found"):
        policy = ", ".join(sec.get("fields", {}).get("policy", [])) or "sin Policy"
        out.append(f"- security.txt: `{sec['url']}` ({policy})")
    else:
        out.append("- security.txt: no encontrado")
    if d.get("js_files"):
        out.append(f"- JS analizados: {len(d['js_files'])}")
    if d.get("out_of_scope_hosts"):
        out.append(
            "- Hosts vistos fuera de alcance (no se tocaron): "
            + ", ".join(f"`{h}`" for h in d["out_of_scope_hosts"][:20])
        )
    out.append("")

    tagged = [p for p in d["parameters"] if p["tags"]]
    if tagged:
        out += ["#### Parámetros interesantes", "", "| Parámetro | Candidato a | Dónde |", "|---|---|---|"]
        for p in tagged[:50]:
            where = (p["occurrences"] or p["reflections"] or [{"url": "-"}])[0]["url"]
            tags = ", ".join(TAG_LABEL.get(t, t) for t in p["tags"])
            out.append(f"| `{_md_escape(p['name'])}` | {tags} | `{_md_escape(where)}` |")
        out.append("")
    others = [p["name"] for p in d["parameters"] if not p["tags"]]
    if others:
        out += ["Otros parámetros: " + ", ".join(f"`{_md_escape(n)}`" for n in others[:60]), ""]

    eps = d["endpoints"]
    if eps:
        out += ["<details><summary>Endpoints (" + str(len(eps)) + ")</summary>", "", "```"]
        out += [f"{e['method']} {e['url']}  [{', '.join(e['sources'])}]" for e in eps[:300]]
        out += ["```", "", "</details>", ""]
    return out


VERDICT_LABEL = {
    "confirmed": "CONFIRMADO",
    "likely": "probable",
    "pending-oob": "pendiente OOB",
    "not-confirmed": "no confirmado",
    "not-tested": "no probado",
    "error": "error",
}


def _verification_md(v: dict) -> list[str]:
    out = ["### Verificación (Fase 3)", ""]
    results = v.get("results", [])
    out.append(f"- Pruebas: {len(results)} · requests: {v.get('requests_sent', 0)}")
    if (v.get("options") or {}).get("oob_url"):
        out.append(f"- Endpoint OOB: `{v['options']['oob_url']}`")
    out.append("")
    if not results:
        return out + ["No había candidatos para probar.", ""]
    out += ["| Resultado | Clase | Parámetro | Payload |", "|---|---|---|---|"]
    for r in results:
        out.append(
            f"| {VERDICT_LABEL.get(r['status'], r['status'])} | {TAG_LABEL.get(r['vuln'], r['vuln'])} | "
            f"`{_md_escape(r['param'])}` | `{_md_escape(r['payload'])}` |"
        )
    out.append("")
    pending = [r for r in results if r["status"] == "pending-oob"]
    if pending:
        out += ["#### Tokens OOB para cruzar con tu cliente", ""]
        out += [f"- `{r['token']}` -> `{_md_escape(r['param'])}` en `{_md_escape(r['base_url'])}`" for r in pending]
        out.append("")
    for r in results:
        if r["status"] not in ("confirmed", "likely"):
            continue
        out += [f"#### Evidencia: {TAG_LABEL.get(r['vuln'], r['vuln'])} en `{_md_escape(r['param'])}`", ""]
        out += [f"**Por qué cuenta:** {r['why']}", "", "Request:", "", "```http", r["request"], "```", ""]
        out += ["Respuesta:", "", "```http", r["response"], "```", ""]
        if r.get("snippet"):
            out += ["Fragmento:", "", "```html", r["snippet"], "```", ""]
    return out


def to_markdown(reports: list[dict]) -> str:
    out: list[str] = ["# Reporte ShadowProbe", ""]
    out.append(
        "> Generado automáticamente. Verificá cada hallazgo a mano antes de reportarlo y "
        "revisá el brief del programa (alcance y exclusiones)."
    )
    out.append("")
    for rep in reports:
        resp = rep.get("response") or {}
        out += [f"## {rep['target']}", ""]
        out.append(f"- URL final: `{resp.get('final_url', 'sin respuesta')}`")
        out.append(f"- Estado HTTP: {resp.get('status', '-')}")
        out.append(f"- Fecha: {rep['started_at']}")
        out.append(f"- Requests enviados: {rep['summary']['requests_sent']}")
        out.append(f"- Puntaje de riesgo orientativo: {rep['summary']['risk_score']}/100")
        if rep.get("tls"):
            tls = rep["tls"]
            out.append(
                f"- TLS: {tls.get('version') or tls.get('error')}"
                + (f", vence en {tls['days_left']} días" if "days_left" in tls else "")
            )
        out.append("")

        if rep["technologies"]:
            out += ["### Tecnologías", "", "| Tecnología | Versión | Fuente |", "|---|---|---|"]
            for t in rep["technologies"]:
                out.append(
                    f"| {_md_escape(t['name'])} | {t['version'] or '-'} | {', '.join(t['sources'])} |"
                )
            out.append("")

        if rep.get("discovery"):
            out += _discovery_md(rep["discovery"])
        if rep.get("verification"):
            out += _verification_md(rep["verification"])

        out += ["### Hallazgos", ""]
        if not rep["findings"]:
            out += ["Sin observaciones.", ""]
        for f in rep["findings"]:
            out.append(f"#### [{f['severity'].upper()}] {f['title']}")
            out.append("")
            if f["vrt"]:
                out.append(f"**VRT sugerida:** {f['vrt']}  ")
            out.append(
                "**¿Reportable solo?:** "
                + ("sí" if f["reportable_alone"] else "no, usalo como pista o para encadenar")
            )
            out.append("")
            out.append(f["description"])
            out.append("")
            if f["evidence"]:
                out.append("```")
                out += f["evidence"]
                out.append("```")
                out.append("")
            if f["recommendation"]:
                out.append(f"**Recomendación:** {f['recommendation']}")
                out.append("")
            if f["note"]:
                out.append(f"_Nota:_ {f['note']}")
                out.append("")
    return "\n".join(out)
