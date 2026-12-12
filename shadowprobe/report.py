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
