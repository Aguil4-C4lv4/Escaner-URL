"""Interfaz de línea de comandos.

Ejemplo:
    python -m shadowprobe scan https://www.ejemplo.com --scope scope.txt --handle tu_usuario \
        --html reporte.html --json reporte.json --md reporte.md
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .client import SafeClient
from .discovery import DiscoveryOptions
from .report import to_html, to_json, to_markdown
from .scanner import scan_url
from .scope import Scope

BANNER = (
    "ShadowProbe {v}: usalo solo contra activos dentro del alcance de un programa que te autorice."
)


def _parse_header(value: str) -> tuple[str, str]:
    name, sep, val = value.partition(":")
    if not sep:
        raise argparse.ArgumentTypeError("Formato esperado: 'Nombre: valor'")
    return name.strip(), val.strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shadowprobe", description="Escáner pasivo para bug bounty.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Analiza una o varias URLs.")
    scan.add_argument("urls", nargs="*", help="URLs objetivo.")
    scan.add_argument("-i", "--input", help="Archivo con una URL por línea.")
    scan.add_argument("--scope", required=True, help="Archivo de alcance (obligatorio).")
    scan.add_argument("--rate", type=float, default=2.0, help="Requests por segundo (default 2).")
    scan.add_argument("--timeout", type=float, default=15.0)
    scan.add_argument("--handle", help="Tu usuario de Bugcrowd/H1; se agrega al User-Agent.")
    scan.add_argument(
        "-H", "--header", action="append", type=_parse_header, default=[],
        help="Cabecera extra, por ejemplo -H 'X-Bugcrowd-Research: usuario'.",
    )
    scan.add_argument("--no-tls", action="store_true", help="No inspeccionar TLS.")
    disc = scan.add_argument_group("descubrimiento (Fase 2)")
    disc.add_argument(
        "--discover", action="store_true",
        help="Crawl liviano + robots/sitemap/security.txt + JS + clasificación de parámetros.",
    )
    disc.add_argument("--max-pages", type=int, default=25, help="Páginas HTML a pedir (default 25).")
    disc.add_argument("--max-depth", type=int, default=2, help="Profundidad de enlaces (default 2).")
    disc.add_argument("--max-js", type=int, default=10, help="Archivos JS a analizar (default 10).")
    disc.add_argument(
        "--ignore-robots", action="store_true",
        help="Crawlear también rutas prohibidas en robots.txt (solo si el programa lo permite).",
    )
    scan.add_argument("--json", dest="json_out", help="Guardar reporte JSON (lo abre el visor web).")
    scan.add_argument("--md", dest="md_out", help="Guardar reporte Markdown.")
    scan.add_argument(
        "--html", dest="html_out",
        help="Guardar el expediente HTML autocontenido (se abre con doble clic, sin servidor).",
    )
    return parser


def _collect_urls(args) -> list[str]:
    urls = list(args.urls)
    if args.input:
        urls += [
            line.strip()
            for line in Path(args.input).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    normalized = []
    for url in urls:
        if "://" not in url:
            url = "https://" + url
        if url not in normalized:
            normalized.append(url)
    return normalized


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print(BANNER.format(v=__version__), file=sys.stderr)

    try:
        scope = Scope.from_file(args.scope)
    except (OSError, ValueError) as exc:
        print(f"[error] alcance: {exc}", file=sys.stderr)
        return 2

    urls = _collect_urls(args)
    if not urls:
        print("[error] no hay URLs para analizar", file=sys.stderr)
        return 2

    in_scope = [u for u in urls if scope.allows_url(u)]
    for skipped in sorted(set(urls) - set(in_scope)):
        print(f"[scope] salteado, fuera de alcance: {skipped}", file=sys.stderr)
    if not in_scope:
        print("[error] ninguna URL está dentro del alcance", file=sys.stderr)
        return 3

    discover = None
    if args.discover:
        discover = DiscoveryOptions(
            max_pages=max(1, args.max_pages),
            max_depth=max(0, args.max_depth),
            max_js=max(0, args.max_js),
            respect_robots=not args.ignore_robots,
        )

    reports = []
    with SafeClient(
        scope, rate=args.rate, timeout=args.timeout, handle=args.handle,
        extra_headers=dict(args.header),
    ) as client:
        for url in in_scope:
            report = scan_url(client, url, check_tls=not args.no_tls, discover=discover)
            for line in report["log"]:
                print(line, file=sys.stderr)
            s = report["summary"]
            print(
                f"{url}  riesgo={s['risk_score']}  "
                + " ".join(f"{k}={v}" for k, v in s["by_severity"].items() if v)
            )
            reports.append(report)

    if args.json_out:
        Path(args.json_out).write_text(to_json(reports), encoding="utf-8")
        print(f"[out] JSON -> {args.json_out}", file=sys.stderr)
    if args.html_out:
        Path(args.html_out).write_text(to_html(reports), encoding="utf-8")
        print(f"[out] HTML -> {args.html_out} (abrilo con el navegador)", file=sys.stderr)
    if args.md_out:
        Path(args.md_out).write_text(to_markdown(reports), encoding="utf-8")
        print(f"[out] Markdown -> {args.md_out}", file=sys.stderr)
    return 0
