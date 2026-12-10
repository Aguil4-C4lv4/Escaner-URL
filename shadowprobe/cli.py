"""Interfaz de línea de comandos.

Ejemplo:
    python -m shadowprobe scan https://www.ejemplo.com --scope scope.txt --handle tu_usuario \
        --json reporte.json --md reporte.md

Con Baqueano (recon de subdominios):
    baqueano subs -d ejemplo.com -o subs.json
    python -m shadowprobe live subs.json --scope scope.txt -o urls.txt
    python -m shadowprobe scan -i urls.txt --scope scope.txt --discover --json reporte.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .client import SafeClient
from .discovery import DiscoveryOptions
from .live import probe_all
from .report import to_json, to_markdown
from .scanner import scan_url
from .scope import Scope
from .sources import SourceError, read_targets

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
    scan.add_argument(
        "-i", "--input",
        help="Archivo con una URL/host por línea, o JSON de Baqueano (subs/dirs).",
    )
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

    live = sub.add_parser(
        "live",
        help="Filtra por alcance los hosts de Baqueano (o de un .txt) y deja solo los que responden.",
    )
    live.add_argument("input", help="JSON de 'baqueano subs'/'dirs' o .txt con un host/URL por línea.")
    live.add_argument("--scope", required=True, help="Archivo de alcance (obligatorio).")
    live.add_argument("-o", "--output", help="Guardar las URLs vivas, una por línea (entrada de 'scan -i').")
    live.add_argument("--json", dest="json_out", help="Guardar el detalle de cada sonda en JSON.")
    live.add_argument("--rate", type=float, default=2.0, help="Requests por segundo (default 2).")
    live.add_argument("--timeout", type=float, default=8.0)
    live.add_argument("--handle", help="Tu usuario de Bugcrowd/H1; se agrega al User-Agent.")
    live.add_argument(
        "-H", "--header", action="append", type=_parse_header, default=[],
        help="Cabecera extra, por ejemplo -H 'X-Bugcrowd-Research: usuario'.",
    )
    return parser


def _collect_urls(args) -> list[str]:
    urls = list(args.urls)
    if args.input:
        urls += read_targets(args.input)
    normalized = []
    for url in urls:
        if "://" not in url:
            url = "https://" + url
        if url not in normalized:
            normalized.append(url)
    return normalized


def _target_host(target: str) -> str:
    return target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]


def run_live(args, scope: Scope) -> int:
    try:
        targets = read_targets(args.input)
    except (OSError, SourceError) as exc:
        print(f"[error] entrada: {exc}", file=sys.stderr)
        return 2
    in_scope = [t for t in targets if scope.allows_host(_target_host(t))]
    skipped = len(targets) - len(in_scope)
    if skipped:
        print(f"[scope] {skipped} host(s) descartados por estar fuera de alcance", file=sys.stderr)
    if not in_scope:
        print("[error] ningún host de la entrada está dentro del alcance", file=sys.stderr)
        return 3
    print(f"[live] probando {len(in_scope)} host(s) a {args.rate:g} req/s", file=sys.stderr)

    with SafeClient(
        scope, rate=args.rate, timeout=args.timeout, handle=args.handle,
        extra_headers=dict(args.header),
    ) as client:
        results = probe_all(client, in_scope)

    alive = [r for r in results if r.alive]
    for r in results:
        if r.alive:
            extra = f" -> {r.location}" if r.location else ""
            note = f"  ({r.note})" if r.note else ""
            print(f"[+] {r.status or '---'} {r.url}{extra}{note}", file=sys.stderr)
        else:
            print(f"[-] {r.target}: {r.note}", file=sys.stderr)
    for r in alive:
        print(r.url)
    print(f"[live] {len(alive)} vivo(s) de {len(in_scope)}", file=sys.stderr)

    if args.output:
        Path(args.output).write_text("".join(f"{r.url}\n" for r in alive), encoding="utf-8")
        print(f"[out] URLs -> {args.output}", file=sys.stderr)
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps([r.to_dict() for r in results], ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"[out] JSON -> {args.json_out}", file=sys.stderr)
    return 0 if alive else 4


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print(BANNER.format(v=__version__), file=sys.stderr)

    try:
        scope = Scope.from_file(args.scope)
    except (OSError, ValueError) as exc:
        print(f"[error] alcance: {exc}", file=sys.stderr)
        return 2

    if args.command == "live":
        return run_live(args, scope)

    try:
        urls = _collect_urls(args)
    except (OSError, SourceError) as exc:
        print(f"[error] entrada: {exc}", file=sys.stderr)
        return 2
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
    if args.md_out:
        Path(args.md_out).write_text(to_markdown(reports), encoding="utf-8")
        print(f"[out] Markdown -> {args.md_out}", file=sys.stderr)
    return 0
