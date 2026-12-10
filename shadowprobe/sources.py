"""Lectura de objetivos: listas de URLs/hosts y salidas JSON de Baqueano.

Baqueano (https://github.com/Aguil4-C4lv4/baqueano) se usa tal cual, sin cambios:
ShadowProbe entiende su JSON (`baqueano subs -o subs.json` o `baqueano dirs -o dirs.json`).
El alcance NO se confía a la herramienta que generó la lista: se vuelve a chequear acá.
"""

from __future__ import annotations

import json
from pathlib import Path


class SourceError(ValueError):
    """El archivo de entrada no se pudo interpretar."""


_HOST_TYPES = {"A", "AAAA", "CNAME"}


def _from_baqueano(doc: dict, path: str) -> list[str]:
    kind = doc.get("scan")
    results = doc.get("results") or []
    targets: list[str] = []
    if kind == "subs":
        for r in results:
            source = str(r.get("source", "bruteforce"))
            # Los registros de AXFR traen de todo (MX, TXT, NS...); solo sirven los que nombran hosts.
            if source.startswith("axfr:") and r.get("type") not in _HOST_TYPES:
                continue
            name = str(r.get("name", "")).strip().rstrip(".").lower()
            if name and not name.startswith("*"):
                targets.append(name)
    elif kind == "dirs":
        for r in results:
            url = str(r.get("url", "")).strip()
            if url:
                targets.append(url)
    else:
        raise SourceError(
            f"{path}: salida de 'baqueano {kind}' no soportada (usá la de 'subs' o 'dirs')"
        )
    return targets


def read_targets(path: str | Path) -> list[str]:
    """Devuelve hosts o URLs, sin duplicados y en el orden en que aparecen.

    Acepta:
      - texto plano: una URL o host por línea (las líneas que empiezan con `#` se ignoran);
      - JSON de `baqueano subs` (subdominios, incluidos los de AXFR) o `baqueano dirs` (rutas).
    """
    text = Path(path).read_text(encoding="utf-8")
    if text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SourceError(f"{path}: JSON inválido ({exc})") from exc
        if doc.get("tool") != "baqueano":
            raise SourceError(f"{path}: JSON desconocido (se espera una salida de Baqueano)")
        items = _from_baqueano(doc, str(path))
    else:
        items = [
            line.strip()
            for line in text.splitlines()
            if not line.lstrip().startswith("#")
        ]
    return list(dict.fromkeys(i for i in items if i))
