"""Control de alcance (scope).

Regla de oro: si un host no está explícitamente permitido, no se toca.
Las exclusiones siempre ganan sobre las inclusiones.

Formato del archivo de alcance (una regla por línea):

    # comentario
    api.ejemplo.com        -> solo ese host
    https://api.ejemplo.com/v1 -> también vale: se toma solo el host
    *.ejemplo.com          -> cualquier subdominio de ejemplo.com (no el apex)
    !legacy.ejemplo.com    -> exclusión (gana siempre)
    !*.dev.ejemplo.com     -> exclusión con comodín
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


class OutOfScopeError(Exception):
    """Se intentó tocar un host fuera del alcance autorizado."""


def _normalize_host(host: str) -> str:
    host = host.strip().lower()
    # Acepta también URLs completas (https://host/ruta) y host:puerto.
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0].split(":", 1)[0]
    return host.rstrip(".")


def _matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        base = pattern[2:]
        return host.endswith("." + base)
    return host == pattern


@dataclass
class Scope:
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)

    @classmethod
    def from_lines(cls, lines) -> "Scope":
        scope = cls()
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("!"):
                scope.exclude.append(_normalize_host(line[1:]))
            else:
                scope.include.append(_normalize_host(line))
        if not scope.include:
            raise ValueError("El archivo de alcance no tiene ningún host permitido.")
        return scope

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        return cls.from_lines(Path(path).read_text(encoding="utf-8").splitlines())

    def allows_host(self, host: str | None) -> bool:
        if not host:
            return False
        host = _normalize_host(host)
        if any(_matches(host, p) for p in self.exclude):
            return False
        return any(_matches(host, p) for p in self.include)

    def allows_url(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return False
        return self.allows_host(parts.hostname)

    def require_url(self, url: str) -> None:
        if not self.allows_url(url):
            raise OutOfScopeError(f"Fuera de alcance, no se envía: {url}")
