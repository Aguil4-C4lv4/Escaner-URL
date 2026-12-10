"""Sonda de vida: de una lista de hosts (por ejemplo, subdominios de Baqueano) a URLs que responden.

Cada sonda pasa por el SafeClient, así que hereda las mismas barandas que el escaneo:
alcance obligatorio (se chequea antes de enviar), solo GET, rate limit y User-Agent identificable.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

import httpx

from .client import SafeClient


@dataclass
class LiveResult:
    target: str
    url: str | None
    status: int | None = None
    location: str | None = None
    note: str = ""

    @property
    def alive(self) -> bool:
        return self.url is not None

    def to_dict(self) -> dict:
        return asdict(self)


def _candidates(target: str) -> list[str]:
    if "://" in target:
        return [target]
    host = target.strip().strip("/")
    return [f"https://{host}/", f"http://{host}/"]


def probe(client: SafeClient, target: str) -> LiveResult:
    """Prueba HTTPS y, si no contesta, HTTP. No sigue redirecciones: las informa."""
    last_error = ""
    for url in _candidates(target):
        if not client.scope.allows_url(url):
            return LiveResult(target, None, note="fuera de alcance")
        try:
            response = client.request("GET", url)
        except httpx.HTTPError as exc:
            text = str(exc)
            if url.startswith("https://") and "certificate" in text.lower():
                # Hay un servicio TLS escuchando: el problema del certificado lo reporta el escaneo.
                return LiveResult(target, url, note=f"certificado inválido: {text[:120]}")
            last_error = text[:120] or exc.__class__.__name__
            continue
        return LiveResult(target, url, response.status_code, response.headers.get("location"))
    return LiveResult(target, None, note=f"sin respuesta: {last_error}")


def probe_all(client: SafeClient, targets: list[str]) -> list[LiveResult]:
    return [probe(client, t) for t in targets]
