"""Clasificación de parámetros por nombre/valor y detección pasiva de reflejo.

Nada de esto envía requests: trabaja sobre URLs y respuestas que ya se obtuvieron.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote_plus, urlsplit

# Nombres que suelen recibir una URL de destino a la que el navegador es redirigido.
REDIRECT_NAMES = {
    "redirect", "redirecturi", "redirecturl", "redirectto", "redir", "return", "returnto",
    "returnurl", "returnpath", "next", "nexturl", "continue", "continueurl", "goto", "dest",
    "destination", "forward", "forwardurl", "rurl", "target", "successurl", "failureurl",
    "cancelurl", "backurl", "callback", "callbackurl", "relaystate", "service",
}

# Nombres que suelen hacer que el servidor vaya a buscar algo (candidatos a SSRF).
SSRF_NAMES = {
    "url", "uri", "link", "src", "source", "href", "feed", "rss", "host", "domain", "site",
    "proxy", "fetch", "load", "image", "img", "imageurl", "imgurl", "avatar", "icon", "webhook",
    "webhookurl", "endpoint", "api", "server", "remote", "document", "pdf", "preview",
    "callback", "callbackurl", "dest", "destination", "file", "path", "download", "import",
    "template", "reference",
}

# Fragmentos que delatan un parámetro aunque el nombre exacto no esté en la lista.
REDIRECT_HINTS = ("redirect", "redir", "returnto", "returnurl", "goto")
SSRF_HINTS = ("url", "uri", "webhook", "callback")

_URL_VALUE_RE = re.compile(r"^(?:https?:|//|/[^/]|%2f|https?%3a)", re.I)

# Valores demasiado comunes para concluir que hay reflejo.
_BORING_VALUES = {"true", "false", "null", "none", "undefined", "home", "index", "page", "html"}


def _has_hint(norm: str, hints: tuple[str, ...]) -> bool:
    # Solo como prefijo o sufijo: "uri" adentro de "security" no cuenta.
    return any(norm.startswith(h) or norm.endswith(h) for h in hints)


def normalize_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def looks_like_url(value: str) -> bool:
    return bool(value) and _URL_VALUE_RE.match(value.strip()) is not None


def classify(name: str, value: str = "") -> tuple[list[str], list[str]]:
    """Devuelve (tags, razones). Tags posibles: open-redirect, ssrf."""
    norm = normalize_name(name)
    tags: list[str] = []
    reasons: list[str] = []
    if norm in REDIRECT_NAMES or _has_hint(norm, REDIRECT_HINTS):
        tags.append("open-redirect")
        reasons.append(f"el nombre '{name}' suele usarse para redirigir")
    if norm in SSRF_NAMES or _has_hint(norm, SSRF_HINTS):
        tags.append("ssrf")
        reasons.append(f"el nombre '{name}' suele recibir una URL o recurso que el servidor busca")
    if looks_like_url(value):
        for tag in ("open-redirect", "ssrf"):
            if tag not in tags:
                tags.append(tag)
        reasons.append(f"el valor de ejemplo parece una URL o ruta: {value[:80]}")
    return tags, reasons


def query_params(url: str) -> list[tuple[str, str]]:
    return parse_qsl(urlsplit(url).query, keep_blank_values=True)


@dataclass
class Occurrence:
    url: str
    source: str  # crawl, sitemap, js, form, robots
    method: str = "GET"
    value: str = ""


@dataclass
class Reflection:
    url: str
    value: str
    context: str  # html, attribute, script


@dataclass
class Parameter:
    name: str
    tags: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    occurrences: list[Occurrence] = field(default_factory=list)
    reflections: list[Reflection] = field(default_factory=list)

    def add_tags(self, tags: list[str], reasons: list[str]) -> None:
        for t in tags:
            if t not in self.tags:
                self.tags.append(t)
        for r in reasons:
            if r not in self.reasons:
                self.reasons.append(r)

    def to_dict(self, max_occurrences: int = 10) -> dict:
        return {
            "name": self.name,
            "tags": self.tags,
            "reasons": self.reasons,
            "occurrences": [o.__dict__ for o in self.occurrences[:max_occurrences]],
            "total_occurrences": len(self.occurrences),
            "reflections": [r.__dict__ for r in self.reflections],
        }


class ParamCollector:
    def __init__(self, max_occurrences_per_param: int = 50):
        self.params: dict[str, Parameter] = {}
        self.max_occ = max_occurrences_per_param

    def add(self, name: str, occurrence: Occurrence) -> Parameter:
        param = self.params.setdefault(name, Parameter(name))
        param.add_tags(*classify(name, occurrence.value))
        if len(param.occurrences) < self.max_occ and not any(
            o.url == occurrence.url and o.method == occurrence.method for o in param.occurrences
        ):
            param.occurrences.append(occurrence)
        return param

    def add_url(self, url: str, source: str) -> None:
        for name, value in query_params(url):
            self.add(name, Occurrence(url, source, "GET", value))

    def add_reflection(self, name: str, reflection: Reflection) -> None:
        param = self.params.setdefault(name, Parameter(name))
        if not any(r.url == reflection.url for r in param.reflections):
            param.reflections.append(reflection)
        if reflection.context == "location-header":
            param.add_tags(
                ["open-redirect"], ["el valor aparece en la cabecera Location de la redirección"]
            )
        else:
            param.add_tags(
                ["xss-reflected"],
                [f"el valor '{reflection.value[:40]}' aparece sin codificar en la respuesta ({reflection.context})"],
            )

    def sorted(self) -> list[Parameter]:
        weight = {"xss-reflected": 0, "open-redirect": 1, "ssrf": 2}
        return sorted(
            self.params.values(),
            key=lambda p: (min((weight.get(t, 9) for t in p.tags), default=9), p.name.lower()),
        )


def _context_at(body: str, index: int) -> str:
    before = body[:index].lower()
    if before.rfind("<script") > before.rfind("</script"):
        return "script"
    if before.rfind("<") > before.rfind(">"):
        return "attribute"
    return "html"


def find_reflections(url: str, body: str, min_len: int = 4) -> list[tuple[str, Reflection]]:
    """Busca los valores que ya traía la URL dentro de la respuesta, tal cual, sin codificar.

    Es una pista para revisar a mano, no una prueba: no se envía ningún marcador ni payload.
    """
    out: list[tuple[str, Reflection]] = []
    if not body:
        return out
    for name, value in query_params(url):
        value = unquote_plus(value).strip()
        if len(value) < min_len or value.lower() in _BORING_VALUES or value.isdigit():
            continue
        index = body.find(value)
        if index == -1:
            continue
        out.append((name, Reflection(url, value[:120], _context_at(body, index))))
    return out
