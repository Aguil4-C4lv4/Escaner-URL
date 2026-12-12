"""Verificación activa e inofensiva de candidatos (Fase 3, flag --verify).

Toma los parámetros que marcó el descubrimiento (--discover) y manda UNA prueba
inofensiva por clase para pasar de "parece" a "se confirma":

- Open redirect: pone https://example.com/... en el parámetro y mira si Location apunta ahí.
  La redirección nunca se sigue (example.com está fuera de alcance).
- XSS reflejado: manda un marcador único con los caracteres "'<> en el medio (sin código, sin
  etiquetas, sin handlers) y revisa si vuelven sin escapar y en qué contexto.
- SSRF: manda una URL de callback out-of-band propia (interactsh, Burp Collaborator) con un
  token único por parámetro. ShadowProbe no puede ver las interacciones: te deja la tabla de
  tokens para cruzar con tu cliente OOB.

Barandas, además de las del SafeClient (alcance, solo GET/HEAD/OPTIONS, rate limit):
- Presupuesto fijo de requests (--verify-max) y de parámetros por clase.
- Solo se prueban URLs GET que el crawl ya visitó (start, crawl, sitemap). Formularios nunca;
  rutas sacadas de JS solo con --verify-js.
- No se tocan URLs que suenan a acciones (logout, delete, unsubscribe...).
- Payloads sin código ejecutable ni nada destructivo.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx

from .client import SafeClient
from .discovery.crawler import is_unsafe_link
from .findings import Finding
from .scope import OutOfScopeError

REDIRECT_HOST = "example.com"
XSS_CHARS = "\"'<>"
SNIPPET = 90
MAX_BODY = 2_000_000

BASE_SOURCES = ("start", "crawl", "sitemap")


@dataclass
class VerifyOptions:
    max_requests: int = 40
    max_params_per_class: int = 10
    oob_url: str | None = None
    include_js: bool = False
    classes: tuple[str, ...] = ("open-redirect", "xss-reflected", "ssrf")


def new_token() -> str:
    """Marcador alfanumérico único, fácil de buscar y sin significado para ningún parser."""
    return "shpb" + secrets.token_hex(5)


def with_param(url: str, name: str, value: str) -> str:
    """Devuelve la misma URL con el parámetro reemplazado (o agregado), el resto intacto."""
    p = urlsplit(url)
    pairs = parse_qsl(p.query, keep_blank_values=True)
    replaced = False
    out = []
    for k, v in pairs:
        if k == name and not replaced:
            out.append((k, value))
            replaced = True
        elif k != name:
            out.append((k, v))
    if not replaced:
        out.append((name, value))
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(out, doseq=True), ""))


def oob_callback(base: str, token: str) -> str:
    """https://abc.oast.fun -> https://<token>.abc.oast.fun/<token>"""
    if "://" not in base:
        base = "https://" + base
    p = urlsplit(base)
    host = p.hostname or ""
    netloc = f"{token}.{host}" + (f":{p.port}" if p.port else "")
    return urlunsplit((p.scheme or "https", netloc, f"/{token}", "", ""))


def _context_at(body: str, index: int) -> str:
    before = body[:index].lower()
    if before.rfind("<script") > before.rfind("</script"):
        return "script"
    if before.rfind("<!--") > before.rfind("-->"):
        return "comment"
    if before.rfind("<") > before.rfind(">"):
        # Dentro de una etiqueta: ¿el valor está entre comillas?
        tag = before[before.rfind("<"):]
        dq, sq = tag.count('"') % 2, tag.count("'") % 2
        if dq:
            return 'attribute"'
        if sq:
            return "attribute'"
        return "attribute"
    return "html"


def xss_payload(token: str) -> str:
    """marcador + "'<> + marcador. Sin etiquetas, sin handlers, sin JS: nada que se ejecute."""
    return token + XSS_CHARS + token


def analyze_xss(body: str, token: str) -> dict:
    """Busca el marcador y mira qué caracteres especiales sobrevivieron tal cual.

    El payload va encerrado entre dos copias del marcador, así lo que quede en el medio es
    exactamente cómo el servidor transformó "'<> (codificado, borrado o intacto).
    """
    index = body.find(token)
    if index == -1:
        return {"reflected": False}
    seg_start = index + len(token)
    seg_end = body.find(token, seg_start)
    if seg_end == -1 or seg_end - seg_start > 60:
        segment = ""  # se cortó o se transformó demasiado: no asumimos nada sin escapar
    else:
        segment = body[seg_start:seg_end]
    raw = {c: False for c in XSS_CHARS}
    for i, ch in enumerate(segment):
        # Un carácter precedido por barra invertida (\" en JS) cuenta como escapado.
        if ch in raw and (i == 0 or segment[i - 1] != "\\"):
            raw[ch] = True
    context = _context_at(body, index)
    if context == "html":
        breaks = raw["<"] and raw[">"]
        need = "< y >"
    elif context == 'attribute"':
        breaks = raw['"']
        need = 'comilla doble (")'
    elif context == "attribute'":
        breaks = raw["'"]
        need = "comilla simple (')"
    elif context == "attribute":
        breaks = raw[">"] or raw['"'] or raw["'"]
        need = "un espacio, > o una comilla (atributo sin comillas)"
    elif context == "script":
        breaks = raw["<"] or raw['"'] or raw["'"]
        need = "una comilla o </script>"
    else:  # comment
        breaks = raw[">"]
        need = "> para cerrar el comentario"
    start = max(0, index - 40)
    return {
        "reflected": True,
        "context": context,
        "raw_chars": [c for c, ok in raw.items() if ok],
        "encoded_chars": [c for c, ok in raw.items() if not ok],
        "breaks_context": breaks,
        "needed": need,
        "segment": segment,
        "snippet": body[start: (seg_end if seg_end != -1 else index) + len(token) + 40],
    }


def _body(response: httpx.Response) -> str:
    ctype = response.headers.get("content-type", "")
    if ctype and not any(t in ctype for t in ("html", "xml", "text", "javascript", "json")):
        return ""
    return response.content[:MAX_BODY].decode(response.encoding or "utf-8", errors="replace")


def _request_line(url: str) -> str:
    p = urlsplit(url)
    path = (p.path or "/") + (f"?{p.query}" if p.query else "")
    return f"GET {path} HTTP/1.1\nHost: {p.netloc}"


def _response_head(response: httpx.Response, headers=("location", "content-type", "content-security-policy")) -> str:
    lines = [f"HTTP/1.1 {response.status_code} {response.reason_phrase}"]
    for h in headers:
        if h in response.headers:
            lines.append(f"{h.title()}: {response.headers[h][:300]}")
    return "\n".join(lines)


@dataclass
class Result:
    vuln: str  # open-redirect, xss-reflected, ssrf
    param: str
    base_url: str
    probe_url: str = ""
    payload: str = ""
    status: str = "not-confirmed"  # confirmed, likely, not-confirmed, pending-oob, error
    why: str = ""
    request: str = ""
    response: str = ""
    snippet: str = ""
    token: str = ""
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


class Verifier:
    def __init__(self, client: SafeClient, discovery: dict, options: VerifyOptions | None = None):
        self.client = client
        self.d = discovery or {}
        self.opt = options or VerifyOptions()
        self.log: list[str] = []
        self.results: list[Result] = []
        self.skipped: list[str] = []
        self.sent = 0

    # ---------- selección de objetivos ----------

    def _source_ok(self, source: str) -> bool:
        if source in BASE_SOURCES:
            return True
        return self.opt.include_js and source.startswith(("js:", "js-inline:"))

    def _base_url(self, param: dict) -> str | None:
        for occ in param.get("occurrences", []):
            if occ.get("method", "GET") != "GET" or not self._source_ok(occ.get("source", "")):
                continue
            url = occ["url"]
            if is_unsafe_link(url) or not self.client.scope.allows_url(url):
                continue
            return url
        for refl in param.get("reflections", []):
            url = refl["url"]
            if not is_unsafe_link(url) and self.client.scope.allows_url(url):
                return url
        return None

    def targets(self, vuln: str) -> list[tuple[str, str]]:
        out = []
        params = list(self.d.get("parameters", []))
        if vuln == "xss-reflected":
            # Primero los que ya se reflejaron; después el resto (un q= vacío no se marca en
            # --discover porque no tiene valor que buscar), siempre hasta el tope por clase.
            params.sort(key=lambda p: "xss-reflected" not in p.get("tags", []))
        for p in params:
            tags = p.get("tags", [])
            if vuln != "xss-reflected" and vuln not in tags:
                continue
            base = self._base_url(p)
            if base is None:
                if vuln in tags:
                    self.skipped.append(f"{vuln}:{p['name']} (sin URL GET segura dentro del alcance)")
                continue
            out.append((p["name"], base))
            if len(out) >= self.opt.max_params_per_class:
                break
        return out

    # ---------- envío ----------

    def _send(self, url: str) -> httpx.Response | None:
        if self.sent >= self.opt.max_requests:
            return None
        if is_unsafe_link(url):
            return None
        try:
            self.sent += 1
            return self.client.request("GET", url)
        except OutOfScopeError:
            return None
        except httpx.HTTPError as exc:
            self.log.append(f"[verify] error pidiendo {url}: {exc}")
            return None

    def _budget_left(self) -> bool:
        return self.sent < self.opt.max_requests

    # ---------- pruebas ----------

    def check_redirect(self, name: str, base: str) -> Result:
        token = new_token()
        res = Result("open-redirect", name, base, token=token)
        for payload in (f"https://{REDIRECT_HOST}/{token}", f"//{REDIRECT_HOST}/{token}"):
            if not self._budget_left():
                res.status, res.why = "not-tested", "se terminó el presupuesto de requests"
                return res
            url = with_param(base, name, payload)
            response = self._send(url)
            res.probe_url, res.payload, res.request = url, payload, _request_line(url)
            if response is None:
                res.status, res.why = "error", "no hubo respuesta"
                continue
            res.response = _response_head(response)
            location = response.headers.get("location")
            if response.is_redirect and location:
                dest = urlsplit(urljoin(url, location))
                if (dest.hostname or "").lower() == REDIRECT_HOST:
                    res.status = "confirmed"
                    res.why = (
                        f"El servidor respondió {response.status_code} con Location: {location}, o sea que "
                        f"manda al navegador a {REDIRECT_HOST}, un dominio que elegimos nosotros. "
                        "La redirección no se siguió."
                    )
                    return res
            body = _body(response)
            if token in body and "refresh" in body.lower() and REDIRECT_HOST in body:
                res.status = "likely"
                res.snippet = body[max(0, body.find(token) - 80): body.find(token) + 40]
                res.why = (
                    "No hay Location, pero el destino aparece en la página junto a un meta refresh. "
                    "Abrí la URL en el navegador y confirmá que redirige."
                )
                return res
            res.status = "not-confirmed"
            res.why = (
                f"Respondió {response.status_code}"
                + (f" con Location: {location}" if location else " sin redirigir")
                + f"; no apunta a {REDIRECT_HOST}."
            )
        return res

    def check_xss(self, name: str, base: str) -> Result:
        token = new_token()
        payload = xss_payload(token)
        url = with_param(base, name, payload)
        res = Result("xss-reflected", name, base, url, payload, token=token, request=_request_line(url))
        if not self._budget_left():
            res.status, res.why = "not-tested", "se terminó el presupuesto de requests"
            return res
        response = self._send(url)
        if response is None:
            res.status, res.why = "error", "no hubo respuesta"
            return res
        res.response = _response_head(response)
        body = _body(response)
        a = analyze_xss(body, token)
        res.details = a
        if not a["reflected"]:
            res.status, res.why = "not-confirmed", "El marcador no volvió en la respuesta."
            return res
        res.snippet = a["snippet"]
        raw = "".join(a["raw_chars"]) or "ninguno"
        ctype = response.headers.get("content-type", "")
        if a["breaks_context"] and "html" in ctype:
            res.status = "confirmed"
            res.why = (
                f"El marcador volvió en contexto {a['context']} y los caracteres {raw} llegaron sin escapar. "
                f"En ese contexto alcanza con {a['needed']} para salir del texto e inyectar HTML/JS. "
                "Falta demostrar ejecución a mano (por ejemplo un print() en tu navegador) antes de reportar."
            )
        elif a["breaks_context"]:
            res.status = "likely"
            res.why = (
                f"Los caracteres {raw} vuelven sin escapar en contexto {a['context']}, pero la respuesta "
                f"no es HTML (Content-Type: {ctype or 'sin definir'}); el navegador quizás no lo interprete."
            )
        else:
            res.status = "not-confirmed"
            res.why = (
                f"El marcador se refleja en contexto {a['context']}, pero escapan lo necesario "
                f"(sin escapar: {raw}; hacía falta {a['needed']})."
            )
        return res

    def check_ssrf(self, name: str, base: str) -> Result:
        token = new_token()
        callback = oob_callback(self.opt.oob_url or "", token)
        url = with_param(base, name, callback)
        res = Result("ssrf", name, base, url, callback, token=token, request=_request_line(url))
        if not self._budget_left():
            res.status, res.why = "not-tested", "se terminó el presupuesto de requests"
            return res
        response = self._send(url)
        if response is None:
            res.status, res.why = "error", "no hubo respuesta"
            return res
        res.response = _response_head(response)
        res.status = "pending-oob"
        res.why = (
            f"Se envió el callback con el token {token}. Buscalo en tu cliente OOB (interactsh / Collaborator): "
            "si ves una consulta DNS o HTTP con ese token desde una IP del objetivo, el servidor fue a "
            "buscar la URL y el SSRF queda confirmado. Si solo hay DNS, es un SSRF ciego de menor impacto."
        )
        return res

    # ---------- orquestación ----------

    def run(self) -> dict:
        checks = {
            "open-redirect": self.check_redirect,
            "xss-reflected": self.check_xss,
            "ssrf": self.check_ssrf,
        }
        for vuln in self.opt.classes:
            if vuln == "ssrf" and not self.opt.oob_url:
                self.log.append("[verify] SSRF salteado: falta --oob-url (tu endpoint de interactsh o Collaborator)")
                continue
            for name, base in self.targets(vuln):
                if not self._budget_left():
                    self.skipped.append(f"{vuln}:{name} (presupuesto agotado)")
                    continue
                r = checks[vuln](name, base)
                self.results.append(r)
                self.log.append(f"[verify] {vuln} {name}: {r.status}")
        self.log.append(f"[verify] {len(self.results)} pruebas, {self.sent} requests")
        return {
            "options": {
                "max_requests": self.opt.max_requests,
                "max_params_per_class": self.opt.max_params_per_class,
                "oob_url": self.opt.oob_url,
                "include_js": self.opt.include_js,
                "classes": list(self.opt.classes),
            },
            "requests_sent": self.sent,
            "results": [r.to_dict() for r in self.results],
            "skipped": self.skipped[:50],
        }

    # ---------- hallazgos ----------

    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for r in self.results:
            ev = [r.request, "", r.response]
            if r.snippet:
                ev += ["", "Fragmento de la respuesta:", r.snippet]
            if r.vuln == "open-redirect" and r.status in ("confirmed", "likely"):
                out.append(Finding(
                    id=f"verified-open-redirect-{r.param}",
                    title=f"Open redirect {'confirmado' if r.status == 'confirmed' else 'probable'} en '{r.param}'",
                    severity="medium" if r.status == "confirmed" else "low",
                    category="verified",
                    description=r.why,
                    evidence=ev,
                    recommendation="Validar el destino contra una lista de permitidos o aceptar solo rutas relativas.",
                    vrt="Unvalidated Redirects and Forwards > Open Redirect > GET-Based",
                    reportable_alone=r.status == "confirmed",
                    note=(
                        "Muchos programas lo pagan poco solo; vale mucho más encadenado (robo de token OAuth, "
                        "bypass de filtros SSRF)."
                    ),
                ))
            elif r.vuln == "xss-reflected" and r.status in ("confirmed", "likely"):
                out.append(Finding(
                    id=f"verified-xss-{r.param}",
                    title=f"Reflejo sin escapar en '{r.param}' ({r.details.get('context')})",
                    severity="medium" if r.status == "confirmed" else "low",
                    category="verified",
                    description=r.why,
                    evidence=ev,
                    recommendation="Codificar la salida según el contexto y sumar una CSP estricta.",
                    vrt="Cross-Site Scripting (XSS) > Reflected > Non-Self",
                    reportable_alone=False,
                    note="Es XSS reportable cuando muestres ejecución en el navegador con un payload mínimo.",
                ))
            elif r.vuln == "ssrf" and r.status == "pending-oob":
                out.append(Finding(
                    id=f"verified-ssrf-pending-{r.param}",
                    title=f"SSRF por confirmar en '{r.param}' (token {r.token})",
                    severity="info",
                    category="verified",
                    description=r.why,
                    evidence=ev + ["", f"Callback enviado: {r.payload}"],
                    recommendation="Si se confirma: allowlist de destinos, bloquear rangos internos y metadata.",
                    vrt="Server Security Misconfiguration > Server-Side Request Forgery (SSRF)",
                    reportable_alone=False,
                    note="No pidas metadata ni servicios internos sin permiso explícito del programa.",
                ))
        return out


def run_verify(
    client: SafeClient, discovery: dict, options: VerifyOptions | None = None
) -> tuple[dict, list[Finding], list[str]]:
    v = Verifier(client, discovery, options)
    data = v.run()
    return data, v.findings(), v.log
