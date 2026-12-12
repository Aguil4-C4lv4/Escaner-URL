"""Descubrimiento liviano: robots.txt, security.txt, sitemaps, crawl dentro del alcance y JS.

Barandas (además de las del SafeClient: alcance, métodos seguros y rate limit):
- Presupuesto fijo de requests (páginas, sitemaps y JS por separado).
- Se respeta robots.txt al crawlear; las rutas prohibidas se listan pero no se piden.
- No se siguen enlaces que suenen a acciones (logout, delete, unsubscribe...).
- Los formularios se registran, nunca se envían.
- Los endpoints encontrados en JS se listan, no se piden.
"""

from __future__ import annotations

import gzip
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote_plus, urlsplit, urlunsplit

import httpx

from ..client import SafeClient
from ..findings import Finding
from ..scope import OutOfScopeError
from .extract import (
    Robots,
    extract_js_endpoints,
    extract_page,
    parse_robots,
    parse_security_txt,
    parse_sitemap,
    security_txt_expired,
    sensitive_robots_paths,
)
from .params import Occurrence, ParamCollector, Reflection, find_reflections

MAX_BODY = 2_000_000

UNSAFE_LINK_WORDS = (
    "logout", "log-out", "signout", "sign-out", "logoff", "delete", "remove", "destroy",
    "unsubscribe", "deactivate", "cancel", "revoke", "reset", "purge",
)

SKIP_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".css", ".woff", ".woff2",
    ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".webm", ".avi", ".mov", ".pdf", ".zip", ".gz",
    ".tar", ".rar", ".7z", ".exe", ".dmg", ".iso", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
    ".pptx", ".js", ".json", ".xml", ".txt", ".map",
)


@dataclass
class DiscoveryOptions:
    max_pages: int = 25
    max_depth: int = 2
    max_js: int = 10
    max_sitemaps: int = 3
    respect_robots: bool = True


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    sources: list[str] = field(default_factory=list)
    status: int | None = None
    content_type: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _strip_fragment(url: str) -> str:
    return url.split("#", 1)[0]


def crawl_key(url: str) -> str:
    """Misma ruta con los mismos nombres de parámetros = misma página para el crawl."""
    p = urlsplit(url)
    names = sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)})
    return urlunsplit((p.scheme, (p.netloc or "").lower(), p.path or "/", "&".join(names), ""))


def is_unsafe_link(url: str) -> bool:
    low = url.lower()
    return any(w in low for w in UNSAFE_LINK_WORDS)


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _is_html(response: httpx.Response) -> bool:
    return "html" in response.headers.get("content-type", "").lower()


def _text(response: httpx.Response) -> str:
    content = response.content[:MAX_BODY]
    if content[:2] == b"\x1f\x8b":
        try:
            content = gzip.decompress(content)[:MAX_BODY]
        except OSError:
            return ""
    return content.decode(response.encoding or "utf-8", errors="replace")


class Discovery:
    def __init__(self, client: SafeClient, start_url: str, options: DiscoveryOptions | None = None):
        self.client = client
        self.start_url = _strip_fragment(start_url)
        self.origin = _origin(self.start_url)
        self.opt = options or DiscoveryOptions()
        self.log: list[str] = []
        self.findings: list[Finding] = []
        self.endpoints: dict[str, Endpoint] = {}
        self.params = ParamCollector()
        self.robots: Robots | None = None
        self.robots_status: int | None = None
        self.security_txt: dict = {"found": False}
        self.sitemaps: list[dict] = []
        self.js_files: list[dict] = []
        self.forms: list[dict] = []
        self.out_of_scope_hosts: set[str] = set()
        self.skipped: dict[str, list[str]] = {"robots": [], "unsafe": [], "budget": []}
        self.pages_crawled = 0

    # ---------- helpers ----------

    def _get(self, url: str):
        try:
            return self.client.fetch(url)
        except OutOfScopeError:
            return None
        except httpx.HTTPError as exc:
            self.log.append(f"[discover] error pidiendo {url}: {exc}")
            return None

    def _endpoint(self, url: str, source: str, method: str = "GET") -> Endpoint | None:
        url = _strip_fragment(url)
        if not self.client.scope.allows_url(url):
            host = urlsplit(url).hostname
            if host:
                self.out_of_scope_hosts.add(host.lower())
            return None
        key = f"{method} {url}"
        ep = self.endpoints.get(key)
        if ep is None:
            ep = self.endpoints[key] = Endpoint(url, method)
            if method == "GET":
                self.params.add_url(url, source)
        if source not in ep.sources:
            ep.sources.append(source)
        return ep

    def _robots_allows(self, url: str) -> bool:
        if not (self.opt.respect_robots and self.robots):
            return True
        if _origin(url) != self.origin:
            return True  # robots.txt es por host; solo leemos el del objetivo
        p = urlsplit(url)
        return self.robots.can_fetch((p.path or "/") + (f"?{p.query}" if p.query else ""))

    # ---------- pasos ----------

    def fetch_robots(self) -> None:
        result = self._get(self.origin + "/robots.txt")
        if result is None:
            return
        resp = result.response
        self.robots_status = resp.status_code
        if resp.status_code != 200 or _is_html(resp):
            self.log.append(f"[robots] sin robots.txt ({resp.status_code})")
            return
        self.robots = parse_robots(_text(resp))
        self.log.append(
            f"[robots] {len(self.robots.disallow)} Disallow, {len(self.robots.sitemaps)} sitemaps"
        )
        for path in self.robots.disallow + self.robots.allow:
            clean = path.split("*", 1)[0].rstrip("$")
            if clean and clean != "/":
                self._endpoint(self.origin + clean, "robots")
        sensitive = sensitive_robots_paths(self.robots)
        if sensitive:
            self.findings.append(
                Finding(
                    id="robots-sensitive-paths",
                    title="robots.txt menciona rutas que parecen sensibles",
                    severity="info",
                    category="discovery",
                    description=(
                        "robots.txt no protege nada: solo le pide a los buscadores que no indexen. "
                        "Estas rutas pueden valer una revisión manual (sin fuerza bruta)."
                    ),
                    evidence=sensitive[:20],
                    recommendation="Proteger con autenticación lo que no deba ser público.",
                    vrt="Sensitive Data Exposure > Disclosure of Secrets > Publicly accessible Robots.txt",
                    note="No es reportable por sí solo. Solo sirve si alguna ruta expone algo real.",
                )
            )

    def fetch_security_txt(self) -> None:
        found_at = None
        resp = None
        for path in ("/.well-known/security.txt", "/security.txt"):
            result = self._get(self.origin + path)
            if result is None:
                continue
            r = result.response
            if r.status_code == 200 and not _is_html(r) and ":" in _text(r):
                found_at, resp = self.origin + path, r
                break
        if resp is None:
            self.log.append("[security.txt] no encontrado")
            self.findings.append(
                Finding(
                    id="security-txt-missing",
                    title="No hay security.txt",
                    severity="info",
                    category="discovery",
                    description="El sitio no publica /.well-known/security.txt (RFC 9116).",
                    recommendation="Publicar security.txt con Contact, Expires y Policy.",
                    note="Casi todos los programas lo cierran como N/A. Solo informativo.",
                )
            )
            return
        fields = parse_security_txt(_text(resp))
        expired = security_txt_expired(fields)
        self.security_txt = {"found": True, "url": found_at, "fields": fields, "expired": expired}
        self.log.append(f"[security.txt] {found_at}")
        for policy in fields.get("policy", []):
            self.log.append(f"[security.txt] política: {policy} (leela antes de probar)")
        problems = []
        if "contact" not in fields:
            problems.append("falta el campo Contact")
        if "expires" not in fields:
            problems.append("falta el campo Expires")
        elif expired:
            problems.append(f"venció (Expires: {fields['expires'][0]})")
        if problems:
            self.findings.append(
                Finding(
                    id="security-txt-invalid",
                    title="security.txt incompleto o vencido",
                    severity="info",
                    category="discovery",
                    description="security.txt existe pero " + ", ".join(problems) + ".",
                    evidence=[found_at],
                    recommendation="Actualizar security.txt según RFC 9116.",
                    note="Informativo; no suele pagar.",
                )
            )

    def fetch_sitemaps(self) -> list[str]:
        queue = deque((self.robots.sitemaps if self.robots else []) or [self.origin + "/sitemap.xml"])
        seen: set[str] = set()
        urls: list[str] = []
        while queue and len(seen) < self.opt.max_sitemaps:
            sm = queue.popleft()
            if sm in seen:
                continue
            seen.add(sm)
            if not self.client.scope.allows_url(sm):
                self.log.append(f"[sitemap] fuera de alcance, no se pide: {sm}")
                continue
            result = self._get(sm)
            if result is None or result.response.status_code != 200 or _is_html(result.response):
                continue
            is_index, locs = parse_sitemap(_text(result.response))
            self.sitemaps.append({"url": sm, "index": is_index, "entries": len(locs)})
            self.log.append(f"[sitemap] {sm}: {len(locs)} entradas" + (" (índice)" if is_index else ""))
            if is_index:
                queue.extend(locs)
            else:
                for loc in locs:
                    if self._endpoint(loc, "sitemap"):
                        urls.append(loc)
        return urls

    def _process_page(self, url: str, response: httpx.Response, depth: int, queue: deque) -> None:
        body = _text(response)
        for name, refl in find_reflections(url, body):
            self.params.add_reflection(name, refl)
        page = extract_page(body, str(response.url))
        for link in page.links:
            if self._endpoint(link, "crawl") and depth + 1 <= self.opt.max_depth:
                queue.append((link, depth + 1))
        for form in page.forms:
            ep = self._endpoint(form.action, "form", form.method)
            if ep is None:
                continue
            self.forms.append({**form.to_dict(), "page": url})
            for f in form.fields:
                if f.type in ("submit", "button", "image", "reset"):
                    continue
                self.params.add(f.name, Occurrence(form.action, "form", form.method, f.value))
        for src in page.scripts:
            if self._endpoint(src, "script") and src not in self._js_queue:
                self._js_queue.append(src)
        for code in page.inline_scripts:
            for ep in extract_js_endpoints(code, url):
                self._endpoint(ep, f"js-inline:{urlsplit(url).path or '/'}")

    def _note_redirect_params(self, chain) -> None:
        """Si el valor de un parámetro termina en el Location, es un open redirect a revisar."""
        for hop in chain:
            if not hop.location:
                continue
            location = unquote_plus(hop.location)
            for name, value in parse_qsl(urlsplit(hop.url).query, keep_blank_values=True):
                value = unquote_plus(value)
                if len(value) >= 4 and value in location:
                    self.params.add_reflection(name, Reflection(hop.url, value[:120], "location-header"))

    def crawl(self, initial: tuple[str, httpx.Response, list] | None, extra_seeds: list[str]) -> None:
        self._js_queue: list[str] = []
        queue: deque[tuple[str, int]] = deque()
        visited: set[str] = set()

        if initial is not None:
            url, response, chain = initial
            self._endpoint(url, "start")
            visited.add(crawl_key(url))
            self.pages_crawled += 1
            self._note_redirect_params(chain)
            ep = self._endpoint(str(response.url), "start")
            if ep:
                ep.status, ep.content_type = response.status_code, response.headers.get("content-type", "")
            if _is_html(response):
                self._process_page(str(response.url), response, 0, queue)
        else:
            queue.append((self.start_url, 0))
        for seed in extra_seeds:
            queue.append((seed, 1))

        while queue:
            url, depth = queue.popleft()
            key = crawl_key(url)
            if key in visited:
                continue
            path = urlsplit(url).path.lower()
            if path.endswith(SKIP_EXT):
                continue
            if not self.client.scope.allows_url(url):
                continue
            if is_unsafe_link(url):
                visited.add(key)
                self.skipped["unsafe"].append(url)
                continue
            if not self._robots_allows(url):
                visited.add(key)
                self.skipped["robots"].append(url)
                continue
            if self.pages_crawled >= self.opt.max_pages:
                self.skipped["budget"].append(url)
                visited.add(key)
                continue
            visited.add(key)
            result = self._get(url)
            if result is None:
                continue
            self.pages_crawled += 1
            self._note_redirect_params(result.chain)
            response = result.response
            ep = self._endpoint(url, "crawl")
            if ep:
                ep.status = response.status_code
                ep.content_type = response.headers.get("content-type", "")
            if result.stopped_out_of_scope:
                host = urlsplit(result.stopped_out_of_scope).hostname
                if host:
                    self.out_of_scope_hosts.add(host.lower())
            if response.status_code == 200 and _is_html(response):
                self._process_page(url, response, depth, queue)

    def fetch_js(self) -> None:
        for src in self._js_queue[: self.opt.max_js]:
            if not self._robots_allows(src):
                self.skipped["robots"].append(src)
                continue
            result = self._get(src)
            if result is None or result.response.status_code != 200:
                continue
            found = extract_js_endpoints(_text(result.response), self.origin + "/")
            in_scope = [e for e in found if self._endpoint(e, f"js:{urlsplit(src).path}")]
            self.js_files.append({"url": src, "endpoints": len(found), "in_scope": len(in_scope)})
            self.log.append(f"[js] {src}: {len(found)} rutas/URLs ({len(in_scope)} dentro del alcance)")
        for src in self._js_queue[self.opt.max_js:]:
            self.skipped["budget"].append(src)

    # ---------- resultado ----------

    def _param_findings(self) -> None:
        params = self.params.sorted()
        redirect = [p for p in params if "open-redirect" in p.tags or "ssrf" in p.tags]
        reflected = [p for p in params if "xss-reflected" in p.tags]

        def ev(plist, tag_filter=None):
            lines = []
            for p in plist[:20]:
                where = p.occurrences[0].url if p.occurrences else (p.reflections[0].url if p.reflections else "")
                tags = ",".join(t for t in p.tags if not tag_filter or t in tag_filter)
                lines.append(f"{p.name} [{tags}] {where}")
            return lines

        if redirect:
            self.findings.append(
                Finding(
                    id="params-url-candidates",
                    title=f"{len(redirect)} parámetros candidatos a open redirect / SSRF",
                    severity="info",
                    category="discovery",
                    description=(
                        "Por el nombre o el valor, estos parámetros probablemente reciben una URL. "
                        "Son los primeros lugares donde probar open redirect y SSRF, a mano y dentro de las "
                        "reglas del programa. ShadowProbe no envió ningún payload."
                    ),
                    evidence=ev(redirect, ("open-redirect", "ssrf")),
                    recommendation="Validar destinos contra una lista de permitidos del lado del servidor.",
                    vrt="Unvalidated Redirects and Forwards > Open Redirect > GET-Based / "
                        "Server Security Misconfiguration > Server-Side Request Forgery (SSRF)",
                    note="Es una pista, no un hallazgo. Para SSRF usá solo un endpoint OOB propio.",
                )
            )
        if reflected:
            self.findings.append(
                Finding(
                    id="params-reflected",
                    title=f"{len(reflected)} parámetros que se reflejan en la respuesta",
                    severity="info",
                    category="discovery",
                    description=(
                        "El valor que ya traía la URL aparece tal cual en el HTML o en Location. Puede ser "
                        "inofensivo (está codificado en otro lado, es texto plano) o el inicio de un XSS "
                        "reflejado. Revisá el contexto a mano."
                    ),
                    evidence=[
                        f"{p.name} ({r.context}) {r.url}" for p in reflected[:20] for r in p.reflections[:2]
                    ],
                    recommendation="Codificar la salida según el contexto (HTML, atributo, JS).",
                    vrt="Cross-Site Scripting (XSS) > Reflected > Non-Self",
                    note="Pista para la Fase 3. No es XSS hasta que se demuestre ejecución.",
                )
            )

    def run(self, initial: tuple[str, httpx.Response, list] | None = None) -> dict:
        requests_before = self.client.request_count
        self.fetch_robots()
        self.fetch_security_txt()
        sitemap_urls = self.fetch_sitemaps()
        self.crawl(initial, sitemap_urls)
        self.fetch_js()
        self._param_findings()
        sent = self.client.request_count - requests_before
        self.log.append(
            f"[discover] {self.pages_crawled} páginas, {len(self.endpoints)} endpoints, "
            f"{len(self.params.params)} parámetros, {sent} requests"
        )
        return {
            "options": self.opt.__dict__,
            "requests_sent": sent,
            "pages_crawled": self.pages_crawled,
            "robots": {
                "status": self.robots_status,
                **(self.robots.to_dict() if self.robots else {}),
            },
            "security_txt": self.security_txt,
            "sitemaps": self.sitemaps,
            "endpoints": sorted((e.to_dict() for e in self.endpoints.values()), key=lambda e: e["url"]),
            "forms": self.forms[:50],
            "js_files": self.js_files,
            "parameters": [p.to_dict() for p in self.params.sorted()],
            "out_of_scope_hosts": sorted(self.out_of_scope_hosts),
            "skipped": {k: v[:50] for k, v in self.skipped.items()},
        }


def run_discovery(
    client: SafeClient,
    start_url: str,
    options: DiscoveryOptions | None = None,
    initial: tuple[str, httpx.Response, list] | None = None,
) -> tuple[dict, list[Finding], list[str]]:
    d = Discovery(client, start_url, options)
    data = d.run(initial)
    return data, d.findings, d.log
