"""Parsers puros (sin red) para robots.txt, sitemaps, security.txt, HTML y JavaScript."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

# ---------- robots.txt ----------


@dataclass
class Robots:
    allow: list[str] = field(default_factory=list)
    disallow: list[str] = field(default_factory=list)
    sitemaps: list[str] = field(default_factory=list)

    def can_fetch(self, path: str) -> bool:
        """Regla más específica gana (como Google); a igual largo, Allow gana."""
        best_len, allowed = -1, True
        for rule, verdict in [(r, False) for r in self.disallow] + [(r, True) for r in self.allow]:
            if rule and _robots_match(rule, path):
                if len(rule) > best_len or (len(rule) == best_len and verdict):
                    best_len, allowed = len(rule), verdict
        return allowed

    def to_dict(self) -> dict:
        return {"allow": self.allow, "disallow": self.disallow, "sitemaps": self.sitemaps}


def _robots_match(rule: str, path: str) -> bool:
    anchored = rule.endswith("$")
    pattern = re.escape(rule.rstrip("$")).replace(r"\*", ".*")
    return re.match(pattern + ("$" if anchored else ""), path) is not None


def parse_robots(text: str, agent: str = "shadowprobe") -> Robots:
    """Toma las reglas del grupo `*` (o del grupo que nombre a ShadowProbe, si existe)."""
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    sitemaps: list[str] = []
    agents: list[str] = []
    rules: list[tuple[str, str]] = []
    last_was_agent = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "sitemap":
            if value and value not in sitemaps:
                sitemaps.append(value)
            continue
        if key == "user-agent":
            if not last_was_agent and agents:
                groups.append((agents, rules))
                agents, rules = [], []
            agents.append(value.lower())
            last_was_agent = True
            continue
        last_was_agent = False
        if key in ("allow", "disallow") and agents:
            rules.append((key, value))
    if agents:
        groups.append((agents, rules))

    chosen: list[tuple[str, str]] | None = None
    for names, group_rules in groups:
        if any(agent in n for n in names if n != "*"):
            chosen = group_rules
            break
    if chosen is None:
        chosen = [r for names, group_rules in groups if "*" in names for r in group_rules]

    robots = Robots(sitemaps=sitemaps)
    for key, value in chosen:
        if not value:
            continue  # "Disallow:" vacío significa "todo permitido"
        target = robots.allow if key == "allow" else robots.disallow
        if value not in target:
            target.append(value)
    return robots


SENSITIVE_PATH_WORDS = (
    "admin", "backup", "bak", "config", "debug", "internal", "private", "staging", "test",
    "dev", ".git", ".env", "sql", "dump", "old", "secret", "console", "phpmyadmin", "wp-admin",
)


def sensitive_robots_paths(robots: Robots) -> list[str]:
    return [p for p in robots.disallow if any(w in p.lower() for w in SENSITIVE_PATH_WORDS)]


# ---------- sitemap ----------

_LOC_RE = re.compile(r"<loc>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</loc>", re.I | re.S)


def parse_sitemap(text: str) -> tuple[bool, list[str]]:
    """Devuelve (es_indice, urls). Usa regex en vez de un parser XML a propósito:
    el contenido viene del objetivo y no queremos expandir entidades."""
    is_index = "<sitemapindex" in text[:2000].lower()
    locs = [m.group(1).replace("&amp;", "&") for m in _LOC_RE.finditer(text)]
    return is_index, locs


# ---------- security.txt ----------

SECURITY_TXT_FIELDS = (
    "contact", "expires", "encryption", "acknowledgments", "preferred-languages",
    "canonical", "policy", "hiring", "csaf",
)


def parse_security_txt(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        if key in SECURITY_TXT_FIELDS:
            fields.setdefault(key, []).append(value.strip())
    return fields


def security_txt_expired(fields: dict[str, list[str]], now: datetime | None = None) -> bool | None:
    raw = (fields.get("expires") or [None])[0]
    if not raw:
        return None
    try:
        expires = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return expires < (now or datetime.now(timezone.utc))


# ---------- HTML ----------


@dataclass
class FormField:
    name: str
    type: str
    value: str = ""


@dataclass
class Form:
    action: str
    method: str
    fields: list[FormField] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "method": self.method,
            "fields": [f.__dict__ for f in self.fields],
        }


@dataclass
class PageExtract:
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)


_LINK_ATTRS = {
    "a": "href", "area": "href", "iframe": "src", "frame": "src", "link": "href",
    "img": "src", "source": "src", "embed": "src",
}


class _PageParser(HTMLParser):
    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.out = PageExtract()
        self._form: Form | None = None
        self._in_script = False
        self._script_buf: list[str] = []

    def _abs(self, value: str | None) -> str | None:
        if not value:
            return None
        value = value.strip()
        if value.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            return None
        return urljoin(self.base, value).split("#", 1)[0]

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = urljoin(self.base, a["href"])
        elif tag == "script":
            src = self._abs(a.get("src"))
            if src:
                self.out.scripts.append(src)
            else:
                self._in_script = True
                self._script_buf = []
        elif tag == "form":
            action = self._abs(a.get("action")) or self.base.split("#", 1)[0]
            self._form = Form(action=action, method=(a.get("method") or "GET").upper())
            self.out.forms.append(self._form)
        elif tag in ("input", "select", "textarea", "button") and self._form is not None:
            if a.get("name"):
                self._form.fields.append(
                    FormField(a["name"], (a.get("type") or tag).lower(), a.get("value", ""))
                )
        elif tag in _LINK_ATTRS:
            url = self._abs(a.get(_LINK_ATTRS[tag]))
            if url:
                self.out.links.append(url)
        if tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", a.get("content", ""), re.I)
            url = self._abs(m.group(1)) if m else None
            if url:
                self.out.links.append(url)

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script" and self._in_script:
            self._in_script = False
            code = "".join(self._script_buf).strip()
            if code:
                self.out.inline_scripts.append(code)

    def handle_data(self, data):
        if self._in_script:
            self._script_buf.append(data)


def extract_page(html: str, base_url: str) -> PageExtract:
    parser = _PageParser(base_url)
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # HTML roto: nos quedamos con lo que se haya podido leer
        pass
    out = parser.out
    out.links = list(dict.fromkeys(out.links))
    out.scripts = list(dict.fromkeys(out.scripts))
    return out


# ---------- JavaScript ----------

_JS_STRING_RE = re.compile(
    r"""(?P<q>["'`])(?P<v>
        (?:https?:)?//[a-zA-Z0-9.\-]+(?::\d+)?(?:/[^"'`\s<>\\]*)?   # URL absoluta o //host
        | /[a-zA-Z0-9_\-.~%]+(?:/[^"'`\s<>\\]*)?                       # ruta absoluta
        | (?:api|rest|graphql|v[0-9]+|ajax|services?)/[^"'`\s<>\\]*    # ruta relativa típica de API
    )(?P=q)""",
    re.X,
)

_STATIC_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".woff", ".woff2",
    ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".webm", ".map",
)


def extract_js_endpoints(code: str, base_url: str, limit: int = 300) -> list[str]:
    """Strings que parecen rutas o URLs (al estilo LinkFinder). No se piden: solo se listan."""
    found: list[str] = []
    for m in _JS_STRING_RE.finditer(code):
        value = m.group("v")
        path = urlsplit(value if "//" in value[:8] else "http://x" + ("" if value.startswith("/") else "/") + value).path
        if path.lower().endswith(_STATIC_EXT):
            continue
        if not re.search(r"[a-zA-Z]", value) or value.startswith("//") and "." not in value[2:].split("/")[0]:
            continue
        # Expresiones regulares y comentarios suelen dar falsos positivos como "/g" o "/*".
        if len(value) < 3 or value in ("//", "/*") or value.startswith("/*"):
            continue
        url = urljoin(base_url, value if value.startswith(("/", "http")) else "/" + value)
        if url not in found:
            found.append(url)
        if len(found) >= limit:
            break
    return found
