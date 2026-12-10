"""Fingerprint de tecnologías a partir de cabeceras, cookies y HTML."""

from __future__ import annotations

import re

# (nombre, dónde buscar, regex). El primer grupo de captura, si existe, es la versión.
SIGNATURES: list[tuple[str, str, str]] = [
    ("Cloudflare", "header:server", r"cloudflare"),
    ("Cloudflare", "header:cf-ray", r"."),
    ("Amazon CloudFront", "header:x-amz-cf-id", r"."),
    ("Amazon S3", "header:server", r"AmazonS3"),
    ("Akamai", "header:server", r"AkamaiGHost"),
    ("Fastly", "header:x-served-by", r"cache-"),
    ("Vercel", "header:x-vercel-id", r"."),
    ("nginx", "header:server", r"nginx(?:/([\d.]+))?"),
    ("Apache", "header:server", r"Apache(?:/([\d.]+))?"),
    ("Microsoft IIS", "header:server", r"Microsoft-IIS(?:/([\d.]+))?"),
    ("PHP", "header:x-powered-by", r"PHP(?:/([\d.]+))?"),
    ("ASP.NET", "header:x-powered-by", r"ASP\.NET"),
    ("ASP.NET", "header:x-aspnet-version", r"([\d.]+)"),
    ("Express", "header:x-powered-by", r"Express"),
    ("Next.js", "header:x-powered-by", r"Next\.js(?: ([\d.]+))?"),
    ("PHP", "cookie", r"^PHPSESSID$"),
    ("Java (Servlet)", "cookie", r"^JSESSIONID$"),
    ("ASP.NET", "cookie", r"^ASP\.NET_SessionId$"),
    ("Laravel", "cookie", r"^laravel_session$"),
    ("Django", "cookie", r"^csrftoken$"),
    ("WordPress", "body", r"/wp-(?:content|includes)/"),
    ("WordPress", "body", r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress ?([\d.]+)?'),
    ("Drupal", "body", r"Drupal\.settings|/sites/default/files/"),
    ("Joomla", "body", r'content=["\']Joomla'),
    ("Next.js", "body", r"__NEXT_DATA__|/_next/static/"),
    ("Nuxt", "body", r"__NUXT__|/_nuxt/"),
    ("React", "body", r"data-reactroot|react(?:\.production)?\.min\.js"),
    ("Angular", "body", r'ng-version=["\']([\d.]+)'),
    ("Vue.js", "body", r"data-v-[0-9a-f]{8}|vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js"),
    ("jQuery", "body", r"jquery[.-]?([\d.]+)?(?:\.min)?\.js"),
    ("Bootstrap", "body", r"bootstrap[.-]?([\d.]+)?(?:\.min)?\.(?:css|js)"),
    ("Google Tag Manager", "body", r"googletagmanager\.com/gtm\.js"),
]

GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I
)


def fingerprint(headers, cookie_names: list[str], body: str) -> list[dict]:
    found: dict[str, dict] = {}

    def add(name: str, version: str | None, source: str):
        entry = found.setdefault(name, {"name": name, "version": None, "sources": []})
        if version and not entry["version"]:
            entry["version"] = version.rstrip(".")
        if source not in entry["sources"]:
            entry["sources"].append(source)

    body = body[:500_000]
    for name, where, pattern in SIGNATURES:
        regex = re.compile(pattern, re.I)
        if where.startswith("header:"):
            header = where.split(":", 1)[1]
            value = headers.get(header)
            if value and (m := regex.search(value)):
                add(name, m.group(1) if m.groups() else None, f"header {header}")
        elif where == "cookie":
            for cookie in cookie_names:
                if regex.search(cookie):
                    add(name, None, f"cookie {cookie}")
        elif where == "body":
            if m := regex.search(body):
                add(name, m.group(1) if m.groups() else None, "html")

    if m := GENERATOR_RE.search(body):
        generator = m.group(1).strip()
        if not any(generator.lower().startswith(n.lower()) for n in found):
            add(generator, None, "meta generator")

    return sorted(found.values(), key=lambda e: e["name"].lower())
