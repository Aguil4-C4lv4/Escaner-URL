from datetime import datetime, timezone

import httpx

from shadowprobe.client import RateLimiter, SafeClient
from shadowprobe.discovery import DiscoveryOptions
from shadowprobe.discovery.crawler import crawl_key, is_unsafe_link
from shadowprobe.discovery.extract import (
    extract_js_endpoints,
    extract_page,
    parse_robots,
    parse_security_txt,
    parse_sitemap,
    security_txt_expired,
)
from shadowprobe.discovery.params import classify, find_reflections
from shadowprobe.report import to_markdown
from shadowprobe.scanner import scan_url
from shadowprobe.scope import Scope

# ---------- parsers ----------


def test_robots_groups_wildcards_and_sitemaps():
    robots = parse_robots(
        """
        User-agent: Googlebot
        Disallow: /solo-google

        User-agent: *
        Disallow: /admin/
        Disallow: /*.bak$
        Allow: /admin/public
        Disallow:
        Sitemap: https://www.ejemplo.com/sitemap.xml
        """
    )
    assert robots.disallow == ["/admin/", "/*.bak$"]
    assert robots.sitemaps == ["https://www.ejemplo.com/sitemap.xml"]
    assert not robots.can_fetch("/admin/panel")
    assert robots.can_fetch("/admin/public/x")
    assert not robots.can_fetch("/db.bak")
    assert robots.can_fetch("/db.bak.txt")
    assert robots.can_fetch("/solo-google")


def test_sitemap_index_and_urlset():
    assert parse_sitemap("<sitemapindex><sitemap><loc>https://a/s1.xml</loc></sitemap></sitemapindex>") == (
        True, ["https://a/s1.xml"],
    )
    is_index, locs = parse_sitemap(
        "<urlset><url><loc> https://a/x?a=1&amp;b=2 </loc></url><url><loc><![CDATA[https://a/y]]></loc></url></urlset>"
    )
    assert not is_index and locs == ["https://a/x?a=1&b=2", "https://a/y"]


def test_security_txt_fields_and_expiry():
    fields = parse_security_txt(
        "# hola\nContact: mailto:sec@ejemplo.com\nExpires: 2020-01-01T00:00:00Z\nPolicy: https://e/p\n"
    )
    assert fields["contact"] == ["mailto:sec@ejemplo.com"]
    assert security_txt_expired(fields, now=datetime(2026, 1, 1, tzinfo=timezone.utc)) is True
    assert security_txt_expired({}) is None


def test_extract_page_links_forms_scripts():
    html = """
    <base href="https://www.ejemplo.com/app/">
    <a href="perfil?id=3#top">p</a> <a href="javascript:alert(1)">x</a>
    <a href="https://otro.net/z">z</a>
    <script src="/static/app.js"></script>
    <script>fetch("/api/v1/users?role=admin")</script>
    <form action="/buscar" method="get"><input name="q" value="hola"><input type="submit" name="go"></form>
    <form method="post"><input name="email" type="email"></form>
    <meta http-equiv="refresh" content="0; url=/nuevo">
    """
    page = extract_page(html, "https://www.ejemplo.com/")
    assert "https://www.ejemplo.com/app/perfil?id=3" in page.links
    assert "https://otro.net/z" in page.links
    assert "https://www.ejemplo.com/nuevo" in page.links
    assert not any(link.startswith("javascript") for link in page.links)
    assert page.scripts == ["https://www.ejemplo.com/static/app.js"]
    assert page.forms[0].action == "https://www.ejemplo.com/buscar" and page.forms[0].method == "GET"
    assert page.forms[1].method == "POST" and page.forms[1].action == "https://www.ejemplo.com/app/"
    assert "fetch(" in page.inline_scripts[0]


def test_extract_js_endpoints():
    code = """
      const a = "/api/v2/orders?id=1"; const b = 'https://cdn.ejemplo.com/x/y';
      const img = "/img/logo.png"; const re = /a/g; const c = `api/internal/report`;
      const d = "//"; const e = "/";
    """
    eps = extract_js_endpoints(code, "https://www.ejemplo.com/")
    assert "https://www.ejemplo.com/api/v2/orders?id=1" in eps
    assert "https://cdn.ejemplo.com/x/y" in eps
    assert "https://www.ejemplo.com/api/internal/report" in eps
    assert not any(e.endswith("logo.png") for e in eps)
    assert "https://www.ejemplo.com/" not in eps


# ---------- parámetros ----------


def test_classify_names_and_values():
    assert set(classify("redirect_uri")[0]) == {"open-redirect", "ssrf"}
    assert classify("next")[0] == ["open-redirect"]
    assert "ssrf" in classify("imageUrl")[0]
    assert "ssrf" in classify("webhook")[0]
    assert classify("q", "https://evil.example")[0] == ["open-redirect", "ssrf"]
    assert classify("security_level")[0] == []
    assert classify("context")[0] == []
    assert classify("page", "2")[0] == []


def test_find_reflections_context():
    body = '<p>Resultados para hola-mundo</p><input value="azul123"><script>var t="tok3n";</script>'
    found = dict(
        (n, r.context)
        for n, r in find_reflections("https://e/s?q=hola-mundo&c=azul123&t=tok3n&n=12345&x=abc", body)
    )
    assert found == {"q": "html", "c": "attribute", "t": "script"}


def test_crawl_key_and_unsafe_links():
    assert crawl_key("https://E.com/a?id=1&x=2") == crawl_key("https://e.com/a?x=9&id=7")
    assert crawl_key("https://e.com/a?id=1") != crawl_key("https://e.com/a?name=1")
    assert is_unsafe_link("https://e.com/account/logout")
    assert not is_unsafe_link("https://e.com/blog")


# ---------- descubrimiento completo con un sitio falso ----------

PAGES = {
    "/": """<html><a href="/buscar?q=zapatillas">b</a> <a href="/login?next=/cuenta">l</a>
            <a href="/salir/logout">s</a> <a href="/privado/x">p</a> <a href="https://fuera.net/">f</a>
            <a href="/go?url=https://www.ejemplo.com/promo">g</a>
            <form action="/contacto" method="post"><input name="email"><input name="callback_url" type="hidden"></form>
            <script src="/static/app.js"></script></html>""",
    "/buscar": "<html><h1>Resultados para zapatillas</h1></html>",
    "/login": "<html><form><input name='user'></form></html>",
    "/promo": "<html>promo</html>",
    "/desde-sitemap": "<html>hola</html>",
}


def fake_site(seen):
    def handler(request):
        seen.append((request.method, str(request.url)))
        path = request.url.path
        if path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /privado/\nDisallow: /backup/\n")
        if path == "/.well-known/security.txt":
            return httpx.Response(
                200, headers={"Content-Type": "text/plain"},
                text="Contact: mailto:s@ejemplo.com\nExpires: 2020-01-01T00:00:00Z\nPolicy: https://www.ejemplo.com/vdp\n",
            )
        if path == "/sitemap.xml":
            return httpx.Response(
                200, headers={"Content-Type": "application/xml"},
                text="<urlset><url><loc>https://www.ejemplo.com/desde-sitemap</loc></url>"
                     "<url><loc>https://fuera.net/x</loc></url></urlset>",
            )
        if path == "/static/app.js":
            return httpx.Response(
                200, headers={"Content-Type": "application/javascript"},
                text='fetch("/api/v1/export?file=report.csv"); const u="/api/v1/proxy?target=x";',
            )
        if path == "/go":
            return httpx.Response(302, headers={"Location": request.url.params["url"]})
        if path in PAGES:
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text=PAGES[path])
        return httpx.Response(404, headers={"Content-Type": "text/html"}, text="no")

    return handler


def make_client(handler):
    return SafeClient(
        Scope.from_lines(["www.ejemplo.com"]),
        transport=httpx.MockTransport(handler),
        limiter=RateLimiter(1000),
    )


def test_discovery_end_to_end():
    seen = []
    report = scan_url(
        make_client(fake_site(seen)), "https://www.ejemplo.com/", check_tls=False,
        discover=DiscoveryOptions(max_pages=20),
    )
    d = report["discovery"]
    urls = [u for _, u in seen]

    # Barandas: solo GET, nunca fuera de alcance, nada prohibido por robots ni logout, forms sin enviar.
    assert {m for m, _ in seen} == {"GET"}
    assert all(u.startswith("https://www.ejemplo.com/") for u in urls)
    assert not any("/privado/" in u or "logout" in u or "/contacto" in u for u in urls)
    assert not any("/api/v1/" in u for u in urls)
    assert len(urls) == len(set(urls))
    assert "https://www.ejemplo.com/desde-sitemap" in urls
    assert d["skipped"]["robots"] == ["https://www.ejemplo.com/privado/x"]
    assert d["skipped"]["unsafe"] == ["https://www.ejemplo.com/salir/logout"]
    assert "fuera.net" in d["out_of_scope_hosts"]
    assert d["security_txt"]["expired"] is True
    assert d["requests_sent"] == len(urls) - 1  # la primera la pidió el escaneo pasivo

    params = {p["name"]: p for p in d["parameters"]}
    assert "xss-reflected" in params["q"]["tags"]
    assert "open-redirect" in params["next"]["tags"]
    assert {"open-redirect", "ssrf"} <= set(params["url"]["tags"])
    assert any(r["context"] == "location-header" for r in params["url"]["reflections"])
    assert "ssrf" in params["callback_url"]["tags"]
    assert params["callback_url"]["occurrences"][0]["method"] == "POST"
    assert "ssrf" in params["file"]["tags"] and "open-redirect" in params["target"]["tags"]

    endpoints = {e["url"] for e in d["endpoints"]}
    assert "https://www.ejemplo.com/api/v1/export?file=report.csv" in endpoints
    assert "https://www.ejemplo.com/backup/" in endpoints

    ids = {f["id"] for f in report["findings"]}
    assert {"params-url-candidates", "params-reflected", "robots-sensitive-paths", "security-txt-invalid"} <= ids
    assert "Descubrimiento" in to_markdown([report])


def test_discovery_respects_page_budget():
    seen = []
    report = scan_url(
        make_client(fake_site(seen)), "https://www.ejemplo.com/", check_tls=False,
        discover=DiscoveryOptions(max_pages=2, max_js=0),
    )
    d = report["discovery"]
    assert d["pages_crawled"] == 2
    assert d["skipped"]["budget"]
    assert not any(u.endswith("app.js") for _, u in seen)


def test_discovery_off_by_default():
    report = scan_url(make_client(fake_site([])), "https://www.ejemplo.com/", check_tls=False)
    assert report["discovery"] is None
