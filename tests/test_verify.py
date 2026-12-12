import html
from urllib.parse import urlsplit

import httpx
import pytest

from shadowprobe import cli
from shadowprobe.client import RateLimiter, SafeClient
from shadowprobe.discovery import DiscoveryOptions
from shadowprobe.report import to_html, to_markdown
from shadowprobe.scanner import scan_url
from shadowprobe.scope import Scope
from shadowprobe.verify import (
    VerifyOptions,
    analyze_xss,
    oob_callback,
    with_param,
    xss_payload,
)

# ---------- unidades ----------


def test_with_param_replaces_and_keeps_others():
    assert with_param("https://a/x?q=1&b=2", "q", "zz") == "https://a/x?q=zz&b=2"
    assert with_param("https://a/x?b=2#frag", "q", "a b") == "https://a/x?b=2&q=a+b"


def test_oob_callback_uses_token_subdomain():
    assert oob_callback("abc.oast.fun", "shpb1") == "https://shpb1.abc.oast.fun/shpb1"
    assert oob_callback("http://x.burpcollaborator.net", "t") == "http://t.x.burpcollaborator.net/t"


def test_payload_has_no_code():
    p = xss_payload("shpbdead")
    assert p == "shpbdead\"'<>shpbdead"
    assert "script" not in p and "(" not in p and "=" not in p


@pytest.mark.parametrize(
    "template,context,breaks",
    [
        ("<p>Buscaste: {}</p>", "html", True),
        ("<p>Buscaste: {esc}</p>", "html", False),
        ('<input value="{}">', 'attribute"', True),
        ("<input value='{}'>", "attribute'", True),
        ('<input value="{esc}">', 'attribute"', False),
        ("<script>var q = '{}';</script>", "script", True),
        ("<script>var q = '{js}';</script>", "script", False),
        ("<!-- {} -->", "comment", True),
    ],
)
def test_analyze_xss_contexts(template, context, breaks):
    tok = "shpbabc"
    p = xss_payload(tok)
    js = p.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'").replace("<", "\\u003c").replace(">", "\\u003e")
    body = "<html>" + template.format(p, esc=html.escape(p, quote=True), js=js) + "</p></html>"
    a = analyze_xss(body, tok)
    assert a["reflected"] and a["context"] == context
    assert a["breaks_context"] is breaks


def test_analyze_xss_encoded_neighbours_are_not_counted():
    # El "<" de </p> que viene después no debe contarse como reflejado sin escapar.
    tok = "shpbabc"
    body = "<p>" + html.escape(xss_payload(tok), quote=True) + "</p>"
    a = analyze_xss(body, tok)
    assert a["raw_chars"] == [] and not a["breaks_context"]


def test_analyze_xss_not_reflected():
    assert analyze_xss("<p>hola</p>", "shpbx") == {"reflected": False}


# ---------- de punta a punta con un sitio falso ----------

HOME = """<html><body>
<a href="/buscar?q=hola+mundo">buscar</a>
<a href="/seguro?q2=texto+largo">seguro</a>
<a href="/ir?next=/inicio">ir</a>
<a href="/ir-seguro?return_to=/inicio">ir seguro</a>
<a href="/preview?url=https://www.ejemplo.com/img.png">preview</a>
<a href="/salir/logout?next=/">salir</a>
<form method="post" action="/contacto"><input name="mensaje"></form>
</body></html>"""


def fake_site(seen):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, str(request.url)))
        path, params = request.url.path, request.url.params
        h = {"Content-Type": "text/html"}
        if path == "/":
            return httpx.Response(200, headers=h, text=HOME)
        if path == "/buscar":
            return httpx.Response(200, headers=h, text=f"<p>Resultados para {params.get('q', '')}</p>")
        if path == "/seguro":
            return httpx.Response(200, headers=h, text=f"<p>{html.escape(params.get('q2', ''))}</p>")
        if path == "/ir":
            return httpx.Response(302, headers={"Location": params.get("next", "/")})
        if path == "/ir-seguro":
            dest = params.get("return_to", "/")
            return httpx.Response(302, headers={"Location": dest if dest.startswith("/") and not dest.startswith("//") else "/"})
        if path == "/preview":
            return httpx.Response(200, headers=h, text="<p>ok</p>")
        return httpx.Response(404, headers=h, text="no")

    return handler


def make_client(handler):
    return SafeClient(
        Scope.from_lines(["www.ejemplo.com"]),
        transport=httpx.MockTransport(handler),
        limiter=RateLimiter(1000),
    )


def run(seen, **opts):
    return scan_url(
        make_client(fake_site(seen)), "https://www.ejemplo.com/", check_tls=False,
        discover=DiscoveryOptions(max_pages=20), verify=VerifyOptions(**opts),
    )


def test_verify_end_to_end():
    seen = []
    report = run(seen, oob_url="abc.oast.fun")
    v = report["verification"]
    res = {(r["vuln"], r["param"]): r for r in v["results"]}

    assert res[("open-redirect", "next")]["status"] == "confirmed"
    assert "example.com" in res[("open-redirect", "next")]["response"]
    assert res[("open-redirect", "return_to")]["status"] == "not-confirmed"
    assert res[("xss-reflected", "q")]["status"] == "confirmed"
    assert res[("xss-reflected", "q")]["details"]["context"] == "html"
    assert res[("xss-reflected", "q2")]["status"] == "not-confirmed"
    ssrf = res[("ssrf", "url")]
    assert ssrf["status"] == "pending-oob" and ssrf["token"] in ssrf["payload"]
    assert ssrf["payload"].startswith("https://" + ssrf["token"] + ".abc.oast.fun")

    # Barandas
    urls = [u for _, u in seen]
    assert {m for m, _ in seen} == {"GET"}
    assert all(urlsplit(u).hostname == "www.ejemplo.com" for u in urls)
    assert not any("logout" in u for u in urls)
    assert not any("/contacto" in u for u in urls)
    assert ("xss-reflected", "mensaje") not in res  # formularios nunca

    ids = {f["id"] for f in report["findings"]}
    assert {"verified-open-redirect-next", "verified-xss-q", "verified-ssrf-pending-url"} <= ids
    assert "verified-open-redirect-return_to" not in ids
    md = to_markdown([report])
    assert "Verificación" in md and "example.com" in md
    assert "verification" in to_html([report])


def test_verify_respects_budget():
    seen = []
    report = run(seen, max_requests=2)
    assert report["verification"]["requests_sent"] == 2


def test_verify_skips_ssrf_without_oob():
    report = run([])
    assert not any(r["vuln"] == "ssrf" for r in report["verification"]["results"])
    assert any("--oob-url" in line for line in report["log"])


def test_verify_off_by_default():
    report = scan_url(
        make_client(fake_site([])), "https://www.ejemplo.com/", check_tls=False,
        discover=DiscoveryOptions(),
    )
    assert report["verification"] is None


def test_cli_verify_needs_confirmation(tmp_path, monkeypatch, capsys):
    scope = tmp_path / "scope.txt"
    scope.write_text("www.ejemplo.com\n")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    code = cli.main(["scan", "https://www.ejemplo.com/", "--scope", str(scope), "--verify"])
    assert code == 4
    assert "autorización" in capsys.readouterr().err
