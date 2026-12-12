import json

import httpx
import pytest

from shadowprobe.checks.cookies import analyze_cookies
from shadowprobe.checks.fingerprint import fingerprint
from shadowprobe.checks.headers import analyze_headers, parse_csp
from shadowprobe.cli import main
from shadowprobe.client import RateLimiter, SafeClient, UnsafeMethodError
from shadowprobe.report import to_json, to_markdown
from shadowprobe.scanner import scan_url
from shadowprobe.scope import OutOfScopeError, Scope


def ids(findings):
    return {f.id for f in findings}


# ---------- alcance ----------

def test_scope_exact_wildcard_and_exclusion():
    scope = Scope.from_lines(["ejemplo.com", "*.ejemplo.com", "!legacy.ejemplo.com", "# comentario"])
    assert scope.allows_url("https://ejemplo.com/x")
    assert scope.allows_url("https://api.ejemplo.com")
    assert not scope.allows_url("https://legacy.ejemplo.com")
    assert not scope.allows_url("https://ejemplo.com.evil.net")
    assert not scope.allows_url("https://notejemplo.com")
    assert not scope.allows_url("ftp://ejemplo.com")


def test_scope_wildcard_does_not_include_apex():
    scope = Scope.from_lines(["*.ejemplo.com"])
    assert not scope.allows_host("ejemplo.com")


def test_scope_requires_some_include():
    with pytest.raises(ValueError):
        Scope.from_lines(["!x.com"])


# ---------- cliente ----------

class FakeClock:
    def __init__(self):
        self.t = 0.0
        self.slept = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


def test_rate_limiter_spaces_requests():
    clock = FakeClock()
    limiter = RateLimiter(2, clock=clock.now, sleep=clock.sleep)
    for _ in range(3):
        limiter.wait()
    assert clock.slept == [0.5, 0.5]


def make_client(handler, scope_lines=("ejemplo.com", "*.ejemplo.com")):
    return SafeClient(
        Scope.from_lines(scope_lines),
        transport=httpx.MockTransport(handler),
        limiter=RateLimiter(1000),
        handle="jere",
    )


def test_client_blocks_unsafe_methods_and_out_of_scope():
    client = make_client(lambda r: httpx.Response(200))
    with pytest.raises(UnsafeMethodError):
        client.request("POST", "https://ejemplo.com")
    with pytest.raises(OutOfScopeError):
        client.request("GET", "https://otro.com")
    assert client.request_count == 0


def test_client_does_not_follow_redirect_out_of_scope():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if request.url.host == "ejemplo.com":
            return httpx.Response(302, headers={"Location": "https://www.ejemplo.com/"})
        return httpx.Response(301, headers={"Location": "https://fuera.net/"})

    result = make_client(handler).fetch("https://ejemplo.com/")
    assert seen == ["https://ejemplo.com/", "https://www.ejemplo.com/"]
    assert result.stopped_out_of_scope == "https://fuera.net/"


def test_user_agent_includes_handle():
    captured = {}

    def handler(request):
        captured["ua"] = request.headers["user-agent"]
        return httpx.Response(200)

    make_client(handler).request("GET", "https://ejemplo.com")
    assert "bugcrowd:jere" in captured["ua"]


# ---------- cabeceras ----------

def test_missing_headers_reported_as_not_reportable_alone():
    findings = analyze_headers(httpx.Headers({}), is_https=True)
    assert {"hsts-missing", "csp-missing", "clickjacking-unprotected", "nosniff-missing"} <= ids(findings)
    assert not any(f.reportable_alone for f in findings)


def test_strong_headers_produce_no_findings():
    headers = httpx.Headers({
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; "
                                   "object-src 'none'; base-uri 'none'; frame-ancestors 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Server": "nginx",
    })
    assert analyze_headers(headers, is_https=True) == []


def test_csp_weaknesses():
    headers = httpx.Headers({
        "Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'unsafe-eval' https:",
    })
    found = ids(analyze_headers(headers, is_https=True))
    assert {"csp-unsafe-inline", "csp-unsafe-eval", "csp-wildcard-source",
            "csp-no-object-src", "csp-no-base-uri"} <= found


def test_unsafe_inline_with_nonce_is_ignored():
    headers = httpx.Headers({"Content-Security-Policy": "script-src 'nonce-x' 'unsafe-inline'"})
    assert "csp-unsafe-inline" not in ids(analyze_headers(headers, is_https=True))


def test_parse_csp_keeps_first_duplicate():
    assert parse_csp("script-src a; script-src b")["script-src"] == ["a"]


def test_version_disclosure():
    headers = httpx.Headers({"Server": "Apache/2.4.49 (Unix)", "X-Powered-By": "PHP/7.4.3"})
    found = ids(analyze_headers(headers, is_https=False))
    assert {"disclosure-server", "disclosure-x-powered-by"} <= found
    assert "hsts-missing" not in found


# ---------- cookies ----------

def test_session_cookie_without_httponly_is_low():
    findings = analyze_cookies(["sessionid=abc; Path=/; Secure"], is_https=True)
    assert findings[0].severity == "low"
    assert "HttpOnly" in findings[0].title


def test_well_configured_cookie_is_clean():
    assert analyze_cookies(["sid=1; Secure; HttpOnly; SameSite=Lax"], is_https=True) == []


def test_samesite_none_requires_secure():
    findings = analyze_cookies(["x=1; HttpOnly; SameSite=None"], is_https=False)
    assert "SameSite=None" in findings[0].title or "Secure" in findings[0].title


# ---------- fingerprint ----------

def test_fingerprint_headers_cookies_and_body():
    headers = httpx.Headers({"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.2"})
    body = '<meta name="generator" content="WordPress 6.4.2"><script src="/wp-includes/js/jquery/jquery.min.js">'
    techs = {t["name"]: t for t in fingerprint(headers, ["PHPSESSID"], body)}
    assert techs["nginx"]["version"] == "1.18.0"
    assert techs["PHP"]["version"] == "8.1.2"
    assert techs["WordPress"]["version"] == "6.4.2"
    assert "jQuery" in techs


# ---------- escaneo completo ----------

def site(request):
    if request.url.scheme == "http":
        return httpx.Response(301, headers={"Location": "https://www.ejemplo.com/"})
    return httpx.Response(
        200,
        headers=[
            ("Content-Type", "text/html"),
            ("Server", "Apache/2.4.49"),
            ("Set-Cookie", "PHPSESSID=abc; path=/"),
        ],
        text="<html><body>hola</body></html>",
    )


def test_scan_url_end_to_end():
    client = make_client(site)
    report = scan_url(client, "http://www.ejemplo.com/", check_tls=False)
    assert report["response"]["final_url"] == "https://www.ejemplo.com/"
    assert report["summary"]["requests_sent"] == 2
    finding_ids = {f["id"] for f in report["findings"]}
    assert "cookie-flags-PHPSESSID" in finding_ids
    assert "no-https-redirect" not in finding_ids
    severities = [f["severity"] for f in report["findings"]]
    assert severities == sorted(severities, key=["critical", "high", "medium", "low", "info"].index)
    json.loads(to_json([report]))
    md = to_markdown([report])
    assert "VRT sugerida" in md and "https://www.ejemplo.com/" in md


def test_scan_uses_tls_inspector_only_in_scope():
    calls = []

    def fake_tls(host, port):
        calls.append((host, port))
        return {"host": host, "version": "TLSv1.3"}, []

    report = scan_url(make_client(site), "https://www.ejemplo.com/", tls_inspector=fake_tls)
    assert calls == [("www.ejemplo.com", 443)]
    assert report["tls"]["version"] == "TLSv1.3"


def test_cli_refuses_out_of_scope(tmp_path, capsys):
    scope = tmp_path / "scope.txt"
    scope.write_text("ejemplo.com\n")
    assert main(["scan", "https://otro.com", "--scope", str(scope)]) == 3
    assert "fuera de alcance" in capsys.readouterr().err


def test_requests_sent_is_per_scan():
    client = make_client(site)
    scan_url(client, "http://www.ejemplo.com/", check_tls=False)
    second = scan_url(client, "https://www.ejemplo.com/", check_tls=False)
    assert second["summary"]["requests_sent"] == 1


# ---------- visor HTML ----------

def test_html_report_embeds_data_and_escapes_script_close(tmp_path):
    client = make_client(lambda r: httpx.Response(
        200, headers={"Content-Type": "text/html", "X-Evil": "</script><script>alert(1)</script>"}, text="hola"))
    report = scan_url(client, "https://www.ejemplo.com/", check_tls=False)
    from shadowprobe.report import to_html
    html = to_html([report])
    assert "</script><script>alert(1)" not in html
    assert "\\u003c/script>" in html
    start = html.index('id="datosReporte">') + len('id="datosReporte">')
    data = json.loads(html[start:html.index("</script>", start)])
    assert data["reports"][0]["response"]["headers"]["x-evil"].startswith("</script>")


def test_viewer_never_uses_innerhtml():
    from shadowprobe.report import VIEWER_TEMPLATE
    assert "innerHTML" not in VIEWER_TEMPLATE.read_text(encoding="utf-8")


def test_index_html_is_up_to_date():
    from pathlib import Path
    from shadowprobe.report import render_viewer
    root = Path(__file__).resolve().parent.parent
    sample = json.loads((root / "examples" / "sample-report.json").read_text(encoding="utf-8"))
    assert (root / "index.html").read_text(encoding="utf-8") == render_viewer(sample=sample), (
        "index.html desactualizado: corré python tools/build_index.py")


def test_cli_writes_html(tmp_path, monkeypatch):
    import shadowprobe.cli as cli
    scope = tmp_path / "scope.txt"
    scope.write_text("www.ejemplo.com\n")
    out = tmp_path / "r.html"
    real = cli.SafeClient

    def fake_client(*a, **kw):
        kw["transport"] = httpx.MockTransport(site)
        kw["limiter"] = RateLimiter(1000)
        return real(*a, **kw)

    monkeypatch.setattr(cli, "SafeClient", fake_client)
    assert main(["scan", "https://www.ejemplo.com/", "--scope", str(scope), "--no-tls", "--html", str(out)]) == 0
    assert "PHPSESSID" in out.read_text(encoding="utf-8")


def test_scope_accepts_full_urls():
    scope = Scope.from_lines(["http://www.ejemplo.com", "https://api.ejemplo.com:8443/v1", "!https://x.ejemplo.com/"])
    assert scope.allows_url("http://www.ejemplo.com/login")
    assert scope.allows_url("https://api.ejemplo.com/")
    assert not scope.allows_url("https://ejemplo.com/")
