"""Integración con Baqueano: lectura de su JSON y sonda de vida respetando el alcance."""

import json

import httpx
import pytest

from shadowprobe.cli import main
from shadowprobe.client import RateLimiter, SafeClient
from shadowprobe.live import probe
from shadowprobe.scope import Scope
from shadowprobe.sources import SourceError, read_targets

SCOPE_LINES = ["*.ejemplo.com", "!legacy.ejemplo.com", "!*.dev.ejemplo.com"]

# Formato real de `baqueano subs -o subs.json --axfr` (v0.1.0).
BAQUEANO_SUBS = {
    "tool": "baqueano",
    "version": "0.1.0",
    "scan": "subs",
    "generated_at": "2026-12-10T17:00:00Z",
    "meta": {"domain": "ejemplo.com", "words": 6, "resolvers": ["1.1.1.1"]},
    "results": [
        {"source": "axfr:10.0.0.53", "name": "ejemplo.com", "type": "SOA", "data": "ns1..."},
        {"source": "axfr:10.0.0.53", "name": "ejemplo.com", "type": "MX", "data": "10 mail.ejemplo.com"},
        {"source": "axfr:10.0.0.53", "name": "intranet.ejemplo.com", "type": "A", "data": "10.0.0.7"},
        {"source": "axfr:10.0.0.53", "name": "*.ejemplo.com", "type": "A", "data": "10.0.0.8"},
        {"name": "www.ejemplo.com", "ips": ["10.0.0.2"], "cnames": [], "source": "bruteforce"},
        {"name": "api.ejemplo.com", "ips": ["10.0.0.3"], "cnames": [], "source": "bruteforce"},
        {"name": "legacy.ejemplo.com", "ips": ["10.0.0.4"], "cnames": [], "source": "bruteforce"},
        {"name": "ci.dev.ejemplo.com", "ips": ["10.0.0.5"], "cnames": [], "source": "bruteforce"},
        {"name": "www.ejemplo.com", "ips": ["10.0.0.2"], "cnames": [], "source": "bruteforce"},
    ],
}


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return path


def test_reads_baqueano_subs_json(tmp_path):
    path = write(tmp_path, "subs.json", BAQUEANO_SUBS)
    assert read_targets(path) == [
        "intranet.ejemplo.com",
        "www.ejemplo.com",
        "api.ejemplo.com",
        "legacy.ejemplo.com",
        "ci.dev.ejemplo.com",
    ]


def test_reads_baqueano_dirs_json(tmp_path):
    doc = {
        "tool": "baqueano", "scan": "dirs", "meta": {"url": "https://www.ejemplo.com/"},
        "results": [{"url": "https://www.ejemplo.com/admin/", "path": "/admin/", "status": 301,
                     "length": 0, "words": 0, "location": "/admin/login"}],
    }
    assert read_targets(write(tmp_path, "dirs.json", doc)) == ["https://www.ejemplo.com/admin/"]


def test_plain_text_input_unchanged(tmp_path):
    path = write(tmp_path, "urls.txt", "# lista\nhttps://www.ejemplo.com\n\napi.ejemplo.com\nhttps://www.ejemplo.com\n")
    assert read_targets(path) == ["https://www.ejemplo.com", "api.ejemplo.com"]


@pytest.mark.parametrize("doc", [{"tool": "otra"}, {"tool": "baqueano", "scan": "ports", "results": []}])
def test_rejects_unknown_json(tmp_path, doc):
    with pytest.raises(SourceError):
        read_targets(write(tmp_path, "x.json", doc))


def make_client(handler):
    return SafeClient(
        Scope.from_lines(SCOPE_LINES), transport=httpx.MockTransport(handler),
        limiter=RateLimiter(1000, sleep=lambda s: None),
    )


def test_probe_falls_back_to_http_and_reports_redirect():
    def handler(request):
        if request.url.scheme == "https":
            raise httpx.ConnectError("connection refused")
        return httpx.Response(301, headers={"Location": "https://login.ejemplo.com/"})

    result = probe(make_client(handler), "www.ejemplo.com")
    assert result.url == "http://www.ejemplo.com/"
    assert result.status == 301 and result.location == "https://login.ejemplo.com/"


def test_probe_counts_bad_certificate_as_alive():
    def handler(request):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")

    result = probe(make_client(handler), "www.ejemplo.com")
    assert result.alive and result.url == "https://www.ejemplo.com/"
    assert "certificado" in result.note


def test_probe_never_touches_out_of_scope():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200)

    result = probe(make_client(handler), "legacy.ejemplo.com")
    assert not result.alive and seen == []


def test_live_cli_filters_scope_and_writes_urls(tmp_path, monkeypatch, capsys):
    seen = []

    def handler(request):
        seen.append(request.url.host)
        if request.url.host == "api.ejemplo.com":
            raise httpx.ConnectError("timeout")
        return httpx.Response(200)

    real_init = SafeClient.__init__

    def patched_init(self, scope, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        kwargs["limiter"] = RateLimiter(1000, sleep=lambda s: None)
        real_init(self, scope, **kwargs)

    monkeypatch.setattr(SafeClient, "__init__", patched_init)
    scope = write(tmp_path, "scope.txt", "\n".join(SCOPE_LINES))
    subs = write(tmp_path, "subs.json", BAQUEANO_SUBS)
    out = tmp_path / "urls.txt"

    assert main(["live", str(subs), "--scope", str(scope), "-o", str(out)]) == 0
    assert out.read_text().splitlines() == ["https://intranet.ejemplo.com/", "https://www.ejemplo.com/"]
    assert "legacy.ejemplo.com" not in seen and "ci.dev.ejemplo.com" not in seen
    err = capsys.readouterr().err
    assert "2 host(s) descartados" in err


def test_scan_accepts_baqueano_json_and_drops_out_of_scope(tmp_path, capsys):
    scope = write(tmp_path, "scope.txt", "solo.otro.com\n")
    subs = write(tmp_path, "subs.json", BAQUEANO_SUBS)
    assert main(["scan", "-i", str(subs), "--scope", str(scope)]) == 3
    err = capsys.readouterr().err
    assert "https://legacy.ejemplo.com" in err and "fuera de alcance" in err
