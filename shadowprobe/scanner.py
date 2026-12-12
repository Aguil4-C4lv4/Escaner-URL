"""Orquesta los chequeos pasivos sobre una URL y arma el reporte."""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from . import __version__
from .checks.cookies import analyze_cookies, parse_set_cookie
from .checks.fingerprint import fingerprint
from .checks.headers import analyze_headers
from .checks.tls import inspect_tls
from .client import SafeClient
from .discovery import DiscoveryOptions, run_discovery
from .findings import Finding
from .verify import VerifyOptions, run_verify

SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
)

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 1}
SEVERITY_ORDER = {s: i for i, s in enumerate(["critical", "high", "medium", "low", "info"])}


def risk_score(findings: list[Finding]) -> int:
    return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))


def scan_url(
    client: SafeClient,
    url: str,
    check_tls: bool = True,
    tls_inspector=inspect_tls,
    discover: DiscoveryOptions | None = None,
    verify: VerifyOptions | None = None,
) -> dict:
    client.scope.require_url(url)
    started = datetime.now(timezone.utc)
    requests_before = client.request_count
    log: list[str] = [f"[init] objetivo {url}"]
    findings: list[Finding] = []
    technologies: list[dict] = []
    tls_info: dict | None = None
    response_info: dict = {}
    discovery: dict | None = None
    verification: dict | None = None

    try:
        result = client.fetch(url)
    except httpx.HTTPError as exc:
        log.append(f"[error] no se pudo conectar: {exc}")
        result = None

    if result is not None:
        response = result.response
        final_url = str(response.url)
        is_https = urlsplit(final_url).scheme == "https"
        for hop in result.chain:
            log.append(f"[http] {hop.status} {hop.url}" + (f" -> {hop.location}" if hop.location else ""))
        if result.stopped_out_of_scope:
            log.append(f"[scope] redirección fuera de alcance no seguida: {result.stopped_out_of_scope}")

        if not is_https and urlsplit(url).scheme == "http":
            findings.append(
                Finding(
                    id="no-https-redirect",
                    title="El sitio responde por HTTP sin redirigir a HTTPS",
                    severity="low",
                    category="transport",
                    description="El contenido se sirve en texto plano; credenciales o cookies pueden interceptarse.",
                    evidence=[f"{response.status_code} {final_url}"],
                    recommendation="Redirigir todo HTTP a HTTPS (301) y activar HSTS.",
                    vrt="Insecure Data Transport > Cleartext Transmission of Sensitive Data",
                    note="Reportable si hay login o datos sensibles por HTTP.",
                )
            )

        set_cookies = response.headers.get_list("set-cookie")
        body = response.text if "html" in response.headers.get("content-type", "") else ""
        findings += analyze_headers(response.headers, is_https)
        findings += analyze_cookies(set_cookies, is_https)
        technologies = fingerprint(
            response.headers, [parse_set_cookie(c)[0] for c in set_cookies], body
        )
        cookies = []
        for raw in set_cookies:
            name, attrs = parse_set_cookie(raw)
            cookies.append({
                "name": name,
                "secure": "secure" in attrs,
                "httponly": "httponly" in attrs,
                "samesite": attrs.get("samesite") or None,
                "raw": raw,
            })
        response_info = {
            "final_url": final_url,
            "status": response.status_code,
            "http_version": response.http_version,
            "security_headers": [
                {"name": h, "present": h in response.headers, "value": response.headers.get(h)}
                for h in SECURITY_HEADERS
            ],
            "cookies": cookies,
            "headers": dict(response.headers),
            "redirect_chain": [hop.__dict__ for hop in result.chain],
            "redirect_blocked_out_of_scope": result.stopped_out_of_scope,
        }
        log.append(f"[passive] {len(findings)} observaciones, {len(technologies)} tecnologías")

        host = urlsplit(final_url).hostname
        if check_tls and is_https and host and client.scope.allows_host(host):
            port = urlsplit(final_url).port or 443
            tls_info, tls_findings = tls_inspector(host, port)
            findings += tls_findings
            log.append(f"[tls] {tls_info.get('version') or tls_info.get('error', 'sin datos')}")

        if discover is not None and client.scope.allows_url(final_url):
            discovery, disc_findings, disc_log = run_discovery(
                client, final_url, discover, initial=(final_url, response, result.chain)
            )
            findings += disc_findings
            log += disc_log

            if verify is not None:
                verification, ver_findings, ver_log = run_verify(client, discovery, verify)
                findings += ver_findings
                log += ver_log

    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_WEIGHT}
    sent = client.request_count - requests_before
    log.append(f"[done] {sent} requests HTTP enviados")
    return {
        "tool": "ShadowProbe",
        "version": __version__,
        "target": url,
        "started_at": started.isoformat(),
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "response": response_info,
        "tls": tls_info,
        "technologies": technologies,
        "discovery": discovery,
        "verification": verification,
        "findings": [f.to_dict() for f in findings],
        "summary": {
            "risk_score": risk_score(findings),
            "by_severity": counts,
            "reportable_alone": sum(1 for f in findings if f.reportable_alone),
            "requests_sent": sent,
        },
        "log": log,
    }
