"""Flags de cookies: Secure, HttpOnly y SameSite."""

from __future__ import annotations

import re

from ..findings import Finding

SESSION_HINT = re.compile(r"sess|sid|auth|token|jwt|login|remember", re.I)


def parse_set_cookie(value: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        if not part:
            continue
        key, _, val = part.partition("=")
        attrs[key.strip().lower()] = val.strip()
    return name, attrs


def analyze_cookies(set_cookie_values: list[str], is_https: bool) -> list[Finding]:
    findings: list[Finding] = []
    for raw in set_cookie_values:
        name, attrs = parse_set_cookie(raw)
        if not name:
            continue
        looks_like_session = bool(SESSION_HINT.search(name))
        missing = []
        if is_https and "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        samesite = attrs.get("samesite", "").lower()
        if not samesite:
            missing.append("SameSite")
        elif samesite == "none" and "secure" not in attrs:
            missing.append("Secure (obligatorio con SameSite=None)")
        if not missing:
            continue
        findings.append(
            Finding(
                id=f"cookie-flags-{name}",
                title=f"Cookie '{name}' sin {', '.join(missing)}",
                severity="low" if looks_like_session and "HttpOnly" in missing else "info",
                category="cookies",
                description=(
                    "Parece una cookie de sesión: sin HttpOnly, un XSS puede robarla directamente."
                    if looks_like_session and "HttpOnly" in missing
                    else "Faltan flags recomendados en la cookie."
                ),
                evidence=[f"Set-Cookie: {raw}"],
                recommendation="Setear Secure; HttpOnly; SameSite=Lax (o Strict) en cookies sensibles.",
                vrt="Server Security Misconfiguration > Missing Secure or HTTPOnly Cookie Flag",
                note=(
                    "Útil para subir el impacto de un XSS (robo de sesión). Solo, suele ser N/A."
                ),
            )
        )
    return findings
