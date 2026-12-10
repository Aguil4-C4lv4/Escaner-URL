"""Análisis pasivo de cabeceras de seguridad, incluida la CSP."""

from __future__ import annotations

import re

from ..findings import Finding

NA_NOTE = (
    "Por sí sola, la falta de esta cabecera suele cerrarse como informativa o N/A. "
    "Usala como pista para encadenar con otro bug (por ejemplo, XSS o clickjacking con impacto)."
)

HSTS_MIN_MAX_AGE = 15552000  # 180 días


def parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:  # el navegador ignora directivas repetidas
            directives[name] = [t for t in tokens[1:]]
    return directives


def _script_sources(csp: dict[str, list[str]]) -> tuple[str, list[str]] | None:
    for name in ("script-src-elem", "script-src", "default-src"):
        if name in csp:
            return name, csp[name]
    return None


def analyze_csp(value: str, header_name: str) -> list[Finding]:
    findings: list[Finding] = []
    csp = parse_csp(value)
    evidence = [f"{header_name}: {value}"]
    found = _script_sources(csp)

    if found is None:
        findings.append(
            Finding(
                id="csp-no-script-src",
                title="CSP sin script-src ni default-src",
                severity="low",
                category="headers",
                description="La política no restringe de dónde se cargan scripts, así que no mitiga XSS.",
                evidence=evidence,
                recommendation="Definir script-src (idealmente con nonces o hashes y 'strict-dynamic').",
                vrt="Server Security Misconfiguration > Content Security Policy",
                note=NA_NOTE,
            )
        )
    else:
        directive, sources = found
        lowered = [s.lower() for s in sources]
        has_nonce_or_hash = any(
            s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in lowered
        )
        if "'unsafe-inline'" in lowered and not has_nonce_or_hash:
            findings.append(
                Finding(
                    id="csp-unsafe-inline",
                    title=f"CSP permite scripts inline ({directive} 'unsafe-inline')",
                    severity="low",
                    category="headers",
                    description=(
                        "Con 'unsafe-inline' y sin nonces/hashes, la CSP no frena un XSS reflejado o "
                        "almacenado: cualquier <script> o handler inyectado se ejecuta."
                    ),
                    evidence=evidence,
                    recommendation="Reemplazar 'unsafe-inline' por nonces o hashes.",
                    vrt="Server Security Misconfiguration > Content Security Policy",
                    note="Clave para justificar severidad si encontrás un XSS: la CSP no lo mitiga.",
                )
            )
        if "'unsafe-eval'" in lowered:
            findings.append(
                Finding(
                    id="csp-unsafe-eval",
                    title=f"CSP permite eval ({directive} 'unsafe-eval')",
                    severity="info",
                    category="headers",
                    description="Permite eval()/new Function(), útil para gadgets de XSS en frameworks.",
                    evidence=evidence,
                    recommendation="Eliminar 'unsafe-eval' si la aplicación no lo necesita.",
                    vrt="Server Security Misconfiguration > Content Security Policy",
                    note=NA_NOTE,
                )
            )
        broad = [s for s in lowered if s in ("*", "http:", "https:", "data:", "blob:")]
        if broad:
            findings.append(
                Finding(
                    id="csp-wildcard-source",
                    title=f"CSP con fuentes demasiado amplias en {directive}",
                    severity="low",
                    category="headers",
                    description=(
                        "Fuentes como * , https: o data: permiten cargar scripts desde cualquier origen "
                        "y anulan la protección contra XSS."
                    ),
                    evidence=evidence + [f"fuentes amplias: {' '.join(broad)}"],
                    recommendation="Restringir a orígenes concretos o usar nonces con 'strict-dynamic'.",
                    vrt="Server Security Misconfiguration > Content Security Policy",
                    note=NA_NOTE,
                )
            )

    if "object-src" not in csp and "default-src" not in csp:
        findings.append(
            Finding(
                id="csp-no-object-src",
                title="CSP sin object-src",
                severity="info",
                category="headers",
                description="Sin object-src ni default-src se pueden cargar plugins (<object>/<embed>).",
                evidence=evidence,
                recommendation="Agregar object-src 'none'.",
                vrt="Server Security Misconfiguration > Content Security Policy",
                note=NA_NOTE,
            )
        )
    if "base-uri" not in csp:
        findings.append(
            Finding(
                id="csp-no-base-uri",
                title="CSP sin base-uri",
                severity="info",
                category="headers",
                description=(
                    "Sin base-uri, una inyección de HTML puede meter <base href> y redirigir scripts "
                    "relativos a un dominio del atacante (incluso con nonces)."
                ),
                evidence=evidence,
                recommendation="Agregar base-uri 'none' o 'self'.",
                vrt="Server Security Misconfiguration > Content Security Policy",
                note=NA_NOTE,
            )
        )
    return findings


VERSION_RE = re.compile(r"\d+(\.\d+)+")
DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


def analyze_headers(headers, is_https: bool) -> list[Finding]:
    """`headers` es un mapping case-insensitive (por ejemplo httpx.Headers)."""
    findings: list[Finding] = []

    # HSTS
    hsts = headers.get("strict-transport-security")
    if is_https and not hsts:
        findings.append(
            Finding(
                id="hsts-missing",
                title="Falta Strict-Transport-Security",
                severity="info",
                category="headers",
                description="Sin HSTS un atacante en la red puede forzar el primer acceso por HTTP (SSL stripping).",
                recommendation="Strict-Transport-Security: max-age=31536000; includeSubDomains",
                vrt="Server Security Misconfiguration > Lack of Security Headers > Strict-Transport-Security",
                note=NA_NOTE,
            )
        )
    elif is_https and hsts:
        match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        max_age = int(match.group(1)) if match else 0
        if max_age < HSTS_MIN_MAX_AGE:
            findings.append(
                Finding(
                    id="hsts-short-max-age",
                    title="HSTS con max-age corto",
                    severity="info",
                    category="headers",
                    description=f"max-age={max_age} es menor a 180 días; la protección vence rápido.",
                    evidence=[f"Strict-Transport-Security: {hsts}"],
                    recommendation="Usar max-age de al menos 31536000.",
                    vrt="Server Security Misconfiguration > Lack of Security Headers > Strict-Transport-Security",
                    note=NA_NOTE,
                )
            )

    # CSP
    csp = headers.get("content-security-policy")
    csp_ro = headers.get("content-security-policy-report-only")
    if csp:
        findings.extend(analyze_csp(csp, "Content-Security-Policy"))
    elif csp_ro:
        findings.append(
            Finding(
                id="csp-report-only",
                title="CSP solo en modo report-only",
                severity="info",
                category="headers",
                description="La política existe pero no se aplica: el navegador solo reporta, no bloquea.",
                evidence=[f"Content-Security-Policy-Report-Only: {csp_ro}"],
                recommendation="Pasar la política a Content-Security-Policy cuando esté validada.",
                vrt="Server Security Misconfiguration > Content Security Policy",
                note=NA_NOTE,
            )
        )
    else:
        findings.append(
            Finding(
                id="csp-missing",
                title="Falta Content-Security-Policy",
                severity="info",
                category="headers",
                description="No hay CSP: si aparece un XSS, nada en el navegador lo mitiga.",
                recommendation="Definir una CSP con nonces o hashes.",
                vrt="Server Security Misconfiguration > Lack of Security Headers > Content-Security-Policy",
                note=NA_NOTE,
            )
        )

    # Clickjacking
    frame_ancestors = "frame-ancestors" in parse_csp(csp or "")
    if not headers.get("x-frame-options") and not frame_ancestors:
        findings.append(
            Finding(
                id="clickjacking-unprotected",
                title="Sin protección contra framing (X-Frame-Options / frame-ancestors)",
                severity="info",
                category="headers",
                description=(
                    "La página puede embeberse en un iframe ajeno. Solo es reportable si hay una "
                    "acción sensible de un clic (cambiar email, borrar cuenta, aprobar OAuth)."
                ),
                recommendation="Agregar frame-ancestors 'self' en la CSP o X-Frame-Options: DENY.",
                vrt="Server Security Misconfiguration > Clickjacking > Non-Sensitive Action",
                note="Armá un PoC con una acción sensible concreta; sin eso es N/A.",
            )
        )

    if (headers.get("x-content-type-options") or "").lower().strip() != "nosniff":
        findings.append(
            Finding(
                id="nosniff-missing",
                title="Falta X-Content-Type-Options: nosniff",
                severity="info",
                category="headers",
                description="El navegador puede interpretar respuestas con otro tipo MIME (MIME sniffing).",
                recommendation="X-Content-Type-Options: nosniff",
                vrt="Server Security Misconfiguration > Lack of Security Headers > X-Content-Type-Options",
                note=NA_NOTE,
            )
        )

    if not headers.get("referrer-policy"):
        findings.append(
            Finding(
                id="referrer-policy-missing",
                title="Falta Referrer-Policy",
                severity="info",
                category="headers",
                description=(
                    "Sin política explícita, el navegador usa strict-origin-when-cross-origin. Revisá si "
                    "hay tokens en la URL que puedan filtrarse por Referer."
                ),
                recommendation="Referrer-Policy: strict-origin-when-cross-origin (o no-referrer).",
                vrt="Server Security Misconfiguration > Lack of Security Headers > Referrer-Policy",
                note=NA_NOTE,
            )
        )

    # Divulgación de versiones
    for name in DISCLOSURE_HEADERS:
        value = headers.get(name)
        if value and (name != "server" or VERSION_RE.search(value)):
            findings.append(
                Finding(
                    id=f"disclosure-{name}",
                    title=f"Divulgación de tecnología/versión en {name}",
                    severity="info",
                    category="disclosure",
                    description=(
                        "La cabecera expone software y versión. Sirve para buscar CVEs de esa versión; "
                        "por sí sola casi nunca se acepta."
                    ),
                    evidence=[f"{name}: {value}"],
                    recommendation="Ocultar banners y versiones en las cabeceras.",
                    vrt="Server Security Misconfiguration > Fingerprinting/Banner Disclosure",
                    note=NA_NOTE,
                )
            )

    return findings
