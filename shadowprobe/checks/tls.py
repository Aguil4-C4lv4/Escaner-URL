"""Postura TLS: versión negociada, certificado y protocolos viejos."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from ..findings import Finding

EXPIRY_WARNING_DAYS = 30


def _handshake(host: str, port: int, context: ssl.SSLContext, timeout: float):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version(), tls.cipher(), tls.getpeercert()


def _accepts_legacy(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool | None:
    """True/False si se pudo probar; None si este OpenSSL no permite probarlo."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        _handshake(host, port, ctx, timeout)
        return True
    except ssl.SSLError as exc:
        # Si el propio cliente no soporta la versión, no sabemos nada del servidor.
        if "no protocols available" in str(exc).lower():
            return None
        return False
    except OSError:
        return False


def inspect_tls(host: str, port: int = 443, timeout: float = 10.0, now: datetime | None = None):
    """Devuelve (info, findings). Hace pocas conexiones; llamalo una vez por host."""
    now = now or datetime.now(timezone.utc)
    info: dict = {"host": host, "port": port}
    findings: list[Finding] = []

    try:
        version, cipher, cert = _handshake(host, port, ssl.create_default_context(), timeout)
        info.update(version=version, cipher=cipher[0] if cipher else None, verified=True)
    except ssl.SSLCertVerificationError as exc:
        info.update(verified=False, error=exc.verify_message or str(exc))
        findings.append(
            Finding(
                id="tls-cert-invalid",
                title="Certificado TLS inválido",
                severity="low",
                category="tls",
                description=f"El certificado no valida: {info['error']}.",
                evidence=[str(exc)],
                recommendation="Instalar un certificado válido para el host con la cadena completa.",
                vrt="Insecure Data Transport > SSL Certificate Issues",
                note="Muchos programas excluyen problemas de TLS; revisá el brief.",
            )
        )
        return info, findings
    except (OSError, ssl.SSLError) as exc:
        info.update(error=str(exc))
        return info, findings

    not_after = cert.get("notAfter")
    if not_after:
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)
        days = (expires - now).days
        info.update(expires=expires.isoformat(), days_left=days)
        if days < EXPIRY_WARNING_DAYS:
            findings.append(
                Finding(
                    id="tls-cert-expiring",
                    title=f"Certificado vence en {days} días",
                    severity="info",
                    category="tls",
                    description="El certificado está por vencer o ya venció.",
                    evidence=[f"notAfter: {not_after}"],
                    recommendation="Renovar el certificado.",
                    vrt="Insecure Data Transport > SSL Certificate Issues",
                    note="Informativo; útil para avisar pero rara vez paga.",
                )
            )
    info["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    info["issuer"] = issuer.get("organizationName") or issuer.get("commonName")

    legacy = {}
    for label, ver in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        legacy[label] = _accepts_legacy(host, port, ver, timeout)
    info["legacy_protocols"] = legacy
    accepted = [k for k, v in legacy.items() if v]
    if accepted:
        findings.append(
            Finding(
                id="tls-legacy-protocols",
                title=f"Acepta protocolos obsoletos: {', '.join(accepted)}",
                severity="info",
                category="tls",
                description="TLS 1.0/1.1 están deprecados (RFC 8996).",
                evidence=[f"handshake exitoso con {v}" for v in accepted],
                recommendation="Deshabilitar TLS 1.0 y 1.1.",
                vrt="Insecure Data Transport > Insecure SSL",
                note="Normalmente fuera de alcance o informativo en VDPs.",
            )
        )
    return info, findings
