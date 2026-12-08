"""Configuración y superficie de transporte: cabeceras de seguridad, CORS, TLS."""
from __future__ import annotations
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
from ..models import Target, Finding, Severity, Status, HttpProbe
from ..http_client import host_of, cert_error_reason

# Referencia a recurso por HTTP en una respuesta HTTPS (contenido mixto).
_INSECURE_REF_RE = re.compile(r'(?:src|href)\s*=\s*["\']?http://|"url"\s*:\s*"http://', re.IGNORECASE)
_REDIRECT_CODES = (301, 302, 303, 307, 308)

SECURITY_HEADERS = {
    "strict-transport-security": (Severity.MEDIUM, "A02:2025", "CWE-319",
        "Añadir HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    "content-security-policy": (Severity.LOW, "A05:2025", "CWE-693",
        "Definir una Content-Security-Policy adecuada al servicio."),
    "x-content-type-options": (Severity.LOW, "A05:2025", "CWE-693",
        "Añadir X-Content-Type-Options: nosniff."),
    "x-frame-options": (Severity.LOW, "A05:2025", "CWE-1021",
        "Añadir X-Frame-Options: DENY/SAMEORIGIN o frame-ancestors en CSP."),
    "referrer-policy": (Severity.INFO, "A05:2025", "CWE-693",
        "Definir Referrer-Policy (p. ej. strict-origin-when-cross-origin)."),
}
DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


def _hdrs(t):
    h = dict(t.extra_headers)
    if t.auth_header:
        h["Authorization"] = t.auth_header
    return h


def run(target: Target, client) -> list[Finding]:
    out: list[Finding] = []
    probe = client.request("GET", target.url, headers=_hdrs(target))
    if probe.error:
        return out
    present = {k.lower() for k in probe.headers}

    # cabeceras de seguridad ausentes
    for h, (sev, owasp, cwe, rem) in SECURITY_HEADERS.items():
        if h not in present:
            out.append(Finding(
                id=f"hdr-missing-{h}", title=f"Cabecera de seguridad ausente: {h}",
                severity=sev, status=Status.FAIL, check="headers_cors_tls",
                target=target.url, evidence=[probe], owasp=owasp, cwe=cwe,
                description=f"La respuesta no incluye '{h}'.", remediation=rem))

    # divulgación de versión
    disc = [h for h in DISCLOSURE_HEADERS if h in present]
    if disc:
        out.append(Finding(
            id="hdr-disclosure", title="Divulgación de tecnología/versión en cabeceras",
            severity=Severity.LOW, status=Status.WARN, check="headers_cors_tls",
            target=target.url, evidence=[probe], owasp="A05:2025", cwe="CWE-200",
            description="Cabeceras que revelan el stack: " + ", ".join(disc),
            remediation="Suprimir Server/X-Powered-By y similares."))

    # CORS permisivo
    cors = client.request("GET", target.url,
                          headers={**_hdrs(target), "Origin": "https://evil.example"})
    aco = {k.lower(): v for k, v in cors.headers.items()}
    acao = aco.get("access-control-allow-origin")
    acac = (aco.get("access-control-allow-credentials") or "").lower()
    if acao == "*" and acac == "true":
        out.append(Finding(
            id="cors-wildcard-creds", title="CORS inseguro: '*' con credenciales",
            severity=Severity.HIGH, status=Status.FAIL, check="headers_cors_tls",
            target=target.url, evidence=[cors], owasp="A05:2025", cwe="CWE-942",
            description="Access-Control-Allow-Origin: * junto con Allow-Credentials: true.",
            remediation="Nunca combinar '*' con credenciales; usar allowlist estricta de orígenes."))
    elif acao == "https://evil.example":
        out.append(Finding(
            id="cors-reflect-origin", title="CORS refleja el Origin arbitrario",
            severity=Severity.HIGH if acac == "true" else Severity.MEDIUM,
            status=Status.FAIL, check="headers_cors_tls", target=target.url, evidence=[cors],
            owasp="A05:2025", cwe="CWE-942",
            description="El servicio refleja un Origin no confiable en Access-Control-Allow-Origin.",
            remediation="Validar el Origin contra una allowlist; no reflejarlo."))

    # Redirecciones / downgrade / contenido mixto (sin seguir la redirección)
    out.extend(_redirect_checks(target, probe))
    out.extend(_insecure_refs(target, probe))

    # TLS
    out.extend(_tls_checks(target))
    return out


def _redirect_checks(target: Target, probe) -> list[Finding]:
    """Analiza el Location de la respuesta (NO sigue la redirección: evita salir
    del alcance y peticiones a hosts no autorizados)."""
    out: list[Finding] = []
    if probe.status_code not in _REDIRECT_CODES or not probe.redirected_to:
        return out
    loc = probe.redirected_to
    o = urlparse(target.url)
    resolved = urlparse(loc if "://" in loc else urljoin(target.url, loc))
    if o.scheme == "https" and resolved.scheme == "http":
        out.append(Finding(
            id="redirect-downgrade", title="Redirección con downgrade HTTPS→HTTP",
            severity=Severity.HIGH, status=Status.FAIL, check="headers_cors_tls",
            target=target.url, evidence=[probe], owasp="A02:2025", cwe="CWE-319",
            description=f"La respuesta {probe.status_code} redirige a un destino HTTP sin cifrar "
                        f"({resolved.netloc or resolved.path}). El tráfico redirigido viaja en claro.",
            remediation="Redirigir siempre a HTTPS; no degradar a HTTP en ningún salto."))
    elif resolved.netloc and resolved.netloc.lower() != o.netloc.lower():
        out.append(Finding(
            id="redirect-offhost", title=f"Redirección a otro host ({probe.status_code})",
            severity=Severity.LOW, status=Status.WARN, check="headers_cors_tls",
            target=target.url, evidence=[probe], owasp="A05:2025", cwe="CWE-601",
            description=f"La respuesta {probe.status_code} redirige a un host distinto: {resolved.netloc}. "
                        "Validar que el destino no sea controlable por el cliente (open redirect).",
            remediation="Validar los destinos de redirección contra una allowlist; no redirigir a hosts "
                        "arbitrarios ni a partir de parámetros del cliente."))
    return out


def _insecure_refs(target: Target, probe) -> list[Finding]:
    """Contenido mixto: una respuesta HTTPS referencia recursos por http://."""
    if not target.url.lower().startswith("https"):
        return []
    if _INSECURE_REF_RE.search(probe.body_snippet or ""):
        return [Finding(
            id="mixed-content", title="Referencias a recursos por HTTP en respuesta HTTPS",
            severity=Severity.LOW, status=Status.WARN, check="headers_cors_tls",
            target=target.url, evidence=[probe], owasp="A02:2025", cwe="CWE-319",
            description="La respuesta servida sobre HTTPS referencia recursos con esquema http:// "
                        "(contenido mixto); pueden viajar en claro o ser bloqueados por el navegador.",
            remediation="Servir y referenciar todos los recursos sobre HTTPS.")]
    return []


def _tls_checks(target: Target) -> list[Finding]:
    out: list[Finding] = []
    host = host_of(target.url)
    if not target.url.lower().startswith("https") or not host:
        if target.url.lower().startswith("http://"):
            out.append(Finding(
                id="tls-plain-http", title="Servicio sobre HTTP sin cifrado",
                severity=Severity.HIGH, status=Status.FAIL, check="headers_cors_tls",
                target=target.url, owasp="A02:2025", cwe="CWE-319",
                description="El endpoint usa HTTP en claro.",
                remediation="Servir exclusivamente sobre HTTPS."))
        return out
    port = 443
    if "://" in target.url:
        rest = target.url.split("://", 1)[1]
        if ":" in rest.split("/", 1)[0]:
            try:
                port = int(rest.split("/", 1)[0].split(":")[1])
            except Exception:
                port = 443
    # Confianza del certificado: handshake VERIFICADO independiente del modo del
    # cliente HTTP (aunque se audite con --insecure, el problema de confianza se reporta).
    trust = _cert_trust(host, port)
    if trust and "expirad" not in trust.lower():   # la expiración se reporta aparte abajo
        out.append(Finding(
            id="tls-cert-untrusted", title="Certificado TLS no confiable",
            severity=Severity.MEDIUM, status=Status.FAIL, check="headers_cors_tls",
            target=target.url, evidence=[HttpProbe(method="TLS", url=f"{host}:{port}", tls_error=trust)],
            owasp="A02:2025", cwe="CWE-295",
            description=f"{trust}. El cliente no puede validar la identidad del servidor "
                        "(riesgo de interceptación/MITM).",
            remediation="Emitir el certificado desde una CA de confianza (interna o pública) con la "
                        "cadena completa y el SAN correcto para el host."))

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert(binary_form=False) or {}
                ver = ss.version()
        ev = HttpProbe(method="TLS", url=f"{host}:{port}", reason=ver or "")
        if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
            out.append(Finding(
                id="tls-old-version", title=f"Protocolo TLS obsoleto negociado: {ver}",
                severity=Severity.MEDIUM, status=Status.FAIL, check="headers_cors_tls",
                target=target.url, evidence=[ev], owasp="A02:2025", cwe="CWE-327",
                description=f"Se negoció {ver}.", remediation="Deshabilitar TLS < 1.2."))
        else:
            out.append(Finding(
                id="tls-version", title=f"TLS: {ver}", severity=Severity.INFO,
                status=Status.PASS, check="headers_cors_tls", target=target.url, evidence=[ev],
                description=f"Protocolo negociado: {ver}."))
        # expiración de certificado
        na = cert.get("notAfter")
        if na:
            try:
                exp = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                if days < 0:
                    sev, st, msg = Severity.HIGH, Status.FAIL, f"Certificado EXPIRADO ({na})."
                elif days < 30:
                    sev, st, msg = Severity.MEDIUM, Status.WARN, f"Certificado expira en {days} días ({na})."
                else:
                    sev, st, msg = Severity.INFO, Status.PASS, f"Certificado válido ({days} días restantes)."
                out.append(Finding(
                    id="tls-cert-expiry", title="Vigencia del certificado TLS", severity=sev,
                    status=st, check="headers_cors_tls", target=target.url,
                    description=msg, owasp="A02:2025",
                    remediation="Renovar el certificado antes de su vencimiento." if st != Status.PASS else ""))
            except Exception:
                pass
    except Exception as e:
        out.append(Finding(
            id="tls-handshake-error", title="No se pudo completar el handshake TLS",
            severity=Severity.INFO, status=Status.WARN, check="headers_cors_tls",
            target=target.url, description=f"{type(e).__name__}: {e}"))
    return out


def _cert_trust(host: str, port: int) -> str | None:
    """Handshake con verificación estándar (CERT_REQUIRED + check_hostname).
    Devuelve None si el certificado es confiable; si no, el motivo clasificado.
    Un error de red devuelve None (lo gestiona el check de disponibilidad)."""
    try:
        ctx = ssl.create_default_context()  # CERT_REQUIRED + check_hostname por defecto
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return None
    except ssl.SSLCertVerificationError as e:
        return cert_error_reason(str(e)) or "Verificación del certificado fallida"
    except ssl.SSLError as e:
        return cert_error_reason(str(e))
    except Exception:
        return None
