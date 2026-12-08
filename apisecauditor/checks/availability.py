"""Estado y disponibilidad: códigos HTTP, latencia, redirecciones, respuestas
engañosas (errores devueltos con HTTP 200)."""
from __future__ import annotations
from ..models import Target, Finding, Severity, Status


def _hdrs(t: Target) -> dict:
    h = dict(t.extra_headers)
    if t.auth_header:
        h["Authorization"] = t.auth_header
    return h


def run(target: Target, client) -> list[Finding]:
    out: list[Finding] = []
    probe = client.request("GET", target.url, headers=_hdrs(target))

    if probe.error:
        out.append(Finding(
            id="avail-unreachable", title="Objetivo no alcanzable",
            severity=Severity.INFO, status=Status.WARN, check="availability",
            target=target.url, evidence=[probe],
            description=f"No se obtuvo respuesta HTTP: {probe.error}. "
                        "Puede indicar que no está expuesto en esta red/vantage, filtrado por firewall, o caído.",
            remediation="Confirmar desde la red autorizada correspondiente si el servicio debe o no ser alcanzable."))
        return out

    # disponibilidad OK
    unverified = probe.tls_verified is False
    nota = (f" Respuesta obtenida sobre un canal TLS NO verificado "
            f"({probe.tls_error}); ver hallazgo de certificado." if unverified else "")
    out.append(Finding(
        id="avail-status", title=f"Servicio responde (HTTP {probe.status_code})",
        severity=Severity.INFO, status=Status.PASS, check="availability",
        target=target.url, evidence=[probe],
        description=f"Código {probe.status_code} en {probe.latency_ms} ms.{nota}"))

    # redirección
    if probe.status_code and 300 <= probe.status_code < 400 and probe.redirected_to:
        downgrade = probe.redirected_to.startswith("http://")
        out.append(Finding(
            id="avail-redirect",
            title=("Redirección a HTTP (downgrade)" if downgrade else "Redirección detectada"),
            severity=Severity.MEDIUM if downgrade else Severity.INFO,
            status=Status.FAIL if downgrade else Status.INFO if False else Status.WARN,
            check="availability", target=target.url, evidence=[probe],
            description=f"{probe.status_code} → {probe.redirected_to}.",
            remediation="Evitar downgrade a HTTP; redirigir siempre a HTTPS." if downgrade else
                        "Verificar que la redirección es esperada y permanece en HTTPS."))

    # respuesta engañosa: 200 con cuerpo de error
    body = (probe.body_snippet or "").lower()
    if probe.status_code == 200 and any(k in body for k in ('"error"', "exception", "traceback", "not found", "unauthorized", "forbidden")):
        out.append(Finding(
            id="avail-misleading-200", title="Posible respuesta engañosa (error con HTTP 200)",
            severity=Severity.LOW, status=Status.WARN, check="availability",
            target=target.url, evidence=[probe],
            description="La respuesta devuelve 200 pero el cuerpo sugiere un error. "
                        "Dificulta el manejo correcto de errores por los consumidores.",
            cwe="CWE-388", owasp="A10:2025",
            remediation="Devolver códigos HTTP coherentes con el resultado (4xx/5xx en errores)."))

    # fuga de traza/stack
    if any(k in body for k in ("traceback (most recent call last)", "stack trace", "at java.", "sqlstate")):
        out.append(Finding(
            id="avail-stacktrace", title="Posible fuga de traza/stack en la respuesta",
            severity=Severity.MEDIUM, status=Status.FAIL, check="availability",
            target=target.url, evidence=[probe], cwe="CWE-209", owasp="A05:2025",
            description="La respuesta incluye detalles internos (stack trace / error de BD).",
            remediation="Deshabilitar depuración en producción; devolver errores genéricos."))
    return out
