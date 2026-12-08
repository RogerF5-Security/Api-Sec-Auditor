"""Autenticación y sesiones: ¿rutas protegidas exigen credencial? análisis
estructural de JWT de prueba (alg none/débil, exp), políticas de cookies.
No realiza fuerza bruta ni forja de tokens contra el objetivo."""
from __future__ import annotations
import base64
import json
from ..models import Target, Finding, Severity, Status, HttpProbe


def _b64url(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


def _decode_jwt(token: str):
    """Decodifica (sin verificar) header y payload de un JWT para análisis estructural."""
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        header = json.loads(_b64url(parts[0]))
        payload = json.loads(_b64url(parts[1]))
        return header, payload, len(parts)
    except Exception:
        return None


def _hdrs(t, with_auth=True):
    h = dict(t.extra_headers)
    if with_auth and t.auth_header:
        h["Authorization"] = t.auth_header
    return h


def run(target: Target, client) -> list[Finding]:
    out: list[Finding] = []

    # 1) Comportamiento SIN credenciales en la ruta
    no_auth = client.request("GET", target.url, headers=_hdrs(target, with_auth=False))
    if not no_auth.error and no_auth.status_code is not None:
        if no_auth.status_code in (401, 403):
            out.append(Finding(
                id="auth-enforced", title="La ruta exige autenticación (401/403 sin credencial)",
                severity=Severity.INFO, status=Status.PASS, check="auth",
                target=target.url, evidence=[no_auth],
                description=f"Sin credencial responde {no_auth.status_code}."))
        elif no_auth.status_code == 200:
            # ¿devuelve datos sin auth? señal de ruta protegida accesible
            out.append(Finding(
                id="auth-missing", title="Ruta accesible sin autenticación (HTTP 200)",
                severity=Severity.HIGH, status=Status.WARN, check="auth",
                target=target.url, evidence=[no_auth], owasp="A01:2025", cwe="CWE-306",
                description="La ruta responde 200 sin enviar credenciales. Verificar si "
                            "debería requerir autenticación (posible Broken Access Control / exposición).",
                remediation="Exigir autenticación en el servidor para los recursos no públicos."))
        elif no_auth.status_code == 405:
            out.append(Finding(
                id="auth-method", title="Método no permitido sin credencial (405)",
                severity=Severity.INFO, status=Status.INFO if False else Status.PASS,
                check="auth", target=target.url, evidence=[no_auth],
                description="Responde 405; el endpoint probablemente requiere otro método (p. ej. POST)."))

    # 2) Comparación base vs prueba (con credencial, si el auditor la proveyó)
    if target.auth_header:
        with_auth = client.request("GET", target.url, headers=_hdrs(target, with_auth=True))
        if not with_auth.error and with_auth.status_code is not None and not no_auth.error:
            if no_auth.status_code == with_auth.status_code == 200:
                out.append(Finding(
                    id="auth-no-diff", title="Misma respuesta con y sin credencial",
                    severity=Severity.MEDIUM, status=Status.WARN, check="auth",
                    target=target.url, evidence=[no_auth, with_auth], owasp="A01:2025", cwe="CWE-285",
                    description="La respuesta no cambia con o sin Authorization; la credencial podría no estar "
                                "aplicándose o la ruta ser pública. Verificar control de acceso.",
                    remediation="Confirmar que la autorización se evalúa server-side."))

    # 3) Análisis estructural del JWT de prueba provisto por el auditor
    if target.auth_header:
        raw = target.auth_header.split()[-1] if " " in target.auth_header else target.auth_header
        dec = _decode_jwt(raw)
        if dec:
            header, payload, nparts = dec
            alg = str(header.get("alg", "")).lower()
            ev = HttpProbe(method="JWT", url="(token de prueba)",
                           body_snippet=f"alg={header.get('alg')} claims={sorted(payload)}")
            if alg == "none" or nparts == 2:
                out.append(Finding(
                    id="jwt-alg-none", title="JWT de prueba con alg=none (sin firma)",
                    severity=Severity.HIGH, status=Status.FAIL, check="auth", target=target.url,
                    evidence=[ev], owasp="A07:2025", cwe="CWE-347",
                    description="El token de prueba usa alg=none / carece de firma.",
                    remediation="Rechazar alg=none; fijar algoritmos permitidos (allowlist) en la verificación."))
            elif alg in ("hs256", "hs384", "hs512"):
                out.append(Finding(
                    id="jwt-hs", title="JWT de prueba con HMAC (HS*)",
                    severity=Severity.INFO, status=Status.WARN, check="auth", target=target.url,
                    evidence=[ev], owasp="A07:2025", cwe="CWE-347",
                    description=f"Algoritmo {header.get('alg')}. Verificar robustez del secreto y que "
                                "no se acepte confusión de algoritmo (alg RS→HS).",
                    remediation="Secretos largos/aleatorios; fijar el algoritmo esperado en la verificación."))
            elif alg in ("rs256", "rs384", "rs512", "es256", "es384", "es512",
                         "ps256", "ps384", "ps512"):
                out.append(Finding(
                    id="jwt-asym-confusion", title="JWT de prueba con firma asimétrica: validar confusión de algoritmo (RS→HS)",
                    severity=Severity.MEDIUM, status=Status.WARN, check="auth", target=target.url,
                    evidence=[ev], owasp="A07:2025", cwe="CWE-347",
                    description=f"El token usa {header.get('alg')} (firma asimétrica). INDICADOR por validar: "
                                "si el verificador no fija el algoritmo esperado, un atacante podría firmar un "
                                "token con HS* usando la clave pública como secreto (algorithm confusion). "
                                "El tool NO forja ni envía tokens contra el objetivo; se requiere prueba "
                                "controlada en entorno autorizado para confirmarlo.",
                    remediation="Fijar el algoritmo esperado (allowlist, p. ej. solo RS256) en la verificación "
                                "del token y rechazar cualquier otro, incluido HS*."))
            if "exp" not in payload:
                out.append(Finding(
                    id="jwt-no-exp", title="JWT de prueba sin claim 'exp'",
                    severity=Severity.MEDIUM, status=Status.WARN, check="auth", target=target.url,
                    evidence=[ev], owasp="A07:2025", cwe="CWE-613",
                    description="El token no define expiración.",
                    remediation="Incluir 'exp' con una vigencia corta."))

    # 4) Políticas de cookies
    probe = no_auth if not no_auth.error else client.request("GET", target.url)
    setck = None
    for k, v in probe.headers.items():
        if k.lower() == "set-cookie":
            setck = v  # ya redactado el valor; evaluamos atributos presentes abajo con una 2ª lectura
    if setck is not None:
        # releer atributos en crudo (sin el valor) mediante una petición directa controlada
        flags = _cookie_flags(client, target)
        for cname, attrs in flags.items():
            missing = [a for a in ("Secure", "HttpOnly") if a.lower() not in attrs]
            if missing:
                out.append(Finding(
                    id=f"cookie-flags-{cname}", title=f"Cookie '{cname}' sin {'/'.join(missing)}",
                    severity=Severity.MEDIUM if "HttpOnly" in missing else Severity.LOW,
                    status=Status.FAIL, check="auth", target=target.url, owasp="A05:2025", cwe="CWE-1004",
                    description=f"Atributos presentes: {sorted(attrs)}.",
                    remediation="Marcar cookies de sesión con Secure, HttpOnly y SameSite adecuado."))
            if "samesite=none" in attrs and "secure" not in attrs:
                out.append(Finding(
                    id=f"cookie-samesite-{cname}", title=f"Cookie '{cname}' SameSite=None sin Secure",
                    severity=Severity.MEDIUM, status=Status.FAIL, check="auth", target=target.url,
                    owasp="A05:2025", cwe="CWE-1275", description="SameSite=None requiere Secure.",
                    remediation="Añadir Secure o cambiar SameSite a Lax/Strict."))
    return out


def _cookie_flags(client, target) -> dict:
    """Lee atributos (no valores) de las cookies Set-Cookie para evaluarlos."""
    import re
    # petición directa sin redacción de atributos: pedimos sólo nombres+flags
    p = client.request("GET", target.url)
    result = {}
    for k, v in p.headers.items():
        if k.lower() == "set-cookie":
            # v viene redactado como ***REDACTED*** en el valor; recuperamos flags de la cadena original
            # al estar redactado, inferimos flags desde la propia cadena redactada que conserva atributos
            m = re.split(r";\s*", v)
            name = m[0].split("=")[0].strip() if m else "cookie"
            attrs = {a.strip().lower() for a in m[1:]}
            result[name] = attrs
    return result
