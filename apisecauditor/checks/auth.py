"""Autenticación y sesiones: ¿rutas protegidas exigen credencial? análisis
estructural de JWT de prueba (alg none/débil, exp), políticas de cookies.
No realiza fuerza bruta ni forja de tokens contra el objetivo."""
from __future__ import annotations
import base64
import json
import re
from ..models import Target, Finding, Severity, Status, HttpProbe

_LONG_COOKIE_SECONDS = 180 * 86400  # ~6 meses: umbral para "cookie de larga duración"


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

    # 4) Políticas de cookies (analiza TODAS las Set-Cookie observadas)
    probe = no_auth if not no_auth.error else client.request("GET", target.url)
    for cname, attrs in _collect_cookies(probe).items():
        secure = "secure" in attrs
        httponly = "httponly" in attrs
        samesite = next((a.split("=", 1)[1] for a in attrs
                         if a.startswith("samesite=") and "=" in a), None)
        missing = [lbl for lbl, present in (("Secure", secure), ("HttpOnly", httponly)) if not present]
        if missing:
            out.append(Finding(
                id=f"cookie-flags-{cname}", title=f"Cookie '{cname}' sin {'/'.join(missing)}",
                severity=Severity.MEDIUM if "HttpOnly" in missing else Severity.LOW,
                status=Status.FAIL, check="auth", target=target.url, owasp="A05:2025", cwe="CWE-1004",
                evidence=[probe], description=f"Atributos presentes: {sorted(attrs)}.",
                remediation="Marcar cookies de sesión con Secure, HttpOnly y SameSite adecuado."))
        if samesite == "none" and not secure:
            out.append(Finding(
                id=f"cookie-samesite-{cname}", title=f"Cookie '{cname}' SameSite=None sin Secure",
                severity=Severity.MEDIUM, status=Status.FAIL, check="auth", target=target.url,
                owasp="A05:2025", cwe="CWE-1275", evidence=[probe],
                description="SameSite=None requiere Secure.",
                remediation="Añadir Secure o cambiar SameSite a Lax/Strict."))
        elif samesite == "none" and secure:
            out.append(Finding(
                id=f"cookie-samesite-none-{cname}",
                title=f"Cookie '{cname}' con SameSite=None (se envía cross-site)",
                severity=Severity.LOW, status=Status.WARN, check="auth", target=target.url,
                owasp="A05:2025", cwe="CWE-1275", evidence=[probe],
                description="La cookie usa SameSite=None con Secure, por lo que se envía en peticiones "
                            "cross-site. INDICADOR por validar: si no requiere contexto cross-site, fijar "
                            "SameSite=Lax/Strict reduce la exposición y la superficie de CSRF.",
                remediation="Usar SameSite=Lax/Strict salvo que un flujo cross-site legítimo requiera None."))
        elif samesite is None:
            out.append(Finding(
                id=f"cookie-samesite-missing-{cname}", title=f"Cookie '{cname}' sin atributo SameSite",
                severity=Severity.LOW, status=Status.WARN, check="auth", target=target.url,
                owasp="A05:2025", cwe="CWE-1275", evidence=[probe],
                description="La cookie no declara SameSite; el valor por defecto depende del navegador. "
                            "Conviene fijarlo de forma explícita.",
                remediation="Declarar SameSite=Lax (o Strict) explícitamente."))
        maxage = _cookie_max_age_seconds(attrs)
        if maxage is not None and maxage > _LONG_COOKIE_SECONDS:
            out.append(Finding(
                id=f"cookie-longlived-{cname}",
                title=f"Cookie '{cname}' de larga duración (~{maxage // 86400} días)",
                severity=Severity.INFO, status=Status.WARN, check="auth", target=target.url,
                owasp="A05:2025", cwe="CWE-539", evidence=[probe],
                description="La cookie persiste mucho tiempo en el cliente. Si identifica al usuario o al "
                            "dispositivo, amplía la ventana de robo/reutilización. Por validar según su propósito.",
                remediation="Acotar la vigencia al mínimo necesario; no persistir identificadores sensibles."))
    return out


def _parse_set_cookie(raw: str) -> tuple[str, set[str]]:
    """Devuelve (nombre, {atributos en minúscula}) de una cabecera Set-Cookie
    (ya redactada: el valor es ***REDACTED*** pero los atributos se conservan)."""
    parts = re.split(r";\s*", raw.strip())
    name = parts[0].split("=", 1)[0].strip() if parts and parts[0] else "cookie"
    attrs = {a.strip().lower() for a in parts[1:] if a.strip()}
    return name or "cookie", attrs


def _collect_cookies(probe) -> dict[str, set[str]]:
    """Reúne los atributos de todas las Set-Cookie del probe (lista cruda si está,
    si no la cabecera combinada), fusionando por nombre de cookie."""
    raws = list(getattr(probe, "set_cookies", None) or [])
    if not raws:
        for k, v in probe.headers.items():
            if k.lower() == "set-cookie" and v:
                raws.append(v)
    result: dict[str, set[str]] = {}
    for raw in raws:
        name, attrs = _parse_set_cookie(raw)
        result.setdefault(name, set()).update(attrs)
    return result


def _cookie_max_age_seconds(attrs: set[str]) -> int | None:
    for a in attrs:
        if a.startswith("max-age="):
            try:
                return int(a.split("=", 1)[1])
            except ValueError:
                return None
    return None
