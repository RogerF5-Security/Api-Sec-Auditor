"""Postura específica de APIs, alineada a OWASP API Security Top 10 (2023).

Checks NO destructivos (solo GET/OPTIONS/HEAD, sin payloads de explotación ni
fuzzing), complementarios a availability/headers_cors_tls/auth/surface:

  - API2:2023  Broken Authentication     -> secreto/token en la URL (query).
  - API3:2023  Broken Object Property Level Auth -> datos sensibles (contraseña,
               secreto, PAN/CVV, SSN...) presentes en el cuerpo de la respuesta.
  - API4:2023  Unrestricted Resource Consumption -> ausencia de cabeceras de límite.
  - API7:2023  Server Side Request Forgery -> parámetro con URL/host como valor
               (indicador de sink; se marca "por validar", NO se prueba activamente).
  - API8:2023  Security Misconfiguration -> errores verbosos (stack trace),
               caché de respuestas sensibles, endpoints de gestión expuestos.
  - API1/API5  BOLA/BFLA (indicador)     -> identificador de objeto en la ruta;
               se marca SIEMPRE como "por validar" (requiere dos perfiles).
  - API9:2023  Improper Inventory        -> versión de API en la ruta.

Disciplina de severidad: lo observable y confirmado se reporta como FAIL; lo
inferido (p. ej. BOLA sin credenciales, ausencia de rate-limit) se reporta como
WARN "por validar", sin exagerar.
"""
from __future__ import annotations
import re
import secrets
from urllib.parse import urlparse, parse_qs, urljoin
from ..models import Target, Finding, Severity, Status, HttpProbe

# Claves de query que no deben transportar secretos en la URL.
SECRET_QUERY_KEYS = {
    "token", "access_token", "refresh_token", "id_token", "apikey", "api_key",
    "key", "auth", "authorization", "sig", "signature", "password", "passwd",
    "pwd", "secret", "client_secret", "sessionid", "session", "jwt",
}
# Cabeceras que evidencian control de consumo (rate limiting).
RATELIMIT_HEADERS = {
    "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset", "retry-after",
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-rate-limit-limit",
}
# Firmas de error verboso / traza de pila (indicador de divulgación interna).
ERROR_SIGNATURES = (
    "traceback (most recent call last)", "at java.", "javax.servlet",
    "org.springframework", "system.web", "microsoft .net", ".cs:line",
    "stack trace:", "nullpointerexception", "sqlstate", "ora-0", "mysql",
    "psycopg2", "pg::", "werkzeug", "django.", "rails", "whoops",
    "exception in thread", "panic:", "goroutine ", "undefined method",
)
# Endpoints de gestión/observabilidad que no deberían ser públicos.
MGMT_PATHS = {
    "/actuator": Severity.LOW, "/actuator/health": Severity.LOW,
    "/actuator/env": Severity.MEDIUM, "/actuator/mappings": Severity.MEDIUM,
    "/actuator/configprops": Severity.MEDIUM, "/metrics": Severity.LOW,
    "/server-status": Severity.MEDIUM, "/server-info": Severity.MEDIUM,
}

# Firmas de WAF/CDN/balanceador en cabeceras o cookies (reconocimiento de borde).
# (substring_en_nombre, substring_en_valor_o_None) -> producto
WAF_SIGNATURES = [
    ("cf-ray", None, "Cloudflare"),
    ("server", "cloudflare", "Cloudflare"),
    ("x-akamai-", None, "Akamai"),
    ("server", "akamaighost", "Akamai"),
    ("x-amz-cf-id", None, "AWS CloudFront"),
    ("server", "cloudfront", "AWS CloudFront"),
    ("x-amzn-", None, "AWS (ALB/API Gateway/WAF)"),
    ("x-iinfo", None, "Imperva/Incapsula"),
    ("set-cookie", "incap_ses", "Imperva/Incapsula"),
    ("set-cookie", "visid_incap", "Imperva/Incapsula"),
    ("x-sucuri-id", None, "Sucuri"),
    ("x-sucuri-cache", None, "Sucuri"),
    ("server", "big-ip", "F5 BIG-IP"),
    ("set-cookie", "bigipserver", "F5 BIG-IP"),
    ("x-fortiweb-", None, "Fortinet FortiWeb"),
    ("x-barracuda-", None, "Barracuda"),
    ("server", "mod_security", "ModSecurity"),
    ("x-mod-security", None, "ModSecurity"),
    ("server", "awselb", "AWS ELB"),
]

# Marcadores de paginación/acotación en una respuesta de listado.
PAGINATION_MARKERS = (
    '"next"', '"prev"', '"page"', '"per_page"', '"pagesize"', '"limit"',
    '"offset"', '"total"', '"count"', '"cursor"', '"has_more"', '"pagination"',
)

# API3:2023 — claves de datos sensibles que no deberían viajar en una respuesta.
# Se excluyen a propósito access_token/refresh_token/id_token: son el producto
# legítimo de un endpoint de autenticación y generarían falsos positivos.
_SENSITIVE_BODY_RE = re.compile(
    r'"(password|passwd|pwd|client_secret|secret_key|private_key|privatekey|'
    r'ssn|social_security(?:_number)?|credit_card|card_number|cardnumber|'
    r'cvv|cvc|security_code|account_number|routing_number)"\s*:\s*"[^"\s]{3,}"',
    re.IGNORECASE,
)

# API7:2023 — nombres de parámetro que suelen ser destino de una petición
# del lado del servidor (posible sink de SSRF).
SSRF_PARAM_KEYS = {
    "url", "uri", "redirect", "redirect_uri", "redirect_url", "callback",
    "callback_url", "dest", "destination", "target", "webhook", "webhook_url",
    "feed", "feed_url", "image_url", "return_url", "next", "continue", "proxy",
    "fetch", "load", "endpoint", "api", "upstream", "origin",
}
# Valor que "parece" una URL/host absoluto (para claves ambiguas).
_URLISH_RE = re.compile(r"^(?:https?:)?//|^[a-z0-9.\-]+\.[a-z]{2,}(?:[:/]|$)", re.IGNORECASE)

_VERSION_RE = re.compile(r"/v(\d+)(?:\.\d+)?(?:/|$)", re.IGNORECASE)
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)


def _hdrs(t, with_auth=True):
    h = dict(t.extra_headers)
    if with_auth and t.auth_header:
        h["Authorization"] = t.auth_header
    return h


def _base(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _object_id_in_path(url: str) -> str | None:
    """Devuelve el identificador de objeto hallado en la ruta, o None."""
    path = urlparse(url).path
    for seg in path.strip("/").split("/"):
        if seg.isdigit():
            return seg
        if _UUID_RE.fullmatch(seg):
            return seg
        if len(seg) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", seg):
            return seg
    return None


def _waf_fingerprint(probe) -> list[str]:
    """Devuelve los productos de borde/WAF detectados en las cabeceras (pasivo)."""
    pairs = [(k.lower(), str(v).lower()) for k, v in probe.headers.items()]
    found: list[str] = []
    for hkey, vsub, product in WAF_SIGNATURES:
        for name, val in pairs:
            if hkey in name and (vsub is None or vsub in val):
                if product not in found:
                    found.append(product)
                break
    return found


def run(target: Target, client) -> list[Finding]:
    out: list[Finding] = []
    base_probe = client.request("GET", target.url, headers=_hdrs(target))

    # --- Reconocimiento de borde: WAF/CDN (informativo; no afirma ausencia) ---
    if not base_probe.error:
        waf = _waf_fingerprint(base_probe)
        if waf:
            out.append(Finding(
                id="posture-waf-detected", title="Control de borde/WAF/CDN detectado",
                severity=Severity.INFO, status=Status.PASS, check="api_posture",
                target=target.url, evidence=[base_probe], owasp="API8:2023", cwe="CWE-200",
                description="Firmas de borde en cabeceras: " + ", ".join(waf) + ". Nota de "
                            "reconocimiento (control defensivo presente); no prueba su eficacia ni "
                            "que cubra este endpoint.",
                remediation=""))

    # --- API2: secreto/token en la URL (estructural, sin petición) ---------
    q = parse_qs(urlparse(target.url).query)
    leaked = sorted(k for k in q if k.lower() in SECRET_QUERY_KEYS)
    if leaked:
        out.append(Finding(
            id="posture-secret-in-url", title="Secreto/credencial transportado en la URL",
            severity=Severity.HIGH, status=Status.FAIL, check="api_posture",
            target=target.url, owasp="API2:2023", cwe="CWE-598",
            description="La URL incluye parámetro(s) de consulta que suelen portar secretos: "
                        + ", ".join(leaked) + ". Los valores en la URL quedan en logs de "
                        "servidor, proxies, historial y cabeceras Referer.",
            remediation="Transportar tokens/credenciales en cabeceras (Authorization) o en el "
                        "cuerpo sobre TLS; nunca en la query string."))

    # --- API3: datos sensibles en el cuerpo de la respuesta ---------------
    if not base_probe.error and base_probe.body_snippet:
        m = _SENSITIVE_BODY_RE.search(base_probe.body_snippet)
        if m:
            field = m.group(1)
            out.append(Finding(
                id="posture-sensitive-data-exposure",
                title="Dato sensible expuesto en el cuerpo de la respuesta",
                severity=Severity.MEDIUM, status=Status.WARN, check="api_posture",
                target=target.url, evidence=[base_probe], owasp="API3:2023", cwe="CWE-213",
                description=f"La respuesta incluye el campo '{field}' con un valor no vacío. "
                            "INDICADOR por validar: puede tratarse de exposición de propiedades "
                            "sensibles del objeto (contraseñas, secretos, PAN/CVV, SSN, nº de cuenta) "
                            "que el cliente no debería recibir. El valor se redacta en la evidencia.",
                remediation="Devolver solo las propiedades que el consumidor necesita (allowlist por "
                            "esquema de salida); nunca serializar credenciales ni datos financieros "
                            "en bruto."))

    # --- API7: parámetro que parece un destino del lado del servidor (SSRF) ---
    for key, vals in q.items():
        kl = key.lower()
        val = (vals[0] if vals else "")
        if kl in SSRF_PARAM_KEYS or _URLISH_RE.match(val):
            out.append(Finding(
                id="posture-ssrf-param", title="Parámetro con URL/host como valor (posible sink de SSRF)",
                severity=Severity.LOW, status=Status.WARN, check="api_posture",
                target=target.url, owasp="API7:2023", cwe="CWE-918",
                description=f"El parámetro '{key}' transporta un valor con forma de URL/host. "
                            "INDICADOR por validar: si el servidor realiza una petición hacia ese valor, "
                            "podría ser vulnerable a SSRF. El tool NO envía payloads ni prueba el sink "
                            "activamente; requiere validación controlada con credenciales de prueba.",
                remediation="Validar el destino contra una allowlist de hosts/esquemas, resolver y "
                            "verificar la IP (bloquear rangos internos/metadata) y no seguir redirecciones."))
            break

    # --- API4: ausencia de cabeceras de límite de consumo -----------------
    if not base_probe.error and base_probe.status_code is not None:
        present = {k.lower() for k in base_probe.headers}
        if not (present & RATELIMIT_HEADERS):
            out.append(Finding(
                id="posture-no-ratelimit", title="No se observan cabeceras de límite de consumo (rate limiting)",
                severity=Severity.LOW, status=Status.WARN, check="api_posture",
                target=target.url, evidence=[base_probe], owasp="API4:2023", cwe="CWE-770",
                description="La respuesta no expone cabeceras RateLimit-*/Retry-After. No prueba la "
                            "ausencia de límites (pueden aplicarse sin anunciarlos), pero conviene "
                            "confirmar que existe control de consumo por cliente/credencial.",
                remediation="Aplicar límites de tasa por cliente/credencial y, preferiblemente, "
                            "anunciarlos con cabeceras RateLimit-* (RFC 9239/borrador IETF)."))

        # --- API8: caché de respuesta potencialmente sensible -------------
        ctype = ""
        cache = ""
        for k, v in base_probe.headers.items():
            lk = k.lower()
            if lk == "content-type":
                ctype = v.lower()
            elif lk == "cache-control":
                cache = v.lower()
        if base_probe.status_code == 200 and "json" in ctype:
            if not cache or ("no-store" not in cache and "private" not in cache):
                out.append(Finding(
                    id="posture-cacheable-json", title="Respuesta de API cacheable sin 'no-store'/'private'",
                    severity=Severity.LOW, status=Status.WARN, check="api_posture",
                    target=target.url, evidence=[base_probe], owasp="API8:2023", cwe="CWE-525",
                    description=f"Content-Type {ctype or '(sin declarar)'} y Cache-Control="
                                f"'{cache or '(ausente)'}'. Una respuesta de datos podría cachearse en "
                                "proxies/navegador.",
                    remediation="Para datos sensibles usar Cache-Control: no-store (o private, no-cache)."))

            # API4: listado (array JSON) sin indicios de paginación/acotación.
            body = base_probe.body_snippet or ""
            has_link = any(k.lower() == "link" for k in base_probe.headers)
            low = body.lower()
            if body.lstrip().startswith("[") and not has_link \
                    and not any(mk in low for mk in PAGINATION_MARKERS):
                out.append(Finding(
                    id="posture-unbounded-listing", title="Listado sin paginación/acotación aparente",
                    severity=Severity.LOW, status=Status.WARN, check="api_posture",
                    target=target.url, evidence=[base_probe], owasp="API4:2023", cwe="CWE-770",
                    description="La respuesta es un arreglo JSON sin marcadores de paginación "
                                "(next/page/limit/offset/total) ni cabecera Link. INDICADOR por validar: "
                                "un listado sin límite puede devolver grandes volúmenes y favorecer el "
                                "consumo excesivo o la extracción masiva.",
                    remediation="Imponer paginación y límites máximos por página en el servidor."))

    # --- API1/API5: identificador de objeto en la ruta (BOLA/BFLA) --------
    oid = _object_id_in_path(target.url)
    if oid:
        no_auth = client.request("GET", target.url, headers=_hdrs(target, with_auth=False))
        if not no_auth.error and no_auth.status_code == 200:
            out.append(Finding(
                id="posture-bola-unauth", title="Objeto direccionable accesible sin credencial (posible BOLA)",
                severity=Severity.MEDIUM, status=Status.WARN, check="api_posture",
                target=target.url, evidence=[no_auth], owasp="API1:2023", cwe="CWE-639",
                description=f"La ruta referencia un identificador de objeto ('{oid}') y responde 200 sin "
                            "credencial. INDICADOR por validar: confirmar con dos perfiles si se puede "
                            "acceder a objetos de otro usuario/tenant (autorización a nivel de objeto).",
                remediation="Verificar la propiedad/autorización del objeto en el servidor para cada petición."))
        else:
            out.append(Finding(
                id="posture-bola-check", title="Ruta con identificador de objeto: validar BOLA/BFLA",
                severity=Severity.INFO, status=Status.WARN, check="api_posture",
                target=target.url, evidence=[no_auth] if not no_auth.error else [],
                owasp="API1:2023", cwe="CWE-639",
                description=f"La ruta referencia un identificador de objeto ('{oid}'). PENDIENTE de validar "
                            "con credenciales de dos perfiles (estándar/otro tenant) que la autorización a "
                            "nivel de objeto/función se evalúe server-side. No comprobable sin credenciales.",
                remediation="Probar acceso cruzado con dos identidades de prueba cuando se dispongan."))

    # --- API9: versión de API en la ruta (inventario) ---------------------
    mv = _VERSION_RE.search(urlparse(target.url).path)
    if mv:
        out.append(Finding(
            id="posture-api-version", title=f"Versión de API declarada en la ruta: v{mv.group(1)}",
            severity=Severity.INFO, status=Status.PASS, check="api_posture",
            target=target.url, owasp="API9:2023", cwe="CWE-1059",
            description=f"La ruta expone la versión v{mv.group(1)}. Confirmar en el inventario que las "
                        "versiones anteriores están retiradas o no accesibles (gestión de inventario).",
            remediation="Mantener un inventario de versiones; retirar/segmentar versiones antiguas."))

    # --- API8: error verboso en una ruta inexistente (sonda benigna) ------
    base = _base(target.url)
    probe_url = urljoin(base + "/", f"asa-notfound-{secrets.token_hex(4)}")
    err = client.request("GET", probe_url, headers=_hdrs(target))
    if not err.error:
        body = (err.body_snippet or "").lower()
        hit = [s for s in ERROR_SIGNATURES if s in body]
        if hit:
            out.append(Finding(
                id="posture-verbose-error", title="Error verboso / traza de pila en la respuesta",
                severity=Severity.MEDIUM, status=Status.FAIL, check="api_posture",
                target=probe_url, evidence=[err], owasp="API8:2023", cwe="CWE-209",
                description="Una ruta inexistente devuelve detalles internos (firmas: "
                            + ", ".join(hit[:3]) + "). Divulga stack/tecnología y facilita el ataque.",
                remediation="Devolver errores genéricos; registrar el detalle solo server-side."))
        elif err.status_code is not None and err.status_code >= 500:
            out.append(Finding(
                id="posture-error-5xx", title=f"Error {err.status_code} ante ruta inexistente",
                severity=Severity.LOW, status=Status.WARN, check="api_posture",
                target=probe_url, evidence=[err], owasp="API8:2023", cwe="CWE-388",
                description="Una ruta inexistente provoca un 5xx (debería ser 404). Posible manejo de "
                            "errores incorrecto.",
                remediation="Gestionar rutas no encontradas con 404 y manejo de errores controlado."))

    # --- API8/API9: endpoints de gestión/observabilidad expuestos ---------
    for path, sev in MGMT_PATHS.items():
        url = urljoin(base + "/", path.lstrip("/"))
        p = client.request("GET", url, headers=_hdrs(target))
        if p.error or p.status_code != 200:
            continue
        body = (p.body_snippet or "").lower()
        # Evita falsos positivos: exige indicios de contenido de gestión real.
        looks_mgmt = any(k in body for k in (
            '"status"', '"_links"', "# help", "# type", "actuator", "jvm",
            "apache server status", "server version", '"activeprofiles"', '"propertysources"'))
        if looks_mgmt or path.startswith("/actuator"):
            out.append(Finding(
                id=f"posture-mgmt-{path.strip('/').replace('/', '-')}",
                title=f"Endpoint de gestión expuesto: {path}",
                severity=sev, status=Status.FAIL, check="api_posture",
                target=url, evidence=[p], owasp="API8:2023", cwe="CWE-200",
                description="Endpoint de observabilidad/gestión accesible. Puede divulgar configuración, "
                            "variables de entorno, métricas o rutas internas.",
                remediation="Restringir estos endpoints a una red de confianza o exigir autenticación; "
                            "no exponerlos públicamente."))

    # --- Buena práctica: publicación de security.txt (solo se reporta si existe) ---
    stxt = client.request("GET", urljoin(base + "/", ".well-known/security.txt"),
                          headers=_hdrs(target))
    if not stxt.error and stxt.status_code == 200 and "contact" in (stxt.body_snippet or "").lower():
        out.append(Finding(
            id="posture-securitytxt", title="Publica .well-known/security.txt",
            severity=Severity.INFO, status=Status.PASS, check="api_posture",
            target=urljoin(base + "/", ".well-known/security.txt"), evidence=[stxt],
            owasp="API9:2023", cwe="CWE-200",
            description="El servicio publica un security.txt con contacto de seguridad (buena práctica "
                        "de divulgación responsable).", remediation=""))
    return out
