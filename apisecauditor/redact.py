"""Redacción automática de secretos en logs, JSON y reportes.

Regla: nunca persistir ni mostrar tokens, API keys, cookies de sesión o
credenciales. Todo lo que salga a disco o a pantalla pasa por aquí.
"""
from __future__ import annotations
import re

MASK = "***REDACTED***"

# Cabeceras cuyo VALOR completo se enmascara
SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "apikey", "x-auth-token", "x-amz-security-token",
    "x-csrf-token", "x-xsrf-token", "x-access-token", "x-session-token",
    "x-secret", "x-token", "token", "secret",
}

# Claves sensibles adicionales al redactar objetos/JSON por nombre de campo
# (p. ej. cuerpos de petición, configs). Incluye las cabeceras más estas.
SENSITIVE_KEYS = SENSITIVE_HEADERS | {
    "password", "passwd", "pwd", "pass", "client_secret", "client-secret",
    "access_token", "access-token", "refresh_token", "refresh-token",
    "private_key", "private-key", "secret_key", "secret-key", "session",
    "sessionid", "session_id", "credential", "credentials", "auth",
    "ssn", "social_security", "social_security_number", "credit_card",
    "card_number", "cardnumber", "cvv", "cvc", "security_code",
    "account_number", "routing_number",
}

# Patrones de secretos embebidos en texto libre (URLs, cuerpos, logs)
_PATTERNS = [
    # Bearer / Basic en texto
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-\._~\+\/=]{8,}"), r"\1 " + MASK),
    # JWT (header.payload.signature)
    (re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"), MASK),
    # api_key / token / password / secretos / PII financiera en query o JSON
    (re.compile(r"(?i)(\"?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|"
                r"client[_-]?secret|secret[_-]?key|private[_-]?key|password|passwd|pwd|secret|token|"
                r"ssn|social[_-]?security(?:[_-]?number)?|credit[_-]?card|card[_-]?number|cardnumber|"
                r"cvv|cvc|security[_-]?code|account[_-]?number|routing[_-]?number)\"?\s*[:=]\s*\"?)([^\"&\s,}]{3,})"),
     lambda m: m.group(1) + MASK),
    # credenciales en URL  user:pass@host
    (re.compile(r"//([^/:@\s]+):([^/@\s]+)@"), r"//\1:" + MASK + "@"),
    # AWS access key id
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), MASK),
]


def redact_text(text: str | None) -> str:
    if not text:
        return "" if text is None else text
    out = text
    for pat, repl in _PATTERNS:
        out = pat.sub(repl, out)
    return out


def _redact_cookie_value(v: str) -> str:
    """Enmascara el valor de la(s) cookie(s) conservando nombre y atributos
    (Secure/HttpOnly/SameSite/Max-Age/Path), necesarios para la auditoría."""
    parts = v.split(";")
    if not parts:
        return MASK
    first = parts[0]
    if "=" in first:
        name = first.split("=", 1)[0].strip()
        parts[0] = f"{name}={MASK}"
    return ";".join(parts)


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        kl = k.lower()
        if kl in ("set-cookie", "cookie"):
            out[k] = _redact_cookie_value(str(v))
        elif kl in SENSITIVE_HEADERS:
            out[k] = MASK
        else:
            out[k] = redact_text(str(v))
    return out


def redact_obj(obj):
    """Redacta recursivamente dicts/listas/strings (para JSON intermedio)."""
    if isinstance(obj, dict):
        return {k: (MASK if str(k).lower() in SENSITIVE_KEYS else redact_obj(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj
