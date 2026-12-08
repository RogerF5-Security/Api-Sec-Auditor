"""Cliente HTTP defensivo: TLS verificado por defecto, timeout, sin redirecciones
automáticas (las analizamos), evidencia redactada. Usa httpx si está, si no requests."""
from __future__ import annotations
import time
from typing import Optional
from urllib.parse import urlparse

from .models import HttpProbe
from .redact import redact_headers, redact_text, _redact_cookie_value

try:
    import httpx
    _BACKEND = "httpx"
except Exception:  # pragma: no cover
    httpx = None
    import requests
    _BACKEND = "requests"

_BODY_MAX = 600


def cert_error_reason(text: str | None) -> Optional[str]:
    """Clasifica un error TLS de verificación de certificado en un motivo legible.
    Devuelve None si el texto no corresponde a un fallo de verificación de certificado
    (para no confundir un error de red con un problema de confianza del certificado)."""
    if not text:
        return None
    low = text.lower()
    if "certificate_verify_failed" not in low and "certificate verify failed" not in low:
        return None
    if "self-signed" in low or "self signed" in low:
        return "Certificado autofirmado (self-signed)"
    if "unable to get local issuer" in low:
        return "Cadena incompleta o CA no confiable (issuer local no disponible)"
    if "expired" in low:
        return "Certificado expirado"
    if "hostname mismatch" in low or "doesn't match" in low or "ip address mismatch" in low:
        return "El nombre/SAN del certificado no coincide con el host"
    return "Verificación del certificado fallida"


class HttpClient:
    def __init__(self, timeout: float = 15.0, verify_tls: bool = True,
                 user_agent: str = "api-sec-auditor/0.1 (authorized-audit)",
                 insecure_fallback: bool = True):
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.ua = user_agent
        # Si la verificación TLS falla por el certificado, reintenta sin verificar
        # para poder auditar la postura, dejando constancia (tls_verified=False).
        self.insecure_fallback = insecure_fallback

    def request(self, method: str, url: str, headers: Optional[dict] = None,
                data=None, follow_redirects: bool = False) -> HttpProbe:
        probe = self._request_once(method, url, headers, data, follow_redirects,
                                   verify=self.verify_tls)
        if probe.error and self.verify_tls and self.insecure_fallback:
            reason = cert_error_reason(probe.error)
            if reason:
                # reintento sin verificación TLS para continuar la auditoría
                probe = self._request_once(method, url, headers, data, follow_redirects,
                                           verify=False)
                probe.tls_verified = False
                probe.tls_error = reason
                return probe
        if not probe.error:
            probe.tls_verified = bool(self.verify_tls)
        return probe

    def _request_once(self, method: str, url: str, headers: Optional[dict],
                      data, follow_redirects: bool, verify: bool) -> HttpProbe:
        h = {"User-Agent": self.ua}
        if headers:
            h.update(headers)
        t0 = time.perf_counter()
        try:
            if _BACKEND == "httpx":
                with httpx.Client(timeout=self.timeout, verify=verify,
                                  follow_redirects=follow_redirects) as c:
                    r = c.request(method, url, headers=h, content=data)
                resp_headers = dict(r.headers)
                raw_cookies = list(r.headers.get_list("set-cookie"))
                status, reason = r.status_code, r.reason_phrase
                text = r.text[:_BODY_MAX]
                loc = r.headers.get("location")
            else:  # requests
                r = requests.request(method, url, headers=h, data=data,
                                     timeout=self.timeout, verify=verify,
                                     allow_redirects=follow_redirects)
                resp_headers = dict(r.headers)
                try:  # urllib3 HTTPHeaderDict conserva múltiples Set-Cookie
                    raw_cookies = list(r.raw.headers.getlist("Set-Cookie"))
                except Exception:
                    one = r.headers.get("set-cookie")
                    raw_cookies = [one] if one else []
                status, reason = r.status_code, r.reason
                text = r.text[:_BODY_MAX]
                loc = r.headers.get("location")
            latency = (time.perf_counter() - t0) * 1000
            return HttpProbe(
                method=method, url=redact_text(url), status_code=status,
                latency_ms=round(latency, 1), reason=reason,
                redirected_to=redact_text(loc) if loc else None,
                headers=redact_headers(resp_headers),
                set_cookies=[_redact_cookie_value(c) for c in raw_cookies if c],
                body_snippet=redact_text(text),
            )
        except Exception as e:  # noqa
            latency = (time.perf_counter() - t0) * 1000
            return HttpProbe(method=method, url=redact_text(url),
                             latency_ms=round(latency, 1),
                             error=f"{type(e).__name__}: {redact_text(str(e))}")


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""
