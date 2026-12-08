"""Pruebas de las detecciones añadidas: API3 (datos sensibles en el cuerpo),
API7 (indicador SSRF por parámetro) y la redacción extendida de PII financiera."""
from apisecauditor.models import Target, HttpProbe, Status, Severity
from apisecauditor.checks import api_posture
from apisecauditor.redact import redact_text, redact_obj, MASK


class RouterClient:
    def __init__(self, router):
        self.router = router
        self.calls = []

    def request(self, method, url, headers=None, data=None, follow_redirects=False):
        self.calls.append((method, url))
        p = self.router(method, url)
        return p if p is not None else HttpProbe(method=method, url=url, status_code=404,
                                                 headers={}, body_snippet="")


def _ids(findings):
    return [f.id for f in findings]


def _base(url, body="", headers=None):
    h = {"X-RateLimit-Limit": "100", "Cache-Control": "no-store"}
    if headers:
        h.update(headers)
    return HttpProbe(method="GET", url=url, status_code=200, headers=h, body_snippet=body)


# ---------------------- API3: datos sensibles en el cuerpo ---------------- #

def test_sensitive_password_in_body_flagged():
    t = Target(url="https://h/api/user")
    body = '{"id":7,"name":"a","password":"hunter2xx"}'
    f = api_posture.run(t, RouterClient(lambda m, u: _base(u, body) if u == t.url else None))
    hit = [x for x in f if x.id == "posture-sensitive-data-exposure"][0]
    assert hit.owasp == "API3:2023" and hit.cwe == "CWE-213"
    assert hit.severity == Severity.MEDIUM and hit.status == Status.WARN
    # el valor nunca aparece en la descripción (solo el nombre del campo)
    assert "hunter2xx" not in hit.description


def test_pan_in_body_flagged():
    t = Target(url="https://h/api/order")
    body = '{"card_number":"4111111111111111","total":9}'
    f = api_posture.run(t, RouterClient(lambda m, u: _base(u, body) if u == t.url else None))
    assert "posture-sensitive-data-exposure" in _ids(f)


def test_access_token_in_body_not_flagged():
    """Un endpoint de token devuelve access_token legítimamente: no es API3."""
    t = Target(url="https://h/oauth/token")
    body = '{"access_token":"abc.def.ghi","token_type":"Bearer","expires_in":3600}'
    f = api_posture.run(t, RouterClient(lambda m, u: _base(u, body) if u == t.url else None))
    assert "posture-sensitive-data-exposure" not in _ids(f)


# ---------------------- API7: indicador SSRF por parámetro ---------------- #

def test_ssrf_param_by_key_flagged():
    t = Target(url="https://h/api/fetch?url=https://internal.svc/meta")
    f = api_posture.run(t, RouterClient(lambda m, u: _base(u) if u == t.url else None))
    hit = [x for x in f if x.id == "posture-ssrf-param"][0]
    assert hit.owasp == "API7:2023" and hit.cwe == "CWE-918"
    assert hit.status == Status.WARN


def test_ssrf_param_by_urlish_value_flagged():
    t = Target(url="https://h/api/proc?q=https://evil.example.com/x")
    f = api_posture.run(t, RouterClient(lambda m, u: _base(u) if u == t.url else None))
    assert "posture-ssrf-param" in _ids(f)


def test_no_ssrf_param_on_benign_query():
    t = Target(url="https://h/api/list?page=2&sort=name")
    f = api_posture.run(t, RouterClient(lambda m, u: _base(u) if u == t.url else None))
    assert "posture-ssrf-param" not in _ids(f)


# ---------------------- Redacción extendida (PII financiera) -------------- #

def test_redact_text_masks_pan_and_private_key():
    assert "4111111111111111" not in redact_text('{"card_number":"4111111111111111"}')
    assert "AAAA" not in redact_text('{"private_key":"AAAABBBBCCCC"}')
    assert MASK in redact_text('{"ssn":"123456789"}')


def test_redact_text_preserves_existing_behavior():
    # access_token sigue redactándose y el texto neutro no se toca
    assert MASK in redact_text('{"access_token":"supersecretvalue"}')
    assert redact_text('{"status":"ok"}') == '{"status":"ok"}'


def test_redact_obj_masks_financial_keys():
    r = redact_obj({"cvv": "123", "card_number": "4111111111111111", "ok": "visible"})
    assert r["cvv"] == MASK and r["card_number"] == MASK and r["ok"] == "visible"
