"""Pruebas del check api_posture (OWASP API Top 10 2023), con cliente simulado
enrutado por URL para cubrir la sonda de error 404 y los endpoints de gestión."""
from apisecauditor.models import Target, HttpProbe, Status, Severity
from apisecauditor.checks import api_posture


class RouterClient:
    """Enruta la respuesta por (method, url) mediante una función; default benigno 404."""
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


def test_secret_in_url_flagged():
    t = Target(url="https://h/api/validate?access_token=abc123&foo=1")
    f = api_posture.run(t, RouterClient(lambda m, u: None))
    hit = [x for x in f if x.id == "posture-secret-in-url"][0]
    assert hit.severity == Severity.HIGH and hit.cwe == "CWE-598"
    # el valor del secreto no debe aparecer en la descripción
    assert "abc123" not in hit.description


def test_no_ratelimit_warns():
    t = Target(url="https://h/api")
    base = HttpProbe(method="GET", url=t.url, status_code=200, headers={"Content-Type": "text/plain"})
    f = api_posture.run(t, RouterClient(lambda m, u: base if u == t.url else None))
    assert "posture-no-ratelimit" in _ids(f)


def test_ratelimit_present_no_finding():
    t = Target(url="https://h/api")
    base = HttpProbe(method="GET", url=t.url, status_code=200,
                     headers={"X-RateLimit-Limit": "100"})
    f = api_posture.run(t, RouterClient(lambda m, u: base if u == t.url else None))
    assert "posture-no-ratelimit" not in _ids(f)


def test_cacheable_json_warns():
    t = Target(url="https://h/api")
    base = HttpProbe(method="GET", url=t.url, status_code=200,
                     headers={"Content-Type": "application/json", "X-RateLimit-Limit": "1"})
    f = api_posture.run(t, RouterClient(lambda m, u: base if u == t.url else None))
    assert "posture-cacheable-json" in _ids(f)


def test_bola_unauth_when_id_and_200():
    t = Target(url="https://h/api/mitigation_templates/8")
    base = HttpProbe(method="GET", url=t.url, status_code=200,
                     headers={"X-RateLimit-Limit": "1"})
    f = api_posture.run(t, RouterClient(lambda m, u: base if u == t.url else None))
    hit = [x for x in f if x.id == "posture-bola-unauth"][0]
    assert hit.severity == Severity.MEDIUM and hit.owasp == "API1:2023"


def test_bola_pending_when_id_and_auth_required():
    t = Target(url="https://h/api/assets/42")
    def router(m, u):
        if u == t.url:
            return HttpProbe(method=m, url=u, status_code=401, headers={"X-RateLimit-Limit": "1"})
        return None
    f = api_posture.run(t, RouterClient(router))
    hit = [x for x in f if x.id == "posture-bola-check"][0]
    assert hit.status == Status.WARN and hit.severity == Severity.INFO


def test_api_version_in_path():
    t = Target(url="https://h/api/sp/v9/mitigation_templates/8")
    base = HttpProbe(method="GET", url=t.url, status_code=401, headers={"X-RateLimit-Limit": "1"})
    f = api_posture.run(t, RouterClient(lambda m, u: base if u == t.url else None))
    assert "posture-api-version" in _ids(f)


def test_verbose_error_on_probe():
    t = Target(url="https://h/api")
    def router(m, u):
        if "asa-notfound-" in u:
            return HttpProbe(method=m, url=u, status_code=500, headers={},
                             body_snippet="Traceback (most recent call last): ...")
        if u == t.url:
            return HttpProbe(method=m, url=u, status_code=200, headers={"X-RateLimit-Limit": "1"})
        return None
    f = api_posture.run(t, RouterClient(router))
    hit = [x for x in f if x.id == "posture-verbose-error"][0]
    assert hit.status == Status.FAIL and hit.cwe == "CWE-209"


def test_management_endpoint_exposed():
    t = Target(url="https://h/api")
    def router(m, u):
        if u.endswith("/actuator/env"):
            return HttpProbe(method=m, url=u, status_code=200, headers={},
                             body_snippet='{"propertySources":[{"name":"systemEnvironment"}]}')
        if u == t.url:
            return HttpProbe(method=m, url=u, status_code=200, headers={"X-RateLimit-Limit": "1"})
        return None  # resto -> 404 benigno
    f = api_posture.run(t, RouterClient(router))
    hit = [x for x in f if x.id == "posture-mgmt-actuator-env"][0]
    assert hit.status == Status.FAIL and hit.severity == Severity.MEDIUM


def test_clean_api_has_no_false_positives():
    """API bien configurada: 401 con rate-limit, sin id, sin versión, 404 limpio."""
    t = Target(url="https://h/api")
    def router(m, u):
        if u == t.url:
            return HttpProbe(method=m, url=u, status_code=401,
                             headers={"X-RateLimit-Limit": "100", "Cache-Control": "no-store"})
        return None  # 404 benigno para sonda y gestión
    f = api_posture.run(t, RouterClient(router))
    ids = _ids(f)
    for noisy in ("posture-secret-in-url", "posture-no-ratelimit", "posture-cacheable-json",
                  "posture-bola-unauth", "posture-verbose-error", "posture-mgmt-actuator-env"):
        assert noisy not in ids
