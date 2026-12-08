"""Pruebas de los checks extendidos no destructivos:
introspección GraphQL (surface), aviso de confusión de algoritmo JWT (auth) y
fingerprint de WAF/CDN (api_posture)."""
import base64
import json
from apisecauditor.models import Target, HttpProbe, Status, Severity
from apisecauditor.checks import surface, auth, api_posture


class RouterClient:
    def __init__(self, router):
        self.router = router
        self.calls = []

    def request(self, method, url, headers=None, data=None, follow_redirects=False):
        self.calls.append((method, url, data))
        p = self.router(method, url, data)
        return p if p is not None else HttpProbe(method=method, url=url, status_code=404,
                                                 headers={}, body_snippet="")


def _ids(f):
    return [x.id for x in f]


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def _make_jwt(alg: str, payload: dict) -> str:
    header = {"alg": alg, "typ": "JWT"}
    sig = base64.urlsafe_b64encode(b"signature-bytes").rstrip(b"=").decode()
    return f"{_b64(header)}.{_b64(payload)}.{sig}"


# ---- GraphQL introspection ----

def test_graphql_introspection_detected():
    t = Target(url="https://h/graphql")
    def router(m, u, data):
        if m == "POST" and u == t.url:
            return HttpProbe(method=m, url=u, status_code=200, headers={},
                             body_snippet='{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
        return None
    f = surface.run(t, RouterClient(router))
    hit = [x for x in f if x.id == "surface-graphql-introspection"][0]
    assert hit.status == Status.WARN and hit.severity == Severity.MEDIUM


def test_graphql_introspection_absent_no_finding():
    t = Target(url="https://h/graphql")
    def router(m, u, data):
        if m == "POST" and u == t.url:
            return HttpProbe(method=m, url=u, status_code=400, headers={},
                             body_snippet='{"errors":[{"message":"introspection disabled"}]}')
        return None
    f = surface.run(t, RouterClient(router))
    assert "surface-graphql-introspection" not in _ids(f)


# ---- JWT algorithm confusion (asimétrico) ----

def test_jwt_asymmetric_advisory():
    tok = _make_jwt("RS256", {"exp": 9999999999, "sub": "x"})
    t = Target(url="https://h/api", auth_header=f"Bearer {tok}")
    f = auth.run(t, RouterClient(lambda m, u, d: HttpProbe(method=m, url=u, status_code=401)))
    hit = [x for x in f if x.id == "jwt-asym-confusion"][0]
    assert hit.severity == Severity.MEDIUM and hit.cwe == "CWE-347"


def test_jwt_hs_still_detected():
    tok = _make_jwt("HS256", {"exp": 9999999999})
    t = Target(url="https://h/api", auth_header=f"Bearer {tok}")
    f = auth.run(t, RouterClient(lambda m, u, d: HttpProbe(method=m, url=u, status_code=401)))
    assert "jwt-hs" in _ids(f) and "jwt-asym-confusion" not in _ids(f)


# ---- WAF/CDN fingerprint ----

def test_waf_fingerprint_cloudflare():
    t = Target(url="https://h/api")
    base = HttpProbe(method="GET", url=t.url, status_code=200,
                     headers={"CF-RAY": "abc123-AMS", "X-RateLimit-Limit": "1"})
    f = api_posture.run(t, RouterClient(lambda m, u, d: base if u == t.url else None))
    hit = [x for x in f if x.id == "posture-waf-detected"][0]
    assert hit.status == Status.PASS and "Cloudflare" in hit.description


def test_waf_fingerprint_absent():
    t = Target(url="https://h/api")
    base = HttpProbe(method="GET", url=t.url, status_code=401,
                     headers={"X-RateLimit-Limit": "1"})
    f = api_posture.run(t, RouterClient(lambda m, u, d: base if u == t.url else None))
    assert "posture-waf-detected" not in _ids(f)
