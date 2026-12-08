"""Pruebas de listado sin paginación y security.txt (api_posture), y del selector
de perfil de checks de la GUI."""
import sys
from apisecauditor.models import Target, HttpProbe, Status, Severity
from apisecauditor.checks import api_posture


class RouterClient:
    def __init__(self, router):
        self.router = router

    def request(self, method, url, headers=None, data=None, follow_redirects=False):
        p = self.router(method, url)
        return p if p is not None else HttpProbe(method=method, url=url, status_code=404,
                                                 headers={}, body_snippet="")


def _ids(f):
    return [x.id for x in f]


# ---- API4: listado sin paginación ----

def test_unbounded_listing_flagged():
    t = Target(url="https://h/api/assets")
    base = HttpProbe(method="GET", url=t.url, status_code=200,
                     headers={"Content-Type": "application/json", "X-RateLimit-Limit": "1"},
                     body_snippet='[{"id":1},{"id":2},{"id":3}]')
    f = api_posture.run(t, RouterClient(lambda m, u: base if u == t.url else None))
    assert "posture-unbounded-listing" in _ids(f)


def test_listing_with_pagination_not_flagged():
    t = Target(url="https://h/api/assets")
    base = HttpProbe(method="GET", url=t.url, status_code=200,
                     headers={"Content-Type": "application/json", "X-RateLimit-Limit": "1"},
                     body_snippet='{"items":[{"id":1}],"next":"/assets?page=2","total":50}')
    f = api_posture.run(t, RouterClient(lambda m, u: base if u == t.url else None))
    assert "posture-unbounded-listing" not in _ids(f)


# ---- security.txt ----

def test_security_txt_detected():
    t = Target(url="https://h/api")
    def router(m, u):
        if u.endswith("/.well-known/security.txt"):
            return HttpProbe(method=m, url=u, status_code=200, headers={},
                             body_snippet="Contact: mailto:security@h\nExpires: 2027-01-01T00:00:00Z")
        if u == t.url:
            return HttpProbe(method=m, url=u, status_code=200, headers={"X-RateLimit-Limit": "1"})
        return None
    f = api_posture.run(t, RouterClient(router))
    hit = [x for x in f if x.id == "posture-securitytxt"][0]
    assert hit.status == Status.PASS and hit.severity == Severity.INFO


def test_security_txt_absent_not_reported():
    t = Target(url="https://h/api")
    base = HttpProbe(method="GET", url=t.url, status_code=200, headers={"X-RateLimit-Limit": "1"})
    f = api_posture.run(t, RouterClient(lambda m, u: base if u == t.url else None))
    assert "posture-securitytxt" not in _ids(f)


# ---- GUI: perfil de checks ----

def test_gui_profile_passive(monkeypatch):
    # Evita abrir ventana real si el entorno no tiene display disponible.
    from apisecauditor import gui
    try:
        app = gui.AuditorGUI()
    except Exception:
        import pytest
        pytest.skip("sin entorno gráfico")
    try:
        app.var_profile.set("Pasivo (SaaS/terceros)")
        app._apply_profile()
        active = [cid for cid in gui.CHECK_IDS if app.var_checks[cid].get()]
        assert active == ["availability", "headers_cors_tls"]
        app.var_profile.set("Completo")
        app._apply_profile()
        active = [cid for cid in gui.CHECK_IDS if app.var_checks[cid].get()]
        assert active == gui.CHECK_IDS
    finally:
        app.root.destroy()
