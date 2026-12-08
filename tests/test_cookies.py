"""Pruebas del análisis de políticas de cookies (Set-Cookie) en el check auth:
captura de múltiples cookies y reglas de SameSite/flags/larga duración."""
from apisecauditor.models import Target, HttpProbe, Status, Severity
from apisecauditor.checks import auth


class RouterClient:
    def __init__(self, probe):
        self.probe = probe

    def request(self, method, url, headers=None, data=None, follow_redirects=False):
        return self.probe


def _run(set_cookies):
    t = Target(url="https://h/portal/")
    probe = HttpProbe(method="GET", url=t.url, status_code=401, headers={},
                      set_cookies=set_cookies)
    return {f.id: f for f in auth.run(t, RouterClient(probe))}


# ----------------------------- helpers ----------------------------------- #

def test_parse_set_cookie_name_and_attrs():
    name, attrs = auth._parse_set_cookie("device_id=***REDACTED***; Secure; HttpOnly; SameSite=None")
    assert name == "device_id"
    assert "secure" in attrs and "httponly" in attrs and "samesite=none" in attrs


def test_collect_cookies_merges_by_name():
    probe = HttpProbe(method="GET", url="https://h/", status_code=200,
                      set_cookies=["a=1; Secure", "b=2; HttpOnly; SameSite=Lax"])
    cks = auth._collect_cookies(probe)
    assert set(cks) == {"a", "b"} and "samesite=lax" in cks["b"]


def test_collect_cookies_fallback_to_header():
    probe = HttpProbe(method="GET", url="https://h/", status_code=200,
                      headers={"Set-Cookie": "s=1; Secure; HttpOnly"})
    assert "s" in auth._collect_cookies(probe)


def test_max_age_parsing():
    assert auth._cookie_max_age_seconds({"max-age=31536000"}) == 31536000
    assert auth._cookie_max_age_seconds({"path=/"}) is None


# ------------------------- reglas vía auth.run ---------------------------- #

def test_device_id_samesite_none_with_secure_and_longlived():
    """Caso device_id: HttpOnly+Secure pero SameSite=None y 1 año -> dos WARN,
    sin marcar flags faltantes ni SameSite-None-sin-Secure."""
    f = _run(["device_id=***REDACTED***; Secure; HttpOnly; SameSite=None; Max-Age=31536000"])
    assert "cookie-samesite-none-device_id" in f
    assert f["cookie-samesite-none-device_id"].status == Status.WARN
    assert "cookie-longlived-device_id" in f
    assert "cookie-flags-device_id" not in f
    assert "cookie-samesite-device_id" not in f


def test_samesite_none_without_secure_is_fail():
    f = _run(["a=1; HttpOnly; SameSite=None"])
    assert f["cookie-samesite-a"].status == Status.FAIL
    assert f["cookie-samesite-a"].cwe == "CWE-1275"


def test_missing_secure_flag_fail_and_samesite_missing_warn():
    f = _run(["sid=x; HttpOnly"])
    assert "cookie-flags-sid" in f and f["cookie-flags-sid"].status == Status.FAIL
    assert "cookie-samesite-missing-sid" in f


def test_good_cookie_no_findings():
    f = _run(["sessionid=x; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"])
    assert not any(k.startswith("cookie-") for k in f)


def test_multiple_cookies_each_analyzed():
    f = _run([
        "sessionid=x; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
        "device_id=y; Secure; HttpOnly; SameSite=None; Max-Age=31536000",
    ])
    assert "cookie-samesite-none-device_id" in f
    assert not any(k.startswith("cookie-") and k.endswith("sessionid") for k in f)
