"""Pruebas de la detección de confianza TLS y el fallback transparente del cliente."""
from apisecauditor.http_client import cert_error_reason, HttpClient
from apisecauditor.models import HttpProbe, Target, AuditSummary, Finding, Severity, Status
from apisecauditor.checks import availability
from apisecauditor import reporter


# ---- clasificador de error de certificado ----

def test_cert_reason_self_signed():
    msg = "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1010)"
    assert "autofirmado" in cert_error_reason(msg).lower()


def test_cert_reason_local_issuer():
    msg = "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate"
    assert "cadena" in cert_error_reason(msg).lower()


def test_cert_reason_expired():
    msg = "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: certificate has expired"
    assert "expirado" in cert_error_reason(msg).lower()


def test_cert_reason_none_for_network_error():
    assert cert_error_reason("ConnectTimeout: timed out") is None
    assert cert_error_reason("ConnectError: [Errno 111] Connection refused") is None
    assert cert_error_reason(None) is None


# ---- fallback del cliente HTTP (sin red real, monkeypatch de _request_once) ----

def test_client_falls_back_on_cert_error(monkeypatch):
    calls = []

    def fake_once(self, method, url, headers, data, follow_redirects, verify):
        calls.append(verify)
        if verify:  # 1er intento: error de certificado
            return HttpProbe(method=method, url=url,
                             error="ConnectError: [SSL: CERTIFICATE_VERIFY_FAILED] "
                                   "certificate verify failed: self-signed certificate")
        return HttpProbe(method=method, url=url, status_code=401)  # 2º: sin verificar OK

    monkeypatch.setattr(HttpClient, "_request_once", fake_once)
    probe = HttpClient(verify_tls=True).request("GET", "https://h/api")
    assert calls == [True, False]          # intentó verificado y luego sin verificar
    assert probe.status_code == 401
    assert probe.tls_verified is False     # se deja constancia del canal no verificado
    assert "autofirmado" in probe.tls_error.lower()


def test_client_marks_verified_on_success(monkeypatch):
    def fake_once(self, method, url, headers, data, follow_redirects, verify):
        return HttpProbe(method=method, url=url, status_code=200)

    monkeypatch.setattr(HttpClient, "_request_once", fake_once)
    probe = HttpClient(verify_tls=True).request("GET", "https://h/api")
    assert probe.tls_verified is True


def test_client_no_fallback_on_network_error(monkeypatch):
    calls = []

    def fake_once(self, method, url, headers, data, follow_redirects, verify):
        calls.append(verify)
        return HttpProbe(method=method, url=url, error="ConnectError: Connection refused")

    monkeypatch.setattr(HttpClient, "_request_once", fake_once)
    probe = HttpClient(verify_tls=True).request("GET", "https://h/api")
    assert calls == [True]                 # NO reintenta: no es error de certificado
    assert probe.error


# ---- availability ya no marca "no alcanzable" en cert, y anota canal no verificado ----

class _FakeClient:
    def __init__(self, probe):
        self.probe = probe

    def request(self, method, url, headers=None, data=None, follow_redirects=False):
        return self.probe


def test_availability_notes_unverified_channel():
    probe = HttpProbe(method="GET", url="https://h/api", status_code=401,
                      latency_ms=10.0, tls_verified=False,
                      tls_error="Certificado autofirmado (self-signed)")
    findings = availability.run(Target(url="https://h/api"), _FakeClient(probe))
    status = [f for f in findings if f.id == "avail-status"][0]
    assert "NO verificado" in status.description
    assert not any(f.id == "avail-unreachable" for f in findings)


# ---- reporter marca el probe no verificado ----

def test_reporter_marks_unverified_probe():
    s = AuditSummary(scope=["h"], tool_version="0.1.0")
    s.findings.append(Finding(
        id="x", title="estado", severity=Severity.INFO, status=Status.PASS,
        check="availability", target="https://h/api",
        evidence=[HttpProbe(method="GET", url="https://h/api", status_code=401,
                            tls_verified=False, tls_error="Certificado autofirmado (self-signed)")]))
    html = reporter.render(s)
    assert "TLS no verificado" in html
    assert "autofirmado" in html
