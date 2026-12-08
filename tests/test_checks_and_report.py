"""Pruebas de checks con un cliente HTTP simulado, scope gate y generación HTML."""
import pytest
from apisecauditor.models import Target, HttpProbe, Finding, Severity, Status, AuditSummary
from apisecauditor.scope import Scope, ScopeError
from apisecauditor.checks import auth, availability
from apisecauditor import reporter


class FakeClient:
    """Cliente que devuelve HttpProbe predefinidos por (method,url) o uno por defecto."""
    def __init__(self, default: HttpProbe, by_key=None):
        self.default = default
        self.by_key = by_key or {}
        self.calls = []

    def request(self, method, url, headers=None, data=None, follow_redirects=False):
        self.calls.append((method, url, headers))
        return self.by_key.get((method, url), self.default)


# ---- scope gate ----

def test_scope_allows_listed_host():
    s = Scope(["api.interno.local", "*.staging.ej.com"])
    s.check_url("https://api.interno.local/x")          # no lanza
    s.check_url("https://foo.staging.ej.com/y")         # comodín


def test_scope_blocks_unlisted_host():
    s = Scope(["api.interno.local"])
    with pytest.raises(ScopeError):
        s.check_url("https://api-enki.xdr.us.paloaltonetworks.com/validate/")


def test_scope_empty_raises():
    with pytest.raises(ScopeError):
        Scope([]).check_url("https://x.local/")


# ---- checks ----

def test_auth_enforced_pass():
    probe = HttpProbe(method="GET", url="https://h/api", status_code=401)
    t = Target(url="https://h/api")
    findings = auth.run(t, FakeClient(probe))
    ids = [f.id for f in findings]
    assert "auth-enforced" in ids
    assert any(f.status == Status.PASS for f in findings)


def test_auth_missing_warn_on_200():
    probe = HttpProbe(method="GET", url="https://h/api", status_code=200, headers={})
    t = Target(url="https://h/api")
    findings = auth.run(t, FakeClient(probe))
    f = [f for f in findings if f.id == "auth-missing"][0]
    assert f.severity == Severity.HIGH
    assert f.cwe == "CWE-306"


def test_availability_runs():
    probe = HttpProbe(method="GET", url="https://h/api", status_code=200, latency_ms=12.0, headers={})
    findings = availability.run(Target(url="https://h/api"), FakeClient(probe))
    assert isinstance(findings, list)


# ---- reporter HTML ----

def _summary_with_finding():
    s = AuditSummary(scope=["h"], tool_version="0.1.0")
    s.targets.append({"url": "https://h/api", "name": "API"})
    s.findings.append(Finding(
        id="x1", title="Falta HSTS", severity=Severity.MEDIUM, status=Status.FAIL,
        check="headers", target="https://h/api",
        description="Sin Strict-Transport-Security.",
        evidence=[HttpProbe(method="GET", url="https://h/api", status_code=200,
                            headers={"Server": "nginx"})],
        remediation="Añadir HSTS.", references=["https://owasp.org"],
        cwe="CWE-319", owasp="A02:2025"))
    s.finished_at = "2026-01-01T00:00:00Z"
    return s


def test_reporter_renders_self_contained_html():
    html = reporter.render(_summary_with_finding())
    assert html.startswith("<!DOCTYPE html>")
    assert "Falta HSTS" in html
    assert "api-sec-auditor" in html
    # autocontenido: sin recursos externos
    assert "http-equiv" not in html.lower() or "script src" not in html.lower()
    assert "<script src" not in html
    assert 'rel="stylesheet"' not in html


def test_reporter_escapes_html_in_findings():
    s = _summary_with_finding()
    s.findings[0].title = "<img src=x onerror=alert(1)>"
    html = reporter.render(s)
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img" in html


def test_reporter_counts_only_fail_warn():
    s = _summary_with_finding()
    s.findings.append(Finding(id="p", title="ok", severity=Severity.MEDIUM,
                              status=Status.PASS, check="c", target="t"))
    assert s.counts()["Media"] == 1  # el PASS no cuenta
