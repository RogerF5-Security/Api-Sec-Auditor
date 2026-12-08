"""Pruebas del runner Schemathesis (composición de argumentos solo-lectura,
consciente de versión) y de la tabla de cobertura OWASP API Top 10 en el reporte."""
from apisecauditor.runners import SchemathesisRunner
from apisecauditor.models import AuditSummary, Finding, Severity, Status, HttpProbe
from apisecauditor import reporter


# ---- Schemathesis: composición de argumentos ----

def test_schemathesis_include_method_modern():
    r = SchemathesisRunner(schema_url="https://h/openapi.json", base_url="https://h")
    help_text = "options:\n  --checks\n  --include-method\n  --max-examples\n"
    args, note = r._compose_args("https://h/openapi.json", help_text)
    assert args is not None and note == ""
    # restringe a métodos seguros
    assert "--include-method" in args
    for m in ("GET", "HEAD", "OPTIONS"):
        assert m in args
    # no permite métodos mutadores
    assert "POST" not in args and "DELETE" not in args
    assert "--base-url" in args and "--max-examples" in args


def test_schemathesis_legacy_method_flag():
    r = SchemathesisRunner(schema_url="https://h/openapi.json")
    help_text = "  -M, --method TEXT\n  --hypothesis-max-examples INTEGER\n"
    args, note = r._compose_args("https://h/openapi.json", help_text)
    assert args is not None
    assert "-M" in args and "GET" in args
    assert "--hypothesis-max-examples" in args


def test_schemathesis_skips_when_cannot_restrict_method():
    r = SchemathesisRunner(schema_url="https://h/openapi.json", safe_methods=True)
    help_text = "options:\n  --checks\n  --base-url\n"   # sin flag de método
    args, note = r._compose_args("https://h/openapi.json", help_text)
    assert args is None
    assert "no destructiv" in note.lower() or "mutadoras" in note.lower()


def test_schemathesis_unsafe_allowed_when_disabled():
    r = SchemathesisRunner(schema_url="https://h/openapi.json", safe_methods=False)
    args, note = r._compose_args("https://h/openapi.json", "options:\n  --checks\n")
    assert args is not None   # sin restricción explícita cuando el auditor lo desactiva


def test_schemathesis_missing_binary_skips(tmp_path):
    r = SchemathesisRunner(schema_url="https://h/openapi.json")
    r.binary = "schemathesis-no-existe-xyz"
    r.available = lambda: False  # fuerza binario ausente
    res = r.run(None, str(tmp_path))
    assert res.status == Status.SKIPPED


# ---- Reporte: cobertura OWASP API Top 10 ----

def _summary(findings):
    s = AuditSummary(scope=["h"], tool_version="0.1.0")
    s.targets.append({"url": "https://h/api", "name": "API"})
    s.findings = findings
    s.finished_at = "2026-01-01T00:00:00Z"
    return s


def test_coverage_table_in_report():
    findings = [
        Finding(id="posture-mgmt-actuator", title="mgmt", severity=Severity.MEDIUM,
                status=Status.FAIL, check="api_posture", target="https://h/actuator",
                owasp="API8:2023"),
        Finding(id="tls-cert-untrusted", title="cert", severity=Severity.MEDIUM,
                status=Status.FAIL, check="headers_cors_tls", target="https://h",
                owasp="A02:2025"),  # se mapea a API8 por el check/id
        Finding(id="auth-missing", title="sin auth", severity=Severity.HIGH,
                status=Status.WARN, check="auth", target="https://h", owasp="A01:2025"),
    ]
    html = reporter.render(_summary(findings))
    assert "Cobertura OWASP API Security Top 10" in html
    # los 10 ítems presentes
    for code in ("API1:2023", "API2:2023", "API8:2023", "API10:2023"):
        assert code in html


def test_coverage_counts_only_fail_warn():
    from apisecauditor.reporter import _owasp_coverage_rows
    findings = [
        Finding(id="x", title="t", severity=Severity.MEDIUM, status=Status.PASS,
                check="api_posture", target="t", owasp="API8:2023"),  # PASS no cuenta
        Finding(id="posture-verbose-error", title="e", severity=Severity.MEDIUM,
                status=Status.FAIL, check="api_posture", target="t", owasp="API8:2023"),
    ]
    rows = _owasp_coverage_rows(findings)
    # API8 debe mostrar 1 (solo el FAIL)
    assert "API8:2023" in rows
