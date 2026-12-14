"""Pruebas del informe formal en Markdown y de las mejoras del HTML."""
from apisecauditor.models import (AuditSummary, Finding, Severity, Status,
                                  HttpProbe, RunnerResult)
from apisecauditor import reporter


def _summary():
    s = AuditSummary(scope=["api.example.test"], tool_version="9.9.9")
    s.started_at = "2026-12-14T10:00:00+00:00"
    s.finished_at = "2026-12-14T10:01:23+00:00"
    s.targets = [{"name": "API", "url": "https://api.example.test/v1/"}]
    ev = HttpProbe(method="GET", url="https://api.example.test/v1/", status_code=200,
                   latency_ms=42.0, reason="OK",
                   headers={"Server": "nginx", "Authorization": "***REDACTED***"},
                   body_snippet='{"ok": true}')
    s.findings = [
        Finding(id="hdr-missing-strict-transport-security",
                title="Cabecera de seguridad ausente: strict-transport-security",
                severity=Severity.MEDIUM, status=Status.FAIL, check="headers_cors_tls",
                target="https://api.example.test/v1/", evidence=[ev],
                owasp="A02:2025", cwe="CWE-319",
                description="La respuesta no incluye 'strict-transport-security'.",
                remediation="Añadir HSTS."),
        Finding(id="posture-bola-check",
                title="Ruta con identificador de objeto: validar BOLA/BFLA",
                severity=Severity.INFO, status=Status.WARN, check="api_posture",
                target="https://api.example.test/v1/users/1", owasp="API1:2023",
                cwe="CWE-639", description="Validar con dos perfiles.",
                remediation="Verificar autorización server-side."),
    ]
    s.runners = [RunnerResult(name="graphw00f", status=Status.PASS,
                              detail="motor detectado: Apollo")]
    return s


def test_markdown_structure():
    md = reporter.render_markdown(_summary())
    for anchor in (
        "# Informe de Auditoría de Seguridad de APIs",
        "## 1. Resumen ejecutivo",
        "## 2. Alcance y metodología",
        "## 3. Resumen de hallazgos",
        "## 4. Cobertura OWASP API Security Top 10 (2023)",
        "## 5. Detalle técnico de hallazgos",
        "## 6. Herramientas externas (runners)",
    ):
        assert anchor in md, anchor
    # datos clave presentes
    assert "api.example.test" in md
    assert "v9.9.9" in md
    assert "hdr-missing-strict-transport-security" in md
    assert "Riesgos principales" in md
    assert "Evidencia (redactada)" in md
    assert "graphw00f" in md
    # el FAIL (crítico/medio) va antes del WARN informativo en el detalle
    assert md.index("hdr-missing-strict-transport-security") < md.index("posture-bola-check")


def test_markdown_redaction_preserved():
    md = reporter.render_markdown(_summary())
    assert "***REDACTED***" in md
    # no debe colarse un valor de token real (no hay ninguno en el summary de prueba)
    assert "Bearer eyJ" not in md


def test_markdown_pipe_escaping():
    s = _summary()
    s.findings[0].title = "Título con | pipe y salto"
    md = reporter.render_markdown(s)
    assert "Título con \\| pipe" in md


def test_html_has_methodology_and_risks():
    html = reporter.render(_summary())
    assert "Alcance y Metodología" in html
    assert "Riesgos principales" in html
    assert "Metodología" in html
