"""Pruebas de los parsers/importadores de runners (Nuclei JSONL, SARIF, genérico, Postman)."""
import json
import os
from apisecauditor.runners.external import NucleiRunner, SarifImporter
from apisecauditor.runners.postman_runner import PostmanRunner
from apisecauditor.models import Severity, Status


def test_nuclei_jsonl_parse(tmp_path):
    p = tmp_path / "nuclei.jsonl"
    rows = [
        {"template-id": "tech-detect", "matched-at": "https://h/x",
         "info": {"name": "Tech", "severity": "info", "description": "d"}},
        {"template-id": "exposed-panel", "matched-at": "https://h/admin",
         "info": {"name": "Panel", "severity": "high", "reference": ["http://ref"]}},
    ]
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    findings = NucleiRunner()._parse(str(p))
    assert len(findings) == 2
    high = [f for f in findings if f.severity == Severity.HIGH][0]
    assert high.status == Status.FAIL          # severidad alta => fail
    assert high.references == ["http://ref"]
    info = [f for f in findings if f.severity == Severity.INFO][0]
    assert info.status == Status.WARN          # baja severidad => warn


def test_nuclei_parse_missing_file():
    assert NucleiRunner()._parse("no-existe.jsonl") == []


def test_nuclei_parse_skips_bad_lines(tmp_path):
    p = tmp_path / "n.jsonl"
    p.write_text('{"template-id":"a","info":{"severity":"low"}}\nNO-JSON\n\n', encoding="utf-8")
    findings = NucleiRunner()._parse(str(p))
    assert len(findings) == 1


def test_sarif_import(tmp_path):
    sarif = {
        "runs": [{
            "tool": {"driver": {"rules": [{"id": "R1", "defaultConfiguration": {"level": "error"}}]}},
            "results": [{
                "ruleId": "R1", "level": "error",
                "message": {"text": "algo mal"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "api/x"}}}],
            }],
        }],
    }
    f = tmp_path / "r.sarif"
    f.write_text(json.dumps(sarif), encoding="utf-8")
    imp = SarifImporter(str(f))
    assert imp.available()
    res = imp.run(None, str(tmp_path))
    assert res.status == Status.PASS
    assert len(res.findings) == 1
    assert res.findings[0].severity == Severity.HIGH
    assert res.findings[0].target == "api/x"


def test_sarif_generic_json(tmp_path):
    data = {"findings": [
        {"title": "T", "severity": "medium", "url": "https://h/a", "description": "d",
         "remediation": "fix"},
    ]}
    f = tmp_path / "g.json"
    f.write_text(json.dumps(data), encoding="utf-8")
    res = SarifImporter(str(f)).run(None, str(tmp_path))
    assert len(res.findings) == 1
    assert res.findings[0].severity == Severity.MEDIUM
    assert res.findings[0].remediation == "fix"


def test_sarif_import_missing_file():
    imp = SarifImporter("no-existe.sarif")
    assert not imp.available()
    res = imp.run(None, ".")
    assert res.status == Status.SKIPPED


def test_postman_parse_failures(tmp_path):
    report = {"run": {"failures": [
        {"error": {"name": "AssertionError", "message": "esperaba 200"},
         "source": {"name": "GET /users"}},
    ]}}
    p = tmp_path / "postman_report.json"
    p.write_text(json.dumps(report), encoding="utf-8")
    findings = PostmanRunner()._parse(str(p))
    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert "GET /users" in findings[0].title
