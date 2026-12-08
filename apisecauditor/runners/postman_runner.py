"""Conector para Postman CLI (`postman` en PATH). Ejecuta una colección y parsea
el reporte JSON. No destructivo: el auditor controla qué colección se corre."""
from __future__ import annotations
import json
import os
from .base import BaseExternalRunner
from ..models import RunnerResult, Status, Finding, Severity


class PostmanRunner(BaseExternalRunner):
    name = "postman"
    binary = "postman"

    def __init__(self, collection: str | None = None, environment: str | None = None,
                 extra_args: list[str] | None = None):
        self.collection = collection
        self.environment = environment
        self.extra_args = extra_args or []

    def run(self, target, workdir: str) -> RunnerResult:
        if not self.available():
            return self._skipped("no está en PATH")
        if not self.collection or not os.path.isfile(self.collection):
            return RunnerResult(name=self.name, status=Status.SKIPPED,
                                detail="No se indicó una colección válida ('postman.collection').")
        out_json = os.path.join(workdir, "postman_report.json")
        args = ["postman", "collection", "run", self.collection,
                "--reporters", "json", "--reporter-json-export", out_json]
        if self.environment:
            args += ["--environment", self.environment]
        args += self.extra_args
        try:
            rc, so, se = self._run(args, timeout=600)
        except Exception as e:
            return RunnerResult(name=self.name, status=Status.ERROR, detail=str(e))
        findings = self._parse(out_json)
        status = Status.PASS if rc == 0 else Status.WARN
        return RunnerResult(name=self.name, status=status, return_code=rc,
                            detail=(so or se)[:500], raw_output_path=out_json, findings=findings)

    def _parse(self, path: str) -> list[Finding]:
        if not os.path.isfile(path):
            return []
        try:
            data = json.load(open(path, encoding="utf-8"))
        except Exception:
            return []
        findings: list[Finding] = []
        run = data.get("run", {}) if isinstance(data, dict) else {}
        failures = run.get("failures", []) or []
        for i, f in enumerate(failures[:100]):
            err = (f.get("error") or {})
            src = (f.get("source") or {})
            findings.append(Finding(
                id=f"postman-fail-{i+1}",
                title=f"Postman: {err.get('name','assertion')} — {src.get('name','request')}",
                severity=Severity.MEDIUM, status=Status.FAIL, check="postman",
                target=str(src.get("name", "")),
                description=(err.get("message") or "Fallo en aserción de la colección.")[:400],
                remediation="Revisar la aserción/contrato que falló en la colección Postman."))
        return findings
