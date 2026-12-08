"""Conectores para escáneres externos ya instalados y un importador SARIF/JSON.
Todos no destructivos; si el binario no está, devuelven 'skipped' limpio."""
from __future__ import annotations
import json
import os
from .base import BaseExternalRunner
from ..models import RunnerResult, Status, Finding, Severity

_SEV_MAP = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO,
    "informational": Severity.INFO, "warning": Severity.LOW, "error": Severity.HIGH,
    "note": Severity.INFO, "none": Severity.INFO,
}


class SchemathesisRunner(BaseExternalRunner):
    """Validación de contrato contra un esquema OpenAPI/Swagger.

    NO destructivo por defecto: 'safe_methods=True' restringe la ejecución a
    métodos seguros (GET/HEAD/OPTIONS) de forma consciente de la versión de
    schemathesis. Si esta versión no ofrece un flag para restringir el método,
    el runner se OMITE (skipped) en lugar de arriesgar peticiones mutadoras
    (POST/PUT/PATCH/DELETE) que el esquema pudiera declarar.
    """
    name = "schemathesis"
    binary = "schemathesis"
    SAFE_METHODS = ("GET", "HEAD", "OPTIONS")

    def __init__(self, schema_url: str | None = None, base_url: str | None = None,
                 checks: str = "all", safe_methods: bool = True,
                 max_examples: int = 50, extra_args: list[str] | None = None):
        self.schema_url = schema_url
        self.base_url = base_url
        self.checks = checks
        self.safe_methods = safe_methods
        self.max_examples = max_examples
        self.extra_args = extra_args or []

    def _resolve_binary(self) -> bool:
        if self.available():
            return True
        self.binary = "st"            # algunas instalaciones exponen 'st'
        if self.available():
            return True
        self.binary = "schemathesis"
        return False

    def _help_text(self) -> str:
        try:
            _, so, se = self._run([self.binary, "run", "--help"], timeout=30)
            return (so or "") + "\n" + (se or "")
        except Exception:
            return ""

    def _compose_args(self, schema: str, help_text: str):
        """Construye los argumentos según los flags soportados por esta versión.
        Devuelve (args, nota) o (None, motivo) si no puede garantizar solo-lectura."""
        args = [self.binary, "run", schema, "--checks", self.checks]
        if self.base_url:
            args += ["--base-url", self.base_url]
        if self.safe_methods:
            if "--include-method" in help_text:
                for m in self.SAFE_METHODS:
                    args += ["--include-method", m]
            elif "--method" in help_text or "-M" in help_text:
                args += ["-M", "GET", "-M", "HEAD"]
            else:
                return None, ("No se pudo restringir a métodos seguros (GET/HEAD/OPTIONS) en esta "
                              "versión de schemathesis; se OMITE para no enviar peticiones mutadoras. "
                              "Ejecútalo manualmente restringiendo el método tras revisarlo.")
        if self.max_examples:
            if "--max-examples" in help_text:
                args += ["--max-examples", str(self.max_examples)]
            elif "--hypothesis-max-examples" in help_text:
                args += ["--hypothesis-max-examples", str(self.max_examples)]
        args += list(self.extra_args)
        return args, ""

    def run(self, target, workdir: str) -> RunnerResult:
        if not self._resolve_binary():
            return self._skipped("no está en PATH")
        schema = self.schema_url or target.url
        args, note = self._compose_args(schema, self._help_text())
        if args is None:
            return RunnerResult(name=self.name, status=Status.SKIPPED, detail=note)
        try:
            rc, so, se = self._run(args, timeout=900)
        except Exception as e:
            return RunnerResult(name=self.name, status=Status.ERROR, detail=str(e))
        log = os.path.join(workdir, "schemathesis.log")
        open(log, "w", encoding="utf-8").write(
            "CMD: " + " ".join(args) + "\n\n" + (so or "") + "\n" + (se or ""))
        status = Status.PASS if rc == 0 else Status.WARN
        prefix = "[solo lectura] " if self.safe_methods else ""
        return RunnerResult(name=self.name, status=status, return_code=rc,
                            detail=prefix + (so or se)[-800:], raw_output_path=log)


class NucleiRunner(BaseExternalRunner):
    name = "nuclei"
    binary = "nuclei"

    def __init__(self, tags: str = "exposure,misconfig,tech,ssl", extra_args: list[str] | None = None):
        self.tags = tags
        self.extra_args = extra_args or ["-etags", "intrusive,dos,fuzz,brute,sqli,xss"]

    def run(self, target, workdir: str) -> RunnerResult:
        if not self.available():
            return self._skipped("no está en PATH")
        out_json = os.path.join(workdir, "nuclei.jsonl")
        args = ["nuclei", "-u", target.url, "-tags", self.tags,
                "-jsonl", "-o", out_json, "-rl", "5", "-c", "5",
                "-timeout", "15", "-nc", "-silent", *self.extra_args]
        try:
            rc, so, se = self._run(args, timeout=1200)
        except Exception as e:
            return RunnerResult(name=self.name, status=Status.ERROR, detail=str(e))
        findings = self._parse(out_json)
        return RunnerResult(name=self.name, status=Status.PASS, return_code=rc,
                            detail=f"{len(findings)} coincidencias", raw_output_path=out_json,
                            findings=findings)

    def _parse(self, path: str) -> list[Finding]:
        out: list[Finding] = []
        if not os.path.isfile(path):
            return out
        for i, line in enumerate(open(path, encoding="utf-8")):
            line = line.strip()
            if not line:
                continue
            try:
                j = json.loads(line)
            except Exception:
                continue
            info = j.get("info", {})
            sev = _SEV_MAP.get(str(info.get("severity", "info")).lower(), Severity.INFO)
            out.append(Finding(
                id=f"nuclei-{j.get('template-id','t')}-{i}",
                title=f"nuclei: {info.get('name', j.get('template-id',''))}",
                severity=sev, status=Status.FAIL if sev.rank >= 3 else Status.WARN,
                check="nuclei", target=str(j.get("matched-at", j.get("host", ""))),
                description=(info.get("description") or "")[:400],
                references=info.get("reference") or [],
                remediation=(info.get("remediation") or "")[:300]))
        return out


class ZapRunner(BaseExternalRunner):
    """OWASP ZAP vía zap-cli (si está) — sólo baseline/passivo por defecto."""
    name = "zap"
    binary = "zap-cli"

    def run(self, target, workdir: str) -> RunnerResult:
        if not self.available():
            return self._skipped("zap-cli no está en PATH o ZAP no está en marcha")
        return RunnerResult(name=self.name, status=Status.SKIPPED,
                            detail="ZAP disponible; ejecución activa deshabilitada por defecto (requiere ZAP daemon y "
                                   "confirmación explícita). Usar manualmente para active scan.")


class SarifImporter(BaseExternalRunner):
    """Importa hallazgos de un archivo SARIF o JSON (p. ej. de otro escáner)."""
    name = "sarif-import"
    binary = ""

    def __init__(self, path: str):
        self.path = path

    def available(self) -> bool:
        return bool(self.path) and os.path.isfile(self.path)

    def run(self, target, workdir: str) -> RunnerResult:
        if not self.available():
            return self._skipped(f"archivo no encontrado: {self.path}")
        try:
            data = json.load(open(self.path, encoding="utf-8"))
        except Exception as e:
            return RunnerResult(name=self.name, status=Status.ERROR, detail=str(e))
        findings = self._parse_sarif(data) if isinstance(data, dict) and data.get("runs") else self._parse_generic(data)
        return RunnerResult(name=self.name, status=Status.PASS,
                            detail=f"{len(findings)} hallazgos importados", findings=findings,
                            raw_output_path=self.path)

    def _parse_sarif(self, data: dict) -> list[Finding]:
        out: list[Finding] = []
        for run in data.get("runs", []):
            rules = {r.get("id"): r for r in (run.get("tool", {}).get("driver", {}).get("rules", []) or [])}
            for i, res in enumerate(run.get("results", []) or []):
                rid = res.get("ruleId", f"rule-{i}")
                level = res.get("level") or (rules.get(rid, {}).get("defaultConfiguration", {}) or {}).get("level", "warning")
                loc = ""
                locs = res.get("locations") or []
                if locs:
                    loc = ((locs[0].get("physicalLocation", {}) or {}).get("artifactLocation", {}) or {}).get("uri", "")
                out.append(Finding(
                    id=f"sarif-{rid}-{i}", title=f"{rid}",
                    severity=_SEV_MAP.get(str(level).lower(), Severity.INFO),
                    status=Status.FAIL, check="sarif-import", target=loc,
                    description=((res.get("message", {}) or {}).get("text") or "")[:400]))
        return out

    def _parse_generic(self, data) -> list[Finding]:
        out: list[Finding] = []
        items = data if isinstance(data, list) else data.get("findings", []) if isinstance(data, dict) else []
        for i, it in enumerate(items):
            if not isinstance(it, dict):
                continue
            out.append(Finding(
                id=f"import-{i}", title=str(it.get("title") or it.get("name") or f"finding-{i}"),
                severity=_SEV_MAP.get(str(it.get("severity", "info")).lower(), Severity.INFO),
                status=Status.FAIL, check="sarif-import", target=str(it.get("target") or it.get("url") or ""),
                description=str(it.get("description") or "")[:400],
                remediation=str(it.get("remediation") or "")[:300]))
        return out
