"""Modelos de datos tipados para api-sec-auditor."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    CRITICAL = "Crítica"
    HIGH = "Alta"
    MEDIUM = "Media"
    LOW = "Baja"
    INFO = "Informativa"

    @property
    def rank(self) -> int:
        return {"Crítica": 5, "Alta": 4, "Media": 3, "Baja": 2, "Informativa": 1}[self.value]


class Status(str, Enum):
    PASS = "pass"          # control correcto
    FAIL = "fail"          # hallazgo confirmado
    WARN = "warn"          # a revisar / por validar
    SKIPPED = "skipped"    # no aplicable / herramienta no disponible
    ERROR = "error"        # error de ejecución


@dataclass
class Target:
    """Un endpoint/API dentro del alcance autorizado."""
    url: str
    name: str = ""
    verify_tls: bool = True
    auth_header: Optional[str] = None   # valor crudo; SIEMPRE se redacta al serializar
    extra_headers: dict[str, str] = field(default_factory=dict)

    def safe(self) -> dict[str, Any]:
        from .redact import redact_headers, redact_text
        d = asdict(self)
        d["auth_header"] = "***REDACTED***" if self.auth_header else None
        d["extra_headers"] = redact_headers(self.extra_headers)
        d["url"] = redact_text(self.url)
        return d


@dataclass
class HttpProbe:
    """Resultado crudo de una petición (ya redactado para evidencia)."""
    method: str
    url: str
    status_code: Optional[int] = None
    latency_ms: Optional[float] = None
    reason: str = ""
    redirected_to: Optional[str] = None
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)  # Set-Cookie crudos (valor redactado, atributos intactos)
    body_snippet: str = ""
    error: Optional[str] = None
    tls_verified: Optional[bool] = None   # True=verificado OK, False=canal sin verificar, None=n/a
    tls_error: Optional[str] = None        # motivo clasificado si la verificación TLS falló


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    status: Status
    check: str
    target: str                       # url redactada
    description: str = ""
    evidence: list[HttpProbe] = field(default_factory=list)
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cwe: str = ""
    owasp: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["status"] = self.status.value
        return d


@dataclass
class RunnerResult:
    name: str
    status: Status
    detail: str = ""
    return_code: Optional[int] = None
    findings: list[Finding] = field(default_factory=list)
    raw_output_path: Optional[str] = None


@dataclass
class AuditSummary:
    scope: list[str]
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: str = ""
    targets: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    runners: list[RunnerResult] = field(default_factory=list)
    tool_version: str = ""

    def counts(self) -> dict[str, int]:
        c = {s.value: 0 for s in Severity}
        for f in self.findings:
            if f.status in (Status.FAIL, Status.WARN):
                c[f.severity.value] += 1
        return c

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "tool_version": self.tool_version,
            "counts": self.counts(),
            "targets": self.targets,
            "findings": [f.to_dict() for f in self.findings],
            "runners": [
                {"name": r.name, "status": r.status.value, "detail": r.detail,
                 "return_code": r.return_code, "raw_output_path": r.raw_output_path,
                 "findings": [f.to_dict() for f in r.findings]}
                for r in self.runners
            ],
        }
