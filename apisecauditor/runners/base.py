"""Interfaz base para orquestar herramientas externas de forma segura y uniforme.
subprocess con lista de argumentos y shell=False, timeout, captura de salida."""
from __future__ import annotations
import shutil
import subprocess
from ..models import RunnerResult, Status
from ..redact import redact_text


class BaseExternalRunner:
    name = "base"
    binary = ""            # nombre del ejecutable en PATH

    def available(self) -> bool:
        return bool(self.binary) and shutil.which(self.binary) is not None

    def _run(self, args: list[str], timeout: int = 300, cwd: str | None = None) -> tuple[int, str, str]:
        """Ejecuta un binario externo de forma segura. Devuelve (rc, stdout, stderr) redactados."""
        # encoding/errors fijados: en Windows text=True usaría cp1252 y fallaría
        # al decodificar salida UTF-8 de los binarios (nuclei, schemathesis, ...).
        proc = subprocess.run(
            args, shell=False, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            # stdin cerrado: ningún binario externo debe poder quedarse esperando
            # entrada interactiva (p. ej. jwt_tool / graphw00f) y colgar la auditoría.
            stdin=subprocess.DEVNULL,
            timeout=timeout, cwd=cwd, check=False,
        )
        return proc.returncode, redact_text(proc.stdout or ""), redact_text(proc.stderr or "")

    def run(self, target, workdir: str) -> RunnerResult:  # pragma: no cover - override
        return RunnerResult(name=self.name, status=Status.SKIPPED, detail="No implementado.")

    def _skipped(self, why: str) -> RunnerResult:
        return RunnerResult(name=self.name, status=Status.SKIPPED,
                            detail=f"{self.binary or self.name} no disponible: {why}")
