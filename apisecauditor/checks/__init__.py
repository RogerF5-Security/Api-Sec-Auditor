"""Registro de checks defensivos. Cada check recibe (target, client) y
devuelve list[Finding]. Ninguno realiza explotación ni DoS."""
from __future__ import annotations
from ..models import Target, Finding
from ..http_client import HttpClient
from . import availability, headers_cors_tls, auth, surface, api_posture

CHECKS = [
    ("availability", availability.run),
    ("headers_cors_tls", headers_cors_tls.run),
    ("auth", auth.run),
    ("surface", surface.run),
    ("api_posture", api_posture.run),
]


def run_all(target: Target, client: HttpClient, selected: list[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for name, fn in CHECKS:
        if selected and name not in selected:
            continue
        try:
            out.extend(fn(target, client))
        except Exception as e:  # un check que falla no detiene la auditoría
            from ..models import Severity, Status
            out.append(Finding(
                id=f"{name}-error", title=f"Error en check {name}",
                severity=Severity.INFO, status=Status.ERROR, check=name,
                target=target.url, description=f"{type(e).__name__}: {e}"))
    return out
