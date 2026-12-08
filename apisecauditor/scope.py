"""Validación de alcance autorizado. Un objetivo sólo se audita si su host está
en la allowlist. Evita tocar infraestructura de terceros/proveedores por error."""
from __future__ import annotations
import fnmatch
from .http_client import host_of


class ScopeError(Exception):
    pass


class Scope:
    def __init__(self, allowed_hosts: list[str], allow_private: bool = True):
        self.allowed = [h.strip().lower() for h in allowed_hosts if h.strip()]
        self.allow_private = allow_private

    def host_allowed(self, host: str) -> bool:
        host = host.lower()
        for pat in self.allowed:
            if host == pat or fnmatch.fnmatch(host, pat):
                return True
        return False

    def check_url(self, url: str) -> None:
        host = host_of(url)
        if not host:
            raise ScopeError(f"URL sin host válido: {url}")
        if not self.allowed:
            raise ScopeError("Alcance vacío: define 'allowed_hosts' en la configuración.")
        if not self.host_allowed(host):
            raise ScopeError(
                f"FUERA DE ALCANCE: '{host}'. Añádelo explícitamente a 'allowed_hosts' "
                f"sólo si cuentas con autorización escrita para ese activo.")
