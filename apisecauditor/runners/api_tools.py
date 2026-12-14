"""Conectores para dos herramientas específicas de APIs del arsenal, integradas
como runners (sin copiar su código fuente: frontera de proceso).

  - graphw00f (BSD-3, dolevf): fingerprint del motor GraphQL + detección de
    introspección. Sólo reconocimiento pasivo (GET/POST de introspección de
    lectura); no envía mutaciones ni payloads de explotación.

  - jwt_tool (GPLv3, ticarpi): se invoca EXCLUSIVAMENTE en modo de decodificación
    local del token de prueba (análisis estructural). NUNCA se le pasan
    -t/-M/-X/-S/-T/-I/-C: no envía peticiones al objetivo, no forja ni manipula
    tokens, no realiza ataques. El acoplamiento es por subprocess (frontera de
    proceso), de modo que la licencia GPLv3 de jwt_tool no afecta a este código.

Ambos corren con su propio intérprete (el .venv de cada herramienta si existe) y,
si no se localizan, devuelven 'skipped' limpio sin romper la auditoría.
"""
from __future__ import annotations
import configparser
import os
import re
import sys
from pathlib import Path

from .base import BaseExternalRunner
from ..models import RunnerResult, Status, Finding, Severity, HttpProbe
from ..redact import redact_text

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(s: str) -> str:
    return _ANSI.sub("", s or "")


def _arsenal_root() -> Path:
    """Raíz del arsenal: .../API-Audit (padre de api-sec-auditor).

    api_tools.py vive en .../API-Audit/api-sec-auditor/apisecauditor/runners/,
    por lo que la raíz es parents[3]."""
    return Path(__file__).resolve().parents[3]


def _venv_python(tool_dir: Path) -> str | None:
    rel = "Scripts/python.exe" if os.name == "nt" else "bin/python"
    cand = tool_dir / ".venv" / rel
    return str(cand) if cand.is_file() else None


def _write_log(path: str, args: list[str], stdout: str, stderr: str) -> None:
    """Vuelca el comando y la salida al log, redactando secretos (el token/Bearer
    puede ir en los argumentos: se enmascara antes de escribir)."""
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("CMD: " + redact_text(" ".join(args)) + "\n\n")
            fh.write(_strip_ansi(stdout or "") + "\n" + _strip_ansi(stderr or ""))
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# graphw00f — fingerprint de motor GraphQL (BSD-3)
# --------------------------------------------------------------------------- #
_DEFAULT_GQL_PATHS = [
    "/graphql", "/graphql/", "/api/graphql", "/v1/graphql", "/v2/graphql",
    "/graphql/console", "/graphql-api", "/query", "/api", "/gql",
]


class GraphwoofRunner(BaseExternalRunner):
    name = "graphw00f"
    binary = ""  # no se localiza por PATH, sino por script + intérprete propio

    def __init__(self, script: str | None = None, python: str | None = None,
                 timeout: int = 60, extra_args: list[str] | None = None):
        self.script = script
        self.python = python
        self.timeout = int(timeout)
        self.extra_args = extra_args or []

    def _resolve(self) -> tuple[str, str | None]:
        script = self.script or os.environ.get("APISECAUDITOR_GRAPHW00F")
        tool_dir = _arsenal_root() / "graphw00f"
        if not script and (tool_dir / "main.py").is_file():
            script = str(tool_dir / "main.py")
        python = self.python or _venv_python(tool_dir) or sys.executable
        return python, script

    def available(self) -> bool:
        _, script = self._resolve()
        return bool(script) and os.path.isfile(script)

    def _wordlist(self, target_url: str, workdir: str) -> str:
        from urllib.parse import urlparse
        path = urlparse(target_url).path or "/"
        entries, seen = [], set()
        for p in [path, *_DEFAULT_GQL_PATHS]:
            if p and p not in seen:
                seen.add(p)
                entries.append(p)
        wl = os.path.join(workdir, "graphw00f_paths.txt")
        with open(wl, "w", encoding="utf-8") as fh:
            fh.write("\n".join(entries) + "\n")
        return wl

    def run(self, target, workdir: str) -> RunnerResult:
        python, script = self._resolve()
        if not script:
            return self._skipped("no se encontró graphw00f/main.py (ni APISECAUDITOR_GRAPHW00F)")
        from urllib.parse import urlparse
        p = urlparse(target.url)
        origin = f"{p.scheme}://{p.netloc}"
        out_csv = os.path.join(workdir, "graphw00f.csv")
        wl = self._wordlist(target.url, workdir)
        # -d detect (evita la rama interactiva de check()), -f fingerprint, -o CSV.
        args = [python, script, "-d", "-f", "-t", origin, "-w", wl,
                "-o", out_csv, "-T", str(self.timeout)]
        if target.auth_header:
            args += ["-H", f"Authorization: {target.auth_header}"]
        for k, v in (target.extra_headers or {}).items():
            args += ["-H", f"{k}: {v}"]
        args += self.extra_args
        try:
            rc, so, se = self._run(args, timeout=self.timeout + 45)
        except Exception as e:
            return RunnerResult(name=self.name, status=Status.ERROR, detail=str(e))
        log = os.path.join(workdir, "graphw00f.log")
        _write_log(log, args, so, se)
        findings, detail = self._parse(so, out_csv, target)
        return RunnerResult(name=self.name, status=Status.PASS, return_code=rc,
                            detail=detail, raw_output_path=log, findings=findings)

    def _parse(self, stdout: str, csv_path: str, target) -> tuple[list[Finding], str]:
        text = _strip_ansi(stdout or "")
        engine = None
        m = re.search(r"Discovered GraphQL Engine:\s*\(([^)]+)\)", text)
        if m:
            engine = m.group(1).strip()
        ref = (re.search(r"Attack Surface Matrix:\s*(\S+)", text) or [None, ""])[1] \
            if re.search(r"Attack Surface Matrix:\s*(\S+)", text) else ""
        techs = ""
        mt = re.search(r"Technologies:\s*(.+)", text)
        if mt:
            techs = mt.group(1).strip()
        found_at = ""
        mf = re.search(r"Found GraphQL at\s*(\S+)", text)
        if mf:
            found_at = mf.group(1).strip()
        # CSV de respaldo: url,detected_engine,timestamp
        if not engine and os.path.isfile(csv_path):
            try:
                lines = [l.strip() for l in open(csv_path, encoding="utf-8") if l.strip()]
                if len(lines) >= 2:
                    cols = lines[1].split(",")
                    if len(cols) >= 2 and cols[1] and cols[1].lower() != "none":
                        engine = cols[1]
            except Exception:
                pass

        detected = bool(engine) or ("Found GraphQL" in text)
        if not detected:
            return [], "sin endpoint GraphQL detectado"

        where = found_at or target.url
        ev = HttpProbe(method="GraphQL", url=redact_text(where),
                       body_snippet=_strip_ansi(text)[-600:])
        if engine:
            desc = (f"graphw00f identificó el motor GraphQL '{engine}' en {where}. "
                    "Reconocimiento (fingerprint pasivo): conviene revisar la superficie de "
                    "ataque conocida de ese motor y confirmar que la introspección está "
                    "deshabilitada en producción.")
            if techs:
                desc += f" Tecnologías: {techs}."
            refs = [ref] if ref else []
            return [Finding(
                id=f"graphw00f-engine-{re.sub(r'[^a-z0-9]+', '-', engine.lower())}",
                title=f"Motor GraphQL identificado por fingerprint: {engine}",
                severity=Severity.LOW, status=Status.WARN, check="graphw00f",
                target=where, evidence=[ev], owasp="API9:2023", cwe="CWE-200",
                description=desc, references=refs,
                remediation="Endurecer según el motor identificado; deshabilitar la introspección "
                            "pública y restringir el esquema a consumidores autorizados.")], \
                f"motor detectado: {engine}"
        return [Finding(
            id="graphw00f-endpoint", title="Endpoint GraphQL detectado (motor no identificado)",
            severity=Severity.INFO, status=Status.WARN, check="graphw00f",
            target=where, evidence=[ev], owasp="API9:2023", cwe="CWE-200",
            description=f"Se detectó un endpoint GraphQL en {where}; el fingerprint no identificó el "
                        "motor. Revisar introspección y superficie de la API GraphQL.",
            remediation="Deshabilitar la introspección pública; restringir el esquema.")], \
            "endpoint GraphQL detectado"


# --------------------------------------------------------------------------- #
# jwt_tool — decodificación/análisis estructural LOCAL del token de prueba (GPLv3)
# --------------------------------------------------------------------------- #
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*$")
_JWT_VERSION = "2.3.0"


class JwtToolRunner(BaseExternalRunner):
    name = "jwt_tool"
    binary = ""

    def __init__(self, script: str | None = None, python: str | None = None,
                 token: str | None = None, timeout: int = 60):
        self.script = script
        self.python = python
        self.token = token
        self.timeout = int(timeout)

    def _resolve(self) -> tuple[str, str | None]:
        script = self.script or os.environ.get("APISECAUDITOR_JWT_TOOL")
        tool_dir = _arsenal_root() / "jwt_tool"
        if not script and (tool_dir / "jwt_tool.py").is_file():
            script = str(tool_dir / "jwt_tool.py")
        python = self.python or _venv_python(tool_dir) or sys.executable
        return python, script

    def available(self) -> bool:
        _, script = self._resolve()
        return bool(script) and os.path.isfile(script)

    def _extract_token(self, target) -> str | None:
        tok = self.token
        if not tok and getattr(target, "auth_header", None):
            ah = target.auth_header.strip()
            tok = ah.split()[-1] if " " in ah else ah
        if tok and _JWT_RE.match(tok.strip()):
            return tok.strip()
        return None

    def _ensure_config(self) -> None:
        """Siembra un ~/.jwt_tool/jwtconf.ini válido si no existe.

        jwt_tool genera su config en el primer uso, pero su createConfig() escribe
        líneas de comentario como claves con ':' que el configparser de Python 3.12+
        rechaza (InvalidWriteError), dejando la herramienta inservible. Escribimos
        aquí un INI equivalente SIN esas líneas (no se modifica el upstream)."""
        home = os.path.expanduser("~/.jwt_tool")
        cfg_path = os.path.join(home, "jwtconf.ini")
        # Reescribe sólo si falta o está roto/incompleto (p. ej. un jwtconf.ini
        # truncado por el createConfig() de jwt_tool al fallar en Python 3.12+).
        # Nunca clobbea un config válido y completo que el auditor haya ajustado.
        _required = {"crypto", "customising", "services", "input", "argvals"}
        if os.path.isfile(cfg_path):
            try:
                existing = configparser.ConfigParser()
                existing.read(cfg_path)
                ok = (_required.issubset(set(existing.sections()))
                      and existing.get("services", "jwt_tool_version", fallback="") == _JWT_VERSION)
                if ok:
                    return
            except Exception:
                pass  # ilegible -> se reescribe
        try:
            os.makedirs(home, exist_ok=True)
        except Exception:
            return
        cfg = configparser.ConfigParser(allow_no_value=True)
        cfg.optionxform = str
        cfg["crypto"] = {
            "pubkey": os.path.join(home, "jwttool_custom_public_RSA.pem"),
            "privkey": os.path.join(home, "jwttool_custom_private_RSA.pem"),
            "ecpubkey": os.path.join(home, "jwttool_custom_public_EC.pem"),
            "ecprivkey": os.path.join(home, "jwttool_custom_private_EC.pem"),
            "jwks": os.path.join(home, "jwttool_custom_jwks.json"),
        }
        cfg["customising"] = {
            "useragent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) jwt_tool",
            "jwks_kid": "jwt_tool",
        }
        cfg["services"] = {
            "jwt_tool_version": _JWT_VERSION, "proxy": "False", "redir": "True",
            "jwksloc": "", "jwksdynamic": "", "httplistener": "",
        }
        cfg["input"] = {
            "wordlist": "jwt-common.txt", "commonHeaders": "common-headers.txt",
            "commonPayloads": "common-payloads.txt",
        }
        cfg["argvals"] = {k: "" for k in (
            "sigType", "targetUrl", "cookies", "key", "keyList", "keyFile",
            "headerLoc", "payloadclaim", "headerclaim", "payloadvalue",
            "headervalue", "canaryvalue", "header", "exploitType", "scanMode",
            "reqMode", "postData", "resCode", "resSize", "resContent")}
        cfg["argvals"]["rate"] = "0"
        try:
            with open(cfg_path, "w", encoding="utf-8") as fh:
                cfg.write(fh)
        except Exception:
            pass

    def run(self, target, workdir: str) -> RunnerResult:
        python, script = self._resolve()
        if not script:
            return self._skipped("no se encontró jwt_tool/jwt_tool.py (ni APISECAUDITOR_JWT_TOOL)")
        token = self._extract_token(target)
        if not token:
            return RunnerResult(name=self.name, status=Status.SKIPPED,
                                detail="sin JWT de prueba en el objetivo (auth_header). "
                                       "Provee un Bearer para el análisis estructural.")
        self._ensure_config()
        # Decodificación local: SOLO el token. Sin -t/-M/-X/-S/-T/-I/-C.
        args = [python, script, token]
        try:
            rc, so, se = self._run(args, timeout=self.timeout)
        except Exception as e:
            return RunnerResult(name=self.name, status=Status.ERROR, detail=str(e))
        log = os.path.join(workdir, "jwt_tool.log")
        _write_log(log, args, so, se)
        findings, detail = self._parse(so, target)
        # jwt_tool devuelve rc=1 incluso tras una decodificación correcta; el éxito
        # se determina por haber podido decodificar (findings), no por el código.
        status = Status.PASS if findings else Status.WARN
        return RunnerResult(name=self.name, status=status, return_code=rc,
                            detail=detail, raw_output_path=log, findings=findings)

    def _parse(self, stdout: str, target) -> tuple[list[Finding], str]:
        text = _strip_ansi(stdout or "")
        if "Decoded Token Values" not in text:
            return [], "no se pudo decodificar el token"
        alg = ""
        ma = re.search(r"\balg\s*=\s*\"?([A-Za-z0-9]+)\"?", text)
        if ma:
            alg = ma.group(1)
        # nombres de claims del payload (líneas '[+] <claim> = ...')
        claims: list[str] = []
        in_payload = False
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("Token payload values"):
                in_payload = True
                continue
            if in_payload:
                mc = re.match(r"\[\+\]\s*([A-Za-z0-9_\-]+)\s*=", s)
                if mc:
                    claims.append(mc.group(1))
                elif s and not s.startswith("[") and "=" not in s and ":" not in s:
                    break
        expired = bool(re.search(r"expired|has expired|EXPIRED", text))
        # evidencia: volcado decodificado (ya redactado por base; recortado)
        ev = HttpProbe(method="JWT", url="(token de prueba)",
                       body_snippet=redact_text(text)[:600])
        resumen = (f"Algoritmo: {alg or 'desconocido'}. "
                   f"Claims del payload: {', '.join(claims) or '(ninguno legible)'}. "
                   + ("El token aparece EXPIRADO. " if expired else ""))
        detail = f"alg={alg or '?'}, {len(claims)} claim(s)" + (", expirado" if expired else "")
        return [Finding(
            id="jwt_tool-decode",
            title="jwt_tool: análisis estructural del JWT de prueba",
            severity=Severity.INFO, status=Status.WARN, check="jwt_tool",
            target=getattr(target, "url", ""), evidence=[ev],
            owasp="API2:2023", cwe="CWE-345",
            description="Decodificación local (no destructiva, sin peticiones al objetivo ni forja de "
                        "tokens) del JWT de prueba con jwt_tool. " + resumen
                        + "Complementa el análisis nativo de autenticación (alg=none, exp, confusión "
                        "de algoritmo) con el inventario de claims del token provisto por el auditor.",
            remediation="Verificar que el servidor fije el algoritmo esperado, valide 'exp' y no acepte "
                        "alg=none ni confusión RS→HS.")], detail
