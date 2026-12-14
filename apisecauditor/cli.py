"""CLI de api-sec-auditor.

Orquesta una auditoría defensiva de APIs:
  1) carga configuración (YAML/JSON) con objetivos, alcance y runners,
  2) valida el alcance (allowlist de hosts) ANTES de tocar nada,
  3) ejecuta checks pasivos/no destructivos por objetivo,
  4) ejecuta runners externos opcionales (si sus binarios están disponibles),
  5) genera un reporte HTML autocontenido + JSON.

Seguridad:
  - TLS verificado por defecto; --insecure sólo a petición explícita del auditor.
  - Secretos (Authorization/Bearer/API keys/cookies) redactados en toda evidencia.
  - subprocess con lista de argumentos y shell=False (en runners).
  - Sin rutinas de explotación ni DoS. Uso sólo en auditorías autorizadas.
"""
from __future__ import annotations
import argparse
import json
import os
import sys
from datetime import datetime, timezone

from ._version import __version__
from .models import Target, AuditSummary, Status
from .scope import Scope, ScopeError
from .http_client import HttpClient, host_of
from .checks import run_all
from . import reporter


def _load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if path.lower().endswith((".yaml", ".yml")):
        try:
            import yaml
        except ImportError:
            sys.exit("ERROR: falta PyYAML para leer YAML. Instala 'pyyaml' o usa un config .json.")
        return yaml.safe_load(text) or {}
    return json.loads(text)


def _build_targets(cfg: dict) -> list[Target]:
    targets: list[Target] = []
    for t in cfg.get("targets", []):
        if isinstance(t, str):
            targets.append(Target(url=t))
            continue
        targets.append(Target(
            url=t["url"],
            name=t.get("name", ""),
            verify_tls=t.get("verify_tls", True),
            auth_header=t.get("auth_header"),
            extra_headers=t.get("extra_headers", {}) or {},
        ))
    return targets


def _build_scope(cfg: dict, targets: list[Target], auto_scope: bool) -> Scope:
    allowed = list(cfg.get("allowed_hosts", []) or [])
    if auto_scope and not allowed:
        allowed = sorted({host_of(t.url) for t in targets if host_of(t.url)})
    return Scope(allowed_hosts=allowed, allow_private=cfg.get("allow_private", True))


def _build_runners(cfg: dict, sarif_paths: list[str]):
    """Instancia runners externos según config. Import perezoso para no exigir binarios."""
    from .runners import (PostmanRunner, SchemathesisRunner, NucleiRunner,
                          ZapRunner, SarifImporter, GraphwoofRunner, JwtToolRunner)
    runners = []
    rc = cfg.get("runners", {}) or {}
    if rc.get("postman", {}).get("enabled"):
        p = rc["postman"]
        runners.append(PostmanRunner(collection=p.get("collection"),
                                     environment=p.get("environment"),
                                     extra_args=p.get("extra_args")))
    if rc.get("schemathesis", {}).get("enabled"):
        s = rc["schemathesis"]
        runners.append(SchemathesisRunner(schema_url=s.get("schema_url"),
                                          base_url=s.get("base_url"),
                                          checks=s.get("checks", "all"),
                                          safe_methods=s.get("safe_methods", True),
                                          max_examples=s.get("max_examples", 50),
                                          extra_args=s.get("extra_args")))
    if rc.get("nuclei", {}).get("enabled"):
        n = rc["nuclei"]
        runners.append(NucleiRunner(tags=n.get("tags", "exposure,misconfig,tech,ssl"),
                                    extra_args=n.get("extra_args")))
    if rc.get("zap", {}).get("enabled"):
        runners.append(ZapRunner())
    if rc.get("graphw00f", {}).get("enabled"):
        g = rc["graphw00f"]
        runners.append(GraphwoofRunner(script=g.get("script"), python=g.get("python"),
                                       timeout=g.get("timeout", 60), extra_args=g.get("extra_args")))
    if rc.get("jwt_tool", {}).get("enabled"):
        j = rc["jwt_tool"]
        runners.append(JwtToolRunner(script=j.get("script"), python=j.get("python"),
                                     token=j.get("token"), timeout=j.get("timeout", 60)))
    for sp in sarif_paths:
        runners.append(SarifImporter(path=sp))
    for sp in (rc.get("sarif_import", []) or []):
        runners.append(SarifImporter(path=sp))
    return runners


def run_audit(cfg: dict, args) -> AuditSummary:
    targets = _build_targets(cfg)
    if not targets:
        sys.exit("ERROR: la configuración no define 'targets'.")

    scope = _build_scope(cfg, targets, auto_scope=args.auto_scope)

    # Gate de alcance: validar TODOS los objetivos antes de emitir una sola petición.
    for t in targets:
        try:
            scope.check_url(t.url)
        except ScopeError as e:
            sys.exit(f"ERROR DE ALCANCE: {e}\n"
                     f"Hosts autorizados: {scope.allowed or '(ninguno)'}\n"
                     f"Usa --auto-scope o define 'allowed_hosts' sólo con activos autorizados.")

    summary = AuditSummary(scope=scope.allowed, tool_version=__version__)
    selected = args.checks.split(",") if args.checks else None

    for t in targets:
        verify = t.verify_tls and not args.insecure
        client = HttpClient(timeout=args.timeout, verify_tls=verify)
        summary.targets.append(t.safe())
        findings = run_all(t, client, selected)
        summary.findings.extend(findings)

    # Runners externos (opcionales). workdir para salidas crudas.
    runners = _build_runners(cfg, args.sarif or [])
    if runners:
        workdir = args.workdir or os.path.join(os.getcwd(), "asa-output")
        os.makedirs(workdir, exist_ok=True)
        primary = targets[0]
        for r in runners:
            res = r.run(primary, workdir)
            summary.runners.append(res)
            summary.findings.extend(res.findings)

    summary.finished_at = datetime.now(timezone.utc).isoformat()
    return summary


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="api-sec-auditor",
        description="Auditor defensivo de APIs (no destructivo). Sólo uso autorizado.")
    p.add_argument("-c", "--config", required=True, help="Config YAML/JSON con targets y alcance.")
    p.add_argument("-o", "--output", default="reporte_api.html", help="Ruta del reporte HTML.")
    p.add_argument("--json", dest="json_out", default=None, help="Ruta opcional del volcado JSON.")
    p.add_argument("--md", "--markdown", dest="md_out", default=None,
                   help="Ruta opcional del informe formal en Markdown.")
    p.add_argument("--checks", default=None,
                   help="Lista de checks a ejecutar separados por coma "
                        "(availability,headers_cors_tls,auth,surface,api_posture). Por defecto: todos.")
    p.add_argument("--timeout", type=float, default=15.0, help="Timeout HTTP por petición (s).")
    p.add_argument("--insecure", action="store_true",
                   help="Desactiva verificación TLS (SÓLO a petición explícita del auditor).")
    p.add_argument("--auto-scope", action="store_true",
                   help="Deriva la allowlist de los hosts de los propios targets.")
    p.add_argument("--sarif", action="append",
                   help="Importa hallazgos de un archivo SARIF/JSON (repetible).")
    p.add_argument("--workdir", default=None, help="Directorio para salidas crudas de runners.")
    p.add_argument("-V", "--version", action="version", version=f"api-sec-auditor {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not os.path.isfile(args.config):
        sys.exit(f"ERROR: no existe el config: {args.config}")
    cfg = _load_config(args.config)

    if args.insecure:
        print("[!] TLS SIN VERIFICAR (--insecure). Úsalo sólo si el auditor lo autoriza.",
              file=sys.stderr)

    summary = run_audit(cfg, args)

    html = reporter.render(summary)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(html)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(summary.to_dict(), fh, ensure_ascii=False, indent=2)

    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(reporter.render_markdown(summary))

    c = summary.counts()
    n_find = sum(1 for f in summary.findings if f.status in (Status.FAIL, Status.WARN))
    print(f"[+] Auditoría completa. Objetivos: {len(summary.targets)} · "
          f"Hallazgos (fail/warn): {n_find} "
          f"[C:{c['Crítica']} A:{c['Alta']} M:{c['Media']} B:{c['Baja']} I:{c['Informativa']}]")
    print(f"[+] Reporte HTML: {os.path.abspath(args.output)}")
    if args.json_out:
        print(f"[+] JSON:        {os.path.abspath(args.json_out)}")
    if args.md_out:
        print(f"[+] Markdown:    {os.path.abspath(args.md_out)}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
