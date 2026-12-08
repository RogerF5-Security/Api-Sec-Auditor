"""Reporte HTML autocontenido (sin dependencias en tiempo de visualización)."""
from __future__ import annotations
import html
import json
from .models import AuditSummary, Severity, Status

_SEV_COLOR = {"Crítica": "#b00020", "Alta": "#d84315", "Media": "#b8860b",
              "Baja": "#1f5f9e", "Informativa": "#607d8b"}
_STATUS_BADGE = {"fail": "#d84315", "warn": "#b8860b", "pass": "#2e7d32",
                 "skipped": "#9e9e9e", "error": "#b00020", "info": "#607d8b"}


# Cobertura OWASP API Security Top 10 (2023): (código, título, nota de cobertura del tool)
OWASP_API_2023 = [
    ("API1:2023", "Broken Object Level Authorization (BOLA)",
     "Indicador por validar (requiere credenciales de 2 perfiles)"),
    ("API2:2023", "Broken Authentication",
     "Parcial: auth sin credencial, JWT (alg/exp/confusión), token en URL, cookies"),
    ("API3:2023", "Broken Object Property Level Authorization",
     "Parcial: datos sensibles (contraseña/secreto/PAN/SSN) en el cuerpo; el resto requiere esquema/credenciales"),
    ("API4:2023", "Unrestricted Resource Consumption",
     "Parcial: ausencia de cabeceras de límite (rate limiting)"),
    ("API5:2023", "Broken Function Level Authorization (BFLA)",
     "Indicador por validar (requiere credenciales de 2 perfiles)"),
    ("API6:2023", "Unrestricted Access to Sensitive Business Flows",
     "Fuera del alcance automático (análisis de negocio)"),
    ("API7:2023", "Server Side Request Forgery (SSRF)",
     "Indicador por validar: parámetro con URL/host (no se prueba el sink activamente)"),
    ("API8:2023", "Security Misconfiguration",
     "Cubierto: cabeceras/CORS/TLS, métodos, errores verbosos, endpoints de gestión, caché"),
    ("API9:2023", "Improper Inventory Management",
     "Parcial: versión en ruta, documentación/esquema expuesto, introspección GraphQL"),
    ("API10:2023", "Unsafe Consumption of APIs",
     "No evaluable desde el exterior"),
]


def _api_item(f) -> str | None:
    """Asigna un hallazgo a un ítem OWASP API Top 10 2023 por su etiqueta o su check/id."""
    o = f.owasp or ""
    if o.startswith("API") and ":" in o:
        return o.split()[0]
    cid, chk = f.id or "", f.check or ""
    if chk == "auth":
        return "API2:2023"
    if cid.startswith(("tls-", "hdr-", "cors-", "surface-methods", "surface-trace")):
        return "API8:2023"
    if cid.startswith(("surface-doc", "surface-openapi", "surface-graphql")):
        return "API9:2023"
    return None


def _owasp_coverage_rows(findings) -> str:
    agg: dict[str, list] = {code: [] for code, _, _ in OWASP_API_2023}
    for f in findings:
        if f.status not in (Status.FAIL, Status.WARN):
            continue
        item = _api_item(f)
        if item in agg:
            agg[item].append(f)
    rows = []
    for code, title, note in OWASP_API_2023:
        fs = agg[code]
        worst = max((f.severity.rank for f in fs), default=0)
        wl = next((s for s in Severity if s.rank == worst), None)
        sev_txt = (f"<span class='sev' style='color:{_SEV_COLOR.get(wl.value)}'>&#9679;</span> {_esc(wl.value)}"
                   if wl else "—")
        rows.append(
            f"<tr><td><b>{_esc(code)}</b></td><td>{_esc(title)}</td>"
            f"<td class='muted'>{_esc(note)}</td>"
            f"<td style='text-align:center'>{len(fs)}</td><td>{sev_txt}</td></tr>")
    return "".join(rows)


def _esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _probe_html(p) -> str:
    rows = "".join(
        f"<div><span class='k'>{_esc(k)}:</span> {_esc(v)}</div>"
        for k, v in list(p.get("headers", {}).items())[:12])
    body = _esc((p.get("body_snippet") or "")[:300])
    err = p.get("error")
    meta = (f"<b>{_esc(p.get('method'))}</b> {_esc(p.get('url'))} "
            f"→ <b>{_esc(p.get('status_code'))}</b> {_esc(p.get('reason'))} "
            f"({_esc(p.get('latency_ms'))} ms)")
    if p.get("redirected_to"):
        meta += f" ↪ {_esc(p.get('redirected_to'))}"
    if p.get("tls_verified") is False:
        te = p.get("tls_error") or "verificación desactivada"
        meta += f" <span style='color:#b8860b'>⚠ TLS no verificado: {_esc(te)}</span>"
    if err:
        meta += f" <span style='color:#b00020'>[{_esc(err)}]</span>"
    return (f"<div class='probe'>{meta}"
            f"<div class='hdrs'>{rows}</div>"
            + (f"<pre class='body'>{body}</pre>" if body else "") + "</div>")


def render(summary: AuditSummary) -> str:
    d = summary.to_dict()
    counts = d["counts"]
    chips = "".join(
        f"<span class='chip' style='background:{_SEV_COLOR[s]}'>{s}: {counts[s]}</span>"
        for s in ["Crítica", "Alta", "Media", "Baja", "Informativa"])

    findings = sorted(summary.findings, key=lambda f: (-f.severity.rank, f.status.value))
    rows = []
    for i, f in enumerate(findings):
        ev = "".join(_probe_html(p.__dict__ if hasattr(p, "__dict__") else p) for p in f.evidence)
        refs = "".join(f"<li>{_esc(r)}</li>" for r in f.references)
        rows.append(f"""
<tr class="frow" data-sev="{_esc(f.severity.value)}" data-status="{_esc(f.status.value)}">
  <td><span class='badge' style='background:{_STATUS_BADGE.get(f.status.value,'#607d8b')}'>{_esc(f.status.value)}</span></td>
  <td><span class='sev' style='color:{_SEV_COLOR.get(f.severity.value)}'>&#9679;</span> {_esc(f.severity.value)}</td>
  <td>{_esc(f.id)}</td>
  <td><b>{_esc(f.title)}</b><div class='muted'>{_esc(f.check)} · {_esc(f.owasp)} {_esc(f.cwe)}</div>
      <div class='target'>{_esc(f.target)}</div></td>
  <td>
    <div>{_esc(f.description)}</div>
    {('<div class="ev-toggle" onclick="this.nextElementSibling.classList.toggle(\'show\')">▸ Evidencia</div><div class="ev">'+ev+'</div>') if ev else ''}
    {('<div class="rem"><b>Remediación:</b> '+_esc(f.remediation)+'</div>') if f.remediation else ''}
    {('<ul class="refs">'+refs+'</ul>') if refs else ''}
  </td>
</tr>""")

    # estado por endpoint (target)
    tgt_rows = []
    for t in d["targets"]:
        url = t.get("url", "")
        tf = [f for f in findings if f.target and (url.split("://")[-1][:30] in f.target or f.target in url)]
        worst = max((f.severity.rank for f in tf if f.status in (Status.FAIL, Status.WARN)), default=0)
        wl = next((s for s in Severity if s.rank == worst), None)
        tgt_rows.append(
            f"<tr><td>{_esc(t.get('name') or '')}</td><td class='target'>{_esc(url)}</td>"
            f"<td>{_esc(wl.value) if wl else '—'}</td><td>{len(tf)}</td></tr>")

    coverage_rows = _owasp_coverage_rows(summary.findings)

    runners = "".join(
        f"<tr><td>{_esc(r['name'])}</td><td>{_esc(r['status'])}</td>"
        f"<td>{_esc(r.get('detail',''))[:200]}</td><td>{len(r.get('findings',[]))}</td></tr>"
        for r in d["runners"])

    data_json = _esc(json.dumps(d, ensure_ascii=False))
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>api-sec-auditor — Reporte</title>
<style>
*{{box-sizing:border-box}} body{{font-family:Segoe UI,Arial,sans-serif;margin:0;color:#1a1a1a;background:#f5f6f8}}
header{{background:#1a2332;color:#fff;padding:18px 28px}} header h1{{margin:0;font-size:20px}}
header .sub{{color:#9fb0c3;font-size:13px;margin-top:4px}}
main{{max-width:1150px;margin:0 auto;padding:22px}}
.card{{background:#fff;border:1px solid #e3e6ea;border-radius:8px;padding:16px 20px;margin-bottom:18px}}
h2{{font-size:15px;color:#b00020;border-bottom:2px solid #f0d6d6;padding-bottom:6px}}
.chip{{display:inline-block;color:#fff;border-radius:14px;padding:3px 12px;font-size:12px;margin:3px 4px;font-weight:600}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #eef0f2;vertical-align:top}}
th{{background:#fafbfc;font-size:12px;color:#555}}
.badge{{color:#fff;border-radius:4px;padding:2px 8px;font-size:11px;font-weight:700;text-transform:uppercase}}
.muted{{color:#888;font-size:11px}} .target{{color:#1f5f9e;font-size:11px;word-break:break-all}}
.ev-toggle{{color:#1f5f9e;cursor:pointer;font-size:12px;margin-top:6px}}
.ev{{display:none;margin-top:6px}} .ev.show{{display:block}}
.probe{{background:#0d1117;color:#c9d1d9;font-family:Consolas,monospace;font-size:11px;padding:8px;border-radius:6px;margin:4px 0}}
.probe .k{{color:#79c0ff}} .probe .body{{color:#8b949e;white-space:pre-wrap;margin:4px 0 0}}
.rem{{background:#f0f7f0;border-left:3px solid #2e7d32;padding:6px 10px;margin-top:6px;font-size:12px}}
.refs{{font-size:11px;color:#1f5f9e}} .sev{{font-size:14px}}
.filters button{{border:1px solid #ccc;background:#fff;border-radius:16px;padding:4px 12px;margin:2px;cursor:pointer;font-size:12px}}
.filters button.active{{background:#1a2332;color:#fff;border-color:#1a2332}}
.foot{{color:#888;font-size:11px;text-align:center;margin:20px}}
</style></head><body>
<header><h1>api-sec-auditor — Reporte de Auditoría de APIs</h1>
<div class="sub">Generado: {_esc(d['finished_at'] or d['started_at'])} · v{_esc(d['tool_version'])} · Alcance: {_esc(', '.join(d['scope']))}</div></header>
<main>
<div class="card"><h2>Resumen Ejecutivo</h2>
<p>Auditoría defensiva (sin explotación) de {len(d['targets'])} objetivo(s). Conteo de hallazgos (fail/warn) por severidad:</p>
<div>{chips}</div></div>

<div class="card"><h2>Estado por Endpoint</h2>
<table><thead><tr><th>Nombre</th><th>URL</th><th>Severidad máx.</th><th>Hallazgos</th></tr></thead>
<tbody>{''.join(tgt_rows)}</tbody></table></div>

<div class="card"><h2>Cobertura OWASP API Security Top 10 (2023)</h2>
<p class="muted">Mapa de lo que evalúa esta auditoría automática no destructiva. Los ítems marcados
"por validar" o "no evaluable" requieren credenciales de prueba, el esquema OpenAPI/Postman o
análisis manual.</p>
<table><thead><tr><th>Ítem</th><th>Categoría</th><th>Cobertura del tool</th><th>Hallazgos</th><th>Severidad máx.</th></tr></thead>
<tbody>{coverage_rows}</tbody></table></div>

<div class="card"><h2>Hallazgos</h2>
<div class="filters">
  <button class="active" onclick="flt(this,'all')">Todos</button>
  <button onclick="flt(this,'Crítica')">Crítica</button>
  <button onclick="flt(this,'Alta')">Alta</button>
  <button onclick="flt(this,'Media')">Media</button>
  <button onclick="flt(this,'Baja')">Baja</button>
  <button onclick="flt(this,'Informativa')">Informativa</button>
</div>
<table><thead><tr><th>Estado</th><th>Severidad</th><th>ID</th><th>Hallazgo</th><th>Detalle / Evidencia / Remediación</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>

<div class="card"><h2>Herramientas Externas</h2>
<table><thead><tr><th>Runner</th><th>Estado</th><th>Detalle</th><th>Hallazgos</th></tr></thead>
<tbody>{runners or '<tr><td colspan=4 class=muted>Ninguna ejecutada.</td></tr>'}</tbody></table></div>

<div class="foot">api-sec-auditor — uso exclusivo en auditorías autorizadas. Evidencia con secretos redactados.</div>
</main>
<script id="data" type="application/json">{data_json}</script>
<script>
function flt(btn,sev){{
  document.querySelectorAll('.filters button').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.frow').forEach(r=>{{
    r.style.display=(sev==='all'||r.dataset.sev===sev)?'':'none';
  }});
}}
</script>
</body></html>"""
