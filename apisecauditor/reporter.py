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


METHODOLOGY_ES = (
    "Evaluación automática NO destructiva: sólo métodos seguros (GET/OPTIONS/HEAD) y "
    "consultas de lectura; sin explotación, fuzzing ofensivo ni DoS. Verificaciones: "
    "disponibilidad, cabeceras/CORS/TLS, autenticación y sesiones, superficie (métodos, "
    "documentación/esquemas, introspección GraphQL) y postura de API alineada a OWASP API "
    "Security Top 10 (2023). Apoyo opcional en runners externos no destructivos "
    "(schemathesis sólo-lectura, nuclei no intrusivo, graphw00f fingerprint GraphQL, "
    "jwt_tool decodificación local del token, importación SARIF). Toda la evidencia se "
    "presenta con los secretos (tokens, credenciales, cookies) redactados."
)
LIMITATIONS_ES = (
    "Los hallazgos marcados «por validar» (p. ej. BOLA/BFLA, SSRF, confusión de algoritmo "
    "en JWT) requieren credenciales de dos perfiles, el esquema de la API o pruebas "
    "controladas en entorno autorizado; no se confirman de forma automática y no deben "
    "elevarse a vulnerabilidad sin esa verificación."
)


def _principal_risks(findings, limit: int = 5):
    """Hallazgos accionables (fail/warn) ordenados por severidad; los 'limit' peores."""
    actionable = [f for f in findings if f.status in (Status.FAIL, Status.WARN)]
    actionable.sort(key=lambda f: (-f.severity.rank, 0 if f.status == Status.FAIL else 1, f.title))
    return actionable[:limit]


def _owasp_coverage_data(findings):
    """Agrega hallazgos fail/warn por ítem OWASP API 2023. Devuelve lista de
    (code, title, note, n, peor_severidad_valor|None)."""
    agg: dict[str, list] = {code: [] for code, _, _ in OWASP_API_2023}
    for f in findings:
        if f.status not in (Status.FAIL, Status.WARN):
            continue
        item = _api_item(f)
        if item in agg:
            agg[item].append(f)
    out = []
    for code, title, note in OWASP_API_2023:
        fs = agg[code]
        worst = max((f.severity.rank for f in fs), default=0)
        wl = next((s for s in Severity if s.rank == worst), None)
        out.append((code, title, note, len(fs), wl.value if wl else None))
    return out


# --------------------------------------------------------------------------- #
#  Reporte Markdown formal (para entrega / control de versiones / conversión)
# --------------------------------------------------------------------------- #
def _mdcell(s) -> str:
    """Sanea una celda de tabla Markdown: sin saltos de línea ni pipes crudos."""
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ").strip()


def _md_evidence(probe: dict) -> list[str]:
    out: list[str] = []
    meta = f"{probe.get('method')} {probe.get('url')}"
    sc = probe.get("status_code")
    if sc is not None:
        meta += f"  ->  HTTP {sc} {probe.get('reason') or ''}".rstrip()
    if probe.get("latency_ms") is not None:
        meta += f"  ({probe.get('latency_ms')} ms)"
    out.append(meta)
    if probe.get("redirected_to"):
        out.append(f"  -> redirige a: {probe.get('redirected_to')}")
    if probe.get("tls_verified") is False:
        out.append(f"  [!] TLS no verificado: {probe.get('tls_error') or 'sin detalle'}")
    if probe.get("error"):
        out.append(f"  error: {probe.get('error')}")
    hdrs = probe.get("headers") or {}
    for k, v in list(hdrs.items())[:10]:
        out.append(f"  {k}: {v}")
    body = (probe.get("body_snippet") or "").strip()
    if body:
        out.append("  cuerpo (fragmento):")
        for bl in body.splitlines()[:10]:
            out.append("    " + bl)
    return out


def render_markdown(summary: AuditSummary) -> str:
    d = summary.to_dict()
    counts = d["counts"]
    findings = sorted(summary.findings,
                      key=lambda f: (-f.severity.rank,
                                     0 if f.status == Status.FAIL else 1, f.id))
    L: list[str] = []
    L.append("# Informe de Auditoría de Seguridad de APIs")
    L.append("")
    L.append(f"- **Herramienta:** api-sec-auditor v{d['tool_version']}")
    L.append(f"- **Generado:** {d['finished_at'] or d['started_at']}")
    L.append(f"- **Ventana de evaluación:** {d['started_at']} → {d['finished_at'] or '(en curso)'}")
    L.append(f"- **Alcance (hosts autorizados):** {', '.join(d['scope']) or '(no definido)'}")
    L.append(f"- **Objetivos evaluados:** {len(d['targets'])}")
    L.append("")
    L.append("> Uso exclusivo en auditorías autorizadas. Evidencia con secretos redactados. "
             "Herramienta no destructiva (sin explotación ni DoS).")
    L.append("")

    # 1. Resumen ejecutivo
    L.append("## 1. Resumen ejecutivo")
    L.append("")
    n_act = sum(1 for f in summary.findings if f.status in (Status.FAIL, Status.WARN))
    L.append(f"Auditoría defensiva de {len(d['targets'])} objetivo(s). Se identificaron "
             f"**{n_act} hallazgo(s)** accionables (confirmados o por validar), distribuidos así:")
    L.append("")
    L.append("| Severidad | Crítica | Alta | Media | Baja | Informativa |")
    L.append("|---|---|---|---|---|---|")
    L.append(f"| Hallazgos | {counts['Crítica']} | {counts['Alta']} | {counts['Media']} "
             f"| {counts['Baja']} | {counts['Informativa']} |")
    L.append("")
    risks = _principal_risks(summary.findings)
    if risks:
        L.append("**Riesgos principales:**")
        L.append("")
        for f in risks:
            estado = "confirmado" if f.status == Status.FAIL else "por validar"
            L.append(f"- **[{f.severity.value}]** {f.title} — `{f.target}` "
                     f"({f.owasp or 's/OWASP'}, {estado})")
        L.append("")

    # 2. Alcance y metodología
    L.append("## 2. Alcance y metodología")
    L.append("")
    L.append("**Objetivos:**")
    L.append("")
    L.append("| Nombre | URL |")
    L.append("|---|---|")
    for t in d["targets"]:
        L.append(f"| {_mdcell(t.get('name') or '—')} | {_mdcell(t.get('url'))} |")
    L.append("")
    L.append(f"**Metodología.** {METHODOLOGY_ES}")
    L.append("")
    L.append(f"**Limitaciones.** {LIMITATIONS_ES}")
    L.append("")

    # 3. Resumen de hallazgos
    L.append("## 3. Resumen de hallazgos")
    L.append("")
    L.append("| ID | Severidad | Estado | Check | OWASP | Objetivo | Título |")
    L.append("|---|---|---|---|---|---|---|")
    for f in findings:
        L.append(f"| {_mdcell(f.id)} | {_mdcell(f.severity.value)} | {_mdcell(f.status.value)} "
                 f"| {_mdcell(f.check)} | {_mdcell(f.owasp)} | {_mdcell(f.target)} "
                 f"| {_mdcell(f.title)} |")
    if not findings:
        L.append("| — | — | — | — | — | — | (sin hallazgos) |")
    L.append("")

    # 4. Cobertura OWASP API 2023
    L.append("## 4. Cobertura OWASP API Security Top 10 (2023)")
    L.append("")
    L.append("| Ítem | Categoría | Cobertura del tool | Hallazgos | Sev. máx. |")
    L.append("|---|---|---|---|---|")
    for code, title, note, n, sev in _owasp_coverage_data(summary.findings):
        L.append(f"| {code} | {_mdcell(title)} | {_mdcell(note)} | {n} | {sev or '—'} |")
    L.append("")

    # 5. Detalle técnico
    L.append("## 5. Detalle técnico de hallazgos")
    L.append("")
    if not findings:
        L.append("_No se registraron hallazgos._")
        L.append("")
    for f in findings:
        L.append(f"### [{f.severity.value}] {f.id} — {f.title}")
        L.append("")
        L.append(f"- **Estado:** {f.status.value}")
        L.append(f"- **Severidad:** {f.severity.value}")
        L.append(f"- **Check:** {f.check}")
        if f.owasp:
            L.append(f"- **OWASP API 2023:** {f.owasp}")
        if f.cwe:
            L.append(f"- **CWE:** {f.cwe}")
        L.append(f"- **Objetivo/método:** {f.target}")
        L.append("")
        L.append(f"**Descripción.** {f.description or '(sin descripción)'}")
        L.append("")
        if f.evidence:
            L.append("**Evidencia (redactada):**")
            L.append("")
            L.append("```")
            for i, p in enumerate(f.evidence, 1):
                probe = p.__dict__ if hasattr(p, "__dict__") else p
                L.append(f"[{i}] " + "\n".join(_md_evidence(probe)))
            L.append("```")
            L.append("")
        if f.remediation:
            L.append(f"**Remediación.** {f.remediation}")
            L.append("")
        if f.references:
            L.append("**Referencias:** " + ", ".join(str(r) for r in f.references))
            L.append("")

    # 6. Runners externos
    L.append("## 6. Herramientas externas (runners)")
    L.append("")
    if d["runners"]:
        L.append("| Runner | Estado | Detalle | Hallazgos |")
        L.append("|---|---|---|---|")
        for r in d["runners"]:
            L.append(f"| {_mdcell(r['name'])} | {_mdcell(r['status'])} "
                     f"| {_mdcell((r.get('detail') or '')[:160])} | {len(r.get('findings', []))} |")
    else:
        L.append("_Ningún runner externo ejecutado._")
    L.append("")
    L.append("---")
    L.append("")
    L.append("_api-sec-auditor — uso exclusivo en auditorías autorizadas. "
             "Evidencia con secretos redactados._")
    L.append("")
    return "\n".join(L)


def render(summary: AuditSummary) -> str:
    d = summary.to_dict()
    counts = d["counts"]
    chips = "".join(
        f"<span class='chip' style='background:{_SEV_COLOR[s]}'>{s}: {counts[s]}</span>"
        for s in ["Crítica", "Alta", "Media", "Baja", "Informativa"])

    findings = sorted(summary.findings, key=lambda f: (-f.severity.rank, f.status.value))

    # Riesgos principales (para el resumen ejecutivo)
    risks = _principal_risks(summary.findings)
    risks_html = ""
    if risks:
        items = "".join(
            f"<li><span class='sev' style='color:{_SEV_COLOR.get(f.severity.value)}'>&#9679;</span> "
            f"<b>[{_esc(f.severity.value)}]</b> {_esc(f.title)} "
            f"<span class='muted'>({_esc(f.owasp) or 's/OWASP'} · "
            f"{'confirmado' if f.status.value == 'fail' else 'por validar'})</span> "
            f"<div class='target'>{_esc(f.target)}</div></li>"
            for f in risks)
        risks_html = f"<p style='margin-bottom:4px'><b>Riesgos principales:</b></p><ul>{items}</ul>"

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
<div>{chips}</div>
{risks_html}</div>

<div class="card"><h2>Alcance y Metodología</h2>
<p><b>Ventana:</b> {_esc(d['started_at'])} → {_esc(d['finished_at'] or '(en curso)')}</p>
<p><b>Metodología.</b> {_esc(METHODOLOGY_ES)}</p>
<p class="muted"><b>Limitaciones.</b> {_esc(LIMITATIONS_ES)}</p></div>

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
