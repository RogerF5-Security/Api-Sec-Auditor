"""Superficie: métodos HTTP permitidos (OPTIONS), exposición de documentación/
esquemas (swagger/openapi/graphql), y validación básica de esquema OpenAPI."""
from __future__ import annotations
import json
from urllib.parse import urljoin, urlparse
from ..models import Target, Finding, Severity, Status

RISKY_METHODS = {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}
DOC_PATHS = [
    "/openapi.json", "/swagger.json", "/swagger/v1/swagger.json", "/v2/api-docs",
    "/swagger-ui.html", "/swagger-ui/", "/api-docs", "/docs", "/redoc",
    "/.well-known/openapi.json", "/graphql", "/graphiql", "/altair",
]


def _hdrs(t):
    h = dict(t.extra_headers)
    if t.auth_header:
        h["Authorization"] = t.auth_header
    return h


def _base(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


_GQL_INTROSPECTION = json.dumps(
    {"query": "query{__schema{queryType{name}}}"})


def _graphql_introspection(client, target, url: str) -> list[Finding]:
    """Envía la consulta de introspección estándar (solo lectura). Si el servicio
    devuelve el esquema, la introspección está habilitada públicamente."""
    h = {**_hdrs(target), "Content-Type": "application/json", "Accept": "application/json"}
    p = client.request("POST", url, headers=h, data=_GQL_INTROSPECTION)
    if p.error or p.status_code != 200:
        return []
    body = (p.body_snippet or "").lower()
    if "__schema" not in body and "querytype" not in body:
        return []
    return [Finding(
        id="surface-graphql-introspection", title="Introspección GraphQL habilitada",
        severity=Severity.MEDIUM, status=Status.WARN, check="surface",
        target=url, evidence=[p], owasp="A05:2025", cwe="CWE-200",
        description="El endpoint responde a la consulta de introspección (__schema) y revela el "
                    "esquema completo (tipos, campos, mutaciones). Facilita el reconocimiento de la "
                    "superficie y de operaciones sensibles.",
        remediation="Deshabilitar la introspección en producción o restringirla a redes/roles de "
                    "confianza.")]


def run(target: Target, client) -> list[Finding]:
    out: list[Finding] = []

    # 1) Métodos permitidos
    opt = client.request("OPTIONS", target.url, headers=_hdrs(target))
    allow = ""
    for k, v in opt.headers.items():
        if k.lower() == "allow":
            allow = v
    methods: set[str] = set()
    if allow:
        methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
        risky = sorted(methods & RISKY_METHODS)
        out.append(Finding(
            id="surface-methods", title=f"Métodos permitidos: {allow}",
            severity=Severity.MEDIUM if risky else Severity.INFO,
            status=Status.WARN if risky else Status.PASS, check="surface",
            target=target.url, evidence=[opt], owasp="A05:2025", cwe="CWE-650",
            description=("Métodos de riesgo expuestos: " + ", ".join(risky)) if risky
                        else "Conjunto de métodos acotado.",
            remediation="Restringir a los métodos estrictamente necesarios." if risky else ""))
        if "TRACE" in methods:
            out.append(Finding(
                id="surface-trace", title="Método TRACE habilitado",
                severity=Severity.LOW, status=Status.FAIL, check="surface",
                target=target.url, evidence=[opt], owasp="A05:2025", cwe="CWE-16",
                description="TRACE puede habilitar Cross-Site Tracing.",
                remediation="Deshabilitar TRACE."))

    # 1b) Métodos reales (no confiar sólo en Allow). Pruebas SEGURAS únicamente:
    #     GET baseline, HEAD, y un override benigno (X-HTTP-Method-Override: OPTIONS).
    #     Nunca se envía un verbo mutador ni un override a un verbo peligroso.
    baseline = client.request("GET", target.url, headers=_hdrs(target))
    ov = client.request("GET", target.url,
                        headers={**_hdrs(target), "X-HTTP-Method-Override": "OPTIONS"})
    if not ov.error and not baseline.error and ov.status_code is not None:
        base_allow = any(k.lower() == "allow" for k in baseline.headers)
        ov_allow = any(k.lower() == "allow" for k in ov.headers)
        if (ov.status_code != baseline.status_code) or (ov_allow and not base_allow):
            out.append(Finding(
                id="surface-method-override", title="El servicio honra X-HTTP-Method-Override",
                severity=Severity.MEDIUM, status=Status.WARN, check="surface",
                target=target.url, evidence=[baseline, ov], owasp="A05:2025", cwe="CWE-650",
                description="La respuesta cambia al enviar X-HTTP-Method-Override (probado de forma benigna "
                            "con OPTIONS). INDICADOR por validar: un atacante podría forzar verbos peligrosos "
                            "(PUT/DELETE) mediante override aunque estén bloqueados en el borde. El tool no "
                            "prueba verbos mutadores.",
                remediation="Deshabilitar el soporte de X-HTTP-Method-Override salvo necesidad; aplicar la "
                            "autorización por el método efectivo en el servidor."))
    head = client.request("HEAD", target.url, headers=_hdrs(target))
    if allow and not head.error and head.status_code in (200, 204, 301, 302, 401, 403) \
            and "HEAD" not in methods:
        out.append(Finding(
            id="surface-allow-nonauthoritative", title="La cabecera Allow no es autoritativa",
            severity=Severity.INFO, status=Status.WARN, check="surface",
            target=target.url, evidence=[opt, head], owasp="A05:2025", cwe="CWE-16",
            description=f"HEAD responde {head.status_code} pero no figura en Allow ('{allow}'). El Allow "
                        "anunciado puede no reflejar los métodos realmente atendidos; validar la matriz de "
                        "métodos directamente en el servidor.",
            remediation="Asegurar que Allow refleje los métodos realmente soportados y que los no previstos "
                        "devuelvan 405."))

    # 2) Exposición de documentación/esquemas
    base = _base(target.url)
    gql_candidates: set[str] = set()
    if "graphql" in urlparse(target.url).path.lower():
        gql_candidates.add(target.url)
    for path in DOC_PATHS:
        url = urljoin(base + "/", path.lstrip("/"))
        p = client.request("GET", url, headers=_hdrs(target))
        # Un endpoint GraphQL suele responder 200/400 a un GET sin query.
        if "graphql" in path and not p.error and p.status_code in (200, 400):
            gql_candidates.add(url)
        if p.error or p.status_code not in (200, 401):
            continue
        body = (p.body_snippet or "")
        looks_spec = any(k in body.lower() for k in ('"openapi"', '"swagger"', "paths", "__schema", "graphiql", "swagger-ui"))
        if p.status_code == 200 and looks_spec:
            is_graphql = "graphql" in path or "__schema" in body.lower() or "graphiql" in body.lower()
            out.append(Finding(
                id=f"surface-doc-{path.strip('/').replace('/','-') or 'root'}",
                title=f"Documentación/esquema de API expuesto: {path}",
                severity=Severity.LOW if not is_graphql else Severity.MEDIUM,
                status=Status.WARN, check="surface", target=url, evidence=[p],
                owasp="A05:2025", cwe="CWE-200",
                description="Especificación/consola de API accesible. Reduce el coste de reconocimiento "
                            + ("(GraphQL: revisar introspección)." if is_graphql else "."),
                remediation="Restringir el acceso a la documentación/esquema en producción "
                            "(red de confianza o autenticación); deshabilitar introspección GraphQL pública."))

    # 2b) Introspección GraphQL (consulta de solo lectura __schema; sin mutaciones)
    for gurl in gql_candidates:
        out.extend(_graphql_introspection(client, target, gurl))

    # 3) Validación básica de un esquema OpenAPI si el propio target lo es
    first = client.request("GET", target.url, headers=_hdrs(target))
    if not first.error and first.status_code == 200 and first.body_snippet.strip().startswith("{"):
        try:
            doc = json.loads(first.body_snippet)
            if isinstance(doc, dict) and (doc.get("openapi") or doc.get("swagger")):
                issues = []
                if "paths" not in doc:
                    issues.append("falta 'paths'")
                comps = doc.get("components", {}) or {}
                if not comps.get("securitySchemes") and not doc.get("security"):
                    issues.append("no declara esquemas de seguridad (securitySchemes/security)")
                out.append(Finding(
                    id="surface-openapi-schema", title="El objetivo expone una especificación OpenAPI",
                    severity=Severity.LOW, status=Status.WARN if issues else Status.INFO,
                    check="surface", target=target.url, evidence=[first], owasp="A05:2025", cwe="CWE-200",
                    description="Especificación OpenAPI accesible directamente"
                                + (". Observaciones: " + "; ".join(issues) if issues else "."),
                    remediation="No exponer la especificación públicamente si no es necesario; "
                                "declarar esquemas de seguridad en el OpenAPI."))
        except Exception:
            pass
    return out
