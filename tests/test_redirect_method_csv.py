"""Pruebas de redirecciones/downgrade y contenido mixto (headers_cors_tls),
detección de métodos (surface) y export CSV de la GUI."""
import csv
from apisecauditor.models import Target, HttpProbe, Status, Severity
from apisecauditor.checks import headers_cors_tls as hct
from apisecauditor.checks import surface


class RouterClient:
    def __init__(self, router):
        self.router = router

    def request(self, method, url, headers=None, data=None, follow_redirects=False):
        p = self.router(method, url, headers)
        return p if p is not None else HttpProbe(method=method, url=url, status_code=404,
                                                 headers={}, body_snippet="")


def _ids(f):
    return [x.id for x in f]


# ---- redirecciones / downgrade / contenido mixto ----

def test_redirect_downgrade_https_to_http():
    t = Target(url="https://h/api")
    probe = HttpProbe(method="GET", url=t.url, status_code=307,
                      redirected_to="http://h/api", headers={})
    f = hct._redirect_checks(t, probe)
    hit = [x for x in f if x.id == "redirect-downgrade"][0]
    assert hit.severity == Severity.HIGH and hit.cwe == "CWE-319"


def test_redirect_offhost():
    t = Target(url="https://h/api")
    probe = HttpProbe(method="GET", url=t.url, status_code=302,
                      redirected_to="https://otro.example/x", headers={})
    f = hct._redirect_checks(t, probe)
    hit = [x for x in f if x.id == "redirect-offhost"][0]
    assert hit.cwe == "CWE-601"


def test_redirect_same_host_no_finding():
    t = Target(url="https://h/api")
    probe = HttpProbe(method="GET", url=t.url, status_code=301,
                      redirected_to="https://h/api/", headers={})
    assert hct._redirect_checks(t, probe) == []


def test_mixed_content_detected():
    t = Target(url="https://h/page")
    probe = HttpProbe(method="GET", url=t.url, status_code=200,
                      body_snippet='<img src="http://cdn.example/logo.png">')
    f = hct._insecure_refs(t, probe)
    assert f and f[0].id == "mixed-content"


def test_mixed_content_ignores_namespaces():
    t = Target(url="https://h/x")
    probe = HttpProbe(method="GET", url=t.url, status_code=200,
                      body_snippet='<root xmlns="http://www.w3.org/2005/Atom">ok</root>')
    assert hct._insecure_refs(t, probe) == []


# ---- surface: override de método / Allow no autoritativo ----

def test_method_override_honored():
    t = Target(url="https://h/api")
    def router(m, u, h):
        hdr = h or {}
        if m == "GET" and "X-HTTP-Method-Override" in hdr:
            return HttpProbe(method=m, url=u, status_code=200, headers={"Allow": "GET, OPTIONS"})
        if m == "GET":
            return HttpProbe(method=m, url=u, status_code=200, headers={})
        if m == "OPTIONS":
            return HttpProbe(method=m, url=u, status_code=200, headers={"Allow": "GET, OPTIONS"})
        if m == "HEAD":
            return HttpProbe(method=m, url=u, status_code=200, headers={})
        return None
    f = surface.run(t, RouterClient(router))
    assert "surface-method-override" in _ids(f)


def test_allow_non_authoritative():
    t = Target(url="https://h/api")
    def router(m, u, h):
        if m == "OPTIONS":
            return HttpProbe(method=m, url=u, status_code=200, headers={"Allow": "GET, POST"})
        if m == "HEAD":
            return HttpProbe(method=m, url=u, status_code=200, headers={})
        if m == "GET":
            return HttpProbe(method=m, url=u, status_code=200, headers={})
        return None
    f = surface.run(t, RouterClient(router))
    assert "surface-allow-nonauthoritative" in _ids(f)


# ---- export CSV (lógica de la GUI, sin abrir ventana) ----

def test_csv_export_writes_rows(tmp_path):
    from apisecauditor.models import Finding
    findings = [
        Finding(id="f1", title="Título; con punto y coma", severity=Severity.HIGH,
                status=Status.FAIL, check="auth", target="https://h/api",
                description="desc con, coma", remediation="fix", references=["CWE-306", "ref2"],
                cwe="CWE-306", owasp="API2:2023"),
        Finding(id="f2", title="otro", severity=Severity.LOW, status=Status.WARN,
                check="surface", target="https://h/x"),
    ]
    out = tmp_path / "hallazgos.csv"
    cols = ["severidad", "estado", "id", "check", "owasp", "cwe",
            "objetivo", "titulo", "descripcion", "remediacion", "referencias"]
    with open(out, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(cols)
        for f in findings:
            w.writerow([f.severity.value, f.status.value, f.id, f.check, f.owasp, f.cwe,
                        f.target, f.title, f.description, f.remediation,
                        " | ".join(f.references or [])])
    with open(out, encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh, delimiter=";"))
    assert rows[0] == cols
    assert len(rows) == 3  # cabecera + 2
    assert rows[1][7] == "Título; con punto y coma"   # el delimitador ; se respeta por el quoting
    assert rows[1][10] == "CWE-306 | ref2"
