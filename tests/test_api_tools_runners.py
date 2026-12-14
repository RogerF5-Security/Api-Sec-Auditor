"""Pruebas de los runners de herramientas de API (graphw00f, jwt_tool).

Se prueban los parsers y la lógica de soporte sin red ni binarios: salida
canónica inyectada y HOME temporal para el sembrado de jwtconf.ini.
"""
import os
import configparser

from apisecauditor.models import Target, Status, Severity
from apisecauditor.runners import GraphwoofRunner, JwtToolRunner


# --------------------------- graphw00f ------------------------------------- #
GRAPHW00F_HIT = (
    "\x1b[92m[*] Discovered GraphQL Engine: (Apollo)\n"
    "[!] Attack Surface Matrix: https://github.com/dolevf/graphw00f/blob/main/docs/apollo.md\n"
    "[!] Technologies: JavaScript, Node.js\n"
    "[!] Homepage: https://www.apollographql.com\x1b[0m\n[*] Completed.\n"
)


def test_graphw00f_parse_engine(tmp_path):
    r = GraphwoofRunner()
    t = Target(url="https://api.example.test/graphql")
    findings, detail = r._parse(GRAPHW00F_HIT, str(tmp_path / "nope.csv"), t)
    assert len(findings) == 1
    f = findings[0]
    assert "Apollo" in f.title
    assert f.owasp == "API9:2023"
    assert f.status == Status.WARN and f.severity == Severity.LOW
    assert any("apollo.md" in r_ for r_ in f.references)
    assert "Apollo" in detail


def test_graphw00f_parse_csv_fallback(tmp_path):
    csv = tmp_path / "g.csv"
    csv.write_text("url,detected_engine,timestamp\napi.example.test,hasura,2026-12-14\n",
                   encoding="utf-8")
    r = GraphwoofRunner()
    t = Target(url="https://api.example.test/v1/graphql")
    findings, _ = r._parse("[!] Found GraphQL.\n", str(csv), t)
    assert len(findings) == 1 and "hasura" in findings[0].title.lower()


def test_graphw00f_parse_nothing(tmp_path):
    r = GraphwoofRunner()
    t = Target(url="https://api.example.test/")
    findings, detail = r._parse("[x] Could not find GraphQL anywhere.\n",
                                str(tmp_path / "nope.csv"), t)
    assert findings == [] and "sin" in detail


# ----------------------------- jwt_tool ------------------------------------ #
JWT_DECODE = (
    "=====================\nDecoded Token Values:\n=====================\n"
    "\nToken header values:\n[+] alg = \"HS256\"\n[+] typ = \"JWT\"\n"
    "\nToken payload values:\n[+] sub = \"1234\"\n[+] name = \"test\"\n[+] admin = True\n"
)


def test_jwt_tool_parse_decode():
    r = JwtToolRunner()
    t = Target(url="https://api.example.test/v1/me")
    findings, detail = r._parse(JWT_DECODE, t)
    assert len(findings) == 1
    f = findings[0]
    assert f.owasp == "API2:2023" and f.severity == Severity.INFO
    assert "HS256" in f.description
    for claim in ("sub", "name", "admin"):
        assert claim in f.description
    assert "HS256" in detail


def test_jwt_tool_extract_token():
    r = JwtToolRunner()
    good = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
    assert r._extract_token(Target(url="u", auth_header=f"Bearer {good}")) == good
    assert r._extract_token(Target(url="u", auth_header="Basic dXNlcjpwYXNz")) is None
    assert r._extract_token(Target(url="u")) is None


def test_jwt_tool_seed_config(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    r = JwtToolRunner()
    r._ensure_config()
    cfg_path = os.path.join(os.path.expanduser("~/.jwt_tool"), "jwtconf.ini")
    assert os.path.isfile(cfg_path)
    cfg = configparser.ConfigParser()
    cfg.read(cfg_path)
    for sec in ("crypto", "customising", "services", "input", "argvals"):
        assert sec in cfg.sections()
    assert cfg.get("services", "jwt_tool_version") == "2.3.0"


def test_jwt_tool_reseeds_truncated_config(tmp_path, monkeypatch):
    """Un jwtconf.ini truncado (como el que deja el createConfig roto) se reescribe."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    home = os.path.expanduser("~/.jwt_tool")
    os.makedirs(home, exist_ok=True)
    bad = os.path.join(home, "jwtconf.ini")
    with open(bad, "w", encoding="utf-8") as fh:
        fh.write("[crypto]\npubkey = x\n\n[services]\njwt_tool_version = 2.3.0\n")
    JwtToolRunner()._ensure_config()
    cfg = configparser.ConfigParser()
    cfg.read(bad)
    assert {"crypto", "customising", "services", "input", "argvals"}.issubset(set(cfg.sections()))
