"""Pruebas de redacción de secretos: lo crítico para no filtrar credenciales."""
from apisecauditor.redact import (redact_text, redact_headers, redact_obj,
                                  _redact_cookie_value, MASK)


def test_bearer_token_redacted():
    out = redact_text("Authorization: Bearer abcdef0123456789XYZ")
    assert "abcdef0123456789XYZ" not in out
    assert MASK in out


def test_jwt_redacted():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlX2hlcmU"
    out = redact_text(f"token={jwt}")
    assert jwt not in out
    assert MASK in out


def test_api_key_in_json_redacted():
    out = redact_text('{"api_key": "SECRETVALUE123", "x": 1}')
    assert "SECRETVALUE123" not in out
    assert MASK in out


def test_credentials_in_url_redacted():
    out = redact_text("https://user:supersecret@host.local/path")
    assert "supersecret" not in out
    assert "user:" in out  # el usuario se conserva, la contraseña no


def test_aws_key_redacted():
    out = redact_text("key AKIAIOSFODNN7EXAMPLE end")
    assert "AKIAIOSFODNN7EXAMPLE" not in out


def test_sensitive_headers_fully_masked():
    h = redact_headers({"Authorization": "Bearer xyz", "X-Api-Key": "k123", "Accept": "application/json"})
    assert h["Authorization"] == MASK
    assert h["X-Api-Key"] == MASK
    assert h["Accept"] == "application/json"  # no sensible, intacto


def test_cookie_value_masked_attributes_preserved():
    v = "session=deadbeefvalue; Path=/; HttpOnly; Secure; SameSite=None"
    out = _redact_cookie_value(v)
    assert "deadbeefvalue" not in out
    assert "session=" in out and MASK in out
    # atributos imprescindibles para la auditoría se conservan
    for attr in ("HttpOnly", "Secure", "SameSite=None", "Path=/"):
        assert attr in out


def test_set_cookie_header_preserves_flags():
    h = redact_headers({"Set-Cookie": "id=abc123; Secure; HttpOnly"})
    assert "abc123" not in h["Set-Cookie"]
    assert "Secure" in h["Set-Cookie"] and "HttpOnly" in h["Set-Cookie"]


def test_redact_obj_recursive():
    obj = {"password": "p", "nested": {"token": "t", "ok": "value"}, "list": ["Bearer abcdefgh12345678"]}
    out = redact_obj(obj)
    assert out["password"] == MASK
    assert out["nested"]["token"] == MASK
    assert out["nested"]["ok"] == "value"
    assert MASK in out["list"][0]


def test_redact_text_handles_none_and_empty():
    assert redact_text(None) == ""
    assert redact_text("") == ""
