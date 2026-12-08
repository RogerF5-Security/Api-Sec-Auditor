"""Pruebas del runner base: subprocess con shell=False, redacción de salida,
y comportamiento 'skipped' cuando el binario no existe (mock de shutil.which)."""
import subprocess
from apisecauditor.runners.base import BaseExternalRunner
from apisecauditor.runners.external import NucleiRunner
from apisecauditor.models import Status
from apisecauditor.redact import MASK


class _Runner(BaseExternalRunner):
    name = "dummy"
    binary = "dummy-bin"


def test_available_false_when_binary_missing(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda b: None)
    assert _Runner().available() is False


def test_available_true_when_binary_present(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda b: "/usr/bin/dummy-bin")
    assert _Runner().available() is True


def test_run_uses_shell_false_and_redacts(monkeypatch):
    captured = {}

    class _Proc:
        returncode = 0
        stdout = "Authorization: Bearer SECRET1234567890 ok"
        stderr = ""

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return _Proc()

    monkeypatch.setattr(subprocess, "run", fake_run)
    rc, so, se = _Runner()._run(["dummy-bin", "--flag"], timeout=5)
    assert rc == 0
    # nunca shell=True
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == 5
    # encoding fijado a utf-8 (evita UnicodeDecodeError con cp1252 en Windows)
    assert captured["kwargs"]["encoding"] == "utf-8"
    assert captured["kwargs"]["errors"] == "replace"
    assert isinstance(captured["args"], list)
    # salida redactada
    assert "SECRET1234567890" not in so
    assert MASK in so


def test_run_decodes_utf8_output_without_crashing():
    """Un binario real que emite UTF-8 no debe romper la decodificación."""
    import sys
    r = _Runner()
    rc, so, se = r._run(
        [sys.executable, "-c",
         "import sys; sys.stdout.buffer.write('café ✓ €'.encode('utf-8'))"],
        timeout=15)
    assert rc == 0
    assert "café" in so and "€" in so


def test_nuclei_skipped_when_not_available(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda b: None)
    res = NucleiRunner().run(target=None, workdir=".")
    assert res.status == Status.SKIPPED


def test_skipped_helper():
    res = _Runner()._skipped("no está")
    assert res.status == Status.SKIPPED
    assert "dummy-bin" in res.detail
