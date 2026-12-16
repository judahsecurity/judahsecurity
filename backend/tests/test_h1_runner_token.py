"""h1 (ARTEX f30b1c27): refuse an unexpanded shell command or variable as a token."""

import importlib.util
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import Settings, unexpanded_shell_text

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"
GOOD_KEY = "k" * 48
LITERAL = "$(openssl rand -hex 32)"


def _load(name, alias, monkeypatch, **env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    spec = importlib.util.spec_from_file_location(alias, _DIR / name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("value,bad", [
    (LITERAL, True), ("${PROBE_TOKEN}", True), ("`openssl rand -hex 32`", True),
    ("a" * 48, False), ("", False), ("ab$cd", False),
])
def test_detector(value, bad):
    assert unexpanded_shell_text(value) is bad


def test_settings_refuse_unexpanded_runner_token_without_echoing_it():
    with pytest.raises(ValidationError) as err:
        Settings(SECRET_KEY=GOOD_KEY, AGENT_PROBE_RUNNER_TOKEN=LITERAL)
    text = str(err.value)
    assert "AGENT_PROBE_RUNNER_TOKEN" in text and "unexpanded shell command" in text
    assert LITERAL not in text
    ok = Settings(SECRET_KEY=GOOD_KEY, AGENT_PROBE_RUNNER_TOKEN="t" * 32)
    assert ok.AGENT_PROBE_RUNNER_TOKEN == "t" * 32


def test_settings_refuse_unexpanded_secret_key():
    with pytest.raises(ValidationError, match="unexpanded shell command"):
        Settings(SECRET_KEY="$(openssl rand -hex 32)-padding-to-be-long-enough")


def test_runner_refuses_to_start(monkeypatch):
    runner = _load("runner.py", "probe_runner_h1", monkeypatch, PROBE_RUNNER_TOKEN=LITERAL)
    with pytest.raises(SystemExit) as stop:
        runner.main()
    assert "PROBE_RUNNER_TOKEN" in str(stop.value) and LITERAL not in str(stop.value)


def test_egress_refuses_to_start(monkeypatch):
    egress = _load("egress.py", "probe_egress_h1", monkeypatch,
                   PROBE_RELAY_TOKEN="${RELAY}", PROBE_RUNNER_TOKEN="r" * 32)
    with pytest.raises(SystemExit) as stop:
        egress.main()
    assert "PROBE_RELAY_TOKEN" in str(stop.value) and "${RELAY}" not in str(stop.value)
