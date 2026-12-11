"""A self-hosted Interactsh server keeps OOB callbacks in-house."""

import pytest

from app.services import interactsh_service as ish


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("AEGIS_INTERACTSH_SERVER", "AEGIS_INTERACTSH_TOKEN",
                 "AEGIS_INTERACTSH_REQUIRE_SELF_HOSTED", "AEGIS_INTERACTSH_RPC_ENABLED"):
        monkeypatch.delenv(name, raising=False)


def _self_hosted(monkeypatch, token="s3cret"):
    monkeypatch.setenv("AEGIS_INTERACTSH_SERVER", "oast.example.com")
    if token:
        monkeypatch.setenv("AEGIS_INTERACTSH_TOKEN", token)


# --- server resolution ------------------------------------------------------


def test_public_default_is_unchanged():
    assert ish.resolve_server(None, None) == (None, None, None)
    assert ish.resolve_server("oast.fun", None) == ("oast.fun", None, None)


def test_configured_server_and_token_always_win(monkeypatch):
    _self_hosted(monkeypatch)
    assert ish.resolve_server(None, None) == ("oast.example.com", "s3cret", None)
    # the same server, spelled as a URL, is accepted; a caller token is ignored
    assert ish.resolve_server("https://OAST.example.com/", "model-token") == (
        "oast.example.com", "s3cret", None)


def test_a_different_server_is_refused_when_self_hosted(monkeypatch):
    _self_hosted(monkeypatch)
    server, token, error = ish.resolve_server("attacker.example", None)
    assert server is None and token is None and "own Interactsh server" in error


def test_public_servers_refused_when_required(monkeypatch):
    monkeypatch.setenv("AEGIS_INTERACTSH_REQUIRE_SELF_HOSTED", "true")
    _server, _token, error = ish.resolve_server(None, None)
    assert error and "self-hosted" in error
    result = ish.register()
    assert result["success"] is False and "self-hosted" in result["error"]
    assert ish.ensure_session()["success"] is False


def test_register_passes_configured_server_to_the_client(monkeypatch, tmp_path):
    _self_hosted(monkeypatch)
    launched = {}

    class _Proc:
        stdout = iter(())

        def poll(self):
            return 1

    def fake_popen(cmd, **kwargs):
        launched["cmd"] = cmd
        return _Proc()

    monkeypatch.setattr(ish, "_binary", lambda: "/bin/interactsh-client")
    monkeypatch.setattr(ish.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(ish, "_session_paths",
                        lambda sid: (str(tmp_path / "o.jsonl"), None, None))
    monkeypatch.setattr(ish, "_REGISTER_TIMEOUT", 0.01)
    ish.register()
    cmd = launched["cmd"]
    assert cmd[cmd.index("-s") + 1] == "oast.example.com"
    assert cmd[cmd.index("-t") + 1] == "s3cret"


def test_rpc_forwards_the_request_and_the_worker_resolves(monkeypatch):
    monkeypatch.setenv("AEGIS_INTERACTSH_RPC_ENABLED", "true")
    sent = {}
    monkeypatch.setattr(ish, "_rpc_call", lambda op, **kw: sent.update(op=op, **kw) or {"success": True})
    ish.register()
    assert sent == {"op": "register", "server": None, "token": None}


# --- nuclei -------------------------------------------------------------------


def test_nuclei_args_unchanged_without_configuration():
    assert ish.nuclei_oast_args(["-u", "https://t", "-tags", "oast"]) == [
        "-u", "https://t", "-tags", "oast"]


def test_nuclei_model_server_replaced_by_configured(monkeypatch):
    _self_hosted(monkeypatch)
    args = ish.nuclei_oast_args([
        "-u", "https://t", "-iserver", "evil.example", "-itoken=x",
        "--interactsh-server=evil2.example",
    ])
    assert "evil.example" not in args and "-itoken=x" not in args
    assert not any("evil2" in a for a in args)
    assert args[-4:] == ["-iserver", "oast.example.com", "-itoken", "s3cret"]


def test_nuclei_model_server_dropped_without_configuration():
    args = ish.nuclei_oast_args(["-u", "https://t", "-iserver", "evil.example"])
    assert args == ["-u", "https://t"]


def test_nuclei_no_interactsh_is_respected(monkeypatch):
    _self_hosted(monkeypatch)
    assert ish.nuclei_oast_args(["-u", "https://t", "-ni"]) == ["-u", "https://t", "-ni"]


def test_nuclei_disables_oast_when_self_hosted_required_but_missing(monkeypatch):
    monkeypatch.setenv("AEGIS_INTERACTSH_REQUIRE_SELF_HOSTED", "1")
    assert ish.nuclei_oast_args(["-u", "https://t"]) == ["-u", "https://t", "-ni"]


# --- run permission -----------------------------------------------------------


def test_self_hosted_server_enables_oob_unless_refused(monkeypatch):
    from app.core.config import settings
    from app.services.agent.run_permissions import oob_callbacks_allowed

    monkeypatch.setattr(settings, "AGENT_ALLOW_OOB_CALLBACKS", False, raising=False)
    monkeypatch.setattr(settings, "AGENT_OOB_WHEN_SELF_HOSTED", True, raising=False)
    assert oob_callbacks_allowed("assess https://app.example") is False
    _self_hosted(monkeypatch)
    assert oob_callbacks_allowed("assess https://app.example") is True
    assert oob_callbacks_allowed("assess https://app.example",
                                 {"oob_callbacks_allowed": False}) is False
    monkeypatch.setattr(settings, "AGENT_OOB_WHEN_SELF_HOSTED", False, raising=False)
    assert oob_callbacks_allowed("assess https://app.example") is False
