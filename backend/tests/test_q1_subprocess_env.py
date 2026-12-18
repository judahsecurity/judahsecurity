"""q1: third-party subprocesses get a minimal environment, not the backend's secrets.

Before q1 the vulnx CLI, the chaos CLI, workflow scripts, XSStrike and the
Vanguard validator were started with ``dict(os.environ)``: SECRET_KEY,
DATABASE_URL, model provider keys and OTLP headers went to every child.
"""

import asyncio
from pathlib import Path

import pytest

from app.core.subprocess_env import minimal_env

SECRETS = {"SECRET_KEY": "s3cr3t-value", "DATABASE_URL": "postgresql://u:p@db/x",
           "OTEL_EXPORTER_OTLP_HEADERS": "authorization=abc", "OPENAI_API_KEY": "test-key-123"}


@pytest.fixture
def secrets_in_env(monkeypatch):
    for k, v in SECRETS.items():
        monkeypatch.setenv(k, v)


def test_minimal_env_shape(secrets_in_env):
    env = minimal_env({"PDCP_API_KEY": "k", "EMPTY": ""}, inherit=("LANG", "NOT_SET_ANYWHERE"))
    assert set(env) <= {"PATH", "HOME", "PDCP_API_KEY", "LANG"}
    assert env["PDCP_API_KEY"] == "k"
    assert not set(SECRETS) & set(env)


def test_vulnx_cli_gets_only_path_home_and_key(secrets_in_env, monkeypatch):
    from app.services.agent import tools as tools_module

    seen = {}

    async def fake_run(cmd, *, env):
        seen["env"] = env
        return '{"results": []}'

    monkeypatch.setattr(tools_module, "_run_vulnx_binary", fake_run)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/vulnx" if name == "vulnx" else None)
    monkeypatch.setattr(tools_module.settings, "PDCP_API_KEY", "pdcp-test-key", raising=False)
    manager = tools_module.ASMToolsManager.__new__(tools_module.ASMToolsManager)
    monkeypatch.setattr(manager, "_research_query_target_host", lambda q: "", raising=False)
    asyncio.run(manager.vulnx_query("apache && is_kev:true"))
    assert set(seen["env"]) <= {"PATH", "HOME", "PDCP_API_KEY"}
    assert seen["env"]["PDCP_API_KEY"] == "pdcp-test-key"


def test_workflow_script_does_not_see_platform_secrets(secrets_in_env, tmp_path: Path):
    from app.services.workflow import script_runner

    code, stdout, stderr, _ = asyncio.run(script_runner.run_script(
        language="bash", source="env", workdir=tmp_path, env_extra={"MY_INPUT": "1"}, timeout=20))
    assert code == 0, stderr
    for name, value in SECRETS.items():
        assert value not in stdout, name
    assert "MY_INPUT=1" in stdout and "WORKFLOW_IN=" in stdout


def test_chaos_cli_env(secrets_in_env, monkeypatch):
    from app.services import chaos_service

    seen = {}

    class Proc:
        returncode = 0

        async def communicate(self):
            return b"12\n", b""

    async def fake_exec(*cmd, **kwargs):
        seen["env"] = kwargs.get("env")
        return Proc()

    monkeypatch.setattr(chaos_service.asyncio, "create_subprocess_exec", fake_exec)
    service = chaos_service.ChaosService.__new__(chaos_service.ChaosService)
    service.available, service.api_key, service.organization_id = True, "pdcp-test-key", None

    async def key():
        return "pdcp-test-key", None

    service._acquire_key = key
    asyncio.run(service.get_subdomain_count("example.test"))
    assert seen, "chaos was not started"
    assert set(seen["env"]) <= {"PATH", "HOME", "PDCP_API_KEY"}
