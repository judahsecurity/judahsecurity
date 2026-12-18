"""q5: scanner subprocesses get a minimal environment, never the backend's
secrets, and API keys travel in the environment rather than on argv."""

import ast
import asyncio
import sys
from pathlib import Path

import pytest

from app.core.subprocess_env import NEVER_PASS, scanner_env, tool_name

BACKEND = Path(__file__).resolve().parents[1]

PLATFORM_SECRETS = {
    "SECRET_KEY": "platform-secret-key",
    "DATABASE_URL": "postgresql://asm:pw@db/asm",
    "ANTHROPIC_API_KEY": "test-anthropic-key-123",
    "OPENAI_API_KEY": "test-openai-key-123",
    "AWS_SECRET_ACCESS_KEY": "test-aws-secret-123",
    "OTEL_EXPORTER_OTLP_HEADERS": "authorization=test",
}


@pytest.fixture
def secrets_env(monkeypatch):
    for key, value in PLATFORM_SECRETS.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("HTTPS_PROXY", "http://egress.internal:3128")
    monkeypatch.setenv("WPSCAN_API_TOKEN", "test-wpscan-token")
    monkeypatch.setenv("SHODAN_API_KEY", "test-shodan-key")
    return monkeypatch


def test_scanner_env_drops_platform_secrets_and_keeps_tool_needs(secrets_env):
    for tool in ("nuclei", "/opt/projectdiscovery/httpx", "python", "wpscan", "uncover", "prowler",
                 "garak", "trufflehog", ["katana", "-u", "x"]):
        env = scanner_env(tool)
        assert not set(PLATFORM_SECRETS) & set(env), tool
        assert env["PATH"] and env["HOME"] and env["HTTPS_PROXY"] == "http://egress.internal:3128"
    assert scanner_env("wpscan")["WPSCAN_API_TOKEN"] == "test-wpscan-token"
    assert "WPSCAN_API_TOKEN" not in scanner_env("nuclei")
    assert scanner_env("uncover")["SHODAN_API_KEY"] == "test-shodan-key"
    assert "SHODAN_API_KEY" not in scanner_env("katana")
    # A caller cannot hand over a never-pass name, even on purpose.
    env = scanner_env("x", {"SECRET_KEY": "nope", "MY_KEY": "ok"}, inherit=("DATABASE_URL",))
    assert "SECRET_KEY" not in env and "DATABASE_URL" not in env and env["MY_KEY"] == "ok"
    assert tool_name(["/usr/bin/nmap", "-p", "1"]) == "nmap"
    assert {"SECRET_KEY", "DATABASE_URL", "ANTHROPIC_API_KEY"} <= NEVER_PASS


def test_mcp_run_command_defaults_to_the_scanner_env(secrets_env):
    from app.services.mcp.server import MCPServer

    script = "import os, json; print(json.dumps(sorted(os.environ)))"
    result = asyncio.run(MCPServer._run_command(object(), [sys.executable, "-c", script], timeout=30))
    names = set(__import__("json").loads(result["output"]))
    assert not set(PLATFORM_SECRETS) & names
    assert "PATH" in names and "HTTPS_PROXY" in names


def test_mcp_run_command_keeps_an_explicit_env(secrets_env):
    from app.services.mcp.server import MCPServer

    script = "import os; print(os.environ.get('ONLY_THIS', ''), 'SECRET_KEY' in os.environ)"
    result = asyncio.run(MCPServer._run_command(
        object(), [sys.executable, "-c", script], timeout=30,
        env={"PATH": "/usr/bin:/bin", "ONLY_THIS": "yes"}))
    assert result["output"].split() == ["yes", "False"]


class _FakeProc:
    returncode = 0

    async def communicate(self):
        return b"subdomains: 3\n", b""

    def kill(self):
        pass


def _capture_exec(monkeypatch, module_asyncio):
    calls = []

    async def fake_exec(*argv, **kw):
        calls.append((list(argv), kw.get("env")))
        return _FakeProc()

    monkeypatch.setattr(module_asyncio, "create_subprocess_exec", fake_exec)
    return calls


def test_chaos_key_is_in_the_env_not_on_the_command_line(secrets_env):
    from app.services import chaos_service

    key = "test-" + "pdcp-key-" + "9" * 8
    svc = chaos_service.ChaosService(api_key=key)
    svc.available = True

    async def acquire():
        return key, None

    secrets_env.setattr(svc, "_acquire_key", acquire)
    calls = _capture_exec(secrets_env, chaos_service.asyncio)
    asyncio.run(svc.get_subdomain_count("example.com"))
    asyncio.run(svc.fetch_subdomains("example.com"))
    asyncio.run(svc.fetch_subdomains_batch(["example.com", "example.org"]))
    assert len(calls) == 3
    for argv, env in calls:
        assert key not in " ".join(argv) and "-key" not in argv
        assert env["PDCP_API_KEY"] == key and set(env) <= {"PATH", "HOME", "PDCP_API_KEY"}
        assert not set(PLATFORM_SECRETS) & set(env)


def test_trufflehog_token_is_in_the_env_not_on_the_command_line(secrets_env):
    from app.services import trufflehog_service as th

    token = "test-gh-token-" + "7" * 8
    secrets_env.setenv("GITHUB_TOKEN", token)
    secrets_env.setattr(th, "_have_binary", lambda: True)
    calls = []

    class Proc:
        returncode = 0

        async def communicate(self):
            return b"", b""

    async def fake_exec(*argv, **kw):
        calls.append((list(argv), kw.get("env")))
        return Proc()

    secrets_env.setattr(th.asyncio, "create_subprocess_exec", fake_exec)
    asyncio.run(th.run_trufflehog("github", "acme-org"))
    argv, env = calls[0]
    assert token not in " ".join(argv) and "--token" not in argv
    assert env["GITHUB_TOKEN"] == token and not set(PLATFORM_SECRETS) & set(env)


def test_commoncrawl_local_search_runs_without_a_shell(secrets_env, tmp_path):
    from app.services import commoncrawl_service as cc

    index = tmp_path / "index.txt"
    index.write_text("com,example,www)/ 1\n")
    svc = cc.CommonCrawlService.__new__(cc.CommonCrawlService)
    svc.local_index_path = str(index)
    marker = tmp_path / "pwned"
    out = asyncio.run(svc.search_domain_local(f"x'; touch {marker}; echo '.com"))
    assert not marker.exists() and out.error
    calls = _capture_exec(secrets_env, cc.asyncio)
    asyncio.run(svc.search_domain_local("example.com"))
    argv, env = calls[0]
    assert argv[0] in ("grep", "sgrep") and str(index) in argv
    assert not set(PLATFORM_SECRETS) & set(env)


def test_asm_scanner_core_runner_defaults_to_a_safe_env(secrets_env):
    from asm_scanner_core.runner import run_command, safe_env

    script = "import os, json; print(json.dumps(sorted(os.environ)))"
    res = run_command([sys.executable, "-c", script], timeout=30)
    names = set(__import__("json").loads(res.stdout))
    assert not set(PLATFORM_SECRETS) & names and "PATH" in names
    # A scan's own credentials are added on purpose; the host's are not.
    env = safe_env({"AWS_ACCESS_KEY_ID": "target-account-key"})
    assert env["AWS_ACCESS_KEY_ID"] == "target-account-key" and "SECRET_KEY" not in env


# -- every scanner launch passes an explicit env ----------------------------------------

_LAUNCHERS = {"create_subprocess_exec", "create_subprocess_shell", "Popen", "check_output",
              "call", "check_call", "run"}
# Launchers that are not scanner launches: the scan-runtime process tracker
# wraps the real launchers and forwards the caller's kwargs unchanged.
_EXEMPT = {"app/services/scan_runtime.py"}


def _launches_without_env(path: Path):
    src = path.read_text()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        owner = node.func.value
        if not isinstance(owner, ast.Name) or node.func.attr not in _LAUNCHERS:
            continue
        if owner.id == "asyncio" and node.func.attr == "run":
            continue
        if owner.id not in ("subprocess", "asyncio"):
            continue
        if not node.args:
            continue
        if not any(k.arg == "env" for k in node.keywords):
            yield node.lineno


def test_every_backend_subprocess_launch_passes_an_env():
    missing = []
    roots = [BACKEND / "app", BACKEND / "packages" / "asm_scanner_core" / "asm_scanner_core"]
    for root in roots:
        for path in root.rglob("*.py"):
            rel = path.relative_to(BACKEND).as_posix()
            if rel in _EXEMPT:
                continue
            missing += [f"{rel}:{line}" for line in _launches_without_env(path)]
    assert missing == [], "subprocess launched with the full environment: " + ", ".join(missing)
