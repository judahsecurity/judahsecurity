"""Scanners run in probe-runner during agent runs (ARTEX A2)."""

import asyncio
import importlib.util
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.agent import egress_forward_proxy as fwd
from app.services.agent import egress_governor, scanner_sandbox

_EGRESS_PATH = Path(__file__).resolve().parents[1] / "probe_sandbox" / "egress.py"
_spec = importlib.util.spec_from_file_location("probe_egress_scanner", _EGRESS_PATH)
relay_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(relay_module)

RUN = (7, "sess-scan", "run-scan")


@pytest.fixture
def agent_run(monkeypatch):
    """An agent run with a registered scope and a configured runner."""
    def use(mode="prefer", scope=("shop.test",)):
        monkeypatch.setattr(settings, "AGENT_SCANNER_SANDBOX", mode, raising=False)
        monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_URL", "http://probe-egress:9000",
                            raising=False)
        monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "t", raising=False)
        monkeypatch.setattr(egress_governor, "current_scope", lambda: RUN)
        if scope:
            fwd.publish_scope(scope)

    fwd.reset()
    yield use
    fwd.reset()


def test_off_and_outside_a_run_change_nothing(agent_run, monkeypatch):
    assert scanner_sandbox.decide(["nuclei", "-u", "https://shop.test"])["route"] == "local"
    agent_run(mode="isolated")
    monkeypatch.setattr(egress_governor, "current_scope", lambda: (None, None, None))
    assert scanner_sandbox.decide(["nuclei", "-u", "https://shop.test"])["route"] == "local"


def test_prefer_sandboxes_what_it_can_and_falls_back_otherwise(agent_run):
    agent_run("prefer")
    assert scanner_sandbox.decide(["nuclei", "-u", "https://shop.test"])["route"] == "sandbox"
    local = scanner_sandbox.decide(["nuclei", "-l", "/tmp/targets.txt"])
    assert local["route"] == "local" and "local file" in local["reason"]
    assert scanner_sandbox.decide(["subfinder", "-d", "shop.test"])["route"] == "local"


def test_isolated_refuses_scanners_it_cannot_sandbox(agent_run):
    agent_run("isolated")
    assert scanner_sandbox.decide(["nmap", "-sS", "shop.test"])["route"] == "refuse"
    assert scanner_sandbox.decide(["nuclei", "-o", "/tmp/out.json", "-u", "x"])["route"] == "refuse"
    # Target-facing tools the runner does not carry are refused too.
    assert scanner_sandbox.decide(["masscan", "-p80", "10.0.0.0/24"])["route"] == "refuse"
    assert scanner_sandbox.decide(["dalfox", "url", "https://shop.test"])["route"] == "refuse"
    # Recon tools that are not target scanners keep running in the backend.
    assert scanner_sandbox.decide(["subfinder", "-d", "shop.test"])["route"] == "local"
    refusal = scanner_sandbox.refusal(["nmap", "-sS"], "raw")
    assert refusal["success"] is False and "isolated" in refusal["error"]


def test_no_scope_or_no_runner_never_sandboxes(agent_run, monkeypatch):
    agent_run("prefer", scope=())
    assert "no assessment scope" in scanner_sandbox.decide(["httpx", "-u", "x"])["reason"]
    agent_run("isolated", scope=("shop.test",))
    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "", raising=False)
    decision = scanner_sandbox.decide(["httpx", "-u", "https://shop.test"])
    assert decision["route"] == "refuse" and "not configured" in decision["reason"]


@pytest.mark.parametrize("command,expected", [
    (["nuclei", "-u", "https://shop.test", "-proxy", "http://elsewhere:8080"],
     'nuclei -duc -ud /opt/nuclei-templates -u https://shop.test -proxy "$HTTPS_PROXY"'),
    (["/usr/local/bin/pd-httpx", "-u", "https://shop.test"],
     'httpx -u https://shop.test -http-proxy "$HTTPS_PROXY"'),
    (["ffuf", "-u", "https://shop.test/FUZZ", "-w", "/opt/wordlists/common.txt"],
     'ffuf -u https://shop.test/FUZZ -w /opt/wordlists/common.txt -x "$HTTPS_PROXY"'),
    (["nmap", "-sV", "-p", "443", "shop.test"],
     "proxychains4 -q nmap -sT -Pn -sV -p 443 shop.test"),
    (["naabu", "-host", "shop.test"], "proxychains4 -q naabu -s c -host shop.test"),
    (["sqlmap", "-u", "https://shop.test/?id=1", "--proxy=http://x"],
     "sqlmap -u 'https://shop.test/?id=1' --proxy \"$HTTPS_PROXY\""),
])
def test_sandbox_command(command, expected):
    assert scanner_sandbox.sandbox_command(command) == expected


def test_run_sends_a_scanner_job_and_maps_the_result(agent_run, monkeypatch):
    from app.services.agent import custom_probe

    agent_run("prefer")
    sent = {}

    async def fake_relay(job, hosts, timeout, **kw):
        sent.update(job=job, hosts=hosts, timeout=timeout, **kw)
        return {"ok": True, "exit_code": 0, "stdout": "https://shop.test/a\n" * 3, "stderr": "",
                "requests_sent": 12, "requests_metered": 12,
                "exchanges": [{"method": "GET", "url": "https://shop.test/a", "status": 200}]}

    monkeypatch.setattr(custom_probe, "_post_to_relay", fake_relay)
    result = asyncio.run(scanner_sandbox.run(["katana", "-u", "https://shop.test"],
                                             timeout=900, max_output_chars=40))
    assert sent["job"] == {"command": 'katana -u https://shop.test -proxy "$HTTPS_PROXY"',
                           "scanner": True}
    assert sent["hosts"] == ["shop.test"]
    assert sent["timeout"] == settings.AGENT_SCANNER_SANDBOX_TIMEOUT
    assert sent["reserve"] == settings.AGENT_SCANNER_SANDBOX_REQUESTS
    assert result["success"] and result["sandboxed"] and result["exit_code"] == 0
    assert result["output"].endswith("(truncated)") and result["sandbox_requests"] == 12


def test_run_refuses_denied_flags_before_sending(agent_run, monkeypatch):
    from app.services.agent import custom_probe

    agent_run("prefer")

    async def boom(*a, **k):
        raise AssertionError("must not reach the relay")

    monkeypatch.setattr(custom_probe, "_post_to_relay", boom)
    result = asyncio.run(scanner_sandbox.run(["sqlmap", "-u", "https://shop.test/?id=1",
                                              "--os-shell"], timeout=60, max_output_chars=100))
    assert not result["success"] and "Sandbox rejected" in result["error"]


def test_mcp_run_command_goes_to_the_sandbox(agent_run, monkeypatch):
    from app.services.mcp.server import MCPServer

    agent_run("prefer")
    calls = []

    async def fake_run(command, **kw):
        calls.append(command)
        return {"success": True, "output": "found https://shop.test/admin", "error": None,
                "exit_code": 0, "sandboxed": True}

    async def no_spawn(*a, **k):
        raise AssertionError("scanner must not run in the backend")

    monkeypatch.setattr(scanner_sandbox, "run", fake_run)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", no_spawn)
    server = object.__new__(MCPServer)
    result = asyncio.run(server._run_command(["katana", "-u", "https://shop.test"],
                                             capture_discovery_urls=True))
    assert calls and result["sandboxed"]
    assert result["observations"][0]["target"] == "https://shop.test/admin"


def test_mcp_run_command_refuses_in_isolated_mode(agent_run, monkeypatch):
    from app.services.mcp.server import MCPServer

    agent_run("isolated")

    async def no_spawn(*a, **k):
        raise AssertionError("scanner must not run in the backend")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", no_spawn)
    server = object.__new__(MCPServer)
    result = asyncio.run(server._run_command(["nmap", "-sS", "shop.test"]))
    assert result["success"] is False and "isolated" in result["error"]


def _post(port, payload):
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/run", data=json.dumps(payload).encode(), method="POST",
        headers={"Authorization": "Bearer relay-token", "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read())


def test_relay_gives_scanner_jobs_their_own_caps(monkeypatch):
    seen = []

    def fake_runner(script, timeout, proxy_url, ca_pem, **kw):
        token = proxy_url.split("job:", 1)[1].split("@", 1)[0]
        seen.append({"timeout": timeout, "scanner": kw.get("scanner"),
                     "job": dict(relay_module._jobs[token])})
        return {"ok": True, "exit_code": 0, "stdout": ""}

    monkeypatch.setattr(relay_module, "RELAY_TOKEN", "relay-token")
    monkeypatch.setattr(relay_module, "_run_on_runner", fake_runner)
    monkeypatch.setattr(relay_module, "certificate_authority",
                        lambda: type("CA", (), {"cert_pem": ""})())
    server = ThreadingHTTPServer(("127.0.0.1", 0), relay_module.RelayHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = {"allowed_hosts": ["shop.test"], "timeout_sec": 500}
        _post(server.server_port, {**base, "command": "nuclei -u x", "scanner": True,
                                   "max_requests": 4000})
        _post(server.server_port, {**base, "command": "curl x", "max_requests": 4000})
        _post(server.server_port, {**base, "script": "print(1)", "scanner": True})
    finally:
        server.shutdown()
    scanner, shell, script = seen
    assert scanner["scanner"] is True and scanner["timeout"] == 500
    assert scanner["job"]["max_requests"] == 4000
    assert scanner["job"]["log_cap"] == relay_module.MAX_SCANNER_REQUESTS
    assert shell["scanner"] is False and shell["timeout"] == relay_module.MAX_SHELL_TIMEOUT
    assert shell["job"]["max_requests"] == relay_module.MAX_REQUESTS_PER_JOB
    # A script job cannot claim scanner limits.
    assert script["scanner"] is False and script["timeout"] == relay_module.MAX_TIMEOUT


class _FakeChromium:
    def __init__(self, record):
        self.record = record

    async def launch(self, **kwargs):
        self.record.update(kwargs)
        raise RuntimeError("stop after launch")


class _FakePlaywright:
    def __init__(self, record):
        self.chromium = _FakeChromium(record)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _browser_session(monkeypatch, record):
    import sys
    import types

    from app.services import browser_automation_service as bas

    fake = types.ModuleType("playwright.async_api")
    fake.async_playwright = lambda: _FakePlaywright(record)
    monkeypatch.setitem(sys.modules, "playwright.async_api", fake)
    monkeypatch.setattr(bas, "_check_playwright", lambda: True)
    spec = {"actions": [{"action": "navigate", "url": "https://shop.test/"}]}
    try:
        return asyncio.run(bas.execute_browser_actions(spec))
    except RuntimeError as exc:
        assert "stop after launch" in str(exc)
        return None


def test_isolated_browser_without_a_proxy_is_refused(agent_run, monkeypatch):
    agent_run("isolated")
    monkeypatch.setattr(fwd, "browser_proxy_for_current_run", lambda: None)
    record = {}
    result = _browser_session(monkeypatch, record)
    assert result["error"] == "browser_isolation_unavailable" and record == {}


def test_isolated_unscoped_browser_launches_through_the_run_proxy(agent_run, monkeypatch):
    agent_run("isolated")
    proxy = {"server": "http://127.0.0.1:9", "username": "u", "password": "p"}
    monkeypatch.setattr(fwd, "browser_proxy_for_current_run", lambda: proxy)
    record = {}
    _browser_session(monkeypatch, record)
    assert record["proxy"] == proxy


def test_prefer_leaves_unscoped_browser_launch_alone(agent_run, monkeypatch):
    agent_run("prefer")
    monkeypatch.setattr(fwd, "browser_proxy_for_current_run",
                        lambda: {"server": "http://127.0.0.1:9"})
    record = {}
    _browser_session(monkeypatch, record)
    assert "proxy" not in record
