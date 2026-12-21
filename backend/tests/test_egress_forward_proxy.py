"""Per-run local governed forward proxy for scanners and the browser (Phase 4a)."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import inspect
import re
import time
from pathlib import Path

import httpx
import pytest
from app.core.config import settings
from app.services.agent import egress_forward_proxy as fwd
from app.services.agent import egress_governor
from app.services.agent.egress_governor import PROFILES, EgressProfile

TEST_PROFILE = EgressProfile("fwdtest", rate_per_second=20.0, burst=2, max_concurrent=2,
                             jitter_ms=0, backoff_base_seconds=0.2,
                             backoff_cap_seconds=0.5, cache_ttl_seconds=0.0)
RUN = (7, "sess-fwd", "run-fwd")


@pytest.fixture
def run_context(monkeypatch):
    """An enabled profile, a run scope and a registered assessment scope."""
    def use(profile: EgressProfile = TEST_PROFILE, scope=("127.0.0.1",), run=RUN):
        monkeypatch.setitem(PROFILES, profile.name, profile)
        monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", profile.name)
        monkeypatch.setattr(egress_governor, "current_scope", lambda: run)
        monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
        if scope:
            fwd.publish_scope(scope)
        return profile

    egress_governor.reset()
    fwd.reset()
    yield use
    egress_governor.reset()
    fwd.reset()


class _Target:
    """Minimal HTTP/1.1 origin: records send times and peak in-flight requests."""

    def __init__(self, delay: float = 0.05, responses=None):
        self.delay = delay
        self.responses = list(responses or [])
        self.sent: list[float] = []
        self.paths: list[str] = []
        self.in_flight = 0
        self.peak = 0
        self.server = None
        self.port = 0

    async def __aenter__(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        self.server.close()

    async def _handle(self, reader, writer):
        try:
            while True:
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, ConnectionError):
                    return
                line = head.split(b"\r\n", 1)[0].decode()
                self.paths.append(line)
                length = re.search(rb"(?i)content-length:\s*(\d+)", head)
                if length:
                    await reader.readexactly(int(length.group(1)))
                self.sent.append(time.monotonic())
                self.in_flight += 1
                self.peak = max(self.peak, self.in_flight)
                try:
                    await asyncio.sleep(self.delay)
                finally:
                    self.in_flight -= 1
                status, headers = (self.responses.pop(0) if self.responses else (200, {}))
                body = b"ok"
                extra = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
                writer.write(f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n{extra}\r\n"
                             .encode() + body)
                await writer.drain()
                if b"connection: close" in head.lower():
                    return
        finally:
            writer.close()


def _client(proxy_url: str) -> httpx.AsyncClient:
    argument = ("proxy" if "proxy" in inspect.signature(httpx.AsyncClient).parameters
                else "proxies")
    return httpx.AsyncClient(trust_env=False, **{argument: proxy_url})


def _auth(proxy) -> str:
    return "Basic " + base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()


async def _connect(proxy, authority: str, *, auth: bool = True):
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
    header = f"Proxy-Authorization: {_auth(proxy)}\r\n" if auth else ""
    writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{header}\r\n".encode())
    await writer.drain()
    head = await reader.readuntil(b"\r\n\r\n")
    return int(head.split(b" ")[1]), reader, writer, head


def test_passthrough_starts_nothing(monkeypatch):
    egress_governor.reset()
    fwd.reset()
    monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", "passthrough")
    monkeypatch.setattr(egress_governor, "current_scope", lambda: RUN)
    assert fwd.ensure_forward_proxy() is None
    command = ["nuclei", "-u", "https://a.test"]
    assert asyncio.run(fwd.govern_scanner_command(command, None)) == (command, None)
    assert fwd.browser_proxy_for_current_run() is None


def test_outside_a_run_starts_nothing(run_context, monkeypatch):
    run_context(run=(None, None, None), scope=())
    assert fwd.ensure_forward_proxy() is None


def test_plain_http_is_paced_per_request_with_concurrency_cap(run_context):
    profile = run_context()

    async def run():
        async with _Target(delay=0.05) as target:
            proxy = await fwd.ensure_forward_proxy_async()
            url = f"http://127.0.0.1:{target.port}/x"

            async def one():
                async with _client(proxy.url) as client:
                    return (await client.get(url)).status_code

            statuses = await asyncio.gather(*(one() for _ in range(8)))
            return statuses, target

    started = time.monotonic()
    statuses, target = asyncio.run(run())
    elapsed = time.monotonic() - started
    assert statuses == [200] * 8
    assert len(target.sent) == 8
    assert target.peak <= profile.max_concurrent
    assert elapsed >= (8 - profile.burst) / profile.rate_per_second - 0.05
    governor = egress_governor.current_governor()
    assert governor.stats["requests"] == 8


def test_plain_http_429_starts_a_cooldown_shared_with_in_process_traffic(run_context):
    run_context()

    async def run():
        async with _Target(delay=0.0, responses=[(429, {"Retry-After": "1"})]) as target:
            proxy = await fwd.ensure_forward_proxy_async()
            async with _client(proxy.url) as client:
                first = await client.get(f"http://127.0.0.1:{target.port}/a")
                second = await client.get(f"http://127.0.0.1:{target.port}/b")
            # In-process traffic to the same host waits for the same cooldown.
            governor = egress_governor.current_governor()
            event = governor.events[-1]
            return first.status_code, second.status_code, target.sent, event

    first, second, sent, event = asyncio.run(run())
    assert (first, second) == (429, 200)  # returned, never retried
    assert sent[1] - sent[0] >= 0.95
    assert event["source"] == "retry-after" and event["status"] == 429


def test_out_of_scope_and_unauthenticated_requests_are_refused(run_context):
    run_context()

    async def run():
        async with _Target() as target:
            proxy = await fwd.ensure_forward_proxy_async()
            async with _client(proxy.url) as client:
                refused = await client.get("http://other.invalid/")
            status, _r, writer, _h = await _connect(proxy, "other.invalid:443")
            writer.close()
            no_auth = proxy.address
            async with _client(no_auth) as client:
                anonymous = await client.get(f"http://127.0.0.1:{target.port}/")
            return refused, status, anonymous, target.sent

    refused, connect_status, anonymous, sent = asyncio.run(run())
    assert refused.status_code == 403
    assert refused.headers["x-prowl-egress"] == "refused"
    assert "out-of-scope" in refused.text
    assert connect_status == 403
    assert anonymous.status_code == 407
    assert sent == []  # nothing reached the target


def test_special_use_resolution_needs_an_exact_scope_entry(run_context):
    run_context(scope=("*.example.test",))
    proxy = fwd.ensure_forward_proxy()

    async def run():
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(host, port, **_kw):
            return [(2, 1, 6, "", ("169.254.169.254", port))]

        loop.getaddrinfo = fake_getaddrinfo
        with pytest.raises(fwd._Refused) as refused:
            await proxy._resolve_checked("app.example.test", 80, proxy.scope_hosts())
        return refused.value

    refused = asyncio.run(run())
    assert refused.status == 403 and "special-use" in refused.reason


def test_connect_tunnel_relays_bytes_and_holds_a_slot_per_connection(run_context):
    profile = run_context()

    async def run():
        async with _Target(delay=0.0) as target:
            proxy = await fwd.ensure_forward_proxy_async()
            authority = f"127.0.0.1:{target.port}"
            tunnels = []
            for _ in range(profile.max_concurrent):
                status, reader, writer, _ = await _connect(proxy, authority)
                assert status == 200
                tunnels.append((reader, writer))
            # Bytes go through the tunnel untouched (an HTTP request here).
            reader, writer = tunnels[0]
            writer.write(f"GET /in-tunnel HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
            await writer.drain()
            reply = await reader.readuntil(b"ok")
            # A third tunnel waits for a slot until one closes.
            third = asyncio.ensure_future(_connect(proxy, authority))
            await asyncio.sleep(0.3)
            waited = not third.done()
            tunnels[1][1].close()
            status, _r, third_writer, _ = await asyncio.wait_for(third, 5)
            third_writer.close()
            for _, w in tunnels:
                w.close()
            return reply, target.paths, waited, status

    reply, paths, waited, third_status = asyncio.run(run())
    assert reply.startswith(b"HTTP/1.1 200")
    assert paths == ["GET /in-tunnel HTTP/1.1"]
    assert waited is True
    assert third_status == 200


def test_connect_waits_out_a_cooldown_started_elsewhere(run_context):
    run_context()

    async def run():
        async with _Target(delay=0.0) as target:
            proxy = await fwd.ensure_forward_proxy_async()
            governor = egress_governor.current_governor()
            governor.note_backoff(f"https://127.0.0.1:{target.port}", 429, 0.6)
            started = time.monotonic()
            status, _r, writer, _ = await _connect(proxy, f"127.0.0.1:{target.port}")
            writer.close()
            return status, time.monotonic() - started

    status, waited = asyncio.run(run())
    assert status == 200
    assert waited >= 0.55


def test_proxy_shuts_down_when_the_run_governor_is_dropped(run_context):
    run_context()
    proxy = fwd.ensure_forward_proxy()
    assert proxy.live
    assert fwd.is_live_address(proxy.address)
    assert fwd.ensure_forward_proxy() is proxy  # one proxy per run
    assert egress_governor.drop_governor()
    deadline = time.monotonic() + 2
    while proxy.live and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not proxy.live
    assert not fwd.is_live_address(proxy.address)

    async def refused():
        with pytest.raises(OSError):
            await asyncio.open_connection("127.0.0.1", proxy.port)

    asyncio.run(refused())
    replacement = fwd.ensure_forward_proxy()
    assert replacement is not proxy and replacement.live


def test_runs_get_separate_proxies_and_credentials(run_context, monkeypatch):
    run_context()
    first = fwd.ensure_forward_proxy()
    monkeypatch.setattr(egress_governor, "current_scope", lambda: (7, "sess-fwd", "run-2"))
    second = fwd.ensure_forward_proxy()
    assert first.port != second.port
    assert first.password != second.password


def test_chains_connect_through_the_upstream_assessment_proxy(run_context):
    run_context()

    async def run():
        seen = []

        async def upstream(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            seen.append(head.split(b"\r\n", 1)[0].decode())
            writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await writer.drain()
            data = await reader.read(5)
            writer.write(data.upper())
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(upstream, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        proxy = await fwd.ensure_forward_proxy_async()
        proxy.upstream = f"http://127.0.0.1:{port}"
        status, reader, writer, _ = await _connect(proxy, "127.0.0.1:443")
        writer.write(b"hello")
        await writer.drain()
        echoed = await reader.read(5)
        writer.close()
        server.close()
        return status, seen, echoed

    status, seen, echoed = asyncio.run(run())
    assert status == 200
    assert seen == ["CONNECT 127.0.0.1:443 HTTP/1.1"]
    assert echoed == b"HELLO"


# -- scanner command injection --------------------------------------------------
URL = "http://prowl:secret@127.0.0.1:4321"


@pytest.mark.parametrize("command, expected", [
    (["nuclei", "-u", "https://a.test"], ["-proxy", URL]),
    (["katana", "-u", "https://a.test"], ["-proxy", URL]),
    (["/opt/projectdiscovery/httpx", "-u", "a.test"], ["-http-proxy", URL]),
    (["ffuf", "-u", "https://a.test/FUZZ", "-w", "w.txt"], ["-x", URL]),
    (["sqlmap", "-u", "https://a.test/?id=1"], [f"--proxy={URL}"]),
    (["dalfox", "url", "https://a.test/"], ["--proxy", URL]),
])
def test_scanner_flags_point_at_the_forward_proxy(command, expected):
    new, env, note = fwd.proxied_command(command, {"PATH": "/bin", "NO_PROXY": "*"}, URL)
    assert new[:len(command)] == command
    assert new[len(command):] == expected
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert env[var] == URL
    assert "NO_PROXY" not in env and env["PATH"] == "/bin"
    assert note


def test_agent_supplied_proxy_flag_is_kept_and_env_only_tools_get_env():
    command = ["nuclei", "-u", "https://a.test", "-proxy", "http://other:8080"]
    new, env, note = fwd.proxied_command(command, {}, URL)
    assert new == command and "kept" in note
    assert env["HTTPS_PROXY"] == URL
    new, env, _ = fwd.proxied_command(["curl", "-s", "https://a.test"], {}, URL)
    assert new == ["curl", "-s", "https://a.test"]
    assert env["https_proxy"] == URL and env["HTTP_PROXY"] == URL


def test_raw_tcp_passive_and_help_commands_are_untouched():
    for command in (["naabu", "-host", "a.test", "-rate", "100"],
                    ["masscan", "-p80", "10.0.0.1", "--rate", "100"],
                    ["subfinder", "-d", "a.test"],
                    ["nuclei", "-h"]):
        new, env, _ = fwd.proxied_command(command, None, URL)
        assert new == command and env is None


def test_upstream_ca_bundle_reaches_scanner_env():
    _new, env, _ = fwd.proxied_command(["curl", "https://a.test"], {}, URL,
                                       ca_bundle="/etc/caido-ca.pem")
    assert env["SSL_CERT_FILE"] == env["REQUESTS_CA_BUNDLE"] == env["CURL_CA_BUNDLE"] \
        == "/etc/caido-ca.pem"


def test_govern_scanner_command_uses_the_live_run_proxy(run_context):
    run_context()

    async def run():
        command, env = await fwd.govern_scanner_command(
            ["katana", "-u", "http://127.0.0.1/"], None)
        return command, env, fwd.ensure_forward_proxy()

    command, env, proxy = asyncio.run(run())
    assert command[-2:] == ["-proxy", proxy.url]
    assert env["HTTPS_PROXY"] == proxy.url


def test_no_registered_scope_leaves_scanners_unproxied(run_context):
    run_context(scope=())
    command = ["nuclei", "-u", "https://a.test"]
    assert asyncio.run(fwd.govern_scanner_command(command, None)) == (command, None)


def test_mcp_run_command_spawns_scanners_through_the_proxy(run_context, monkeypatch):
    run_context()
    from app.services.mcp import server as mcp_server

    captured = {}

    class _Proc:
        returncode = 0
        pid = 0

        async def communicate(self):
            return b"", b""

    async def fake_exec(*command, **kwargs):
        captured["command"] = list(command)
        captured["env"] = kwargs.get("env")
        return _Proc()

    monkeypatch.setattr(mcp_server.asyncio, "create_subprocess_exec", fake_exec)
    instance = mcp_server.MCPServer.__new__(mcp_server.MCPServer)
    result = asyncio.run(instance._run_command(["nuclei", "-u", "http://127.0.0.1/"]))
    proxy = fwd.ensure_forward_proxy()
    assert result["success"] is True
    assert captured["command"][-2:] == ["-proxy", proxy.url]
    assert captured["env"]["HTTP_PROXY"] == proxy.url


def test_browser_launches_with_the_run_proxy(run_context):
    run_context()
    from app.services.agent.scoped_assessment.browser_runtime import launch_options

    options = launch_options()
    proxy = fwd.ensure_forward_proxy()
    assert options["proxy"] == {"server": proxy.address, "username": proxy.username,
                                "password": proxy.password}


def test_browser_launch_unchanged_under_passthrough(monkeypatch):
    egress_governor.reset()
    monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", "passthrough")
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    from app.services.agent.scoped_assessment.browser_runtime import launch_options

    assert "proxy" not in launch_options()


def test_register_scope_publishes_to_the_forward_proxy(run_context):
    from types import SimpleNamespace

    from app.services.agent.assessment_scope import host_in_scope, register_scope

    run_context(scope=())
    manager = SimpleNamespace(_assessment_scope=set())
    register_scope(manager, "https://App.Example.test/login")
    proxy = fwd.ensure_forward_proxy()
    assert "app.example.test" in proxy.scope_hosts()
    throwaway = SimpleNamespace(_assessment_scope=set())
    register_scope(throwaway, "https://elsewhere.test", publish=False)
    assert "elsewhere.test" not in proxy.scope_hosts()
    assert host_in_scope("a.b.test", {"*.b.test"}) and not host_in_scope("b.test", {"*.b.test"})
    assert not host_in_scope("10.0.0.1", {"*.0.0.1"})


# -- ad-hoc agent HTTP is on the assessment helpers --------------------------------
_AGENT = Path(__file__).resolve().parents[1] / "app" / "services" / "agent"


def test_ad_hoc_target_clients_use_the_assessment_helpers():
    for name in ("lazy_chunks.py", "js_endpoints.py", "js_sinks.py", "assessment_kickoff.py"):
        source = (_AGENT / name).read_text()
        for match in re.finditer(r"httpx\.AsyncClient\((.*?)\) as client", source, re.DOTALL):
            assert "assessment_httpx_options(" in match.group(1), name
    source = (_AGENT / "tools.py").read_text()
    for tool in ("bypass_403", "test_cache_poisoning", "test_race_condition", "test_saml_sso",
                 "test_credential_spray", "discover_parameters", "_fetch_homepage"):
        body = source.split(f"    async def {tool}(", 1)[1].split("\n    async def ", 1)[0]
        clients = re.findall(r"httpx\.AsyncClient\((.*?)\) as client", body, re.DOTALL)
        assert clients, tool
        for args in clients:
            assert "_target_http(" in args and "verify=False" not in args, tool
            assert ("governed=False" in args) == (tool == "test_race_condition"), tool


def test_js_inspection_is_governed(run_context):
    run_context()
    from app.services.agent.js_endpoints import extract_js_endpoints
    from app.services.agent.js_sinks import scan_js_sinks
    from app.services.agent.lazy_chunks import fetch_lazy_chunks

    async def run():
        async with _Target(delay=0.0) as target:
            base = f"http://127.0.0.1:{target.port}"
            await extract_js_endpoints([f"{base}/a.js"])
            await scan_js_sinks([f"{base}/b.js"], origin_host=base)
            await fetch_lazy_chunks(bundle_url=f"{base}/c.js", base_url=base)
            return len(target.sent)

    sent = asyncio.run(run())
    assert sent == 3
    assert egress_governor.current_governor().stats["requests"] == 3


def test_verify_target_false_only_without_the_assessment_proxy(monkeypatch):
    from app.services.agent.assessment_proxy import assessment_httpx_options

    monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", "passthrough")
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    monkeypatch.delenv("AEGIS_ALLOW_INSECURE_TLS", raising=False)
    assert assessment_httpx_options(verify_target=False)["verify"] is False
    assert assessment_httpx_options()["verify"] is True


# -- probe relay pacing -----------------------------------------------------------
_EGRESS_PATH = Path(__file__).resolve().parents[1] / "probe_sandbox" / "egress.py"
_spec = importlib.util.spec_from_file_location("probe_egress_pacing", _EGRESS_PATH)
probe_egress = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe_egress)


def test_relay_pacer_applies_the_profile_and_reports_cooldowns():
    governor = egress_governor.EgressGovernor(profile=TEST_PROFILE)
    governor.note_backoff("https://cool.test:443", 429, 0.4)
    pacer = probe_egress.parse_pacing(governor.pacing_spec())
    assert pacer is not None
    started = time.monotonic()
    for _ in range(4):
        assert pacer.acquire("https://a.test:443")
        pacer.release("https://a.test:443", 200)
    assert time.monotonic() - started >= (4 - TEST_PROFILE.burst) / TEST_PROFILE.rate_per_second - 0.02
    started = time.monotonic()
    assert pacer.acquire("https://cool.test:443")  # seeded cooldown from the run
    assert time.monotonic() - started >= 0.2
    pacer.release("https://cool.test:443", 503, "1")
    assert pacer.events[-1]["source"] == "retry-after"
    assert probe_egress.parse_pacing(None) is None
    assert probe_egress.parse_pacing({"rate_per_second": 0}) is None


def test_relay_backoffs_flow_back_into_the_run_governor(run_context):
    run_context()
    from app.services.agent.custom_probe import _apply_relay_backoffs

    governor = egress_governor.current_governor()
    _apply_relay_backoffs(governor, [{"host": "https://a.test:443", "status": 429,
                                      "delay_seconds": 2, "source": "retry-after"},
                                     {"host": "https://a.test:443", "status": 200}])
    assert governor.cooldowns()["https://a.test:443"] > 1.5
    assert governor.events[-1]["source"] == "relay:retry-after"


def test_drop_run_releases_only_that_runs_governors():
    from app.services.agent import egress_governor as eg

    eg.reset()
    seen = []
    eg._drop_listeners.append(lambda key, governor: seen.append(key))
    try:
        with eg._registry_lock:
            eg._registry[("balanced", 1, "s1", "run-a")] = object()
            eg._registry[("quiet", 1, "s1", "run-a")] = object()
            eg._registry[("balanced", 1, "s2", "run-b")] = object()
        assert eg.drop_run("run-a") == 2
        assert eg.drop_run("run-a") == 0
        assert eg.drop_run(None) == 0
        assert sorted(k[0] for k in seen) == ["balanced", "quiet"]
        assert list(eg._registry) == [("balanced", 1, "s2", "run-b")]
    finally:
        eg._drop_listeners.pop()
        eg.reset()


@pytest.mark.parametrize("command, added", [
    (["nmap", "-sS", "10.0.0.1"], ["--max-rate", "500"]),         # 20 req/s x 25
    (["/usr/bin/naabu", "-host", "x"], ["-rate", "500"]),
    (["masscan", "10.0.0.0/24", "-p80"], ["--rate", "500"]),
    (["hydra", "-l", "a", "-P", "w", "ssh://x"], ["-t", "2"]),     # max_concurrent
])
def test_raw_tcp_scanners_get_the_profile_rate_cap(command, added):
    new, note = fwd.rate_limited_command(command, TEST_PROFILE)
    assert new == command + added and note


@pytest.mark.parametrize("command", [
    ["nmap", "--max-rate", "50", "x"], ["nmap", "--min-rate=900", "x"],
    ["naabu", "-rate", "10"], ["hydra", "-t", "1", "x"],
    ["nmap", "--help"], ["testssl", "x"], ["sslyze", "x"],
])
def test_raw_tcp_scanners_keep_the_agents_own_rate(command):
    assert fwd.rate_limited_command(command, TEST_PROFILE)[0] == command


def test_raw_tcp_cap_only_inside_a_governed_run(run_context, monkeypatch):
    command = ["nmap", "-sS", "x"]
    monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", "passthrough")
    assert asyncio.run(fwd.govern_scanner_command(command, None)) == (command, None)
    run_context()
    new, env = asyncio.run(fwd.govern_scanner_command(command, None))
    assert new == command + ["--max-rate", "500"] and env is None


def test_every_proxy_decision_reaches_the_egress_audit(run_context, monkeypatch):
    from app.services.agent import egress_audit

    run_context()
    recorded = []
    monkeypatch.setattr(egress_audit, "record", lambda **kw: recorded.append(kw))

    async def run():
        async with _Target() as target:
            proxy = await fwd.ensure_forward_proxy_async()
            async with _client(proxy.url) as client:
                ok = await client.get(f"http://127.0.0.1:{target.port}/")
                refused = await client.get("http://other.invalid/")
            status, _r, writer, _h = await _connect(proxy, "other.invalid:443")
            writer.close()
            return ok.status_code, refused.status_code, status

    assert asyncio.run(run()) == (200, 403, 403)
    decisions = [(r["host"], r["allowed"], r["source"], r["run_id"]) for r in recorded]
    assert decisions == [("127.0.0.1", True, "forward_proxy", "run-fwd"),
                         ("other.invalid", False, "forward_proxy", "run-fwd"),
                         ("other.invalid", False, "forward_proxy", "run-fwd")]
    assert recorded[1]["method"] == "GET" and recorded[2]["method"] == "CONNECT"
    assert recorded[2]["port"] == 443
