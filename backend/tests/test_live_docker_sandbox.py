"""Live Docker checks for the sandbox containers (P14a: T37, P22, T13).

Skipped unless PROWL_LIVE_DOCKER=1. Needs a Docker daemon, `docker compose`,
and these images built beforehand (nothing is pulled or built here):

    docker build -f backend/probe_sandbox/Dockerfile --target egress -t asm-probe-egress:latest backend
    docker build -f backend/probe_sandbox/Dockerfile --target runner \
        --build-arg PROBE_TOOLBOX=minimal -t asm-probe-runner:latest backend
    docker build -f backend/probe_sandbox/Dockerfile --target runner \
        --build-arg PROBE_TOOLBOX=minimal --build-arg PROBE_WITH_IPTABLES=1 \
        -t asm-probe-runner:iptables backend
    docker build -t prowl-test-mcp-echo:latest backend/tests/fixtures/mcp_stdio_echo

Image names can be overridden with PROWL_LIVE_EGRESS_IMAGE, PROWL_LIVE_RUNNER_IMAGE,
PROWL_LIVE_IPTABLES_IMAGE and PROWL_LIVE_MCP_IMAGE. The stacks run as compose
projects `prowllivetest` (docker backend: docker-compose.yml +
docker-compose.sandbox-docker.yml + fixtures/live_docker/lab.yml) and
`prowllivetp` (shared runner with docker-compose.sandbox-transparent.yml), and
are removed afterwards. The docker-backend stack mounts the Docker socket into
its dispatcher: run this on a disposable host, not next to a deployment.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("PROWL_LIVE_DOCKER") != "1",
                                reason="live Docker test (set PROWL_LIVE_DOCKER=1)")

REPO = Path(__file__).resolve().parents[2]
LAB = Path(__file__).resolve().parent / "fixtures" / "live_docker" / "lab.yml"
EGRESS_IMAGE = os.environ.get("PROWL_LIVE_EGRESS_IMAGE", "asm-probe-egress:latest")
RUNNER_IMAGE = os.environ.get("PROWL_LIVE_RUNNER_IMAGE", "asm-probe-runner:latest")
IPTABLES_IMAGE = os.environ.get("PROWL_LIVE_IPTABLES_IMAGE", "asm-probe-runner:iptables")
MCP_IMAGE = os.environ.get("PROWL_LIVE_MCP_IMAGE", "prowl-test-mcp-echo:latest")
OWNER = "prowl-livetest"
_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _docker(*args: str, check: bool = True, timeout: float = 120) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and done.returncode != 0:
        raise AssertionError(f"docker {' '.join(args)}: {done.stderr.strip()[:500]}")
    return done.stdout.strip()


def _wait(predicate, timeout: float, what: str):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.5)
    raise AssertionError(f"timed out waiting for {what}")


def _labelled(kind: str = "") -> list:
    label = f"prowl.sandbox={kind}" if kind else "prowl.sandbox"
    out = _docker("ps", "-a", "-q", "--filter", f"label=prowl.owner={OWNER}", "--filter", f"label={label}")
    return out.split()


def _inspect(cid: str) -> dict:
    return json.loads(_docker("inspect", cid))[0]


class Stack:
    def __init__(self, project: str, files: list, env: dict) -> None:
        self.project, self.files, self.env = project, files, env

    def compose(self, *args: str) -> str:
        argv = ["docker", "compose", "-p", self.project]
        for item in self.files:
            argv += ["-f", str(item)]
        done = subprocess.run(argv + list(args), cwd=REPO, capture_output=True, text=True,
                              env={**os.environ, **self.env}, timeout=300)
        if done.returncode != 0:
            raise AssertionError(f"compose {' '.join(args)}: {done.stderr.strip()[-800:]}")
        return done.stdout

    def ip(self, service: str, network: str) -> str:
        cid = self.compose("ps", "-q", service).strip()
        return _inspect(cid)["NetworkSettings"]["Networks"][network]["IPAddress"]

    def target(self, name: str, network: str) -> str:
        """A lab HTTP server (runner image, plain http.server) on the outside network."""
        cname = f"{self.project}-{name}"
        _docker("rm", "-f", cname, check=False)
        _docker("run", "-d", "--name", cname, "--network", network, "--network-alias", f"{name}.lab.test",
                "--read-only", "--tmpfs", "/srv:mode=1777", "--user", "65534:65534", "--entrypoint", "sh",
                RUNNER_IMAGE, "-c", f"echo hello-from-{name} > /srv/index.html && cd /srv "
                                    f"&& exec python -m http.server 8080")
        return _inspect(cname)["NetworkSettings"]["Networks"][network]["IPAddress"]

    def down(self) -> None:
        for name in ("target-in", "target-out"):
            _docker("rm", "-f", f"{self.project}-{name}", check=False)
        for cid in _labelled():
            _docker("rm", "-f", cid, check=False)
        try:
            self.compose("down", "--remove-orphans", "-t", "2")
        except AssertionError:
            pass


def _tokens() -> dict:
    return {"AGENT_PROBE_RUNNER_TOKEN": secrets.token_urlsafe(32),
            "PROBE_RUNNER_TOKEN": secrets.token_urlsafe(32),
            "PROBE_EGRESS_IMAGE": EGRESS_IMAGE}


def _require_images(*images: str) -> None:
    try:
        _docker("info", timeout=20)
    except (AssertionError, OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"no Docker daemon: {exc}")
    for image in images:
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode != 0:
            pytest.skip(f"image {image} not built (see the module docstring)")


def _healthy(url: str) -> bool:
    try:
        with _NO_PROXY.open(url, timeout=2) as response:
            return response.status == 200
    except OSError:
        return False


def _relay(base: str, token: str, path: str, body: dict, timeout: float = 90) -> dict:
    request = urllib.request.Request(f"{base}{path}", data=json.dumps(body).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {token}",
                                              "Content-Type": "application/json"})
    with _NO_PROXY.open(request, timeout=timeout) as response:
        return json.loads(response.read() or b"{}")


@pytest.fixture(scope="module")
def docker_stack():
    _require_images(EGRESS_IMAGE, RUNNER_IMAGE, MCP_IMAGE)
    env = {**_tokens(), "PROBE_RUNNER_IMAGE": RUNNER_IMAGE,
           "PROBE_DOCKER_NETWORK": "prowl_livetest_probe_net"}
    stack = Stack("prowllivetest", [REPO / "docker-compose.yml", REPO / "docker-compose.sandbox-docker.yml", LAB],
                  env)
    stack.down()
    try:
        stack.compose("up", "-d", "--no-build", "probe-egress", "probe-runner")
        outside = f"{stack.project}_asm_network"
        stack.targets = {"in": stack.target("target-in", outside), "out": stack.target("target-out", outside)}
        stack.base = f"http://{stack.ip('probe-egress', outside)}:9000"
        stack.dispatcher = stack.compose("ps", "-q", "probe-runner").strip()
        _wait(lambda: _healthy(stack.base + "/healthz"), 30, "probe-egress")
        yield stack
    finally:
        stack.down()


@pytest.fixture
def backend_settings(monkeypatch, docker_stack):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_URL", docker_stack.base)
    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_TOKEN", docker_stack.env["AGENT_PROBE_RUNNER_TOKEN"])
    monkeypatch.setattr(settings, "AGENT_SANDBOX_REQUIRE_SELFTEST", False, raising=False)
    return settings


def _shell(session_id: str, command: str, hosts=("target-in.lab.test",), timeout: float = 30) -> dict:
    from app.services.agent import custom_probe
    from app.services.agent.tools import current_session_id

    async def go():
        token = current_session_id.set(session_id)
        try:
            return await custom_probe.run_sandbox_shell(command, allowed_hosts=list(hosts),
                                                        timeout_sec=timeout)
        finally:
            current_session_id.reset(token)

    return asyncio.run(go())


def _worker(session_id: str) -> str:
    from app.services.agent.sandbox_jobs import session_key

    out = _docker("ps", "-q", "--filter", f"label=prowl.owner={OWNER}",
                  "--filter", f"label=prowl.session_key={session_key(session_id)}")
    return out.split()[0] if out else ""


_FETCH = ("python3 -I -c \"import urllib.request as u; "
          "print(u.urlopen('http://{host}:8080/', timeout=10).read().decode().strip())\"")


def test_worker_container_is_hardened_and_proxied(docker_stack, backend_settings):
    result = _shell("live-sess-a", "id -u; grep -E 'NoNewPrivs|CapEff' /proc/self/status; "
                    "touch /usr/x 2>&1; " + _FETCH.format(host="target-in.lab.test")
                    + "; " + _FETCH.format(host="target-out.lab.test") + " 2>&1 | tail -1")
    out = result["stdout"]
    assert result["sandbox_backend"] == "docker"
    assert out.splitlines()[0] == "65534"
    assert "NoNewPrivs:\t1" in out and "CapEff:\t0000000000000000" in out
    assert "Read-only file system" in out
    assert "hello-from-target-in" in out and "hello-from-target-out" not in out
    egress = {(e["host"], e["allowed"]) for e in result["egress"]}
    assert ("target-in.lab.test", True) in egress and ("target-out.lab.test", False) in egress

    info = _inspect(_worker("live-sess-a"))
    host = info["HostConfig"]
    assert info["Config"]["User"] == "65534:65534"
    assert host["CapDrop"] == ["ALL"] and not host["CapAdd"] and host["Privileged"] is False
    assert host["SecurityOpt"] == ["no-new-privileges"] and host["ReadonlyRootfs"] is True
    assert "/tmp" in host["Tmpfs"] and host["Memory"] > 0 and host["MemorySwap"] == host["Memory"]
    assert host["NanoCpus"] > 0 and host["PidsLimit"] > 0 and not info["Mounts"]
    assert list(info["NetworkSettings"]["Networks"]) == ["prowl_livetest_probe_net"]
    # No route out except probe-egress.
    direct = _shell("live-sess-a", "python3 -I -c \"import socket\n"
                    "for h in [('%s', 8080), ('1.1.1.1', 443)]:\n"
                    "    try:\n        socket.create_connection(h, timeout=3); print('REACHED', h)\n"
                    "    except OSError as e: print('blocked', h, e.errno)\"" % docker_stack.targets["in"])
    assert "REACHED" not in direct["stdout"] and direct["stdout"].count("blocked") == 2


def test_two_sessions_get_two_containers_and_cannot_see_each_other(docker_stack, backend_settings):
    a = _shell("live-sess-iso-a", "echo secret-a > /tmp/a.txt; hostname")
    b = _shell("live-sess-iso-b", "cat /tmp/a.txt 2>&1; ls /tmp; hostname")
    assert a["ok"] and b["ok"]
    assert a["stdout"].strip() != b["stdout"].strip().splitlines()[-1]
    assert "secret-a" not in b["stdout"] and "No such file" in b["stdout"]
    assert _worker("live-sess-iso-a") and _worker("live-sess-iso-b")
    assert _worker("live-sess-iso-a") != _worker("live-sess-iso-b")


def test_sessionless_job_runs_in_a_worker_not_the_dispatcher(docker_stack):
    token = docker_stack.env["AGENT_PROBE_RUNNER_TOKEN"]
    hosts = []
    for _ in range(2):
        out = _relay(docker_stack.base, token, "/run", {
            "command": "hostname; test -S /var/run/docker.sock && echo SOCKET || echo no-socket",
            "allowed_hosts": ["target-in.lab.test"], "timeout_sec": 20})
        assert out["ok"] and out["sandbox_backend"] == "docker"
        host, socket_line = out["stdout"].split()
        assert not docker_stack.dispatcher.startswith(host) and socket_line == "no-socket"
        hosts.append(host)
    # P15 (security review): every sessionless job gets its own one-shot
    # worker, removed afterwards; sessionless jobs never share a container.
    assert hosts[0] != hosts[1]
    _wait(lambda: not [c for c in _labelled("worker")
                       if _docker("inspect", "-f", '{{index .Config.Labels "prowl.session_key"}}', c,
                                  check=False).startswith("s-unscoped")],
          20, "one-shot worker removal")


def test_jobs_cannot_read_the_worker_token(docker_stack, backend_settings):
    """P15 (security review): jobs share the worker's uid; the worker server
    is undumpable and the container env holds only the token's hash."""
    out = _shell("live-sess-token", "for p in /proc/[0-9]*; do tr '\\0' '\\n' < $p/environ 2>/dev/null; done "
                 "| grep -c '^PROBE_RUNNER_TOKEN=' ; grep -l . /proc/*/environ 2>/dev/null | wc -l")
    assert out["ok"], out
    plain, readable = out["stdout"].split()
    assert plain == "0" and int(readable) >= 1  # docker-init and the job itself are readable, no token


def test_stop_cancels_and_removes_the_worker(docker_stack, backend_settings):
    from app.services.agent import kill_switch

    assert _shell("live-sess-stop", "true")["ok"]
    assert _worker("live-sess-stop")

    async def run_and_stop():
        from app.services.agent import custom_probe
        from app.services.agent.tools import current_session_id

        token = current_session_id.set("live-sess-stop")
        try:
            job = asyncio.create_task(custom_probe.run_sandbox_shell(
                "echo started; sleep 60; echo never", allowed_hosts=["target-in.lab.test"], timeout_sec=90))
        finally:
            current_session_id.reset(token)
        await asyncio.sleep(3)
        stopped = await kill_switch.stop_session("live-sess-stop")
        try:
            result = await asyncio.wait_for(job, 20)
        except asyncio.CancelledError:
            result = {"cancelled": True}
        return stopped, result

    started = time.time()
    stopped, result = asyncio.run(run_and_stop())
    assert stopped["sandbox_jobs"] == 1 and time.time() - started < 25
    assert "never" not in str(result.get("stdout") or "")
    _wait(lambda: not _worker("live-sess-stop"), 20, "worker removal on stop")


def test_idle_workers_and_orphans_are_reaped(docker_stack, backend_settings):
    assert _shell("live-sess-idle", "true")["ok"]
    assert _worker("live-sess-idle")
    _wait(lambda: not _worker("live-sess-idle"), 40, "idle reaping")  # idle 8 s, reaper every 2 s
    # Orphans: a restarted dispatcher removes workers it does not know.
    assert _shell("live-sess-orphan", "true")["ok"]
    orphan = _worker("live-sess-orphan")
    assert orphan
    docker_stack.compose("restart", "-t", "2", "probe-runner")
    _wait(lambda: orphan not in _docker("ps", "-a", "-q", "--no-trunc"), 40, "orphan reaping")


def test_mcp_container_through_the_registry(docker_stack, backend_settings, monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.models.mcp_server_registry import McpServerRegistration
    from app.models.sandbox_control import McpContainerProfile
    from app.services import mcp_registry
    from app.services.agent import sandbox_jobs
    from app.services.agent.tools import current_session_id

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    McpContainerProfile.__table__.create(engine)
    McpServerRegistration.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(mcp_registry, "_session", factory)
    monkeypatch.setattr(backend_settings, "AGENT_MCP_CONTAINERS", True)
    with factory() as db:
        db.add(McpContainerProfile(organization_id=1, name="echo", image=MCP_IMAGE, command=[],
                                   memory_mb=256, enabled=True, allowed_specialists=["*"]))
        db.commit()
    token = current_session_id.set("live-sess-mcp")
    try:
        added = mcp_registry.call(1, "ctr-echo", "add", {"a": 20, "b": 22})
        assert added["content"][0]["text"] == "42"
        assert "ctr-echo [http]: echo, add, sandbox_facts" in mcp_registry.describe_for_agent(1)
        facts = json.loads(mcp_registry.call(1, "ctr-echo", "sandbox_facts", {})["content"][0]["text"])
        assert facts == {"uid": 65534, "rootfs_writable": False, "network": "blocked: Network is unreachable"}
        container = _labelled("mcp")
        assert len(container) == 1
        host = _inspect(container[0])["HostConfig"]
        assert host["NetworkMode"] == "none" and host["CapDrop"] == ["ALL"] and host["ReadonlyRootfs"]
        # Session end removes it; the next call starts a fresh one and re-initializes.
        asyncio.run(sandbox_jobs.cancel(session_id="live-sess-mcp", end_session=True))
        _wait(lambda: not _labelled("mcp"), 20, "MCP container removal")
        assert mcp_registry.call(1, "ctr-echo", "echo", {"text": "again"})["content"][0]["text"] == "again"
    finally:
        current_session_id.reset(token)
        asyncio.run(sandbox_jobs.cancel(session_id="live-sess-mcp", end_session=True))


# --- T13 transparent capture (shared runner) -----------------------------------

@pytest.fixture(scope="module")
def transparent_stack():
    _require_images(EGRESS_IMAGE, IPTABLES_IMAGE)
    if subprocess.run(["docker", "run", "--rm", "--entrypoint", "sh", IPTABLES_IMAGE, "-c",
                       "command -v iptables"], capture_output=True).returncode != 0:
        pytest.skip(f"{IPTABLES_IMAGE} has no iptables (build with PROBE_WITH_IPTABLES=1)")
    env = {**_tokens(), "PROBE_RUNNER_IMAGE": IPTABLES_IMAGE}
    lab = REPO / "backend" / "tests" / "fixtures" / "live_docker" / "lab.yml"
    stack = Stack("prowllivetp", [REPO / "docker-compose.yml", REPO / "docker-compose.sandbox-transparent.yml",
                                  lab], env)
    stack.down()
    try:
        stack.compose("up", "-d", "--no-build", "probe-egress", "probe-runner")
        outside = f"{stack.project}_asm_network"
        stack.targets = {"in": stack.target("target-in", outside), "out": stack.target("target-out", outside)}
        stack.base = f"http://{stack.ip('probe-egress', outside)}:9000"
        _wait(lambda: _healthy(stack.base + "/healthz"), 30, "probe-egress")
        runner = stack.compose("ps", "-q", "probe-runner").strip()
        _wait(lambda: "transparent capture on" in subprocess.run(
            ["docker", "logs", runner], capture_output=True, text=True).stderr, 30, "transparent capture")
        yield stack
    finally:
        stack.down()


_RAW = r"""
import socket, urllib.request
def raw(ip, host):
    try:
        s = socket.create_connection((ip, 8080), timeout=8)
        s.sendall(("GET / HTTP/1.0\r\nHost: %s\r\n\r\n" % host).encode())
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        print("RAW", host, data.strip().split(b"\n")[-1].decode() if data else "ERR closed")
    except OSError as e:
        print("RAW", host, "ERR", type(e).__name__)
raw("{IN}", "target-in.lab.test")
raw("{OUT}", "target-out.lab.test")
for name in ("target-in.lab.test", "target-out.lab.test"):
    try:
        print("DNS", name, socket.gethostbyname(name))
    except OSError as e:
        print("DNS", name, "ERR")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
print("URL", opener.open("http://target-in.lab.test:8080/", timeout=8).read().decode().strip())
"""


def test_transparent_capture_records_in_scope_and_refuses_the_rest(transparent_stack):
    script = _RAW.replace("{IN}", transparent_stack.targets["in"]).replace("{OUT}", transparent_stack.targets["out"])
    out = _relay(transparent_stack.base, transparent_stack.env["AGENT_PROBE_RUNNER_TOKEN"], "/run", {
        "script": script, "allowed_hosts": ["target-in.lab.test"], "timeout_sec": 40})
    lines = out["stdout"].splitlines()
    assert "RAW target-in.lab.test hello-from-target-in" in lines
    assert any(line.startswith("RAW target-out.lab.test ERR") for line in lines)
    assert f"DNS target-in.lab.test {transparent_stack.targets['in']}" in lines
    assert "DNS target-out.lab.test ERR" in lines
    assert "URL hello-from-target-in" in lines
    # The egress saw every attempt: in-scope streams recorded, out-of-scope refused.
    tcp = {(d["host"], d["allowed"]) for d in out["tcp"]["destinations"]}
    assert ("target-in.lab.test", True) in tcp and ("target-out.lab.test", False) in tcp
    assert any("hello-from-target-in" in (s.get("first_down") or {}).get("text", "")
               for s in out["tcp"]["streams"])
    dns = {(d["host"], d["allowed"]) for d in out["udp"]["destinations"]}
    assert ("target-in.lab.test", True) in dns and ("target-out.lab.test", False) in dns
