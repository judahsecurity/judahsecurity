"""Per-session sandbox containers, runner cancel and the stdio MCP bridge (P12: T37, T40, P22)."""

import importlib.util
import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


backend = _load("container_backend", "probe_container_backend_t")
bridge_mod = _load("mcp_bridge", "probe_mcp_bridge_t")


class FakeEngine:
    """Records Docker Engine API calls; containers live in a dict."""

    def __init__(self):
        self.calls = []
        self.containers = {}
        self.counter = 0

    def request(self, method, path, body=None, timeout=30.0):
        if method == "GET" and path.startswith("/networks/"):
            return 200, {"Name": path.split("/")[2], "Internal": getattr(self, "internal", True)}
        self.calls.append((method, path, body))
        if method == "POST" and path.startswith("/containers/create"):
            self.counter += 1
            cid = f"c{self.counter:063d}"
            self.containers[cid] = {"Id": cid, "Labels": body.get("Labels", {}), "body": body,
                                    "running": False}
            return 201, {"Id": cid}
        if method == "POST" and path.endswith("/start"):
            cid = path.split("/")[2]
            self.containers[cid]["running"] = True
            return 204, None
        if method == "GET" and path.endswith("/json") and path.startswith("/containers/c"):
            cid = path.split("/")[2]
            return 200, {"NetworkSettings": {"Networks": {"proj_probe_net": {"IPAddress": f"10.9.0.{self.counter}"}}}}
        if method == "GET" and path.startswith("/containers/json"):
            from urllib.parse import parse_qs, urlsplit

            wanted = json.loads(parse_qs(urlsplit(path).query)["filters"][0])["label"]

            def match(labels):
                for item in wanted:
                    key, _, value = item.partition("=")
                    if key not in labels or (value and labels[key] != value):
                        return False
                return True

            return 200, [{"Id": c["Id"], "Labels": c["Labels"]} for c in self.containers.values()
                         if match(c["Labels"])]
        if method == "DELETE":
            cid = path.split("/")[2].split("?")[0]
            existed = self.containers.pop(cid, None)
            return (204, None) if existed else (404, {"message": "no such container"})
        return 404, {"message": "unexpected"}


def _settings(**over):
    s = backend.Settings()
    s.image = "asm-probe-runner@sha256:abc"
    s.network = "probe_net"
    s.idle_seconds = 100
    s.max_workers = 2
    s.session_networks = False  # the shared-network path; n2 tests cover per-session networks
    for k, v in over.items():
        setattr(s, k, v)
    return s


def test_worker_spec_is_hardened():
    spec = backend.worker_spec(_settings(memory_mb=512, cpus=0.5, pids=99, tmpfs_mb=64), "s-key", "tok")
    host = spec["HostConfig"]
    assert host["CapDrop"] == ["ALL"] and host["SecurityOpt"] == ["no-new-privileges"]
    assert host["ReadonlyRootfs"] is True and host["Privileged"] is False
    assert host["Tmpfs"] == {"/tmp": "rw,nosuid,nodev,size=64m,mode=1777"}
    assert host["Memory"] == host["MemorySwap"] == 512 * 1024 * 1024
    assert host["NanoCpus"] == 500_000_000 and host["PidsLimit"] == 99
    assert host["NetworkMode"] == "probe_net" and host["PortBindings"] == {}
    assert "Binds" not in host and "Mounts" not in host  # never the docker socket
    assert spec["User"] == "65534:65534"
    assert "PROBE_WORKER_MODE=1" in spec["Env"]
    # Only the token's hash reaches the container environment.
    assert not any(e.startswith("PROBE_RUNNER_TOKEN=") or "tok" == e.split("=", 1)[1] for e in spec["Env"])
    assert f"PROBE_RUNNER_TOKEN_SHA256={backend.token_sha256('tok')}" in spec["Env"]
    assert spec["Labels"][backend.LABEL_SESSION] == "s-key"


def test_mcp_spec_has_no_network():
    spec = backend.mcp_spec(_settings(), "s-key", {"name": "semgrep", "image": "mcp/semgrep:1",
                                                    "command": ["semgrep-mcp"], "memory_mb": 300})
    assert spec["HostConfig"]["NetworkMode"] == "none" and spec["OpenStdin"] is True
    assert spec["Tty"] is False and spec["Cmd"] == ["semgrep-mcp"]
    assert spec["HostConfig"]["Memory"] == 300 * 1024 * 1024


def test_one_worker_per_session_forwarding_end_and_reap():
    engine = FakeEngine()
    posts = []
    clock = [1000.0]

    def post(url, payload, token, timeout):
        posts.append((url, payload, token))
        return {"ok": True, "stdout": "hi", "killed": 1}

    containers = backend.SessionContainers(engine, _settings(), http_post=post,
                                           http_ready=lambda base: True, clock=lambda: clock[0])
    out = containers.run("s-aaaaaaaa", {"command": "id", "job_id": "job-1"}, 10)
    assert out["ok"] and out["sandbox_backend"] == "docker"
    containers.run("s-aaaaaaaa", {"command": "id"}, 10)
    assert sum(1 for c in engine.calls if c[1].startswith("/containers/create")) == 1
    url, payload, token = posts[0]
    assert url == "http://10.9.0.1:8000/run" and payload["job_id"] == "job-1" and len(token) >= 24
    containers.run("s-bbbbbbbb", {"command": "id"}, 10)
    with pytest.raises(backend.DockerError, match="worker limit"):
        containers.run("s-cccccccc", {"command": "id"}, 10)
    # Cancel goes to the session's worker only.
    assert containers.cancel(["job-1"], ["s-aaaaaaaa"]) == 1
    assert posts[-1][0].endswith("/cancel")
    # End removes the container.
    assert containers.end("s-aaaaaaaa") is True
    assert len(engine.containers) == 1
    # Idle reap.
    clock[0] += 500
    assert containers.reap() == ["s-bbbbbbbb"]
    assert engine.containers == {}


def test_reap_removes_orphans_from_a_previous_dispatcher():
    engine = FakeEngine()
    status, data = engine.request("POST", "/containers/create?name=x",
                                  {"Labels": {backend.LABEL: "worker", backend.LABEL_SESSION: "s-old",
                                              backend.LABEL_OWNER: "prowl"}})
    containers = backend.SessionContainers(engine, _settings(), http_post=lambda *a: {},
                                           http_ready=lambda b: True)
    assert containers.reap() == ["s-old"] and engine.containers == {}


def test_failed_start_removes_the_container():
    engine = FakeEngine()
    containers = backend.SessionContainers(engine, _settings(), http_post=lambda *a: {},
                                           http_ready=lambda b: False, clock=iter([0, 0, 100]).__next__)
    with pytest.raises(backend.DockerError, match="ready"):
        containers.ensure("s-aaaaaaaa")
    assert engine.containers == {}


def _load_runner(monkeypatch, **env):
    monkeypatch.setenv("PROBE_RUNNER_TOKEN", "x" * 24)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return _load("runner", f"probe_runner_t_{len(env)}")


def test_runner_cancel_kills_a_running_job(monkeypatch):
    runner = _load_runner(monkeypatch)
    result = {}

    def job():
        result.update(runner.run_script("", 60, "http://127.0.0.1:9", command="sleep 30",
                                        job_id="job-cancel-01", session_key="s-kill-0001"))

    started = time.monotonic()
    thread = threading.Thread(target=job)
    thread.start()
    for _ in range(100):
        if "job-cancel-01" in runner._procs:
            break
        time.sleep(0.05)
    assert runner.cancel_jobs([], ["s-kill-0001"]) == 1
    thread.join(10)
    assert result["cancelled"] is True and result["ok"] is False
    assert time.monotonic() - started < 10
    # Cancelled before start: refused as soon as it starts.
    runner.cancel_jobs(["job-early-0001"], [])
    early = runner.run_script("", 60, "http://127.0.0.1:9", command="sleep 30", job_id="job-early-0001")
    assert early["cancelled"] is True


def test_runner_dispatches_to_session_workers_in_docker_mode(monkeypatch):
    runner = _load_runner(monkeypatch, PROBE_SANDBOX_BACKEND="docker", PROBE_WORKER_IMAGE="img")
    calls = []

    class FakeManager:
        def run(self, key, req, timeout):
            calls.append((key, req["job_id"]))
            return {"ok": True, "sandbox_backend": "docker"}

        def status(self):
            return {"backend": "docker"}

    monkeypatch.setattr(runner, "_containers", FakeManager())
    from http.server import ThreadingHTTPServer

    server = ThreadingHTTPServer(("127.0.0.1", 0), runner.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        import urllib.request

        body = json.dumps({"command": "id", "proxy_url": "http://p:1", "job_id": "job-zzzzzzzz",
                           "session_key": "s-zzzzzzzz"}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/run", data=body,
                                     headers={"Authorization": "Bearer " + "x" * 24,
                                              "Content-Type": "application/json"})
        out = json.loads(urllib.request.urlopen(req, timeout=10).read())
        assert out["sandbox_backend"] == "docker" and calls == [("s-zzzzzzzz", "job-zzzzzzzz")]
        bad = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/cancel", data=b"{}",
                                     headers={"Authorization": "Bearer wrong"})
        with pytest.raises(urllib.error.HTTPError) as info:
            urllib.request.urlopen(bad, timeout=5)
        assert info.value.code == 401
    finally:
        server.shutdown()


_ECHO_SERVER = r"""
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        print("log line that is not json", flush=True)
        print(json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {}}), flush=True)
        result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "echo"}}
    elif msg["method"] == "tools/list":
        result = {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}
    else:
        result = {"content": [{"type": "text", "text": json.dumps(msg.get("params"))}]}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
"""


def test_stdio_bridge_with_a_process():
    bridge = bridge_mod.StdioBridge(bridge_mod.ProcessChannel([sys.executable, "-c", _ECHO_SERVER]))
    try:
        init = bridge.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, timeout=10)
        assert init["result"]["serverInfo"]["name"] == "echo"
        assert bridge.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
        batch = bridge.handle([{"jsonrpc": "2.0", "id": "a", "method": "tools/list"},
                               {"jsonrpc": "2.0", "id": "b", "method": "tools/call",
                                "params": {"name": "echo", "arguments": {"x": 1}}}], timeout=10)
        assert batch[0]["result"]["tools"][0]["name"] == "echo"
        assert json.loads(batch[1]["result"]["content"][0]["text"])["arguments"] == {"x": 1}
    finally:
        bridge.close()
    time.sleep(0.2)
    with pytest.raises(bridge_mod.BridgeError):
        bridge.handle({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})


def test_docker_attach_channel_demultiplexes_frames():
    left, right = socket.socketpair()
    channel = bridge_mod.DockerAttachChannel(left)
    payload = b'{"jsonrpc":"2.0","id":1,"result":{}}\n'
    right.sendall(struct.pack(">BxxxI", 1, 10) + payload[:10] + struct.pack(">BxxxI", 1, len(payload) - 10)
                  + payload[10:])
    assert channel.readline() == payload
    channel.write(b"hello\n")
    assert right.recv(10) == b"hello\n"
    right.close()
    assert channel.readline() == b""
    channel.close()


transparent = _load("transparent", "probe_transparent_t")


def test_transparent_helpers():
    import ssl

    raw = struct.pack("!HH4s8x", socket.AF_INET, 8443, socket.inet_aton("93.184.216.34"))
    assert transparent.parse_original_dst(raw) == ("93.184.216.34", 8443)
    proc = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
            "   0: 0100007F:D431 0100007F:3A99 01 00000000:00000000 00:00000000 00000000 63001 0 1 1\n")
    assert transparent.uid_for_local_endpoint("127.0.0.1", 0xD431, proc) == 63001
    assert transparent.uid_for_local_endpoint("127.0.0.1", 1, proc) is None
    # SNI from a real ClientHello.
    ctx = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname="App.Example.com")
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    assert transparent.sniff_host(outgoing.read()) == "app.example.com"
    assert transparent.sniff_host(b"GET / HTTP/1.1\r\nHost: api.example.com:8080\r\n\r\n") == "api.example.com"
    assert transparent.sniff_host(b"\x00\x01binary") == ""
    rules = transparent.iptables_rules("172.30.0.2", [(63000, 63999)])
    flat = [" ".join(r) for r in rules]
    assert "iptables -t nat -A PROWL_TRANSPARENT -d 172.30.0.2/32 -j RETURN" in flat
    assert any("--uid-owner 63000-63999 -j REDIRECT --to-ports 15001" in r for r in flat)
    assert flat[-1] == "iptables -t nat -I OUTPUT 1 -j PROWL_TRANSPARENT"
    assert not any("udp" in r for r in flat)


def test_transparent_socks_connect_uses_the_job_credential():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    seen = {}

    def fake_egress():
        conn, _ = server.accept()
        conn.recv(3)
        conn.sendall(b"\x05\x02")
        auth = conn.recv(64)
        seen["auth"] = auth
        conn.sendall(b"\x01\x00")
        seen["req"] = conn.recv(64)
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        conn.close()

    threading.Thread(target=fake_egress, daemon=True).start()
    sock = transparent.socks_connect(server.getsockname(), "job", "tok123", "api.example.com", 443)
    sock.close()
    assert seen["auth"] == b"\x01\x03job\x06tok123"
    assert seen["req"] == b"\x05\x01\x00\x03\x0fapi.example.com\x01\xbb"
    server.close()


def test_transparent_uid_claims_are_unique(monkeypatch):
    runner = _load_runner(monkeypatch)
    monkeypatch.setattr(runner, "_transparent_active", True)
    a = runner._claim_uid("socks5://job:t1@127.0.0.1:1080")
    b = runner._claim_uid("socks5://job:t2@127.0.0.1:1080")
    assert a != b and runner._uid_jobs[a]["socks_token"] == "t1"
    runner._release_uid(a)
    assert a not in runner._uid_jobs


# ------------------------------------------------ s2: internal worker network


def test_workers_refuse_a_network_that_is_not_internal():
    engine = FakeEngine()
    engine.internal = False
    containers = backend.SessionContainers(engine, _settings(), http_post=lambda *a: {},
                                           http_ready=lambda b: True)
    with pytest.raises(backend.DockerError, match="not internal: true"):
        containers.ensure("s-bbbbbbbb")
    assert engine.containers == {}
    assert not any(m == "POST" and p.startswith("/containers/create") for m, p, _ in engine.calls)


def test_network_refusal_covers_missing_errors_and_internal():
    class Engine:
        def __init__(self, reply):
            self.reply, self.paths = reply, []

        def request(self, method, path, body=None, timeout=30.0):
            self.paths.append(path)
            if isinstance(self.reply, Exception):
                raise self.reply
            return self.reply

    assert backend.network_refusal(Engine((200, {"Internal": True})), "prowl_probe_net") == ""
    missing = Engine((404, {"message": "network not found"}))
    assert "does not exist" in backend.network_refusal(missing, "a/b")
    assert missing.paths == ["/networks/a%2Fb"]
    assert "HTTP 500" in backend.network_refusal(Engine((500, {"message": "boom"})), "n")
    assert "cannot inspect" in backend.network_refusal(Engine(OSError("down")), "n")
    assert "not internal" in backend.network_refusal(Engine((200, {"Internal": False})), "n")
    assert "not internal" in backend.network_refusal(Engine((200, {})), "n")
    assert "empty" in backend.network_refusal(Engine((200, {"Internal": True})), "")
