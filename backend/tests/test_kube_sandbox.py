"""Kubernetes sandbox backend (P15): per-session worker Pods against a fake API server."""

import base64
import hashlib
import importlib.util
import json
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


cb = _load("container_backend", "probe_container_backend")
kube = _load("kube_backend", "probe_kube_backend_t")
bridge_mod = _load("mcp_bridge", "probe_mcp_bridge_k")

TOKEN = "fake-sa-token"

_ECHO_MCP = r"""
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "echo"}}
    else:
        result = {"content": [{"type": "text", "text": json.dumps(msg.get("params"))}]}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
"""


def _selector_match(selector: str, labels: dict) -> bool:
    for term in filter(None, selector.split(",")):
        key, eq, value = term.partition("=")
        if key not in labels or (eq and labels[key] != value):
            return False
    return True


class FakeKube:
    """Pods in a dict, served over a real HTTP server (REST + attach WebSocket)."""

    def __init__(self, phase="Running", waiting_reason=""):
        self.pods = {}
        self.calls = []
        self.phase = phase
        self.waiting_reason = waiting_reason
        self.ip_counter = 0
        self.attach_procs = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                return

            def _reply(self, code, payload):
                body = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _auth(self):
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    self._reply(401, {"message": "Unauthorized"})
                    return False
                return True

            def do_POST(self):
                fake.calls.append(("POST", self.path))
                if not self._auth():
                    return
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                name = body["metadata"]["name"]
                if name in fake.pods:
                    self._reply(409, {"message": "AlreadyExists"})
                    return
                fake.ip_counter += 1
                status = {"phase": fake.phase, "podIP": f"10.42.0.{fake.ip_counter}"}
                if fake.waiting_reason:
                    status = {"phase": "Pending", "containerStatuses": [
                        {"state": {"waiting": {"reason": fake.waiting_reason, "message": "no such image"}}}]}
                body["status"] = status
                fake.pods[name] = body
                self._reply(201, body)

            def do_DELETE(self):
                fake.calls.append(("DELETE", self.path))
                if not self._auth():
                    return
                name = unquote(urlsplit(self.path).path.rsplit("/", 1)[1])
                pod = fake.pods.pop(name, None)
                self._reply(200 if pod else 404, pod or {"message": "NotFound"})

            def do_GET(self):
                fake.calls.append(("GET", self.path))
                if not self._auth():
                    return
                parts = urlsplit(self.path)
                segs = parts.path.strip("/").split("/")
                if segs[-1] == "attach":
                    self._attach(segs[-2], parse_qs(parts.query))
                    return
                if segs[-1] == "pods":
                    selector = parse_qs(parts.query).get("labelSelector", [""])[0]
                    items = [p for p in fake.pods.values()
                             if _selector_match(selector, p["metadata"]["labels"])]
                    self._reply(200, {"kind": "PodList", "items": items})
                    return
                pod = fake.pods.get(segs[-1])
                self._reply(200 if pod else 404, pod or {"message": "NotFound"})

            def _attach(self, name, query):
                assert query["stdin"] == ["true"] and query["container"] == ["mcp"]
                assert "v4.channel.k8s.io" in self.headers.get("Sec-WebSocket-Protocol", "")
                key = self.headers["Sec-WebSocket-Key"]
                accept = base64.b64encode(hashlib.sha1(
                    (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode(), usedforsecurity=False).digest()).decode()
                self.send_response(101)
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", accept)
                self.send_header("Sec-WebSocket-Protocol", "v4.channel.k8s.io")
                self.end_headers()
                self.wfile.flush()
                proc = subprocess.Popen([sys.executable, "-c", _ECHO_MCP], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE)
                fake.attach_procs.append(proc)
                sock = self.connection

                def pump_out():
                    # A ping first: the client must answer and keep going.
                    sock.sendall(b"\x89\x00")
                    for line in proc.stdout:
                        frame = b"\x01" + line
                        if len(frame) < 126:
                            head = bytes([0x82, len(frame)])
                        elif len(frame) < 65536:
                            head = bytes([0x82, 126]) + struct.pack(">H", len(frame))
                        else:
                            head = bytes([0x82, 127]) + struct.pack(">Q", len(frame))
                        sock.sendall(head + frame)
                    try:
                        sock.sendall(b"\x88\x00")
                    except OSError:
                        pass

                threading.Thread(target=pump_out, daemon=True).start()
                while True:
                    head = self.rfile.read(2)
                    if len(head) < 2:
                        break
                    opcode, size = head[0] & 0x0F, head[1] & 0x7F
                    assert head[1] & 0x80, "client frames must be masked"
                    if size == 126:
                        size = struct.unpack(">H", self.rfile.read(2))[0]
                    elif size == 127:
                        size = struct.unpack(">Q", self.rfile.read(8))[0]
                    mask = self.rfile.read(4)
                    data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size)))
                    if opcode == 0x8:
                        break
                    if opcode == 0x2 and data[:1] == b"\x00":
                        proc.stdin.write(data[1:])
                        proc.stdin.flush()
                proc.kill()
                self.close_connection = True

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        for proc in self.attach_procs:
            proc.kill()


@pytest.fixture
def fake():
    server = FakeKube()
    yield server
    server.close()


def _settings(tmp_path, url, **over):
    token = tmp_path / "token"
    token.write_text(TOKEN)
    s = kube.KubeSettings()
    s.api_url = url
    s.token_file = str(token)
    s.namespace = "prowl"
    s.image = "asm-probe-runner@sha256:abc"
    s.idle_seconds = 100
    s.max_workers = 2
    s.start_seconds = 5
    s.allow_plain_http = True  # the fake API server speaks http (f1 refuses that by default)
    s.mcp_allowed_images = ["mcp/echo:1"]
    for k, v in over.items():
        setattr(s, k, v)
    return s


def _pool(tmp_path, fake, posts=None, clock=None, **over):
    settings = _settings(tmp_path, fake.url, **over)

    def post(url, payload, token, timeout):
        if posts is not None:
            posts.append((url, payload, token))
        return {"ok": True, "stdout": "hi", "killed": 1}

    return kube.SessionPods(kube.KubeAPI(settings), settings, http_post=post,
                            http_ready=lambda base: True,
                            clock=(clock or time.time), sleep=lambda s: None)


def test_worker_pod_is_hardened(tmp_path):
    s = _settings(tmp_path, "http://x", memory_mb=512, cpus=0.5, tmpfs_mb=64, runtime_class="gvisor")
    pod = kube.worker_pod(s, "prowl-sbx-a-123456", "s-Key_1", "tok")
    spec = pod["spec"]
    assert spec["automountServiceAccountToken"] is False and spec["enableServiceLinks"] is False
    assert spec["hostNetwork"] is spec["hostPID"] is spec["hostIPC"] is False
    assert spec["restartPolicy"] == "Never" and spec["shareProcessNamespace"] is True
    assert spec["runtimeClassName"] == "gvisor" and spec["activeDeadlineSeconds"] == 86400
    assert spec["dnsPolicy"] == "None" and spec["dnsConfig"] == {"nameservers": ["127.0.0.1"]}
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert spec["securityContext"]["runAsUser"] == 65534
    assert spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    (c,) = spec["containers"]
    sc = c["securityContext"]
    assert sc["allowPrivilegeEscalation"] is False and sc["privileged"] is False
    assert sc["readOnlyRootFilesystem"] is True and sc["capabilities"] == {"drop": ["ALL"]}
    assert c["resources"]["limits"] == {"cpu": "0.5", "memory": "512Mi", "ephemeral-storage": "512Mi"}
    assert c["volumeMounts"] == [{"name": "tmp", "mountPath": "/tmp"}]
    assert spec["volumes"] == [{"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}}]
    env = {e["name"]: e["value"] for e in c["env"]}
    assert env["PROBE_WORKER_MODE"] == "1" and "PROBE_RUNNER_TOKEN" not in env
    assert env["PROBE_RUNNER_TOKEN_SHA256"] == cb.token_sha256("tok") and "tok" not in env.values()
    assert "hostPath" not in json.dumps(pod) and "serviceAccountName" not in spec
    labels = pod["metadata"]["labels"]
    assert labels[kube.L_KIND] == "worker" and labels[kube.L_OWNER] == "prowl"
    assert labels[kube.L_SESSION] == kube.session_label("s-Key_1")
    assert pod["metadata"]["annotations"][kube.A_SESSION_KEY] == "s-Key_1"


def test_pod_names_are_dns_labels():
    for key in ("s-Key_1", "S" * 200, "___", "s-unscoped"):
        name = kube.pod_name("prowl-sbx", key)
        assert len(name) <= 63 and name == name.lower()
        assert all(ch.isalnum() or ch == "-" for ch in name) and name[0].isalpha() and name[-1].isalnum()
    assert kube.pod_name("prowl-sbx", "a") != kube.pod_name("prowl-sbx", "a")  # never reused


def test_cluster_dns_and_extra_labels(tmp_path):
    s = _settings(tmp_path, "http://x", dns="cluster", labels={"team": "red"}, max_lifetime=0,
                  tolerations=[{"key": "sandbox", "operator": "Exists"}])
    pod = kube.worker_pod(s, "n", "s-a", "t")
    assert "dnsPolicy" not in pod["spec"] and "activeDeadlineSeconds" not in pod["spec"]
    assert pod["metadata"]["labels"]["team"] == "red"
    assert pod["spec"]["tolerations"] == [{"key": "sandbox", "operator": "Exists"}]


def test_mcp_pod_has_stdin_and_no_token(tmp_path):
    s = _settings(tmp_path, "http://x")
    pod = kube.mcp_pod(s, "n", "s-a", {"name": "semgrep", "image": "mcp/semgrep:1",
                                       "command": ["semgrep-mcp"], "memory_mb": 300})
    (c,) = pod["spec"]["containers"]
    assert c["stdin"] is True and c["tty"] is False and c["args"] == ["semgrep-mcp"]
    assert c["resources"]["limits"]["memory"] == "300Mi"
    assert pod["metadata"]["labels"][kube.L_KIND] == "mcp"
    assert pod["metadata"]["labels"][kube.L_PROFILE] == "semgrep"
    assert pod["spec"]["automountServiceAccountToken"] is False


def test_settings_from_in_cluster_env(monkeypatch):
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
    monkeypatch.setenv("KUBERNETES_SERVICE_PORT", "443")
    monkeypatch.setenv("PROBE_KUBE_NAMESPACE", "sbx")
    monkeypatch.setenv("PROBE_KUBE_NODE_SELECTOR", '{"pool": "sandbox"}')
    monkeypatch.setenv("PROBE_KUBE_TOLERATIONS", "not json")
    s = kube.KubeSettings()
    assert s.api_url == "https://[fd00::1]:443" and s.namespace == "sbx"
    assert s.node_selector == {"pool": "sandbox"} and s.tolerations == []


def test_one_pod_per_session_forwarding_end_and_idle_reap(tmp_path, fake):
    posts = []
    clock = [1000.0]
    pool = _pool(tmp_path, fake, posts, clock=lambda: clock[0])
    out = pool.run("s-aaaaaaaa", {"command": "id", "job_id": "job-1"}, 10)
    assert out["ok"] and out["sandbox_backend"] == "kubernetes"
    pool.run("s-aaaaaaaa", {"command": "id"}, 10)
    assert sum(1 for c in fake.calls if c[0] == "POST") == 1
    url, payload, token = posts[0]
    assert url == "http://10.42.0.1:8000/run" and payload["job_id"] == "job-1" and len(token) >= 24
    (pod,) = fake.pods.values()
    env = {e["name"]: e["value"] for e in pod["spec"]["containers"][0]["env"]}
    assert env["PROBE_RUNNER_TOKEN_SHA256"] == cb.token_sha256(token) and pod["metadata"]["namespace"] == "prowl"
    assert token not in json.dumps(pod)
    pool.run("s-bbbbbbbb", {"command": "id"}, 10)
    with pytest.raises(cb.DockerError, match="worker limit"):
        pool.run("s-cccccccc", {"command": "id"}, 10)
    assert pool.cancel(["job-1"], ["s-aaaaaaaa"]) == 1 and posts[-1][0].endswith("/cancel")
    assert pool.end("s-aaaaaaaa") is True
    assert len(fake.pods) == 1
    assert any(c[0] == "DELETE" and "gracePeriodSeconds=0" in c[1] for c in fake.calls)
    clock[0] += 500
    assert pool.reap() == ["s-bbbbbbbb"] and fake.pods == {}
    status = pool.status()
    assert status["backend"] == "kubernetes" and status["namespace"] == "prowl"


def test_orphans_and_vanished_pods_are_reaped(tmp_path, fake):
    old = _pool(tmp_path, fake)
    old.ensure("s-old00000")
    # Another deployment's pod (different owner) is never touched.
    other = _pool(tmp_path, fake, owner="someone-else")
    other.ensure("s-theirs00")
    fresh = _pool(tmp_path, fake)  # the dispatcher restarted
    assert fresh.reap() == ["s-old00000"]
    assert [p["metadata"]["labels"][kube.L_OWNER] for p in fake.pods.values()] == ["someone-else"]
    # A known worker whose pod was evicted is forgotten; the next job gets a new pod.
    fresh.ensure("s-live0000")
    name = fresh._workers["s-live0000"].container_id
    fake.pods[name]["status"]["phase"] = "Failed"
    assert "s-live0000" in fresh.reap()
    assert "s-live0000" not in fresh._workers and name not in fake.pods
    fresh.ensure("s-live0000")
    assert fresh._workers["s-live0000"].container_id != name


def test_failed_pull_and_timeouts_remove_the_pod(tmp_path):
    fake = FakeKube(waiting_reason="ImagePullBackOff")
    try:
        pool = _pool(tmp_path, fake)
        with pytest.raises(kube.KubeError, match="ImagePullBackOff"):
            pool.ensure("s-aaaaaaaa")
        assert fake.pods == {}
    finally:
        fake.close()
    fake = FakeKube(phase="Pending")
    try:
        ticks = iter(range(0, 1000, 10))
        pool = _pool(tmp_path, fake, clock=lambda: float(next(ticks)))
        with pytest.raises(kube.KubeError, match="did not start"):
            pool.ensure("s-aaaaaaaa")
        assert fake.pods == {}
    finally:
        fake.close()


def test_api_errors_surface_and_need_the_token(tmp_path, fake):
    settings = _settings(tmp_path, fake.url)
    (tmp_path / "token").write_text("wrong")
    pool = kube.SessionPods(kube.KubeAPI(settings), settings, http_post=lambda *a: {},
                            http_ready=lambda b: True, sleep=lambda s: None)
    with pytest.raises(kube.KubeError, match="HTTP 401"):
        pool.ensure("s-aaaaaaaa")
    unreachable = kube.KubeAPI(_settings(tmp_path, "http://127.0.0.1:9"))
    status, data = unreachable.request("GET", "/api")
    assert status == 599 and "unreachable" in data["message"]


def test_token_is_reread_after_rotation(tmp_path, fake):
    settings = _settings(tmp_path, fake.url)
    api = kube.KubeAPI(settings)
    assert api.request("GET", "/api/v1/namespaces/prowl/pods")[0] == 200
    (tmp_path / "token").write_text("rotated")
    api._token_at -= api.TOKEN_TTL + 1
    assert api.request("GET", "/api/v1/namespaces/prowl/pods")[0] == 401


def test_mcp_pod_over_attach_websocket_through_the_bridge(tmp_path, fake):
    pool = _pool(tmp_path, fake)
    name, channel = pool.start_mcp("s-aaaaaaaa", {"name": "echo", "image": "mcp/echo:1"})
    assert fake.pods[name]["metadata"]["labels"][kube.L_KIND] == "mcp"
    bridge = bridge_mod.StdioBridge(channel)
    reply = bridge.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, timeout=10)
    assert reply["result"]["serverInfo"]["name"] == "echo"
    big = "x" * 70000  # a frame over 64 KiB (8-byte length)
    reply = bridge.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                           "params": {"name": "echo", "arguments": {"v": big}}}, timeout=10)
    assert big in reply["result"]["content"][0]["text"]
    assert pool.status()["mcp_containers"][0]["name"] == "echo"
    # The session's end removes the MCP pod and closes the stream.
    assert pool.end("s-aaaaaaaa") is True and fake.pods == {}
    assert channel.ws.closed


def test_mcp_orphans_are_reaped(tmp_path, fake):
    pool = _pool(tmp_path, fake)
    pool.start_mcp("s-aaaaaaaa", {"name": "echo", "image": "mcp/echo:1"})
    restarted = _pool(tmp_path, fake)
    assert restarted.reap() == ["s-aaaaaaaa"] and fake.pods == {}


def test_websocket_rejects_a_bad_handshake(tmp_path):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve():
        conn, _ = listener.accept()
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: nope\r\n\r\n")
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    api = kube.KubeAPI(_settings(tmp_path, f"http://127.0.0.1:{listener.getsockname()[1]}"))
    with pytest.raises(kube.KubeError, match="Accept"):
        api.websocket("/x", ["v4.channel.k8s.io"])
    listener.close()


def test_runner_uses_the_kubernetes_backend(monkeypatch, tmp_path, fake):
    token = tmp_path / "token"
    token.write_text(TOKEN)
    monkeypatch.setenv("PROBE_RUNNER_TOKEN", "x" * 24)
    monkeypatch.setenv("PROBE_SANDBOX_BACKEND", "kubernetes")
    monkeypatch.setenv("PROBE_WORKER_IMAGE", "img:1")
    monkeypatch.setenv("PROBE_KUBE_API_URL", fake.url)
    monkeypatch.setenv("PROBE_KUBE_TOKEN_FILE", str(token))
    monkeypatch.setenv("PROBE_KUBE_NAMESPACE", "prowl")
    monkeypatch.setenv("PROBE_KUBE_ALLOW_PLAIN_HTTP", "1")
    monkeypatch.setenv("PROBE_MCP_ALLOWED_IMAGES", "mcp/echo:1")
    runner = _load("runner", "probe_runner_kube_t")
    manager = runner.containers()
    assert manager.backend_name == "kubernetes"
    assert manager.settings.image == "img:1" and manager.settings.namespace == "prowl"
    # /backend reports the pool; a sessionless job goes to the unscoped worker pod.
    seen = []
    monkeypatch.setattr(manager, "_http_post", lambda url, payload, tok, timeout: seen.append(url) or {"ok": True})
    monkeypatch.setattr(manager, "_http_ready", lambda base: True)
    monkeypatch.setattr(manager, "_sleep", lambda s: None)
    server = ThreadingHTTPServer(("127.0.0.1", 0), runner.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        body = json.dumps({"command": "id", "proxy_url": "http://p:1", "job_id": "job-zzzzzzzz"}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/run", data=body,
                                     headers={"Authorization": "Bearer " + "x" * 24,
                                              "Content-Type": "application/json"})
        out = json.loads(urllib.request.urlopen(req, timeout=10).read())
        assert out["sandbox_backend"] == "kubernetes" and seen == ["http://10.42.0.1:8000/run"]
        # The sessionless job's one-shot worker Pod is gone again.
        assert fake.pods == {}
        created = [c for c in fake.calls if c[0] == "POST"]
        assert len(created) == 1 and "prowl-sbx-s-unscoped-" not in created[0][1]
        req = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/backend",
                                     headers={"Authorization": "Bearer " + "x" * 24})
        info = json.loads(urllib.request.urlopen(req, timeout=10).read())
        assert info["backend"] == "kubernetes" and info["containers"]["backend"] == "kubernetes"
        # MCP start goes through the same pool and yields a bridge.
        code, reply = runner.mcp_start("s-aaaaaaaa", {"name": "echo", "image": "mcp/echo:1"})
        assert code == 200 and reply["started"] is True
        bridge = runner._mcp_bridges[("s-aaaaaaaa", "echo")]
        assert bridge.handle({"jsonrpc": "2.0", "id": 7, "method": "initialize"}, timeout=10)["id"] == 7
        cancel = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/cancel",
            data=json.dumps({"session_keys": ["s-aaaaaaaa"], "end_session": True}).encode(),
            headers={"Authorization": "Bearer " + "x" * 24, "Content-Type": "application/json"})
        ended = json.loads(urllib.request.urlopen(cancel, timeout=10).read())
        assert ended["ended_sessions"] == ["s-aaaaaaaa"]
        assert all(p["metadata"]["labels"][kube.L_KIND] == "worker" for p in fake.pods.values())
    finally:
        server.shutdown()


# --- worker secrets vs. jobs that share the worker's uid (security review) ---

def _load_worker(monkeypatch, alias, **env):
    for k in ("PROBE_RUNNER_TOKEN", "PROBE_RUNNER_TOKEN_SHA256"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return _load("runner", alias)


def test_worker_authenticates_by_token_hash(monkeypatch):
    token = "w" * 32
    runner = _load_worker(monkeypatch, "probe_runner_hash_t", PROBE_WORKER_MODE="1",
                          PROBE_RUNNER_TOKEN_SHA256=cb.token_sha256(token))
    assert runner.RUNNER_TOKEN == ""
    assert runner.token_ok(f"Bearer {token}") is True
    assert runner.token_ok(f"Bearer {cb.token_sha256(token)}") is False  # the hash is not a credential
    assert runner.token_ok("Bearer ") is False and runner.token_ok("") is False
    plain = _load_worker(monkeypatch, "probe_runner_plain_t", PROBE_RUNNER_TOKEN="p" * 24)
    assert plain.token_ok("Bearer " + "p" * 24) and not plain.token_ok("Bearer " + "q" * 24)
    empty = _load_worker(monkeypatch, "probe_runner_empty_t")
    assert empty.token_ok("Bearer ") is False


_PROBE_PARENT = r"""
import os, sys
import importlib.util
spec = importlib.util.spec_from_file_location("r", os.path.join(os.environ["RUNNER_DIR"], "runner.py"))
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
if sys.argv[1] == "1":
    assert mod.make_undumpable()
print("ready", flush=True)
sys.stdin.readline()
"""

_READER = r"""
import sys
try:
    data = open(sys.argv[1], "rb").read()
    print("READ" if b"secret-token-" in data else "NOTOKEN")
except PermissionError:
    print("DENIED")
"""


def _environ_read(undumpable: bool) -> bytes:
    import os

    # As root both sides drop to one unprivileged uid before exec (root would
    # bypass the check), exactly like a worker server and its jobs.
    import shutil
    import tempfile

    ids = {"user": 65534, "group": 65534, "extra_groups": []} if os.geteuid() == 0 else {}
    # A copy of runner.py and the real interpreter, both readable by that uid.
    where = tempfile.mkdtemp(prefix="prowl-undumpable-")
    os.chmod(where, 0o755)
    shutil.copy(_DIR / "runner.py", where)
    os.chmod(os.path.join(where, "runner.py"), 0o644)
    python = os.path.realpath(sys.executable)
    env = {"PATH": "/usr/bin:/bin", "RUNNER_DIR": where, "PROBE_RUNNER_TOKEN": "secret-token-" + "s" * 24}
    parent = subprocess.Popen([python, "-I", "-c", _PROBE_PARENT, "1" if undumpable else "0"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd="/", **ids)
    try:
        assert parent.stdout.readline().strip() == b"ready"
        out = subprocess.run([python, "-I", "-c", _READER, f"/proc/{parent.pid}/environ"],
                             capture_output=True, timeout=20, cwd="/", env=env, **ids)
        return out.stdout.strip()
    finally:
        parent.stdin.write(b"\n")
        parent.stdin.flush()
        parent.wait(10)
        shutil.rmtree(where, ignore_errors=True)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="prctl/proc are Linux")
def test_undumpable_server_hides_environ_from_same_uid_jobs():
    """The review finding, reproduced and fixed: a same-uid job reads the
    server's environment unless the server made itself undumpable."""
    assert _environ_read(undumpable=False) == b"READ"
    assert _environ_read(undumpable=True) == b"DENIED"
