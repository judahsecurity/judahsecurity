"""Per-session worker containers for probe-runner (PROBE_SANDBOX_BACKEND=docker).

The shared probe-runner becomes a dispatcher: the first job of a session
starts one worker container for it, later jobs of the session go to the same
worker, and the worker is removed when the session ends (``/cancel`` with
``end_session``), after PROBE_WORKER_IDLE_SECONDS without a job, or when the
dispatcher finds it orphaned after a restart.

Talks to the Docker Engine API over its unix socket (no docker CLI or SDK).
That needs ``/var/run/docker.sock`` mounted into probe-runner, which is
root-equivalent on the host: see docker-compose.sandbox-docker.yml and
docs/parity/p12-sandbox.md for the trade-off. The engine client is injectable
so tests run against a fake.

Each worker: the runner image in worker mode (``PROBE_WORKER_MODE=1``), as an
unprivileged uid, ``no-new-privileges``, every capability dropped, read-only
root filesystem with a tmpfs ``/tmp`` workspace, memory/CPU/pids limits, no
published ports, attached only to the internal probe network whose single
exit is probe-egress.
"""

from __future__ import annotations

import http.client
import json
import os
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

LABEL = "prowl.sandbox"
LABEL_SESSION = "prowl.session_key"
LABEL_OWNER = "prowl.owner"


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


class Settings:
    def __init__(self) -> None:
        self.socket_path = os.environ.get("PROBE_DOCKER_SOCKET", "/var/run/docker.sock")
        self.image = os.environ.get("PROBE_WORKER_IMAGE", "") or os.environ.get("PROBE_IMAGE_REF", "")
        self.network = os.environ.get("PROBE_DOCKER_NETWORK", "probe_net")
        self.memory_mb = _env_int("PROBE_WORKER_MEMORY_MB", 1024)
        self.cpus = float(os.environ.get("PROBE_WORKER_CPUS", "1.0") or 1.0)
        self.pids = _env_int("PROBE_WORKER_PIDS", 256)
        self.tmpfs_mb = _env_int("PROBE_WORKER_TMPFS_MB", 256)
        self.idle_seconds = _env_int("PROBE_WORKER_IDLE_SECONDS", 900)
        self.reap_seconds = max(1, _env_int("PROBE_WORKER_REAP_SECONDS", 30))
        self.max_workers = _env_int("PROBE_MAX_WORKERS", 16)
        self.uid = os.environ.get("PROBE_WORKER_USER", "65534:65534")
        # Distinguishes this dispatcher's containers from another deployment's.
        self.owner = os.environ.get("PROBE_WORKER_OWNER", "prowl")
        # T58: hardware virtualisation for Android emulators in workers. Off
        # unless PROBE_WORKER_KVM is set; the device must exist (checked at
        # worker creation) and is added with its group, nothing else.
        self.kvm = os.environ.get("PROBE_WORKER_KVM", "").strip().lower() in ("1", "true", "yes", "on")
        self.kvm_device = os.environ.get("PROBE_WORKER_KVM_DEVICE", "/dev/kvm") or "/dev/kvm"
        raw_gid = os.environ.get("PROBE_WORKER_KVM_GID", "").strip()
        self.kvm_gid: Optional[int] = int(raw_gid) if raw_gid.isdigit() else None


class DockerError(RuntimeError):
    pass


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 30.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def _version_tuple(value: str) -> Tuple[int, ...]:
    try:
        return tuple(int(part) for part in str(value).split("."))
    except ValueError:
        return (0,)


class DockerEngine:
    """Minimal Docker Engine API client over the unix socket."""

    # The API version the request bodies are written against. A daemon whose
    # minimum is newer is spoken to at its minimum (fields used here are stable).
    API_VERSION = "1.41"

    def __init__(self, socket_path: str) -> None:
        self.socket_path = socket_path
        self._api: Optional[str] = None

    def _raw(self, method: str, path: str, payload: Optional[bytes], timeout: float) -> Tuple[int, bytes]:
        conn = _UnixHTTPConnection(self.socket_path, timeout=timeout)
        try:
            headers = {"Content-Type": "application/json"} if payload is not None else {}
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    @property
    def API(self) -> str:  # noqa: N802 - kept for callers that build paths
        if self._api is None:
            version = self.API_VERSION
            try:
                status, raw = self._raw("GET", "/version", None, 10)
                info = json.loads(raw) if status == 200 and raw else {}
                minimum = str(info.get("MinAPIVersion") or "")
                if minimum and _version_tuple(minimum) > _version_tuple(version):
                    version = minimum
            except (OSError, ValueError):
                pass
            self._api = f"/v{version}"
        return self._api

    def request(self, method: str, path: str, body: Optional[dict] = None,
                timeout: float = 30.0) -> Tuple[int, Any]:
        api = self.API
        conn = _UnixHTTPConnection(self.socket_path, timeout=timeout)
        try:
            payload = json.dumps(body).encode() if body is not None else None
            headers = {"Content-Type": "application/json"} if payload is not None else {}
            conn.request(method, api + path, body=payload, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            try:
                data = json.loads(raw) if raw else None
            except ValueError:
                data = raw.decode("utf-8", "replace")
            return response.status, data
        finally:
            conn.close()

    def attach_socket(self, container_id: str) -> socket.socket:
        """Hijacked stdin/stdout stream of a container (for stdio MCP servers)."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(self.socket_path)
        request = (f"POST {self.API}/containers/{container_id}/attach?stream=1&stdin=1&stdout=1&stderr=0 HTTP/1.1\r\n"
                   "Host: localhost\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n")
        sock.sendall(request.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(1)
            if not chunk:
                raise DockerError("attach closed")
            head += chunk
        status = head.split(b" ", 2)[1] if b" " in head else b"0"
        if status not in (b"101", b"200"):
            sock.close()
            raise DockerError(f"attach refused: {head[:80]!r}")
        return sock


def token_sha256(token: str) -> str:
    import hashlib

    return hashlib.sha256(token.encode()).hexdigest()


def kvm_device_check(path: str) -> Tuple[bool, str, Optional[int]]:
    """Whether ``path`` is a character device here; its gid when it is."""
    import stat as _stat

    try:
        info = os.stat(path)
    except OSError as exc:
        return False, f"{path} is not present ({type(exc).__name__})", None
    if not _stat.S_ISCHR(info.st_mode):
        return False, f"{path} is not a character device", None
    return True, "", info.st_gid


def kvm_host_config(settings: Settings, check=kvm_device_check) -> Dict[str, Any]:
    """HostConfig additions that expose /dev/kvm to a worker (T58).

    Empty when ``PROBE_WORKER_KVM`` is off. Refused (DockerError) when it is
    on and the device is missing: a worker silently started without KVM
    would run an emulator in software for hours. Only the one device node is
    mapped (``rwm`` on that node's cgroup rule) and only its group is added;
    the worker keeps every other restriction (no capabilities, read-only
    root, non-root user, no new privileges).
    """
    if not settings.kvm:
        return {}
    ok, reason, gid = check(settings.kvm_device)
    if not ok:
        raise DockerError(f"PROBE_WORKER_KVM is set but {reason}; refusing to start the worker")
    group = settings.kvm_gid if settings.kvm_gid is not None else gid
    extra: Dict[str, Any] = {"Devices": [{"PathOnHost": settings.kvm_device,
                                          "PathInContainer": "/dev/kvm",
                                          "CgroupPermissions": "rwm"}]}
    if group is not None:
        extra["GroupAdd"] = [str(group)]
    return extra


def worker_spec(settings: Settings, session_key: str, token: str,
                kvm_check=kvm_device_check) -> Dict[str, Any]:
    """The container create body for one session worker (pure, tested)."""
    memory = max(128, settings.memory_mb) * 1024 * 1024
    spec = {
        "Image": settings.image,
        "Cmd": ["python", "-I", "/app/runner.py"],
        "User": settings.uid,
        # Only the token's hash: jobs share the worker's uid and can read
        # every same-uid process environment (docker-init's included).
        "Env": [f"PROBE_RUNNER_TOKEN_SHA256={token_sha256(token)}", "PROBE_WORKER_MODE=1",
                f"PROBE_IMAGE_REF={settings.image}", "PROBE_MAX_CONCURRENT=2",
                "PROBE_WORKSPACE_ROOT=/tmp/ws", "PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers"],
        "Labels": {LABEL: "worker", LABEL_SESSION: session_key, LABEL_OWNER: settings.owner},
        "NetworkDisabled": False,
        "HostConfig": {
            "NetworkMode": settings.network,
            "ReadonlyRootfs": True,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges"],
            "Privileged": False,
            "Tmpfs": {"/tmp": f"rw,nosuid,nodev,size={settings.tmpfs_mb}m,mode=1777"},
            "Memory": memory,
            "MemorySwap": memory,
            "NanoCpus": int(settings.cpus * 1e9),
            "PidsLimit": settings.pids,
            "Init": True,
            "AutoRemove": False,
            "PortBindings": {},
            "RestartPolicy": {"Name": "no"},
        },
    }
    kvm = kvm_host_config(settings, kvm_check)
    if kvm:
        spec["HostConfig"].update(kvm)
        spec["Env"].append("PROBE_WORKER_KVM=1")
        spec["Labels"]["prowl.kvm"] = "1"
    return spec


def mcp_spec(settings: Settings, session_key: str, profile: Dict[str, Any]) -> Dict[str, Any]:
    """Container body for a task-scoped stdio MCP server (no network)."""
    memory = max(64, int(profile.get("memory_mb") or 256)) * 1024 * 1024
    command = [str(c) for c in (profile.get("command") or [])]
    body: Dict[str, Any] = {
        "Image": str(profile["image"]),
        "User": settings.uid,
        "OpenStdin": True, "StdinOnce": False, "AttachStdin": True,
        "AttachStdout": True, "AttachStderr": False, "Tty": False,
        "Labels": {LABEL: "mcp", LABEL_SESSION: session_key, LABEL_OWNER: settings.owner,
                   "prowl.mcp_profile": str(profile.get("name") or "")},
        "HostConfig": {
            "NetworkMode": "none",
            "ReadonlyRootfs": True,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges"],
            "Privileged": False,
            "Tmpfs": {"/tmp": "rw,nosuid,nodev,size=64m,mode=1777"},
            "Memory": memory, "MemorySwap": memory,
            "NanoCpus": int(settings.cpus * 1e9),
            "PidsLimit": min(settings.pids, 128),
            "Init": True, "AutoRemove": False,
            "RestartPolicy": {"Name": "no"},
        },
    }
    if command:
        body["Cmd"] = command
    return body


class Worker:
    __slots__ = ("session_key", "container_id", "address", "token", "last_used", "busy")

    def __init__(self, session_key: str, container_id: str, address: str, token: str) -> None:
        self.session_key = session_key
        self.container_id = container_id
        self.address = address
        self.token = token
        self.last_used = time.time()
        self.busy = 0


class SessionContainers:
    """One worker container per session key; reaped on end or idle.

    The pool logic (one worker per session, start serialisation, limits, idle
    and orphan reaping) is shared with the Kubernetes backend
    (kube_backend.SessionPods), which overrides ``_create``, ``_remove``,
    ``_labelled`` and ``start_mcp``.
    """

    backend_name = "docker"

    def __init__(self, engine: Any, settings: Optional[Settings] = None,
                 http_post: Optional[Callable[..., Dict[str, Any]]] = None,
                 http_ready: Optional[Callable[[str], bool]] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.engine = engine
        self.settings = settings or Settings()
        self._workers: Dict[str, Worker] = {}
        # Task-scoped MCP containers: (session key, profile name) -> [id, last use].
        self._mcp: Dict[Tuple[str, str], List[Any]] = {}
        self._lock = threading.RLock()
        self._starting: Dict[str, threading.Event] = {}
        self._http_post = http_post or _http_post
        self._http_ready = http_ready or _http_ready
        self._clock = clock

    # -- lifecycle -------------------------------------------------------
    def _check(self, status: int, data: Any, what: str) -> Any:
        if status >= 300:
            message = data.get("message") if isinstance(data, dict) else data
            raise DockerError(f"{what}: HTTP {status} {str(message)[:200]}")
        return data

    def _create(self, session_key: str) -> Worker:
        if not self.settings.image:
            raise DockerError("PROBE_WORKER_IMAGE (or PROBE_IMAGE_REF) is not set")
        token = secrets.token_urlsafe(24)
        name = f"prowl-sbx-{session_key}"[:63]
        # A leftover with the same name (crash) is removed first.
        self.engine.request("DELETE", f"/containers/{name}?force=1")
        status, data = self.engine.request("POST", f"/containers/create?name={name}",
                                           worker_spec(self.settings, session_key, token))
        data = self._check(status, data, "create worker")
        container_id = data["Id"]
        try:
            self._check(*self.engine.request("POST", f"/containers/{container_id}/start"), "start worker")
            status, info = self.engine.request("GET", f"/containers/{container_id}/json")
            info = self._check(status, info, "inspect worker")
            networks = ((info or {}).get("NetworkSettings") or {}).get("Networks") or {}
            address = ""
            for net_name, net in networks.items():
                if net_name == self.settings.network or net_name.endswith("_" + self.settings.network):
                    address = (net or {}).get("IPAddress") or ""
            if not address:
                address = next((n.get("IPAddress") for n in networks.values() if n.get("IPAddress")), "")
            if not address:
                raise DockerError("worker has no address on the probe network")
            base = f"http://{address}:8000"
            deadline = self._clock() + 30
            while not self._http_ready(base):
                if self._clock() > deadline:
                    raise DockerError("worker did not become ready")
                time.sleep(0.5)
        except Exception:
            self.engine.request("DELETE", f"/containers/{container_id}?force=1")
            raise
        return Worker(session_key, container_id, base, token)

    def ensure(self, session_key: str) -> Worker:
        while True:
            with self._lock:
                worker = self._workers.get(session_key)
                if worker is not None:
                    worker.last_used = self._clock()
                    return worker
                waiting = self._starting.get(session_key)
                if waiting is None:
                    if len(self._workers) + len(self._starting) >= self.settings.max_workers:
                        raise DockerError(f"worker limit reached ({self.settings.max_workers})")
                    self._starting[session_key] = threading.Event()
                    break
            waiting.wait(60)
        try:
            worker = self._create(session_key)
            with self._lock:
                self._workers[session_key] = worker
            return worker
        finally:
            with self._lock:
                event = self._starting.pop(session_key, None)
            if event is not None:
                event.set()

    def run(self, session_key: str, job: Dict[str, Any], timeout: float) -> Dict[str, Any]:
        worker = self.ensure(session_key)
        with self._lock:
            worker.busy += 1
        try:
            result = self._http_post(f"{worker.address}/run", job, worker.token, timeout + 10)
        finally:
            with self._lock:
                worker.busy -= 1
                worker.last_used = self._clock()
        if isinstance(result, dict):
            result.setdefault("sandbox_backend", self.backend_name)
        return result

    def forward(self, session_key: str, path: str, payload: Dict[str, Any],
                timeout: float) -> Dict[str, Any]:
        """POST a control request (n5: /shell/<op>) to the session's worker."""
        worker = self.ensure(session_key)
        try:
            return self._http_post(f"{worker.address}{path}", payload, worker.token, timeout)
        finally:
            with self._lock:
                worker.last_used = self._clock()

    def cancel(self, job_ids: List[str], session_keys: List[str]) -> int:
        """Forward a cancel to the workers of these sessions (or all)."""
        with self._lock:
            targets = [w for k, w in self._workers.items() if not session_keys or k in session_keys]
        killed = 0
        for worker in targets:
            reply = self._http_post(f"{worker.address}/cancel",
                                    {"job_ids": job_ids, "session_keys": []}, worker.token, 10)
            killed += int((reply or {}).get("killed") or 0)
        return killed

    def end(self, session_key: str) -> bool:
        with self._lock:
            worker = self._workers.pop(session_key, None)
        removed = False
        if worker is not None:
            self._remove(worker.container_id)
            removed = True
        # Task-scoped MCP containers of the session go with it.
        with self._lock:
            for key in [k for k in self._mcp if k[0] == session_key]:
                self._mcp.pop(key, None)
        for container in self._labelled(session_key=session_key, kind="mcp"):
            self._remove(container["Id"])
            removed = True
        return removed

    def _remove(self, container_id: str) -> None:
        self.engine.request("DELETE", f"/containers/{container_id}?force=1")

    def touch_mcp(self, session_key: str, name: str) -> None:
        with self._lock:
            entry = self._mcp.get((session_key, name))
            if entry is not None:
                entry[1] = self._clock()

    def start_mcp(self, session_key: str, profile: Dict[str, Any]) -> Tuple[str, Any]:
        """Create, attach and start a stdio MCP container; (container id, stream)."""
        name = f"prowl-mcp-{session_key}-{profile.get('name')}"[:63]
        self.engine.request("DELETE", f"/containers/{name}?force=1")
        status, data = self.engine.request("POST", f"/containers/create?name={name}",
                                           mcp_spec(self.settings, session_key, profile))
        container_id = self._check(status, data, "create MCP container")["Id"]
        try:
            stream = self.engine.attach_socket(container_id)  # before start: no lost output
            self._check(*self.engine.request("POST", f"/containers/{container_id}/start"),
                        "start MCP container")
        except Exception:
            self.engine.request("DELETE", f"/containers/{container_id}?force=1")
            raise
        with self._lock:
            self._mcp[(session_key, str(profile.get("name") or ""))] = [container_id, self._clock()]
        return container_id, stream

    def _labelled(self, session_key: str = "", kind: str = "") -> List[Dict[str, Any]]:
        labels = [f"{LABEL_OWNER}={self.settings.owner}"]
        if kind:
            labels.append(f"{LABEL}={kind}")
        else:
            labels.append(LABEL)
        if session_key:
            labels.append(f"{LABEL_SESSION}={session_key}")
        query = json.dumps({"label": labels})
        from urllib.parse import quote

        status, data = self.engine.request("GET", f"/containers/json?all=1&filters={quote(query)}")
        return data if status < 300 and isinstance(data, list) else []

    def reap(self) -> List[str]:
        """Remove idle workers and MCP containers, and orphans this dispatcher does not know."""
        now = self._clock()
        removed: List[str] = []
        with self._lock:
            idle = [k for k, w in self._workers.items()
                    if w.busy == 0 and now - w.last_used > self.settings.idle_seconds]
        for key in idle:
            if self.end(key):
                removed.append(key)
        with self._lock:
            idle_mcp = [(k, v[0]) for k, v in self._mcp.items() if now - v[1] > self.settings.idle_seconds]
            for key, _cid in idle_mcp:
                self._mcp.pop(key, None)
        for (key, name), container_id in idle_mcp:
            self._remove(container_id)
            removed.append(f"{key}/{name}")
        with self._lock:
            known = {w.container_id for w in self._workers.values()}
            known_mcp = {v[0] for v in self._mcp.values()}
            starting = set(self._starting)
        for container in self._labelled(kind="worker"):
            key = (container.get("Labels") or {}).get(LABEL_SESSION, "")
            if container.get("Id") not in known and key not in starting:
                self._remove(container["Id"])
                removed.append(key or container.get("Id", "")[:12])
        # An MCP container whose stdio bridge this dispatcher does not hold (it
        # restarted) can never be reached again.
        for container in self._labelled(kind="mcp"):
            if container.get("Id") not in known_mcp:
                self._remove(container["Id"])
                removed.append((container.get("Labels") or {}).get(LABEL_SESSION, "")
                               or container.get("Id", "")[:12])
        return removed

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {"backend": self.backend_name, "workers": [
                {"session_key": w.session_key, "container": w.container_id[:12], "busy": w.busy,
                 "idle_seconds": round(self._clock() - w.last_used, 1)}
                for w in self._workers.values()], "max_workers": self.settings.max_workers,
                "image": self.settings.image, "network": self.settings.network,
                "mcp_containers": [{"session_key": k, "name": n, "container": v[0][:12],
                                    "idle_seconds": round(self._clock() - v[1], 1)}
                                   for (k, n), v in self._mcp.items()]}

    def start_reaper(self, interval: Optional[float] = None) -> threading.Thread:
        interval = interval or self.settings.reap_seconds
        def loop() -> None:
            while True:
                time.sleep(interval)
                try:
                    self.reap()
                except Exception:  # keep reaping
                    pass

        thread = threading.Thread(target=loop, name="worker-reaper", daemon=True)
        thread.start()
        return thread


def _http_post(url: str, payload: Dict[str, Any], token: str, timeout: float) -> Dict[str, Any]:
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {token}"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            data = json.loads(response.read())
            return data if isinstance(data, dict) else {"ok": False, "error": "invalid worker reply"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "error": f"worker failed: {type(exc).__name__}"}


def _http_ready(base: str) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"{base}/healthz", timeout=2) as response:
            return response.status == 200
    except (urllib.error.URLError, OSError):
        return False
