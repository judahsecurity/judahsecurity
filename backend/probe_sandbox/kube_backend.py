"""Per-session worker Pods for probe-runner (PROBE_SANDBOX_BACKEND=kubernetes).

The Kubernetes counterpart of container_backend.py. probe-runner is the
dispatcher: the first job of a session creates one worker Pod for it in the
runner's namespace, later jobs of the session go to the same Pod over HTTP
(``POST http://<pod IP>:8000/run`` with a per-Pod bearer token, the same
worker server the docker backend uses), and the Pod is deleted when the
session ends, after PROBE_WORKER_IDLE_SECONDS without a job, when it is found
orphaned (a dispatcher restart), or when it fails. ``activeDeadlineSeconds``
bounds a Pod's life even when no dispatcher is left to delete it.

Talks to the API server with ``http.client`` (no ``kubernetes`` package): the
in-cluster ServiceAccount token (re-read, bound tokens rotate) and CA. The
dispatcher's Role needs only ``pods`` create/get/list/delete, plus
``pods/attach`` create/get for task-scoped MCP Pods. No exec.

Each worker Pod: runner image in worker mode, non-root uid, every capability
dropped, no privilege escalation, RuntimeDefault seccomp, read-only root
filesystem with a memory-backed emptyDir ``/tmp``, CPU/memory/ephemeral
storage limits, no ServiceAccount token, no Service links, no DNS (the job
proxy is addressed by the egress Pod's IP), and the labels the chart's
NetworkPolicies select on: a worker accepts only the dispatcher on 8000 and
reaches only probe-egress's proxy ports. MCP Pods get no network at all
(deny-all policy) and are driven over the attach API (stdin/stdout).
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import json
import os
import re
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"

# Label keys (the chart's NetworkPolicies select on KIND and OWNER).
L_KIND = "sandbox.prowl.io/kind"
L_OWNER = "sandbox.prowl.io/owner"
L_SESSION = "sandbox.prowl.io/session"
L_PROFILE = "sandbox.prowl.io/mcp-profile"
L_LANDLOCK = "sandbox.prowl.io/landlock"
A_SESSION_KEY = "sandbox.prowl.io/session-key"
MANAGED_BY = "prowl-probe-runner"


def _base_module():
    """container_backend, loaded by path (python -I keeps /app off sys.path)."""
    for alias in ("probe_container_backend", "probe_container_backend_t"):
        module = sys.modules.get(alias)
        if module is not None:
            return module
    spec = importlib.util.spec_from_file_location(
        "probe_container_backend",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "container_backend.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules["probe_container_backend"] = module
    spec.loader.exec_module(module)
    return module


_cb = _base_module()


class KubeError(RuntimeError):
    pass


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _env_json(name: str, default: Any) -> Any:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = json.loads(raw)
    except ValueError:
        return default
    return value if isinstance(value, type(default)) else default


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return ""


class KubeSettings(_cb.Settings):
    """Docker backend settings (limits, idle, owner) plus the Pod specifics."""

    def __init__(self) -> None:
        super().__init__()
        host = os.environ.get("KUBERNETES_SERVICE_HOST", "")
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        self.api_url = (os.environ.get("PROBE_KUBE_API_URL", "")
                        or (f"https://{host}:{port}" if host else "")).rstrip("/")
        self.token_file = os.environ.get("PROBE_KUBE_TOKEN_FILE", f"{SA_DIR}/token")
        # f1: an explicitly configured CA must exist (no silent fallback to the
        # system trust store); only the in-cluster default may be absent.
        self.ca_file_explicit = bool(os.environ.get("PROBE_KUBE_CA_FILE", "").strip())
        self.ca_file = os.environ.get("PROBE_KUBE_CA_FILE", "").strip() or f"{SA_DIR}/ca.crt"
        # f1: plain-http API servers (a bearer token in clear) only on request.
        self.allow_plain_http = os.environ.get("PROBE_KUBE_ALLOW_PLAIN_HTTP", "").strip().lower() in (
            "1", "true", "yes", "on")
        self.namespace = (os.environ.get("PROBE_KUBE_NAMESPACE", "")
                          or _read(f"{SA_DIR}/namespace") or "default")
        self.pull_policy = os.environ.get("PROBE_KUBE_IMAGE_PULL_POLICY", "IfNotPresent")
        self.pull_secrets = [s for s in os.environ.get("PROBE_KUBE_IMAGE_PULL_SECRETS", "").split(",") if s]
        self.service_account = os.environ.get("PROBE_KUBE_WORKER_SERVICE_ACCOUNT", "")
        self.runtime_class = os.environ.get("PROBE_KUBE_RUNTIME_CLASS", "")
        self.cpu_request = os.environ.get("PROBE_KUBE_WORKER_CPU_REQUEST", "100m")
        self.memory_request_mb = _env_int("PROBE_KUBE_WORKER_MEMORY_REQUEST_MB", 256)
        self.ephemeral_mb = _env_int("PROBE_KUBE_WORKER_EPHEMERAL_MB", 512)
        self.start_seconds = _env_int("PROBE_KUBE_START_SECONDS", 120)
        # Hard ceiling on a Pod's life, enforced by the kubelet even when the
        # dispatcher that created it is gone.
        self.max_lifetime = _env_int("PROBE_KUBE_WORKER_MAX_SECONDS", 86400)
        # none: no resolver (127.0.0.1); jobs reach probe-egress by IP.
        # cluster: the cluster DNS (only if the NetworkPolicy allows it).
        self.dns = os.environ.get("PROBE_KUBE_WORKER_DNS", "none").strip().lower()
        self.labels = _env_json("PROBE_KUBE_POD_LABELS", {})
        self.annotations = _env_json("PROBE_KUBE_POD_ANNOTATIONS", {})
        self.node_selector = _env_json("PROBE_KUBE_NODE_SELECTOR", {})
        self.tolerations = _env_json("PROBE_KUBE_TOLERATIONS", [])
        self.mcp_memory_mb = _env_int("PROBE_KUBE_MCP_MEMORY_MB", 256)
        # T58 (with PROBE_WORKER_KVM): how a worker Pod gets /dev/kvm.
        # resource: request one unit of a device-plugin resource (default
        #   devices.kubevirt.io/kvm); the scheduler only places the Pod on a
        #   node that advertises it, Pod Security "restricted" still holds.
        # hostpath: mount the node's /dev/kvm (type CharDevice: the kubelet
        #   refuses the Pod when the node has none). hostPath volumes break
        #   Pod Security "restricted" and the chart's admission policy unless
        #   both are relaxed for the sandbox namespace (see the chart values).
        self.kvm_mode = os.environ.get("PROBE_KUBE_KVM_MODE", "resource").strip().lower() or "resource"
        self.kvm_resource = (os.environ.get("PROBE_KUBE_KVM_RESOURCE", "devices.kubevirt.io/kvm").strip()
                             or "devices.kubevirt.io/kvm")


# -- API client --------------------------------------------------------------

class KubeAPI:
    """Minimal Kubernetes REST client: JSON in, JSON out, bearer token + CA."""

    TOKEN_TTL = 60.0

    def __init__(self, settings: KubeSettings) -> None:
        if not settings.api_url:
            raise KubeError("no Kubernetes API (KUBERNETES_SERVICE_HOST / PROBE_KUBE_API_URL)")
        parts = urlsplit(settings.api_url)
        self.scheme = parts.scheme
        if self.scheme not in ("https", "http"):
            raise KubeError(f"Kubernetes API URL must be https:// (got {self.scheme or 'no'} scheme)")
        if self.scheme == "http" and not getattr(settings, "allow_plain_http", False):
            raise KubeError("refusing a plain http:// Kubernetes API (the ServiceAccount token would "
                            "travel in clear); use https:// or set PROBE_KUBE_ALLOW_PLAIN_HTTP=1 "
                            "for a local test API")
        self.host = parts.hostname or ""
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.settings = settings
        self._token = ""
        self._token_at = 0.0
        self._ctx: Optional[ssl.SSLContext] = None
        if self.scheme == "https":
            ca_file = settings.ca_file
            if not os.path.isfile(ca_file):
                if getattr(settings, "ca_file_explicit", True):
                    raise KubeError(f"PROBE_KUBE_CA_FILE {ca_file} does not exist; refusing to fall "
                                    "back to the system trust store")
                # In-cluster default missing: the API cannot be verified with
                # the cluster CA either. Refuse instead of trusting public CAs.
                raise KubeError(f"no cluster CA at {ca_file} (set PROBE_KUBE_CA_FILE)")
            self._ctx = ssl.create_default_context(cafile=ca_file)

    def token(self) -> str:
        now = time.time()
        if not self._token or now - self._token_at > self.TOKEN_TTL:
            self._token = _read(self.settings.token_file)
            self._token_at = now
        return self._token

    def _connection(self, timeout: float) -> http.client.HTTPConnection:
        # http.client never consults HTTP(S)_PROXY: API calls stay in-cluster.
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self._ctx)
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)

    def _headers(self, json_body: bool) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        token = self.token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if json_body:
            headers["Content-Type"] = "application/json"
        return headers

    def request(self, method: str, path: str, body: Optional[dict] = None,
                timeout: float = 30.0) -> Tuple[int, Any]:
        conn = self._connection(timeout)
        try:
            payload = json.dumps(body).encode() if body is not None else None
            conn.request(method, path, body=payload, headers=self._headers(payload is not None))
            response = conn.getresponse()
            raw = response.read()
            try:
                data = json.loads(raw) if raw else None
            except ValueError:
                data = raw.decode("utf-8", "replace")
            return response.status, data
        except (OSError, http.client.HTTPException) as exc:
            return 599, {"message": f"API unreachable: {type(exc).__name__}: {exc}"[:200]}
        finally:
            conn.close()

    def websocket(self, path: str, protocols: List[str], timeout: float = 30.0) -> "WebSocket":
        """Open a WebSocket (attach) to the API server."""
        raw = socket.create_connection((self.host, self.port), timeout=timeout)
        sock: socket.socket = raw
        if self.scheme == "https":
            assert self._ctx is not None
            sock = self._ctx.wrap_socket(raw, server_hostname=self.host)
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [f"GET {path} HTTP/1.1", f"Host: {self.host}:{self.port}", "Upgrade: websocket",
                 "Connection: Upgrade", f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13",
                 f"Sec-WebSocket-Protocol: {', '.join(protocols)}"]
        token = self.token()
        if token:
            lines.append(f"Authorization: Bearer {token}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(1)
            if not chunk:
                sock.close()
                raise KubeError("attach: connection closed during handshake")
            head += chunk
            if len(head) > 16384:
                sock.close()
                raise KubeError("attach: oversized handshake")
        status_line, _, header_blob = head.decode("latin-1").partition("\r\n")
        if " 101 " not in f"{status_line} ":
            sock.close()
            raise KubeError(f"attach refused: {status_line[:80]}")
        expected = base64.b64encode(hashlib.sha1(  # noqa: S324 - RFC 6455 accept key
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode(), usedforsecurity=False).digest()).decode()
        headers = {k.strip().lower(): v.strip() for k, _, v in
                   (line.partition(":") for line in header_blob.split("\r\n") if line)}
        if headers.get("sec-websocket-accept") != expected:
            sock.close()
            raise KubeError("attach: bad Sec-WebSocket-Accept")
        sock.settimeout(None)
        return WebSocket(sock)


class WebSocket:
    """RFC 6455 client framing (binary frames, masked writes, ping/close)."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._wlock = threading.Lock()
        self.closed = False

    def send(self, payload: bytes, opcode: int = 0x2) -> None:
        header = bytes([0x80 | opcode])
        size = len(payload)
        if size < 126:
            header += bytes([0x80 | size])
        elif size < 65536:
            header += bytes([0x80 | 126]) + struct.pack(">H", size)
        else:
            header += bytes([0x80 | 127]) + struct.pack(">Q", size)
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        with self._wlock:
            self.sock.sendall(header + mask + masked)

    def _recv(self, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                return b""
            data += chunk
        return data

    def recv(self) -> Optional[bytes]:
        """The next data message (fragments joined); None at close/EOF."""
        message = b""
        while True:
            head = self._recv(2)
            if len(head) < 2:
                self.closed = True
                return None
            fin, opcode = head[0] & 0x80, head[0] & 0x0F
            size = head[1] & 0x7F
            if size == 126:
                size = struct.unpack(">H", self._recv(2))[0]
            elif size == 127:
                size = struct.unpack(">Q", self._recv(8))[0]
            if size > 8 * 1024 * 1024:
                self.close()
                return None
            mask = self._recv(4) if head[1] & 0x80 else b""
            payload = self._recv(size) if size else b""
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                self.closed = True
                return None
            if opcode == 0x9:
                self.send(payload, opcode=0xA)
                continue
            if opcode == 0xA:
                continue
            message += payload
            if fin:
                return message

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.send(b"", opcode=0x8)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class KubeAttachChannel:
    """stdin/stdout of an attached container over the channel.k8s.io protocol.

    Each binary message starts with a channel byte: 0 stdin, 1 stdout,
    2 stderr, 3 error/status. ``readline`` returns stdout lines; b"" at EOF.
    """

    def __init__(self, ws: WebSocket) -> None:
        self.ws = ws
        self._buffer = b""
        self._rlock = threading.Lock()

    def write(self, data: bytes) -> None:
        self.ws.send(b"\x00" + data)

    def readline(self) -> bytes:
        with self._rlock:
            while b"\n" not in self._buffer:
                message = self.ws.recv()
                if message is None:
                    rest, self._buffer = self._buffer, b""
                    return rest
                if message[:1] == b"\x01":
                    self._buffer += message[1:]
                    if len(self._buffer) > 4 * 1024 * 1024:
                        raise KubeError("MCP output line too long")
            line, _, self._buffer = self._buffer.partition(b"\n")
            return line + b"\n"

    def close(self) -> None:
        self.ws.close()


# -- Pod specs (pure, tested) ---------------------------------------------------

_DNS1123 = re.compile(r"[^a-z0-9-]+")


def pod_name(prefix: str, session_key: str) -> str:
    """DNS-1123 name: prefix, a readable part of the key, a random suffix."""
    readable = _DNS1123.sub("-", session_key.lower()).strip("-")[:30].strip("-") or "s"
    return f"{prefix}-{readable}-{secrets.token_hex(3)}"[:63]


def session_label(session_key: str) -> str:
    return hashlib.sha256(session_key.encode()).hexdigest()[:24]


def _uid_gid(value: str) -> Tuple[int, int]:
    uid, _, gid = str(value).partition(":")
    try:
        return int(uid), int(gid or uid)
    except ValueError:
        return 65534, 65534


def _pod_security(settings: KubeSettings) -> Dict[str, Any]:
    uid, gid = _uid_gid(settings.uid)
    return {"runAsNonRoot": True, "runAsUser": uid, "runAsGroup": gid, "fsGroup": gid,
            "seccompProfile": {"type": "RuntimeDefault"}}


_CONTAINER_SECURITY = {
    "allowPrivilegeEscalation": False, "privileged": False, "readOnlyRootFilesystem": True,
    "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]},
    "seccompProfile": {"type": "RuntimeDefault"},
}


def _common_spec(settings: KubeSettings) -> Dict[str, Any]:
    spec: Dict[str, Any] = {
        "restartPolicy": "Never",
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "hostNetwork": False, "hostPID": False, "hostIPC": False,
        "terminationGracePeriodSeconds": 2,
        # The pause container becomes PID 1 and reaps orphaned job processes
        # (the docker backend's Init: true).
        "shareProcessNamespace": True,
        "securityContext": _pod_security(settings),
    }
    if settings.max_lifetime > 0:
        spec["activeDeadlineSeconds"] = settings.max_lifetime
    if settings.service_account:
        spec["serviceAccountName"] = settings.service_account
    if settings.runtime_class:
        spec["runtimeClassName"] = settings.runtime_class
    if settings.pull_secrets:
        spec["imagePullSecrets"] = [{"name": n} for n in settings.pull_secrets]
    if settings.node_selector:
        spec["nodeSelector"] = settings.node_selector
    if settings.tolerations:
        spec["tolerations"] = settings.tolerations
    if settings.dns != "cluster":
        # No resolver at all: jobs address probe-egress by IP, and a lookup of
        # anything else fails at once instead of leaking out via cluster DNS.
        spec["dnsPolicy"] = "None"
        spec["dnsConfig"] = {"nameservers": ["127.0.0.1"]}
    return spec


def _metadata(settings: KubeSettings, name: str, kind: str, session_key: str,
              extra_labels: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    labels = {str(k): str(v) for k, v in settings.labels.items()}
    labels.update({L_KIND: kind, L_OWNER: settings.owner, L_SESSION: session_label(session_key),
                   "app.kubernetes.io/managed-by": MANAGED_BY})
    labels.update(extra_labels or {})
    annotations = {str(k): str(v) for k, v in settings.annotations.items()}
    annotations[A_SESSION_KEY] = session_key
    return {"name": name, "namespace": settings.namespace, "labels": labels, "annotations": annotations}


def worker_pod(settings: KubeSettings, name: str, session_key: str, token: str) -> Dict[str, Any]:
    memory = max(128, settings.memory_mb)
    spec = _common_spec(settings)
    spec["containers"] = [{
        "name": "worker",
        "image": settings.image,
        "imagePullPolicy": settings.pull_policy,
        "command": ["python", "-I", "/app/runner.py"],
        # Only the hash: jobs share the worker's uid, and Pod readers see env.
        "env": [{"name": "PROBE_RUNNER_TOKEN_SHA256", "value": _cb.token_sha256(token)},
                {"name": "PROBE_WORKER_MODE", "value": "1"},
                {"name": "PROBE_IMAGE_REF", "value": settings.image},
                {"name": "PROBE_MAX_CONCURRENT", "value": "2"},
                {"name": "PROBE_WORKSPACE_ROOT", "value": "/tmp/ws"},
                {"name": "PLAYWRIGHT_BROWSERS_PATH", "value": "/opt/pw-browsers"},
                {"name": "HOME", "value": "/tmp"},
                # q1: the job wrapper's Landlock mode (landlock.py); without it a
                # worker always ran best_effort whatever the runner was set to.
                {"name": "PROBE_LANDLOCK", "value": _cb.landlock_mode(settings.landlock)}],
        "ports": [{"name": "worker", "containerPort": 8000, "protocol": "TCP"}],
        "securityContext": dict(_CONTAINER_SECURITY),
        "resources": {
            "requests": {"cpu": settings.cpu_request,
                         "memory": f"{min(settings.memory_request_mb, memory)}Mi"},
            "limits": {"cpu": str(settings.cpus), "memory": f"{memory}Mi",
                       "ephemeral-storage": f"{max(64, settings.ephemeral_mb)}Mi"},
        },
        "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8000},
                           "periodSeconds": 2, "failureThreshold": 3},
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
    }]
    spec["volumes"] = [{"name": "tmp", "emptyDir": {"medium": "Memory",
                                                     "sizeLimit": f"{settings.tmpfs_mb}Mi"}}]
    _apply_extra_binds(settings, spec)
    extra_labels = {L_LANDLOCK: _cb.landlock_mode(settings.landlock)}
    if settings.kvm:
        _apply_kvm(settings, spec)
        extra_labels["sandbox.prowl.io/kvm"] = "1"
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": _metadata(settings, name, "worker", session_key, extra_labels), "spec": spec}


def _apply_extra_binds(settings: KubeSettings, spec: Dict[str, Any]) -> None:
    """f1: PROBE_WORKER_EXTRA_BINDS as read-only hostPath volumes (directories).

    The runner cannot see node paths, so the checks are lexical (roots, the
    refused system trees, /mnt/extra targets); the chart's admission policy
    pins the exact list. hostPath volumes are refused by Pod Security
    "restricted" and "baseline": the chart requires a dedicated sandbox
    namespace at "privileged" when extra binds are set.
    """
    binds, problems = _cb.resolve_extra_binds(settings.extra_binds_raw, settings.extra_bind_roots_raw,
                                              resolve=False)
    _cb._note_bind_problems(settings, problems)
    container = spec["containers"][0]
    for index, (host, target) in enumerate(binds):
        spec["volumes"].append({"name": f"extra-{index}", "hostPath": {"path": host, "type": "Directory"}})
        container["volumeMounts"].append({"name": f"extra-{index}", "mountPath": target, "readOnly": True})


KVM_MODES = ("resource", "hostpath")


def _apply_kvm(settings: KubeSettings, spec: Dict[str, Any]) -> None:
    """Expose /dev/kvm to the worker container (T58); see KubeSettings."""
    if settings.kvm_mode not in KVM_MODES:
        raise KubeError(f"PROBE_KUBE_KVM_MODE must be one of {', '.join(KVM_MODES)}")
    container = spec["containers"][0]
    container["env"].append({"name": "PROBE_WORKER_KVM", "value": "1"})
    if settings.kvm_mode == "resource":
        if not re.fullmatch(r"[A-Za-z0-9.-]+/[A-Za-z0-9._-]+", settings.kvm_resource):
            raise KubeError("PROBE_KUBE_KVM_RESOURCE must be a device-plugin resource name")
        container["resources"]["limits"][settings.kvm_resource] = "1"
        container["resources"]["requests"][settings.kvm_resource] = "1"
    else:
        spec["volumes"].append({"name": "kvm", "hostPath": {"path": settings.kvm_device,
                                                             "type": "CharDevice"}})
        container["volumeMounts"].append({"name": "kvm", "mountPath": "/dev/kvm"})
    if settings.kvm_gid is not None:
        spec["securityContext"]["supplementalGroups"] = [settings.kvm_gid]


def mcp_pod(settings: KubeSettings, name: str, session_key: str, profile: Dict[str, Any]) -> Dict[str, Any]:
    memory = max(64, int(profile.get("memory_mb") or settings.mcp_memory_mb))
    spec = _common_spec(settings)
    container: Dict[str, Any] = {
        "name": "mcp",
        "image": str(profile["image"]),
        "imagePullPolicy": settings.pull_policy,
        "stdin": True, "stdinOnce": False, "tty": False,
        "securityContext": dict(_CONTAINER_SECURITY),
        "resources": {"requests": {"cpu": "50m", "memory": f"{min(64, memory)}Mi"},
                      "limits": {"cpu": str(settings.cpus), "memory": f"{memory}Mi",
                                 "ephemeral-storage": "128Mi"}},
        "env": [{"name": "HOME", "value": "/tmp"}],
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
    }
    command = [str(c) for c in (profile.get("command") or [])]
    if command:
        container["args"] = command  # like docker's Cmd: the image ENTRYPOINT stays
    spec["containers"] = [container]
    spec["volumes"] = [{"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}}]
    profile_label = re.sub(r"[^A-Za-z0-9_.-]", "-", str(profile.get("name") or ""))[:63].strip("-_.")
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": _metadata(settings, name, "mcp", session_key,
                                  {L_PROFILE: profile_label} if profile_label else None),
            "spec": spec}


# -- the pool ----------------------------------------------------------------

_FATAL_WAITING = {"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError",
                  "CreateContainerError", "CrashLoopBackOff", "RunContainerError"}


class SessionPods(_cb.SessionContainers):
    """One worker Pod per session key; same pool logic as the docker backend."""

    backend_name = "kubernetes"

    def __init__(self, api: Any, settings: Optional[KubeSettings] = None,
                 http_post: Optional[Callable[..., Dict[str, Any]]] = None,
                 http_ready: Optional[Callable[[str], bool]] = None,
                 clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        super().__init__(api, settings or KubeSettings(), http_post=http_post,
                         http_ready=http_ready, clock=clock)
        self.api = api
        self._sleep = sleep
        self._channels: Dict[str, KubeAttachChannel] = {}

    @property
    def _pods(self) -> str:
        return f"/api/v1/namespaces/{quote(self.settings.namespace)}/pods"

    def _check(self, status: int, data: Any, what: str) -> Any:
        if status >= 300:
            message = data.get("message") if isinstance(data, dict) else data
            raise KubeError(f"{what}: HTTP {status} {str(message)[:200]}")
        return data

    def _wait_running(self, name: str, need_ip: bool) -> Dict[str, Any]:
        deadline = self._clock() + self.settings.start_seconds
        while True:
            status, pod = self.api.request("GET", f"{self._pods}/{name}")
            pod = self._check(status, pod, "read pod")
            st = (pod or {}).get("status") or {}
            phase = st.get("phase")
            if phase in ("Failed", "Succeeded"):
                raise KubeError(f"pod {name} ended ({phase}: {st.get('reason') or ''})")
            for cs in st.get("containerStatuses") or []:
                waiting = (cs.get("state") or {}).get("waiting") or {}
                if waiting.get("reason") in _FATAL_WAITING:
                    raise KubeError(f"pod {name}: {waiting.get('reason')} {str(waiting.get('message') or '')[:120]}")
            if phase == "Running" and (st.get("podIP") or not need_ip):
                return pod
            if self._clock() > deadline:
                raise KubeError(f"pod {name} did not start within {self.settings.start_seconds}s ({phase})")
            self._sleep(0.5)

    def _create(self, session_key: str) -> "_cb.Worker":
        if not self.settings.image:
            raise KubeError("PROBE_WORKER_IMAGE (or PROBE_IMAGE_REF) is not set")
        token = secrets.token_urlsafe(24)
        name = pod_name("prowl-sbx", session_key)
        self._check(*self.api.request("POST", self._pods, worker_pod(self.settings, name, session_key, token)),
                    "create worker pod")
        try:
            pod = self._wait_running(name, need_ip=True)
            ip = pod["status"]["podIP"]
            host = f"[{ip}]" if ":" in ip else ip
            base = f"http://{host}:8000"
            deadline = self._clock() + 30
            while not self._http_ready(base):
                if self._clock() > deadline:
                    raise KubeError("worker did not become ready")
                self._sleep(0.5)
        except Exception:
            self._remove(name)
            raise
        return _cb.Worker(session_key, name, base, token,
                          landlock=_cb.landlock_mode(self.settings.landlock))

    def _remove(self, container_id: str) -> None:
        channel = self._channels.pop(container_id, None)
        if channel is not None:
            channel.close()
        self.api.request("DELETE", f"{self._pods}/{quote(container_id)}?gracePeriodSeconds=0")

    def _labelled(self, session_key: str = "", kind: str = "") -> List[Dict[str, Any]]:
        selector = [f"{L_OWNER}={self.settings.owner}", f"app.kubernetes.io/managed-by={MANAGED_BY}"]
        selector.append(f"{L_KIND}={kind}" if kind else L_KIND)
        if session_key:
            selector.append(f"{L_SESSION}={session_label(session_key)}")
        status, data = self.api.request("GET", f"{self._pods}?labelSelector={quote(','.join(selector))}")
        if status >= 300 or not isinstance(data, dict):
            return []
        out = []
        for pod in data.get("items") or []:
            meta = pod.get("metadata") or {}
            if meta.get("deletionTimestamp"):
                continue  # already going
            out.append({"Id": meta.get("name", ""),
                        "Labels": {_cb.LABEL_SESSION: (meta.get("annotations") or {}).get(A_SESSION_KEY, "")},
                        "phase": (pod.get("status") or {}).get("phase", ""),
                        "landlock": (meta.get("labels") or {}).get(L_LANDLOCK, "")})
        return out

    def reap(self) -> List[str]:
        removed = super().reap()
        # Workers whose Pod vanished (evicted, node lost, deleted by hand) or
        # ended are forgotten, so the session's next job gets a new one.
        pods = {p["Id"]: p for p in self._labelled(kind="worker")}
        current = _cb.landlock_mode(self.settings.landlock)
        with self._lock:
            # q1: a Pod whose Landlock label is not the current mode is
            # replaced as well (when idle; ensure() refuses busy ones).
            gone = [k for k, w in self._workers.items()
                    if w.container_id not in pods or pods[w.container_id]["phase"] in ("Failed", "Succeeded")
                    or (not w.busy and pods[w.container_id].get("landlock", current) != current)]
        for key in gone:
            if self.end(key):
                removed.append(key)
        return removed

    def start_mcp(self, session_key: str, profile: Dict[str, Any]) -> Tuple[str, Any]:
        """Create a stdio MCP Pod and attach to its stdin/stdout; (pod name, channel)."""
        why = _cb.image_refusal(str(profile.get("image") or ""), self.settings.mcp_allowed_images)
        if why:
            raise KubeError(why)
        name = pod_name(f"prowl-mcp-{str(profile.get('name') or 'x')[:16]}", session_key)
        self._check(*self.api.request("POST", self._pods, mcp_pod(self.settings, name, session_key, profile)),
                    "create MCP pod")
        try:
            self._wait_running(name, need_ip=False)
            path = (f"{self._pods}/{quote(name)}/attach?container=mcp&stdin=true&stdout=true&stderr=false")
            ws = self.api.websocket(path, ["v4.channel.k8s.io"])
            channel = KubeAttachChannel(ws)
        except Exception:
            self._remove(name)
            raise
        with self._lock:
            self._mcp[(session_key, str(profile.get("name") or ""))] = [name, self._clock()]
            self._channels[name] = channel
        return name, channel

    def status(self) -> Dict[str, Any]:
        info = super().status()
        info["namespace"] = self.settings.namespace
        info.pop("network", None)
        return info


def from_env() -> SessionPods:
    settings = KubeSettings()
    return SessionPods(KubeAPI(settings), settings)
