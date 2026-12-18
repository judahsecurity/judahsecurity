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
import re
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
# q1: the Landlock mode a worker was started with; a worker whose mode is not
# the dispatcher's current one is replaced before it runs another job.
LABEL_LANDLOCK = "prowl.landlock"
LANDLOCK_MODES = ("off", "best_effort", "required")


def landlock_mode(value: Any) -> str:
    """A PROBE_LANDLOCK value as the worker reads it (landlock.mode()):
    an unknown value fails closed to ``required``."""
    text = str(value or "best_effort").strip().lower().replace("-", "_")
    return text if text in LANDLOCK_MODES else "required"


def _env_flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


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
        # f1: task-scoped MCP images the dispatcher may start. Empty refuses
        # every MCP image (both backends). Entries: exact references
        # ("repo:tag", "repo@sha256:<64 hex>") or "repo@sha256:" = any
        # digest-pinned reference of that repository (never a tag).
        self.mcp_allowed_images = parse_image_allowlist(os.environ.get("PROBE_MCP_ALLOWED_IMAGES", ""))
        # f1: operator read-only binds for every worker (see extra_binds()).
        self.extra_binds_raw = os.environ.get("PROBE_WORKER_EXTRA_BINDS", "")
        self.extra_bind_roots_raw = os.environ.get("PROBE_WORKER_EXTRA_BIND_ROOTS", "")
        # n2: one internal network per session (on by default). The worker
        # joins only its session's network; probe-egress (the single exit,
        # under its usual alias) and this dispatcher (to reach the worker's
        # API) are connected to it and disconnected when the session ends.
        self.session_networks = _env_flag("PROBE_SESSION_NETWORKS", True)
        self.egress_container = os.environ.get("PROBE_EGRESS_CONTAINER", "").strip()
        self.egress_alias = os.environ.get("PROBE_EGRESS_HOST", "probe-egress").strip() or "probe-egress"
        self.dispatcher_container = os.environ.get("PROBE_DISPATCHER_CONTAINER", "").strip()
        # n2: DNS pinning in workers (dns_pin.py). A host path to a resolv.conf
        # naming the stub (nameserver 127.0.0.1), bind-mounted read-only over
        # /etc/resolv.conf; required while PROBE_DNS_PIN is on.
        self.dns_pin = _env_flag("PROBE_DNS_PIN", False)
        self.resolv_conf = os.environ.get("PROBE_WORKER_RESOLV_CONF", "").strip()
        # n2 (P78): the workers' Landlock mode (landlock.py).
        self.landlock = landlock_mode(os.environ.get("PROBE_LANDLOCK", "best_effort"))


class DockerError(RuntimeError):
    pass


# -- s2: the worker network must be internal ------------------------------------


def network_refusal(engine: Any, name: str) -> str:
    """"" when workers may attach to network ``name``, else why not.

    Workers rely on the network having no route out (its single exit is
    probe-egress). A non-internal bridge would give every job a direct path
    to the internet past scope, the never-list and the recorder, so the
    dispatcher inspects the network and refuses anything but
    ``Internal: true``. A missing network or an inspect error also refuses.
    """
    from urllib.parse import quote

    name = str(name or "").strip()
    if not name:
        return "PROBE_DOCKER_NETWORK is empty"
    try:
        status, data = engine.request("GET", f"/networks/{quote(name, safe='')}")
    except Exception as exc:  # engine unreachable
        return f"cannot inspect network {name}: {type(exc).__name__}"
    if status == 404:
        return (f"network {name} (PROBE_DOCKER_NETWORK) does not exist; create it with "
                "internal: true (see docker-compose.sandbox-docker.yml)")
    if status >= 300 or not isinstance(data, dict):
        message = data.get("message") if isinstance(data, dict) else data
        return f"cannot inspect network {name}: HTTP {status} {str(message)[:200]}"
    if data.get("Internal") is not True:
        return (f"network {name} (PROBE_DOCKER_NETWORK) is not internal: true; refusing to "
                "start sandbox workers on a network with a route out (recreate it with "
                "internal: true so probe-egress stays the only exit)")
    return ""


# -- f1: MCP image allowlist ---------------------------------------------------

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def parse_image_allowlist(raw: str) -> List[str]:
    """Comma / whitespace separated image references (order kept, no blanks)."""
    out: List[str] = []
    for item in re.split(r"[,\s]+", str(raw or "")):
        item = item.strip()
        if item and item not in out:
            out.append(item)
    return out


def image_refusal(image: str, allowlist: List[str]) -> str:
    """"" when ``image`` may run as an MCP container, else why not."""
    image = str(image or "").strip()
    if not image:
        return "no image"
    if not allowlist:
        return ("no MCP image is allowed: set PROBE_MCP_ALLOWED_IMAGES on probe-runner "
                "(exact references or repo@sha256: entries)")
    for entry in allowlist:
        if image == entry:
            return ""
        if entry.endswith("@sha256:"):
            repo, _, digest = image.partition("@")
            if repo + "@sha256:" == entry and _DIGEST.fullmatch(digest):
                return ""
    return f"MCP image {image[:200]} is not in PROBE_MCP_ALLOWED_IMAGES"


# -- f1: operator read-only extra binds for workers ------------------------------
#
# PROBE_WORKER_EXTRA_BINDS="HOST:CONTAINER[:ro],..." adds the same read-only
# bind to every worker (wordlists, a licence file, a shared corpus). The bind
# is operator configuration on the runner, never something a job or the
# model chooses. Default deny:
#   * PROBE_WORKER_EXTRA_BIND_ROOTS lists the host roots a source may sit
#     under (empty: every extra bind is refused);
#   * docker: the source is resolved with realpath inside probe-runner, so
#     each root must be mounted into the runner at the same path (ROOT:ROOT:ro);
#     a source the runner cannot see is refused, a symlink that leaves the
#     root is refused, and so is a source that is (or, for directories, holds
#     within the first EXTRA_BIND_SCAN_LIMIT entries) a socket, device or FIFO;
#   * kubernetes: node paths are not visible to the runner, so the check is
#     lexical (normalised path under a root); the chart's admission policy
#     pins the exact hostPath list;
#   * never under, equal to or a parent of /proc, /sys, /dev, /run, /var/run,
#     /var/lib/docker, /var/lib/containerd, /var/lib/kubelet, /etc, /root,
#     /boot, and never a docker.sock / containerd.sock;
#   * the target must sit under /mnt/extra/ (not /tmp, /app, /opt, ...),
#     targets may not nest, ":rw" is refused (every bind is read-only).
# Refused entries are dropped, logged and listed in the dispatcher's /backend
# status; the rest of the list is kept.

EXTRA_BIND_TARGET_ROOT = "/mnt/extra"
EXTRA_BIND_SCAN_LIMIT = 20000
REFUSED_HOST_ROOTS = ("/proc", "/sys", "/dev", "/run", "/var/run", "/var/lib/docker",
                      "/var/lib/containerd", "/var/lib/kubelet", "/etc", "/root", "/boot")
_SOCKET_NAMES = ("docker.sock", "containerd.sock", "crio.sock", "podman.sock", "dockershim.sock")


def _overlaps(path: str, root: str) -> bool:
    """path equals root, sits under it, or is one of its parents."""
    if path == root:
        return True
    p, r = path.rstrip("/") + "/", root.rstrip("/") + "/"
    return p.startswith(r) or r.startswith(p)


def _under(path: str, root: str) -> bool:
    root = root.rstrip("/")
    return bool(root) and (path == root or path.startswith(root + "/"))


def _clean_abs(value: str) -> Optional[str]:
    if not value.startswith("/") or "\x00" in value:
        return None
    parts = [p for p in value.split("/") if p not in ("", ".")]
    if ".." in parts:
        return None
    return "/" + "/".join(parts)


def _special_inside(path: str, limit: int = EXTRA_BIND_SCAN_LIMIT) -> str:
    import stat as _stat

    def kind(mode: int) -> str:
        if _stat.S_ISSOCK(mode):
            return "socket"
        if _stat.S_ISCHR(mode) or _stat.S_ISBLK(mode):
            return "device"
        if _stat.S_ISFIFO(mode):
            return "FIFO"
        return ""

    try:
        top = os.lstat(path)
    except OSError as exc:
        return f"cannot stat ({exc.strerror})"
    found = kind(top.st_mode)
    if found:
        return found
    if not _stat.S_ISDIR(top.st_mode):
        return ""
    seen = 0
    for base, dirs, files in os.walk(path, followlinks=False):
        for name in dirs + files:
            seen += 1
            if seen > limit:
                return ""
            if name in _SOCKET_NAMES:
                return f"socket {name}"
            try:
                found = kind(os.lstat(os.path.join(base, name)).st_mode)
            except OSError:
                continue
            if found:
                return f"{found} {os.path.join(base, name)[len(path):] or name}"
    return ""


def resolve_extra_binds(raw: str, roots_raw: str, *, resolve: bool = True) -> Tuple[List[Tuple[str, str]], List[str]]:
    """([(host, target)], problems) for PROBE_WORKER_EXTRA_BINDS (see above).

    ``resolve``: docker mode (realpath and file-type checks in the runner);
    False for kubernetes (lexical checks only)."""
    entries = [e.strip() for e in str(raw or "").split(",") if e.strip()]
    if not entries:
        return [], []
    roots: List[str] = []        # as written (the host path is checked against these)
    real_roots: List[str] = []   # resolved (the resolved source is checked against these)
    for item in str(roots_raw or "").split(","):
        clean = _clean_abs(item.strip()) if item.strip() else None
        if clean and clean != "/":
            roots.append(clean)
            real_roots.append(os.path.realpath(clean) if resolve else clean)
    problems: List[str] = []
    out: List[Tuple[str, str]] = []
    if not roots:
        return [], [f"{e}: refused, PROBE_WORKER_EXTRA_BIND_ROOTS is empty" for e in entries]
    for entry in entries:
        parts = entry.split(":")
        mode = ""
        if len(parts) == 3:
            mode = parts.pop()
        if len(parts) != 2 or mode not in ("", "ro"):
            problems.append(f"{entry}: refused, expected HOST:CONTAINER[:ro] (every bind is read-only)")
            continue
        host, target = _clean_abs(parts[0]), _clean_abs(parts[1])
        if host is None or target is None:
            problems.append(f"{entry}: refused, paths must be absolute without '..'")
            continue
        if not target.startswith(EXTRA_BIND_TARGET_ROOT + "/"):
            problems.append(f"{entry}: refused, the container path must be under {EXTRA_BIND_TARGET_ROOT}/")
            continue
        source = host
        if resolve:
            if not os.path.lexists(host):
                problems.append(f"{entry}: refused, {host} is not visible to probe-runner "
                                "(mount each root into the runner at the same path, read-only)")
                continue
            source = os.path.realpath(host)
            if ":" in source or "," in source:
                problems.append(f"{entry}: refused, the resolved source contains ':' or ','")
                continue
        if not any(_under(host, r) for r in roots) or not any(_under(source, r) for r in real_roots):
            problems.append(f"{entry}: refused, {source} is outside PROBE_WORKER_EXTRA_BIND_ROOTS"
                            + (" (symlink escape)" if source != host else ""))
            continue
        bad = next((r for r in REFUSED_HOST_ROOTS if _overlaps(source, r) or _overlaps(host, r)), "")
        if bad or os.path.basename(source) in _SOCKET_NAMES:
            problems.append(f"{entry}: refused, overlaps {bad or 'a container runtime socket'}")
            continue
        if resolve:
            special = _special_inside(source)
            if special:
                problems.append(f"{entry}: refused, holds a {special}")
                continue
        if any(_overlaps(target, t) for _h, t in out):
            problems.append(f"{entry}: refused, its container path overlaps an earlier bind")
            continue
        out.append((source, target))
    return out, problems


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


def _note_bind_problems(settings: Any, problems: List[str]) -> None:
    previous = getattr(settings, "extra_bind_problems", None)
    settings.extra_bind_problems = list(problems)
    if problems and problems != previous:
        import sys

        for line in problems:
            print(f"probe-runner: PROBE_WORKER_EXTRA_BINDS {line}", file=sys.stderr, flush=True)


def worker_spec(settings: Settings, session_key: str, token: str,
                kvm_check=kvm_device_check, network: str = "") -> Dict[str, Any]:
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
        "Labels": {LABEL: "worker", LABEL_SESSION: session_key, LABEL_OWNER: settings.owner,
                   LABEL_LANDLOCK: landlock_mode(settings.landlock)},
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
    spec["Env"].append(f"PROBE_LANDLOCK={landlock_mode(settings.landlock)}")
    spec["Env"].append(f"PROBE_EGRESS_HOST={settings.egress_alias}")
    if network:
        spec["HostConfig"]["NetworkMode"] = network
    binds, problems = resolve_extra_binds(settings.extra_binds_raw, settings.extra_bind_roots_raw)
    _note_bind_problems(settings, problems)
    if binds:
        spec["HostConfig"]["Binds"] = [f"{h}:{t}:ro" for h, t in binds]
    if settings.dns_pin:
        # n2: fail closed: a pinned worker without its resolv.conf would ask
        # Docker's resolver, which the scope never sees.
        if not settings.resolv_conf or not settings.resolv_conf.startswith("/"):
            raise DockerError("PROBE_DNS_PIN is on but PROBE_WORKER_RESOLV_CONF (an absolute "
                              "host path to resolv-pinned.conf) is not set")
        spec["HostConfig"].setdefault("Binds", []).append(f"{settings.resolv_conf}:/etc/resolv.conf:ro")
        spec["Env"].append("PROBE_DNS_PIN=1")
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


# -- n2: per-session internal networks -----------------------------------------


def session_network_name(settings: Any, session_key: str) -> str:
    import hashlib

    digest = hashlib.sha256(f"{settings.owner}\0{session_key}".encode()).hexdigest()[:24]
    return f"prowl-sbx-{digest}"


def network_spec(settings: Any, session_key: str) -> Dict[str, Any]:
    """Body of POST /networks/create: internal, labelled, no IPv6, not attachable."""
    return {"Name": session_network_name(settings, session_key), "Driver": "bridge",
            "Internal": True, "Attachable": False, "EnableIPv6": False, "CheckDuplicate": True,
            "Labels": {LABEL: "network", LABEL_SESSION: session_key, LABEL_OWNER: settings.owner}}


def _aliases(info: Dict[str, Any], network: str) -> List[str]:
    networks = ((info or {}).get("NetworkSettings") or {}).get("Networks") or {}
    out: List[str] = []
    for name, net in networks.items():
        if name == network or name.endswith("_" + network):
            out += list((net or {}).get("Aliases") or []) + list((net or {}).get("DNSNames") or [])
    return out


class Worker:
    __slots__ = ("session_key", "container_id", "address", "token", "last_used", "busy",
                 "landlock")

    def __init__(self, session_key: str, container_id: str, address: str, token: str,
                 landlock: str = "") -> None:
        self.session_key = session_key
        self.container_id = container_id
        self.address = address
        self.token = token
        self.last_used = time.time()
        self.busy = 0
        self.landlock = landlock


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
        self._hubs: Optional[Tuple[str, str]] = None  # (egress id, dispatcher id)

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
        planned = session_network_name(self.settings, session_key) if self._per_session() else ""
        spec = worker_spec(self.settings, session_key, token, network=planned)
        # s2: never attach a worker to a network with a route out (the shared
        # probe network is still where probe-egress and this dispatcher live).
        why = network_refusal(self.engine, self.settings.network)
        if why:
            raise DockerError(why)
        network = self._session_network(session_key) if planned else ""
        try:
            # A leftover with the same name (crash) is removed first.
            self.engine.request("DELETE", f"/containers/{name}?force=1")
            status, data = self.engine.request("POST", f"/containers/create?name={name}", spec)
            data = self._check(status, data, "create worker")
        except Exception:
            if network:
                self._drop_network(network)
            raise
        container_id = data["Id"]
        worker_net = network or self.settings.network
        try:
            self._check(*self.engine.request("POST", f"/containers/{container_id}/start"), "start worker")
            status, info = self.engine.request("GET", f"/containers/{container_id}/json")
            info = self._check(status, info, "inspect worker")
            networks = ((info or {}).get("NetworkSettings") or {}).get("Networks") or {}
            address = ""
            for net_name, net in networks.items():
                if net_name == worker_net or net_name.endswith("_" + worker_net):
                    address = (net or {}).get("IPAddress") or ""
            if network and set(networks) - {network}:
                raise DockerError("worker is attached to more than its session network")
            if not address and not network:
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
            if network:
                self._drop_network(network)
            raise
        return Worker(session_key, container_id, base, token,
                      landlock=landlock_mode(self.settings.landlock))

    # -- n2: per-session networks -------------------------------------------
    def _per_session(self) -> bool:
        return self.backend_name == "docker" and bool(getattr(self.settings, "session_networks", False))

    def _hub_ids(self) -> Tuple[str, str]:
        """(probe-egress container, this dispatcher's container); raises DockerError."""
        if self._hubs is not None:
            return self._hubs
        from urllib.parse import quote

        egress = self.settings.egress_container
        if not egress:
            status, net = self.engine.request(
                "GET", f"/networks/{quote(self.settings.network, safe='')}")
            if status >= 300 or not isinstance(net, dict):
                raise DockerError("cannot inspect the probe network to find probe-egress")
            found = []
            for cid in (net.get("Containers") or {}):
                status, info = self.engine.request("GET", f"/containers/{cid}/json")
                if status < 300 and self.settings.egress_alias in _aliases(info, self.settings.network):
                    found.append(cid)
            if len(found) != 1:
                raise DockerError(f"found {len(found)} containers with the alias "
                                  f"{self.settings.egress_alias} on {self.settings.network}; set "
                                  "PROBE_EGRESS_CONTAINER")
            egress = found[0]
        dispatcher = self.settings.dispatcher_container or socket.gethostname()
        ids = []
        for ref, what in ((egress, "probe-egress"), (dispatcher, "dispatcher")):
            status, info = self.engine.request("GET", f"/containers/{ref}/json")
            if status >= 300 or not isinstance(info, dict) or not info.get("Id"):
                raise DockerError(f"cannot find the {what} container ({ref}); set "
                                  + ("PROBE_EGRESS_CONTAINER" if what == "probe-egress"
                                     else "PROBE_DISPATCHER_CONTAINER"))
            ids.append(str(info["Id"]))
        self._hubs = (ids[0], ids[1])
        return self._hubs

    def _session_network(self, session_key: str) -> str:
        """Create the session's internal network and attach the hubs; fails closed."""
        egress, dispatcher = self._hub_ids()
        body = network_spec(self.settings, session_key)
        name = body["Name"]
        self._drop_network(name)  # a leftover from a crash
        status, data = self.engine.request("POST", "/networks/create", body)
        self._check(status, data, "create session network")
        try:
            # s2's check, on the network just made: internal or nothing.
            why = network_refusal(self.engine, name)
            if why:
                raise DockerError(why)
            self._check(*self.engine.request(
                "POST", f"/networks/{name}/connect",
                {"Container": egress, "EndpointConfig": {"Aliases": [self.settings.egress_alias]}}),
                "connect probe-egress to the session network")
            self._check(*self.engine.request(
                "POST", f"/networks/{name}/connect", {"Container": dispatcher}),
                "connect the dispatcher to the session network")
        except Exception:
            self._drop_network(name)
            raise
        return name

    def _drop_network(self, name: str) -> bool:
        """Disconnect the hubs and delete the network; True when it is gone."""
        hubs = self._hubs or ()
        for container in hubs:
            self.engine.request("POST", f"/networks/{name}/disconnect",
                                {"Container": container, "Force": True})
        status, _data = self.engine.request("DELETE", f"/networks/{name}")
        return status < 300 or status == 404

    def _session_networks(self) -> List[Dict[str, Any]]:
        from urllib.parse import quote

        query = json.dumps({"label": [f"{LABEL}=network", f"{LABEL_OWNER}={self.settings.owner}"]})
        status, data = self.engine.request("GET", f"/networks?filters={quote(query)}")
        return data if status < 300 and isinstance(data, list) else []

    def _stale_mode(self, worker: Worker) -> bool:
        """q1: started under another Landlock mode than the current one."""
        return worker.landlock != landlock_mode(self.settings.landlock)

    def ensure(self, session_key: str) -> Worker:
        while True:
            replace = None
            with self._lock:
                worker = self._workers.get(session_key)
                if worker is not None and self._stale_mode(worker):
                    if worker.busy:
                        raise DockerError(
                            f"the session's worker runs Landlock mode {worker.landlock or '?'} "
                            f"but {landlock_mode(self.settings.landlock)} is configured; it is "
                            "replaced once its running job ends (retry)")
                    replace = worker
                elif worker is not None:
                    worker.last_used = self._clock()
                    return worker
            if replace is not None:
                # Only the worker goes; the session's MCP containers stay.
                with self._lock:
                    if self._workers.get(session_key) is replace:
                        self._workers.pop(session_key, None)
                self._remove(replace.container_id)
                continue
            with self._lock:
                if session_key in self._workers:
                    continue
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
        if self._per_session():
            name = session_network_name(self.settings, session_key)
            self._drop_network(name)  # a failure is retried by the reaper
        return removed

    def _remove(self, container_id: str) -> None:
        self.engine.request("DELETE", f"/containers/{container_id}?force=1")

    def touch_mcp(self, session_key: str, name: str) -> None:
        with self._lock:
            entry = self._mcp.get((session_key, name))
            if entry is not None:
                entry[1] = self._clock()

    def check_mcp_image(self, profile: Dict[str, Any]) -> None:
        why = image_refusal(str(profile.get("image") or ""), self.settings.mcp_allowed_images)
        if why:
            raise DockerError(why)

    def start_mcp(self, session_key: str, profile: Dict[str, Any]) -> Tuple[str, Any]:
        """Create, attach and start a stdio MCP container; (container id, stream)."""
        self.check_mcp_image(profile)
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
        # n2: a session network without a live worker (session ended while the
        # delete failed, or a previous dispatcher) is removed.
        if self._per_session():
            with self._lock:
                live = set(self._workers) | set(self._starting)
            for network in self._session_networks():
                key = (network.get("Labels") or {}).get(LABEL_SESSION, "")
                if key in live:
                    continue
                if self._hubs is None:
                    try:
                        self._hub_ids()
                    except DockerError:
                        pass  # delete without disconnecting; Docker refuses while attached
                if self._drop_network(network.get("Name") or network.get("Id") or ""):
                    removed.append(f"network:{key or network.get('Name', '')}")
        return removed

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {"backend": self.backend_name, "workers": [
                {"session_key": w.session_key, "container": w.container_id[:12], "busy": w.busy,
                 "idle_seconds": round(self._clock() - w.last_used, 1)}
                for w in self._workers.values()], "max_workers": self.settings.max_workers,
                "image": self.settings.image, "network": self.settings.network,
                "session_networks": self._per_session(),
                "mcp_allowed_images": list(self.settings.mcp_allowed_images),
                "extra_bind_problems": list(getattr(self.settings, "extra_bind_problems", []) or []),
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
