"""probe-runner: executes model-written probe scripts with nothing to steal.

Runs on an internal Docker network whose only peer is probe-egress, so a
script's only way out is the per-job proxy credential it is handed. The server
process holds PROBE_RUNNER_TOKEN; each script runs as an unprivileged uid in
its own empty directory, with resource limits and a hard kill on timeout, and
cannot read the server's environment.
"""

from __future__ import annotations

import glob
import hashlib
import re
import time
import hmac
import json
import errno
import os
import resource
import shutil
import signal
import subprocess
from typing import Optional
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RUNNER_TOKEN = os.environ.get("PROBE_RUNNER_TOKEN", "")
# Per-session workers get only the SHA-256 of their token: a job runs under
# the worker's own uid and can read the environment of every process of that
# uid (the container's init included), so the plaintext must never be there.
RUNNER_TOKEN_SHA256 = os.environ.get("PROBE_RUNNER_TOKEN_SHA256", "").strip().lower()
PORT = int(os.environ.get("PROBE_RUNNER_PORT", "8000"))
PROBE_UID = int(os.environ.get("PROBE_UID", "65534"))
PROBE_GID = int(os.environ.get("PROBE_GID", "65534"))
MAX_CONCURRENT = int(os.environ.get("PROBE_MAX_CONCURRENT", "4"))
MAX_SCRIPT_BYTES = 200_000
MAX_OUTPUT = 20_000
MAX_TIMEOUT = 45.0
MAX_SHELL_TIMEOUT = 120.0
MAX_COMMAND_BYTES = 8000
SHELL = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"

_slots = threading.BoundedSemaphore(MAX_CONCURRENT)

# In-flight jobs, so the kill switch can stop them: job id -> process, and the
# session key each job belongs to. A cancelled job's process group is killed.
_JOB_ID = re.compile(r"^[A-Za-z0-9_-]{8,80}$")
_procs: dict = {}
_proc_sessions: dict = {}
_proc_reap: dict = {}  # job id -> (uid, env tag): what the reaper kills for it
_cancelled: set = set()
_procs_lock = threading.Lock()

# PROBE_SANDBOX_BACKEND=docker: this runner dispatches each session's jobs to
# its own worker container (container_backend.py); "kubernetes": to its own
# worker Pod (kube_backend.py); "shared" runs them here.
SANDBOX_BACKEND = os.environ.get("PROBE_SANDBOX_BACKEND", "shared").strip().lower()
WORKER_MODE = os.environ.get("PROBE_WORKER_MODE", "") == "1"
_containers = None
_mcp_bridges: dict = {}
_mcp_lock = threading.Lock()
MCP_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
UNSCOPED_SESSION_KEY = "s-unscoped"


def _sibling(name: str):
    """Import a module next to this file (python -I leaves /app off sys.path)."""
    import importlib.util

    module = sys.modules.get(f"probe_{name}")
    if module is not None:
        return module
    spec = importlib.util.spec_from_file_location(
        f"probe_{name}", os.path.join(os.path.dirname(os.path.abspath(__file__)), f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[f"probe_{name}"] = module
    spec.loader.exec_module(module)
    return module


# PROBE_TRANSPARENT=1 (experimental, needs NET_ADMIN and iptables): TCP from
# job uids that ignores the proxy settings is redirected to a local listener
# and sent through the job's SOCKS lane (transparent.py). Every job then runs
# as its own uid, so a redirected connection maps to exactly one job.
TRANSPARENT = os.environ.get("PROBE_TRANSPARENT", "") == "1"
_transparent_active = False
_uid_jobs: dict = {}  # uid -> {"socks_host", "socks_port", "socks_token"}
# s2: job uids whose reap failed (process scan error): kept reserved in
# _uid_jobs until a later scan proves them free. uid -> reason.
_quarantined: dict = {}
_uid_lock = threading.Lock()


def _socks_parts(socks_url: str) -> dict:
    from urllib.parse import urlsplit
    import socket as _socket

    parts = urlsplit(socks_url or "")
    if parts.scheme != "socks5" or not parts.hostname or not parts.port or not parts.password:
        return {}
    try:
        host = _socket.gethostbyname(parts.hostname)
    except OSError:
        return {}
    return {"socks_host": host, "socks_port": parts.port, "socks_token": parts.password}


# Per-job uids (T40). On the shared runner (root, not a worker) every job
# without a workspace runs as its own uid from this range, so "everything the
# job started" is exactly "every process of that uid": a setsid / nohup /
# double-forked child leaves the process group but not its uid. Same range as
# transparent capture, whose iptables owner match covers it.
JOB_UID_BASE, JOB_UID_RANGE = 63000, 1000
PER_JOB_UID = os.environ.get("PROBE_PER_JOB_UID", "1") != "0"
REAP_ROUNDS = max(1, min(int(os.environ.get("PROBE_REAP_ROUNDS", "25")), 200))


def per_job_uids() -> bool:
    """True when this runner gives each job its own uid."""
    return _transparent_active or (PER_JOB_UID and not WORKER_MODE and os.getuid() == 0)


def _claim_uid(socks_url: str, uid=None):
    """Register the uid a job runs as (allocating one when uid is None).

    Returns ``uid`` unchanged when per-job uids are off. A candidate that
    still has live processes (a leftover the reaper could not finish, or
    another runner on the same host) is skipped.
    """
    if not per_job_uids():
        return uid
    if uid is not None and not _transparent_active:
        return uid  # a workspace uid: nothing to route, nothing to allocate
    import random as _random

    try:
        busy = _uids_in_use() if uid is None else set()
    except ProcScanError as exc:
        # s2: an unreadable /proc cannot prove a uid is free.
        print(f"probe-runner: cannot list job uids in use: {exc}", file=sys.stderr, flush=True)
        return None
    with _uid_lock:
        # A quarantined uid that a successful scan shows without processes
        # is free again (its job has ended: the release already ran).
        for stale in [q for q in _quarantined if q not in busy and uid is None]:
            _quarantined.pop(stale, None)
            if not _uid_jobs.get(stale):
                _uid_jobs.pop(stale, None)
        if uid is None:
            start = _random.randrange(JOB_UID_RANGE)
            for offset in range(JOB_UID_RANGE):
                candidate = JOB_UID_BASE + (start + offset) % JOB_UID_RANGE
                if candidate not in _uid_jobs and candidate not in busy:
                    uid = candidate
                    break
            else:
                return None
        _uid_jobs[uid] = _socks_parts(socks_url) if _transparent_active else {}
    return uid


# --- reaper -----------------------------------------------------------------
# Killing a job's process group misses children that called setsid(), nohup'd
# daemons re-parented to init and double forks. The reaper finds a job's
# processes by uid (shared runner: one uid per job) or, in per-session
# workers where every job shares the worker's uid, by a random tag in the
# job's environment, and SIGKILLs them in rounds until none are left.


def _read(path: str, binary: bool = False):
    try:
        with open(path, "rb" if binary else "r") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError):
        return None


class ProcScanError(OSError):
    """/proc could not be read well enough to say which processes are alive."""


_GONE_ERRNOS = (errno.ENOENT, errno.ESRCH)


def _read_proc(path: str, binary: bool = False):
    """Read a /proc file for the process scan (s2: fail closed).

    None only when the process is gone (ENOENT / ESRCH: it exited between
    the listing and the read). Any other error raises ProcScanError: the scan
    cannot tell whether that process belongs to the job.
    """
    try:
        with open(path, "rb" if binary else "r", errors=None if binary else "replace") as handle:
            return handle.read()
    except OSError as exc:
        if exc.errno in _GONE_ERRNOS:
            return None
        raise ProcScanError(exc.errno or 0, f"cannot read {path}: {exc.strerror or exc}") from exc


def _list_proc(proc_root: str) -> list:
    try:
        return os.listdir(proc_root)
    except OSError as exc:
        raise ProcScanError(exc.errno or 0, f"cannot list {proc_root}: {exc.strerror or exc}") from exc


def _status_uids(fields: dict, name: str, proc_root: str = "/proc"):
    """The status Uid fields, or None when the process exited mid-read.

    A process that exits while its status is read can leave an empty or
    partial file; that is "gone", not a failed scan. An incomplete status of
    a process that is still there stays an error (fail closed)."""
    uids = (fields.get("Uid") or "").split()
    if not fields.get("State") or len(uids) < 3 or not all(u.isdigit() for u in uids):
        if not os.path.exists(os.path.join(proc_root, name)):
            return None
        raise ProcScanError(0, f"incomplete process status for pid {name}")
    return uids


def _status_fields(text: str) -> dict:
    fields = {}
    for line in (text or "").splitlines():
        name, _, value = line.partition(":")
        fields[name.strip()] = value.strip()
    return fields


def _uids_in_use(proc_root: str = "/proc") -> set:
    """Real uids of live (non-zombie) processes, JOB_UID range only."""
    used = set()
    for name in _list_proc(proc_root):
        if not name.isdigit():
            continue
        status = _read_proc(os.path.join(proc_root, name, "status"))
        if status is None:
            continue
        fields = _status_fields(status)
        if fields.get("State", "").startswith(("Z", "X")):
            continue
        for value in _status_uids(fields, name, proc_root) or ():
            if value.isdigit() and JOB_UID_BASE <= int(value) < JOB_UID_BASE + JOB_UID_RANGE:
                used.add(int(value))
    return used


def job_processes(uid=None, env_tag: str = "", *, proc_root: str = "/proc",
                  exclude=()) -> list:
    """Live pids of a job: any of real/effective/saved uid == ``uid``, and,
    with ``env_tag``, PROBE_JOB_TAG=<tag> in the environment. Zombies are
    skipped (they are already dead; their parent reaps them).

    s2: fails closed. Raises ProcScanError when /proc cannot be listed or a
    process's status (or, for a candidate, its environment) cannot be read
    for any reason other than the process having exited (ENOENT / ESRCH),
    instead of reporting "nothing left"."""
    if uid is None and not env_tag:
        return []
    needle = f"PROBE_JOB_TAG={env_tag}".encode() if env_tag else b""
    skip = {int(p) for p in exclude}
    found = []
    for name in _list_proc(proc_root):
        if not name.isdigit() or int(name) in skip:
            continue
        status = _read_proc(os.path.join(proc_root, name, "status"))
        if status is None:
            continue
        fields = _status_fields(status)
        if fields.get("State", "").startswith(("Z", "X")):
            continue
        uids = _status_uids(fields, name, proc_root)
        if uids is None:
            continue
        uids = uids[:3]
        if uid is not None and str(int(uid)) not in uids:
            continue
        if needle:
            environ = _read_proc(os.path.join(proc_root, name, "environ"), binary=True)
            if environ is None or needle not in environ.split(b"\0"):
                continue
        found.append(int(name))
    return found


def _kill_all_as(uid: int) -> bool:
    """kill(-1, SIGKILL) from a child running as ``uid``: one syscall signals
    every process of that uid, which also catches a fork loop between two
    /proc scans. Root only; never for uid 0 or our own uid."""
    if os.getuid() != 0 or uid in (0, os.getuid()):
        return False
    try:
        pid = os.fork()
    except OSError:
        return False
    if pid == 0:  # pragma: no cover - runs in the forked child
        try:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            os.kill(-1, signal.SIGKILL)
        finally:
            os._exit(0)
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass
    return True


def reap(uid=None, env_tag: str = "", *, proc_root: str = "/proc", kill=None,
         rounds: int = 0, pause: float = 0.02, exclude=()) -> dict:
    """SIGKILL a job's processes until none remain (bounded).

    ``kill`` and ``proc_root`` are injectable for tests. Returns
    ``{"killed": pids signalled, "remaining": pids still alive, "rounds": n}``.

    s2: when the process scan fails (ProcScanError) the reap fails: the
    result carries ``"error"`` and ``"remaining": -1`` (unknown), and a job
    uid reaped by uid alone stays reserved (``_quarantine_uid``) so no later
    job is given a uid that may still own a leftover process.
    """
    try:
        return _reap(uid, env_tag, proc_root=proc_root, kill=kill, rounds=rounds,
                     pause=pause, exclude=exclude)
    except ProcScanError as exc:
        print(f"probe-runner: reap failed ({exc}); uid {uid} kept reserved"
              if uid is not None and not env_tag else f"probe-runner: reap failed ({exc})",
              file=sys.stderr, flush=True)
        if uid is not None and not env_tag:
            _quarantine_uid(int(uid), str(exc))
        return {"killed": 0, "remaining": -1, "rounds": 0, "error": str(exc)[:300]}


def _quarantine_uid(uid: int, why: str) -> None:
    """Keep ``uid`` reserved (s2): its processes could not be confirmed gone.

    Only job uids are tracked; the reservation lasts until a later reap of
    the uid succeeds (``_release_uid`` retries it) or the runner restarts.
    The entry carries no SOCKS credentials, so a transparent-capture
    leftover cannot use the old job's lane.
    """
    if not JOB_UID_BASE <= uid < JOB_UID_BASE + JOB_UID_RANGE:
        return
    with _uid_lock:
        _uid_jobs[uid] = {}
        _quarantined[uid] = why[:300]


def _reap(uid, env_tag, *, proc_root, kill, rounds, pause, exclude) -> dict:
    rounds = rounds or REAP_ROUNDS
    exclude = {os.getpid(), 1, *exclude}
    kill = kill or os.kill
    live_proc = proc_root == "/proc"
    killed: set = set()
    remaining: list = []
    used = 0
    for used in range(1, rounds + 1):
        remaining = job_processes(uid, env_tag, proc_root=proc_root, exclude=exclude)
        if not remaining:
            break
        if live_proc and uid is not None and not env_tag and _kill_all_as(int(uid)):
            killed.update(remaining)
        for pid in remaining:
            try:
                kill(pid, signal.SIGKILL)
                killed.add(pid)
            except (ProcessLookupError, PermissionError):
                pass
        if pause:
            time.sleep(pause * min(used, 5))
    else:
        remaining = job_processes(uid, env_tag, proc_root=proc_root, exclude=exclude)
    if remaining:
        print(f"probe-runner: reaper left {len(remaining)} process(es) after {used} rounds",
              file=sys.stderr, flush=True)
    return {"killed": len(killed), "remaining": len(remaining), "rounds": used}


def _reap_job(uid, tag: str) -> dict:
    """Reap one job: by its uid when it has a uid of its own (shared runner),
    else by its environment tag among our own uid's processes (workers)."""
    if uid is not None and os.getuid() == 0 and int(uid) not in (0, os.getuid()):
        return reap(uid=int(uid))
    if tag:
        return reap(uid=os.getuid(), env_tag=tag)
    return {"killed": 0, "remaining": 0, "rounds": 0}


def _release_uid(uid) -> None:
    if uid is None:
        return
    with _uid_lock:
        quarantined = uid in _quarantined
    if quarantined:
        # s2: released only once a fresh scan proves the uid has no process.
        if "error" in reap(uid=int(uid), rounds=1, pause=0):
            return
        with _uid_lock:
            _quarantined.pop(uid, None)
    with _uid_lock:
        _uid_jobs.pop(uid, None)


TRANSPARENT_DNS = os.environ.get("PROBE_TRANSPARENT_DNS", "1") != "0"


def start_transparent() -> bool:
    """Install the REDIRECT rules and start the listener; False if not possible."""
    global _transparent_active
    if not TRANSPARENT:
        return False
    mod = _sibling("transparent")
    import socket as _socket

    try:
        egress_ip = _socket.gethostbyname(os.environ.get("PROBE_EGRESS_HOST", "probe-egress"))
        # probe_net has no default route: connect() to an outside address
        # fails before the nat hook. Add an on-link one (never via egress).
        if not mod.has_default_route():
            mod.add_onlink_default_route(mod.interface_for(egress_ip))
        ranges = [(mod.TRANSPARENT_UID_BASE, mod.TRANSPARENT_UID_BASE + mod.TRANSPARENT_UID_RANGE - 1),
                  (WS_UID_BASE, WS_UID_BASE + WS_UID_RANGE - 1)]
        for argv in mod.iptables_rules(egress_ip, ranges,
                                       dns_port=mod.DNS_PORT if TRANSPARENT_DNS else None):
            done = subprocess.run(argv, capture_output=True, timeout=10)  # noqa: S603 - fixed argv
            if done.returncode != 0 and not mod.rule_may_fail(argv):
                raise OSError(done.stderr.decode("utf-8", "replace")[:200])
        listener = mod.TransparentListener(lambda uid: _uid_jobs.get(uid) or None,
                                           relay=lambda a, b: _pipe(a, b))
        stub = mod.DnsStub(lambda uid: _uid_jobs.get(uid) or None) if TRANSPARENT_DNS else None
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"probe-runner: transparent capture disabled: {exc}", file=sys.stderr, flush=True)
        return False
    threading.Thread(target=listener.serve_forever, daemon=True, name="transparent").start()
    if stub is not None:
        threading.Thread(target=stub.serve_forever, daemon=True, name="transparent-dns").start()
    _transparent_active = True
    print(f"probe-runner: transparent capture on (dns={'on' if stub else 'off'})",
          file=sys.stderr, flush=True)
    return True


# n2: scope-checked, pinned DNS for tools that resolve names themselves
# (dns_pin.py). Off unless PROBE_DNS_PIN=1; then /etc/resolv.conf must name the
# stub (the deployment bind-mounts resolv-pinned.conf) and probe-egress must
# run its resolver (PROBE_DNS_RESOLVER=true). While on, a job is refused when
# the stub is not serving, resolv.conf does not point at it, or the job has no
# SOCKS credential to resolve through.
DNS_PIN = os.environ.get("PROBE_DNS_PIN", "").strip().lower() in ("1", "true", "yes", "on")
DNS_PIN_LISTEN = os.environ.get("PROBE_DNS_PIN_LISTEN", "127.0.0.1:53")
_dns_state: dict = {"active": False, "error": "", "resolv_conf": False}
_dns_jobs: dict = {}  # uid -> [(job tag, SOCKS credential parts), ...]
_dns_lock = threading.Lock()
_dns_stub = None


def _listen_address(value: str) -> tuple:
    host, _, port = str(value or "").rpartition(":")
    return (host or "127.0.0.1", int(port or 53))


def dns_register(uid, tag: str, creds: dict) -> None:
    with _dns_lock:
        _dns_jobs.setdefault(uid, []).append((tag, creds))


def dns_unregister(uid, tag: str) -> None:
    with _dns_lock:
        entries = [e for e in _dns_jobs.get(uid, []) if e[0] != tag]
        if entries:
            _dns_jobs[uid] = entries
        else:
            _dns_jobs.pop(uid, None)


def dns_creds_for(uid) -> dict | None:
    """The SOCKS credential a query from ``uid`` resolves through, or None (refused).

    A per-session worker runs every job as its own uid and serves one
    session, so the most recent job answers. Elsewhere a uid shared by two
    running jobs is ambiguous and refused.
    """
    if uid is None:
        return None
    with _dns_lock:
        entries = list(_dns_jobs.get(uid) or [])
    if not entries:
        return None
    if len(entries) > 1 and not WORKER_MODE:
        return None
    return entries[-1][1] or None


def start_dns_pin(listen: str = "", resolv_text=None) -> bool:
    """Start the stub when PROBE_DNS_PIN is on; the state feeds dns_pin_refusal."""
    global _dns_stub
    if not DNS_PIN:
        return False
    mod = _sibling("dns_pin")
    transparent_mod = _sibling("transparent")
    try:
        address = _listen_address(listen or DNS_PIN_LISTEN)
        passthrough = [n for n in os.environ.get(
            "PROBE_DNS_PASSTHROUGH", os.environ.get("PROBE_EGRESS_HOST", "probe-egress")).split(",")]
        upstream = _listen_address(os.environ.get("PROBE_DNS_UPSTREAM", "127.0.0.11:53"))
        stub = mod.PinStub(dns_creds_for, passthrough, upstream,
                           query=transparent_mod.socks_udp_query,
                           uid_for=lambda ip, port, table: transparent_mod.uid_for_local_endpoint(
                               ip, port, table=table))
        stub.serve(address)
    except (OSError, ValueError) as exc:
        _dns_state.update(active=False, error=f"stub not started: {exc}"[:200])
        print(f"probe-runner: DNS pinning stub failed: {exc}; jobs are refused",
              file=sys.stderr, flush=True)
        return False
    _dns_stub = stub
    ok = mod.resolv_conf_points_at(address[0], resolv_text)
    _dns_state.update(active=True, resolv_conf=ok, listen=f"{address[0]}:{address[1]}",
                      error="" if ok else "/etc/resolv.conf does not point at the stub")
    if not ok:
        print("probe-runner: /etc/resolv.conf does not name the DNS pinning stub; jobs are refused",
              file=sys.stderr, flush=True)
    return ok


def dns_pin_refusal() -> str:
    if not DNS_PIN:
        return ""
    if not _dns_state.get("active"):
        return "DNS pinning is on (PROBE_DNS_PIN) but its stub is not serving: " + \
            str(_dns_state.get("error") or "not started")
    if not _dns_state.get("resolv_conf"):
        return "DNS pinning is on (PROBE_DNS_PIN) but /etc/resolv.conf does not point at its stub"
    return ""


def dns_pin_status() -> dict:
    out = {"enabled": DNS_PIN, **{k: v for k, v in _dns_state.items()}}
    if _dns_stub is not None:
        out["stats"] = dict(_dns_stub.stats)
    return out


def _poll_ready(items, timeout, writable=False):
    """``select.select`` for a few descriptors, without select's FD_SETSIZE
    limit (s4): in a long-lived process a descriptor numbered 1024 or more
    made ``select`` raise ``ValueError``, which ended the loop as if the peer
    had gone. ``(ready, errored)`` in input order; ``timeout`` in seconds
    (None blocks). A closed descriptor raises as ``select`` would."""
    import errno as _errno
    import select as _select

    poller = _select.poll()
    mask = _select.POLLOUT if writable else (_select.POLLIN | _select.POLLPRI)
    fds = []
    for item in items:
        fd = item if isinstance(item, int) else item.fileno()
        if fd < 0:
            raise ValueError("file descriptor cannot be a negative integer")
        fds.append(fd)
        poller.register(fd, mask)
    wait = None if timeout is None else max(0, int(timeout * 1000 + 0.999))
    events = dict(poller.poll(wait))
    ready, errored = [], []
    for item, fd in zip(items, fds):
        ev = events.get(fd, 0)
        if ev & _select.POLLNVAL:
            raise OSError(_errno.EBADF, "bad file descriptor")
        if ev & _select.POLLERR:
            errored.append(item)
        if ev & (mask | _select.POLLHUP | _select.POLLERR):
            ready.append(item)
    return ready, errored


def _pipe(a, b, idle: float = 60.0) -> None:
    last = time.time()
    while time.time() - last < idle:
        readable, _ = _poll_ready([a, b], 5)
        for sock in readable:
            data = sock.recv(65536)
            if not data:
                return
            (b if sock is a else a).sendall(data)
            last = time.time()


def containers():
    """The per-session container manager (docker and kubernetes backends)."""
    global _containers
    if _containers is None and not WORKER_MODE:
        if SANDBOX_BACKEND == "docker":
            backend = _sibling("container_backend")
            settings = backend.Settings()
            _containers = backend.SessionContainers(backend.DockerEngine(settings.socket_path), settings)
        elif SANDBOX_BACKEND == "kubernetes":
            _sibling("container_backend")  # kube_backend builds on it
            _containers = _sibling("kube_backend").from_env()
    return _containers


def _register_proc(job_id: str, session_key: str, process, reap_by=(None, "")) -> bool:
    """Track a running job; False if it was cancelled before it started."""
    if not job_id:
        return True
    with _procs_lock:
        _procs[job_id] = process
        _proc_sessions[job_id] = session_key
        _proc_reap[job_id] = reap_by
        return job_id not in _cancelled


def _forget_proc(job_id: str) -> bool:
    """Stop tracking; True if the job had been cancelled."""
    if not job_id:
        return False
    with _procs_lock:
        _procs.pop(job_id, None)
        _proc_sessions.pop(job_id, None)
        _proc_reap.pop(job_id, None)
        was = job_id in _cancelled
        _cancelled.discard(job_id)
        return was


def _kill(process, reap_by=(None, "")) -> None:
    """SIGKILL the job's process group, then everything else it started."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        try:
            process.kill()
        except OSError:
            pass
    uid, tag = reap_by
    if uid is not None or tag:
        _reap_job(uid, tag)


def cancel_jobs(job_ids: list, session_keys: list) -> int:
    """SIGKILL the process groups of these jobs (or of these sessions' jobs)."""
    wanted = {j for j in job_ids or [] if isinstance(j, str) and _JOB_ID.match(j)}
    keys = {k for k in session_keys or [] if isinstance(k, str) and k}
    killed = 0
    with _procs_lock:
        for job_id in wanted:
            if job_id not in _procs:
                _cancelled.add(job_id)  # not started yet: refused when it starts
        targets = [(job_id, proc, _proc_reap.get(job_id, (None, "")))
                   for job_id, proc in _procs.items()
                   if job_id in wanted or _proc_sessions.get(job_id) in keys]
        for job_id, _proc, _by in targets:
            _cancelled.add(job_id)
        # Bounded: forget stale ids that never started.
        if len(_cancelled) > 4096:
            _cancelled.clear()
    for _job_id, proc, reap_by in targets:
        _kill(proc, reap_by)
        killed += 1
    return killed

# Per-task workspaces: a hunt task's sandbox_shell calls share one directory,
# so scripts, cookies and downloaded files survive between commands (each
# call used to start empty). Each workspace runs as its own uid in a 0700
# directory, so one task cannot read another's files. Idle workspaces are
# deleted after WORKSPACE_TTL seconds; size and count are capped.
WORKSPACE_ROOT = os.environ.get("PROBE_WORKSPACE_ROOT", "/tmp/ws")
WORKSPACE_TTL = int(os.environ.get("PROBE_WORKSPACE_TTL", "1800"))
MAX_WORKSPACES = int(os.environ.get("PROBE_MAX_WORKSPACES", "32"))
WORKSPACE_MAX_BYTES = int(os.environ.get("PROBE_WORKSPACE_MAX_BYTES", str(64 * 1024 * 1024)))
WS_UID_BASE, WS_UID_RANGE = 61000, 2000
_WORKSPACE_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_workspace_lock = threading.Lock()
# Last use per workspace. Root cannot touch the mtime of a directory a job uid
# owns (no FOWNER), so idle time is tracked here; after a restart, the mtime.
_last_used: dict = {}

# The image this runner was built from, pinned by the deployment (compose sets
# it to the image digest). Part of the identity a job's provenance is bound to.
IMAGE_REF = os.environ.get("PROBE_IMAGE_REF", "")
# Tools whose presence and version define the toolbox a job ran against. A job
# cannot add to this set (unprivileged uid, read-only image), and any change to
# the inventory below changes the fingerprint, so a tool that "appeared" shows.
_INVENTORY_TOOLS = (
    "bash", "sh", "curl", "wget", "jq", "nmap", "ffuf", "sqlmap",
    "nc", "proxychains4", "python3", "playwright", "chromium",
)


def _tool_version(name: str) -> str:
    path = shutil.which(name)
    if not path:
        return "absent"
    for flag in ("--version", "-version", "-V"):
        try:
            out = subprocess.run([path, flag], capture_output=True, text=True,
                                 timeout=5)
            line = (out.stdout or out.stderr or "").strip().splitlines()
            if line:
                return line[0][:120]
        except (OSError, subprocess.SubprocessError):
            continue
    return "present"


def _path_executables() -> list:
    """Every executable on PATH, so an added binary changes the inventory hash."""
    names = set()
    for directory in ("/usr/local/bin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/sbin", "/sbin"):
        try:
            for entry in glob.glob(os.path.join(directory, "*")):
                if os.path.isfile(entry) and os.access(entry, os.X_OK):
                    names.add(os.path.basename(entry))
        except OSError:
            continue
    return sorted(names)


def _build_identity() -> dict:
    tools = {name: _tool_version(name) for name in _INVENTORY_TOOLS}
    executables = _path_executables()
    material = json.dumps({"image_ref": IMAGE_REF, "tools": tools,
                           "executables": executables}, sort_keys=True).encode()
    return {
        "image_ref": IMAGE_REF,
        "tools": tools,
        "executable_count": len(executables),
        "executables_sha256": hashlib.sha256(
            "\n".join(executables).encode()).hexdigest(),
        "fingerprint": hashlib.sha256(material).hexdigest(),
        "python": sys.version.split()[0],
    }


# Computed once at startup: the toolbox is immutable for the process lifetime.
RUNNER_IDENTITY = _build_identity()


def _limits(browser: bool = False) -> None:
    if browser:
        # Chromium reserves far more address space than it uses and runs many
        # threads; the container's memory and pids limits bound it instead.
        resource.setrlimit(resource.RLIMIT_CPU, (150, 150))
        resource.setrlimit(resource.RLIMIT_NOFILE, (2048, 2048))
        resource.setrlimit(resource.RLIMIT_NPROC, (400, 400))
    else:
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
        resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _drop_privileges(uid: int = PROBE_UID, gid: int = PROBE_GID, browser: bool = False,
                     cwd: str = "") -> None:
    os.setsid()
    _limits(browser)
    if os.getuid() == 0:
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    # After the drop: Popen(cwd=...) would chdir as root, which cannot enter
    # a directory the job uid owns (no DAC_OVERRIDE).
    if cwd:
        os.chdir(cwd)


def workspace_uid(workspace: str) -> int:
    digest = int(hashlib.sha256(workspace.encode()).hexdigest()[:8], 16)
    return WS_UID_BASE + digest % WS_UID_RANGE


# The runner is root with only SETUID, SETGID, CHOWN and KILL (compose
# cap_drop ALL): no DAC_OVERRIDE or FOWNER. Root therefore cannot enter, write
# or chmod a directory once it belongs to a job uid. So: write job files while
# root owns them and hand them over children first; take a tree back
# (chown to root, top down) before deleting it; and measure a workspace as its
# own uid.

def _give(paths: list, uid: int, gid: int) -> None:
    """chown to the job uid; pass children before their directory."""
    if os.getuid() != 0:
        return
    for item in paths:
        os.lchown(item, uid, gid)


def _reclaim(path: str) -> None:
    """Make root the owner of a whole tree again (top down), so it can be removed."""
    if os.getuid() != 0:
        return
    try:
        os.lchown(path, 0, 0)
    except OSError:
        return
    if os.path.isdir(path) and not os.path.islink(path):
        try:
            os.chmod(path, 0o700)
            names = os.listdir(path)
        except OSError:
            return
        for name in names:
            _reclaim(os.path.join(path, name))


def _remove(path: str) -> None:
    _reclaim(path)
    shutil.rmtree(path, ignore_errors=True)


def _dir_bytes(path: str, uid: Optional[int] = None) -> int:
    if uid is not None and os.getuid() == 0:
        # Root cannot read a workspace uid's 0700 tree; ask du as that uid.
        try:
            out = subprocess.run(  # noqa: S603 - fixed argv
                ["du", "-sb", path], capture_output=True, timeout=20,
                preexec_fn=lambda: (os.setgroups([]), os.setgid(uid), os.setuid(uid)),
            )
            return int(out.stdout.split()[0])
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            return 0
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def _sweep_workspaces(keep: str = "") -> None:
    """Delete idle workspaces, then the oldest past MAX_WORKSPACES."""
    try:
        entries = [(e.stat().st_mtime, e.path, e.name) for e in os.scandir(WORKSPACE_ROOT)
                   if e.is_dir(follow_symlinks=False)]
    except OSError:
        return
    now = time.time()
    live = []
    entries = [(_last_used.get(name, mtime), path, name) for mtime, path, name in entries]
    for mtime, path, name in entries:
        if name != keep and now - mtime > WORKSPACE_TTL:
            _remove(path)
        else:
            live.append((mtime, path, name))
    live.sort()
    while len(live) > MAX_WORKSPACES:
        _mtime, path, name = live.pop(0)
        if name != keep:
            _remove(path)


def open_workspace(workspace: str) -> tuple:
    """(directory, uid) for a workspace id, created on first use."""
    if not _WORKSPACE_ID.match(workspace or ""):
        raise ValueError("invalid workspace id")
    uid = workspace_uid(workspace)
    with _workspace_lock:
        os.makedirs(WORKSPACE_ROOT, mode=0o711, exist_ok=True)
        os.chmod(WORKSPACE_ROOT, 0o711)  # traverse, but no listing of other workspaces
        _sweep_workspaces(keep=workspace)
        path = os.path.join(WORKSPACE_ROOT, workspace)
        if not os.path.isdir(path):
            os.makedirs(path, mode=0o700)
            os.chmod(path, 0o700)  # before the handover: root cannot chmod it after
            _give([path], uid, uid)
        _last_used[workspace] = time.time()
    if _dir_bytes(path, uid) > WORKSPACE_MAX_BYTES:
        raise ValueError(f"workspace is over {WORKSPACE_MAX_BYTES // (1024 * 1024)} MB; "
                         "delete files you no longer need")
    return path, uid


# After a workspace job, a bounded snapshot of the workspace's text files goes
# back with the result, so the backend can show the operator what the agent
# wrote (the backend never reads this container's filesystem). Read as the
# workspace uid: root cannot enter a workspace directory.
SNAPSHOT_MAX_FILES = int(os.environ.get("PROBE_SNAPSHOT_MAX_FILES", "40"))
SNAPSHOT_MAX_FILE_BYTES = int(os.environ.get("PROBE_SNAPSHOT_MAX_FILE_BYTES", str(64 * 1024)))
SNAPSHOT_MAX_TOTAL_BYTES = int(os.environ.get("PROBE_SNAPSHOT_MAX_TOTAL_BYTES", str(512 * 1024)))
_SNAPSHOT_CODE = r"""
import json, os, re, sys
root, max_files, max_file, max_total = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
part = re.compile(r"^[A-Za-z0-9._ +=@,-]{1,120}$")
out, total, skipped = [], 0, 0
for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
    rel_dir = os.path.relpath(dirpath, root)
    depth = 0 if rel_dir == "." else rel_dir.count(os.sep) + 1
    dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and part.match(d)
                         and not os.path.islink(os.path.join(dirpath, d)) and depth < 4)
    for name in sorted(filenames):
        full = os.path.join(dirpath, name)
        if name.startswith(".") or not part.match(name) or os.path.islink(full):
            continue
        try:
            size = os.lstat(full).st_size
        except OSError:
            continue
        if len(out) >= max_files or size > max_file or total + size > max_total:
            skipped += 1
            continue
        try:
            with open(full, "rb") as handle:
                data = handle.read(max_file + 1)
            if b"\x00" in data:
                skipped += 1
                continue
            text = data.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            skipped += 1
            continue
        total += len(data)
        out.append({"path": os.path.relpath(full, root).replace(os.sep, "/"), "size": size, "text": text})
print(json.dumps({"files": out, "skipped": skipped}))
"""


def snapshot_workspace(workdir: str, uid: int) -> dict:
    """Text files in a workspace, bounded, read as its own uid."""
    def demote() -> None:
        if os.getuid() == 0:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)

    try:
        out = subprocess.run(  # noqa: S603 - fixed argv, unprivileged uid
            [sys.executable, "-I", "-c", _SNAPSHOT_CODE, workdir, str(SNAPSHOT_MAX_FILES),
             str(SNAPSHOT_MAX_FILE_BYTES), str(SNAPSHOT_MAX_TOTAL_BYTES)],
            capture_output=True, timeout=20, preexec_fn=demote, env={"PATH": "/usr/bin:/bin"},
        )
        data = json.loads(out.stdout or b"{}")
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"files": [], "skipped": 0}
    files = [f for f in (data.get("files") or []) if isinstance(f, dict)][:SNAPSHOT_MAX_FILES]
    return {"files": files, "skipped": int(data.get("skipped") or 0)}


def _proxychains_conf(socks_url: str) -> str:
    """proxychains-ng config for socks5://job:token@host:port (host as an IP)."""
    from urllib.parse import urlsplit
    import socket

    parts = urlsplit(socks_url)
    if parts.scheme != "socks5" or not parts.hostname or not parts.port:
        return ""
    try:
        ip = socket.gethostbyname(parts.hostname)
    except OSError:
        return ""
    return (
        "strict_chain\nproxy_dns\nquiet_mode\ntcp_read_time_out 15000\n"
        "tcp_connect_time_out 8000\n[ProxyList]\n"
        f"socks5 {ip} {parts.port} {parts.username or ''} {parts.password or ''}\n"
    )


ADB_SHIM_DIR = os.environ.get("PROWL_ADB_SHIM_DIR", "/opt/prowl-adb/bin")
_ADB_ENDPOINT = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[0-9.]+):[0-9]{1,5}")
_ADB_SERIAL = re.compile(r"[A-Za-z0-9._:-]{0,128}")


def parse_adb(raw) -> dict | None:
    """The job's adb environment from probe-egress (validated again here)."""
    if not raw:
        return None
    if not isinstance(raw, dict):
        raise ValueError("invalid adb field")
    endpoint = str(raw.get("endpoint") or "")
    mode = str(raw.get("mode") or "server")
    serial = str(raw.get("serial") or "")
    if not _ADB_ENDPOINT.fullmatch(endpoint) or mode not in ("server", "device") \
            or not _ADB_SERIAL.fullmatch(serial):
        raise ValueError("invalid adb field")
    return {"endpoint": endpoint, "mode": mode, "serial": serial}


def adb_job_env(adb: dict | None, socks_url: str) -> dict:
    if not adb:
        return {}
    env = {"PROWL_ADB_ENDPOINT": adb["endpoint"], "PROWL_ADB_MODE": adb["mode"],
           "PROWL_ADB_SERIAL": adb["serial"], "PROWL_ADB_SOCKS": socks_url,
           "ANDROID_SERIAL": adb["serial"]}
    real = os.environ.get("PROWL_ADB_REAL", "")
    if real:
        env["PROWL_ADB_REAL"] = real
    return env


def job_landlock(write_dirs: list, read_dirs: list = ()):
    """n2 (P78): the job's Landlock ruleset (landlock.py); .refusal refuses the job."""
    try:
        module = _sibling("landlock")
    except Exception as exc:  # noqa: BLE001 - a missing module must not open the gate
        mode = os.environ.get("PROBE_LANDLOCK", "best_effort").strip().lower().replace("-", "_")

        class _None:
            fd = None
            report = {"mode": mode, "abi": 0, "applied": False,
                      "reason": f"landlock module unavailable: {type(exc).__name__}"}
            refusal = "" if mode in ("off", "best_effort") else "Landlock is required but unavailable"

            def close(self) -> None:
                return None

        return _None()
    return module.prepare(write_dirs, read_dirs)


def _enforce_landlock(fence) -> None:
    """In the job's preexec_fn. best_effort swallows a failure; required raises."""
    if fence.fd is None:
        return
    try:
        _sibling("landlock").enforce(fence.fd)
    except OSError:
        if fence.report.get("mode") == "required":
            raise


def _landlock_summary(report: dict) -> dict:
    return {k: report[k] for k in ("mode", "abi", "applied", "reason", "read_write")
            if k in report}


def landlock_status() -> dict:
    try:
        return _sibling("landlock").status()
    except Exception as exc:  # noqa: BLE001 - report, never crash the self-report
        return {"mode": "unknown", "error": type(exc).__name__}


def run_script(script: str, timeout: float, proxy_url: str, ca_pem: str = "",
               *, command: str = "", socks_url: str = "", workspace: str = "",
               browser: bool = False, job_id: str = "", session_key: str = "",
               adb: dict | None = None) -> dict:
    """Run a Python probe (script) or a shell command (command) unprivileged.

    Without a workspace, in a fresh directory as PROBE_UID that is deleted
    afterwards. With one, in that workspace's persistent directory as its uid.
    """
    uid = gid = None
    if workspace:
        try:
            workdir, uid = open_workspace(workspace)
        except (ValueError, OSError) as exc:
            return {"ok": False, "error": f"workspace unavailable: {exc}",
                    "runner_identity": RUNNER_IDENTITY}
        gid = uid
        # Job files (script, CA, proxychains config) go in their own directory:
        # root can no longer write inside the workspace once the uid owns it.
        jobdir = tempfile.mkdtemp(prefix="job-")
    else:
        workdir = tempfile.mkdtemp(prefix="probe-")
        jobdir = workdir
    run_uid = uid if uid is not None else PROBE_UID
    run_gid = gid if gid is not None else PROBE_GID
    claimed = None
    if per_job_uids():
        claimed = _claim_uid(socks_url, uid)
        if claimed is None:
            _remove(jobdir)  # equals workdir unless a workspace is used
            return {"ok": False, "error": "runner busy (no free job uid)",
                    "runner_identity": RUNNER_IDENTITY}
        if uid is None:
            run_uid = run_gid = claimed
    job_tag = os.urandom(8).hex()
    dns_registered = False
    try:
        path = os.path.join(jobdir, "probe.py")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(script or "")
        # The CA file exists only when the job carries a CA, and the trust
        # variables below point at it only then: a variable naming a missing
        # or empty file makes curl, git and requests fail every TLS call.
        ca_path = os.path.join(jobdir, "proxy-ca.pem")
        if ca_pem:
            with open(ca_path, "w", encoding="ascii") as handle:
                handle.write(ca_pem)
        chains_path = os.path.join(jobdir, "proxychains.conf")
        chains = _proxychains_conf(socks_url) if socks_url else ""
        with open(chains_path, "w", encoding="ascii") as handle:
            handle.write(chains)
        # Files first, then their directory; the workspace already belongs to the uid.
        _give([path, *([ca_path] if ca_pem else []), chains_path, jobdir]
              + ([workdir] if workdir != jobdir and not workspace else []), run_uid, run_gid)
        # All TLS goes through probe-egress, which re-signs with its CA, so the
        # proxy CA is the only trust root a script needs. Each toolchain reads
        # a different variable.
        trust = {
            "SSL_CERT_FILE": ca_path, "REQUESTS_CA_BUNDLE": ca_path,
            "CURL_CA_BUNDLE": ca_path, "NODE_EXTRA_CA_CERTS": ca_path,
            "GIT_SSL_CAINFO": ca_path,
        } if ca_pem and os.path.getsize(ca_path) > 0 else {}
        env = {**trust,
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": workdir,
            "PYTHONDONTWRITEBYTECODE": "1",
            "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url, "ALL_PROXY": proxy_url,
            "http_proxy": proxy_url, "https_proxy": proxy_url, "all_proxy": proxy_url,
            "NO_PROXY": "", "no_proxy": "",
            # For tools that ignore the proxy variables (ffuf -x, sqlmap --proxy).
            "PROBE_PROXY": proxy_url,
            # Raw TCP (nmap -sT -Pn, nc, protocol clients): prefix with proxychains4.
            **({"PROBE_SOCKS": socks_url, "PROXYCHAINS_CONF_FILE": chains_path} if chains else {}),
            "TERM": "dumb",
            # Lets the reaper find this job's processes where they share a uid
            # with other jobs (per-session workers). Not a secret.
            "PROBE_JOB_TAG": job_tag,
            # Playwright's Chromium lives in the image, not in the job's HOME.
            **{name: os.environ[name] for name in ("PLAYWRIGHT_BROWSERS_PATH", "PROWL_CHROMIUM_PATH")
               if os.environ.get(name)},
            **adb_job_env(adb, socks_url),
        }
        if adb:
            # The pinned adb shim comes first: it only talks to probe-egress's
            # broker through this job's SOCKS credential (T57).
            env["PATH"] = f"{ADB_SHIM_DIR}:{env['PATH']}"
        argv = [SHELL, "-c", command] if command else [sys.executable, "-I", path]
        # Reap by uid when the job has one of its own (or its workspace's);
        # else by tag (workers run every job as their own uid).
        own_uid = run_uid if (os.getuid() == 0 and run_uid != os.getuid()) else None
        reap_by = (own_uid, job_tag)
        # n2: resolve through the pinning stub as this job (or refuse).
        if DNS_PIN:
            why = dns_pin_refusal()
            creds = _socks_parts(socks_url) if not why else {}
            if not why and not creds:
                why = "DNS pinning needs the job's SOCKS credential"
            if why:
                return {"ok": False, "error": why, "dns_pin": dns_pin_status(),
                        "runner_identity": RUNNER_IDENTITY}
            dns_register(run_uid, job_tag, creds)
            dns_registered = True
        # n2 (P78): Landlock, built here so a failure is known before the job
        # starts; the job may write only its own workspace.
        fence = job_landlock([workdir], [] if jobdir == workdir else [jobdir])
        if fence.refusal:
            return {"ok": False, "error": fence.refusal, "landlock": fence.report,
                    "runner_identity": RUNNER_IDENTITY}
        if fence.fd is not None:
            env["TMPDIR"] = workdir
        try:
            process = subprocess.Popen(  # noqa: S603 - isolated container, unprivileged uid
                argv, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=(fence.fd,) if fence.fd is not None else (),
                preexec_fn=lambda: (_drop_privileges(run_uid, run_gid, browser and not command,
                                                     cwd=workdir),
                                    _enforce_landlock(fence)),
            )
        except subprocess.SubprocessError as exc:
            return {"ok": False, "error": f"job could not start: {exc}"[:300],
                    "landlock": fence.report, "runner_identity": RUNNER_IDENTITY}
        finally:
            fence.close()
        if not _register_proc(job_id, session_key, process, reap_by):
            _kill(process, reap_by)
        # Leftovers of a finished job (nohup'd / daemonized children): a job
        # with a uid of its own, or a worker job (by tag), is reaped once its
        # main process exits; until then a child holding the output pipe
        # would keep communicate() waiting for the whole timeout. A workspace
        # uid is shared by the task's jobs and is left alone.
        if claimed is not None and claimed != uid:
            leftover_by = {"uid": claimed}
        elif own_uid is None and WORKER_MODE:
            leftover_by = {"uid": os.getuid(), "env_tag": job_tag}
        else:
            leftover_by = None
        reaped = {"killed": 0, "error": ""}
        finished = threading.Event()

        def _count(out: dict) -> None:
            reaped["killed"] += out["killed"]
            if out.get("error"):
                reaped["error"] = out["error"]

        def _reap_after_exit() -> None:
            try:
                process.wait()
            except Exception:  # noqa: BLE001 - best effort
                return
            if not finished.wait(0.5):
                _count(reap(**leftover_by))

        watcher = None
        if leftover_by is not None:
            watcher = threading.Thread(target=_reap_after_exit, daemon=True, name="job-reaper")
            watcher.start()
        try:
            stdout, stderr = process.communicate(timeout=timeout + 2)
        except subprocess.TimeoutExpired:
            # Without the reap, a setsid'd child still holding the output
            # pipe kept this second communicate() waiting forever.
            _kill(process, reap_by)
            finished.set()
            process.communicate()
            _forget_proc(job_id)
            return {"ok": False, "error": f"probe timed out after {timeout}s",
                    "runner_identity": RUNNER_IDENTITY}
        finished.set()
        if watcher is not None:
            watcher.join(10)
            _count(reap(**leftover_by))
        if _forget_proc(job_id):
            return {"ok": False, "cancelled": True, "exit_code": process.returncode,
                    "error": "job cancelled by the kill switch",
                    "stdout": stdout.decode("utf-8", "replace")[:MAX_OUTPUT],
                    "stderr": stderr.decode("utf-8", "replace")[:2000],
                    "runner_identity": RUNNER_IDENTITY}
        # s2: leftovers that could not be confirmed gone fail the job.
        reap_failed = {"reap_error": reaped["error"],
                       "error": "job finished but its leftover processes could not be "
                                "confirmed gone: " + reaped["error"]} if reaped["error"] else {}
        return {
            "ok": process.returncode == 0 and not reaped["error"],
            "exit_code": process.returncode,
            "landlock": _landlock_summary(fence.report),
            "stdout": stdout.decode("utf-8", "replace")[:MAX_OUTPUT],
            "stderr": stderr.decode("utf-8", "replace")[:2000],
            "runner_identity": RUNNER_IDENTITY,
            **reap_failed,
            **({"reaped_processes": reaped["killed"]} if reaped["killed"] else {}),
            **({"workspace": workspace, "workspace_bytes": _dir_bytes(workdir, run_uid),
                "workspace_snapshot": snapshot_workspace(workdir, run_uid)}
               if workspace else {}),
        }
    finally:
        if dns_registered:
            dns_unregister(run_uid, job_tag)
        if claimed is not None and claimed != uid:
            _release_uid(claimed)
        _remove(jobdir)  # the workspace (if any) stays; the per-job files do not


# --- interactive PTY shells (n5, E64) ----------------------------------------
# A shell is a long-lived job on its own pseudo-terminal: same per-job uid
# (shared runner) or env tag (workers), limits, proxy variables, CA and
# proxychains config as a one-shot sandbox_shell job. It is registered as a
# job, so /cancel by job id or session key (kill switch, emergency stop,
# session delete) kills and reaps it like any other job. pty_shell.py keeps
# the output ring, caps and idle timeout.
_pty_manager = None
_pty_lock = threading.Lock()


def _spawn_pty_shell(req: dict):
    """Start an interactive shell on a new pty as the job's uid."""
    import fcntl
    import struct
    import termios

    mod = _sibling("pty_shell")
    proxy_url = str(req.get("proxy_url") or "")
    ca_pem = str(req.get("ca_pem") or "")
    socks_url = str(req.get("socks_url") or "")
    job_id = str(req.get("job_id") or "")
    session_key = str(req.get("session_key") or "")
    if not proxy_url or (ca_pem and not ca_pem.startswith("-----BEGIN CERTIFICATE-----")):
        raise ValueError("invalid shell job")
    workdir = tempfile.mkdtemp(prefix="pty-")
    claimed = _claim_uid(socks_url) if per_job_uids() else None
    if per_job_uids() and claimed is None:
        _remove(workdir)
        raise OSError("runner busy (no free job uid)")
    run_uid = run_gid = claimed if claimed is not None else PROBE_UID
    if claimed is None:
        run_gid = PROBE_GID
    job_tag = os.urandom(8).hex()
    master = slave = -1
    try:
        ca_path = os.path.join(workdir, ".proxy-ca.pem")
        if ca_pem:
            with open(ca_path, "w", encoding="ascii") as handle:
                handle.write(ca_pem)
        chains_path = os.path.join(workdir, ".proxychains.conf")
        chains = _proxychains_conf(socks_url) if socks_url else ""
        with open(chains_path, "w", encoding="ascii") as handle:
            handle.write(chains)
        _give([*([ca_path] if ca_pem else []), chains_path, workdir], run_uid, run_gid)
        trust = {
            "SSL_CERT_FILE": ca_path, "REQUESTS_CA_BUNDLE": ca_path,
            "CURL_CA_BUNDLE": ca_path, "NODE_EXTRA_CA_CERTS": ca_path,
            "GIT_SSL_CAINFO": ca_path,
        } if ca_pem else {}
        env = {**trust,
               "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": workdir,
               "PYTHONDONTWRITEBYTECODE": "1",
               "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url, "ALL_PROXY": proxy_url,
               "http_proxy": proxy_url, "https_proxy": proxy_url, "all_proxy": proxy_url,
               "NO_PROXY": "", "no_proxy": "", "PROBE_PROXY": proxy_url,
               **({"PROBE_SOCKS": socks_url, "PROXYCHAINS_CONF_FILE": chains_path} if chains else {}),
               "TERM": "dumb", "PS1": "$ ", "HISTFILE": "/dev/null",
               "PROBE_JOB_TAG": job_tag}
        master, slave = os.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
        if os.getuid() == 0:
            os.fchown(slave, run_uid, -1)  # /dev/tty must be usable by the job uid

        if DNS_PIN:
            why = dns_pin_refusal()
            creds = _socks_parts(socks_url) if not why else {}
            if not why and not creds:
                why = "DNS pinning needs the job's SOCKS credential"
            if why:
                raise OSError(why)
        fence = job_landlock([workdir])
        if fence.refusal:
            raise OSError(fence.refusal)
        if fence.fd is not None:
            env["TMPDIR"] = workdir

        def preexec() -> None:
            _drop_privileges(run_uid, run_gid, cwd=workdir)
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            _enforce_landlock(fence)

        argv = [SHELL, "--noprofile", "--norc", "-i"] if SHELL.endswith("bash") else [SHELL, "-i"]
        try:
            process = subprocess.Popen(  # noqa: S603 - isolated container, unprivileged uid
                argv, env=env, stdin=slave, stdout=slave, stderr=slave, close_fds=True,
                pass_fds=(fence.fd,) if fence.fd is not None else (), preexec_fn=preexec)
        finally:
            fence.close()
    except BaseException:
        for fd in (master, slave):
            if fd >= 0:
                os.close(fd)
        if claimed is not None:
            _release_uid(claimed)
        _remove(workdir)
        raise
    os.close(slave)
    if DNS_PIN:
        dns_register(run_uid, job_tag, creds)
    own_uid = run_uid if (os.getuid() == 0 and run_uid != os.getuid()) else None
    reap_by = (own_uid, job_tag)
    if not _register_proc(job_id, session_key, process, reap_by):
        _kill(process, reap_by)
    state = {"done": False, "killed": 0}
    done_lock = threading.Lock()

    def terminate() -> dict:
        with done_lock:
            if state["done"]:
                return {"killed": state["killed"]}
            state["done"] = True
        _kill(process, reap_by)
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            pass
        out: dict = {"killed": 0}
        if own_uid is not None:
            out = reap(uid=own_uid)
        elif WORKER_MODE:
            out = reap(uid=os.getuid(), env_tag=job_tag)
        killed = out["killed"]
        state["killed"] = killed
        try:
            os.close(master)
        except OSError:
            pass
        _forget_proc(job_id)
        dns_unregister(run_uid, job_tag)
        if claimed is not None:
            _release_uid(claimed)  # kept reserved if the reap failed (s2)
        _remove(workdir)
        return {"killed": killed, **({"reap_error": out["error"]} if out.get("error") else {})}

    return mod.Spawned(master, process.pid, terminate, process.poll)


def pty_shells():
    """The runner's shell manager (created on first use)."""
    global _pty_manager
    with _pty_lock:
        if _pty_manager is None:
            mod = _sibling("pty_shell")
            _pty_manager = mod.ShellManager(_spawn_pty_shell)
            _pty_manager.start_reaper()
        return _pty_manager


SHELL_OPS = ("open", "send", "read", "close", "list")


def shell_op(op: str, req: dict) -> tuple:
    """(status, payload) for one /shell/<op> request on this runner."""
    mod = _sibling("pty_shell")
    manager = pty_shells()
    shell_id = str(req.get("shell_id") or req.get("job_id") or "")
    key = str(req.get("session_key") or "")
    if not mod.SESSION_KEY.match(key):
        return 400, {"error": "invalid session key"}
    try:
        if op == "open":
            return 200, manager.open(shell_id, key, req, name=str(req.get("name") or ""))
        if op == "send":
            return 200, manager.send(shell_id, key, str(req.get("text") or ""),
                                     enter=bool(req.get("enter", True)))
        if op == "read":
            return 200, manager.read(shell_id, key, wait_ms=int(req.get("wait_ms") or 0),
                                     max_bytes=int(req.get("max_bytes") or 16384),
                                     strip=bool(req.get("strip_ansi", True)))
        if op == "close":
            return 200, manager.close(shell_id, key)
        if op == "list":
            return 200, {"ok": True, "shells": manager.list(key)}
    except mod.ShellError as exc:
        return exc.status, {"ok": False, "error": exc.message}
    except (TypeError, ValueError):
        return 400, {"ok": False, "error": "invalid shell request"}
    except Exception as exc:  # noqa: BLE001 - answer, never drop the connection
        print(f"probe-runner: shell {op} failed: {type(exc).__name__}: {exc}",
              file=sys.stderr, flush=True)
        return 500, {"ok": False, "error": f"shell {op} failed ({type(exc).__name__})"}
    return 404, {"error": "not found"}


class Handler(BaseHTTPRequestHandler):
    server_version = "probe-runner"

    def log_message(self, *_args) -> None:
        return

    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/identity":
            self._json(200, {"ok": True, "runner_identity": RUNNER_IDENTITY,
                             "landlock": landlock_status(), "dns_pin": dns_pin_status()})
            return
        if self.path == "/backend":
            if not self._authorized():
                return
            manager = containers()
            with _procs_lock:
                running = len(_procs)
            self._json(200, {"ok": True, "backend": SANDBOX_BACKEND, "worker_mode": WORKER_MODE,
                             "running_jobs": running, "landlock": landlock_status(),
                             "dns_pin": dns_pin_status(),
                             **({"containers": manager.status()} if manager else {}),
                             "mcp_bridges": sorted("/".join(k) for k in _mcp_bridges)})
            return
        self._json(200 if self.path == "/healthz" else 404, {"ok": self.path == "/healthz"})

    def _authorized(self) -> bool:
        supplied = self.headers.get("Authorization", "")
        if not token_ok(supplied):
            self._json(401, {"error": "unauthorized"})
            return False
        return True

    def _body(self, limit: int = 64_000):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > limit:
            self._json(413, {"error": "bad request size"})
            return None
        try:
            return json.loads(self.rfile.read(length))
        except ValueError:
            self._json(400, {"error": "invalid JSON"})
            return None

    def _cancel(self) -> None:
        req = self._body()
        if not isinstance(req, dict):
            if req is not None:
                self._json(400, {"error": "invalid cancel"})
            return
        job_ids = [str(j) for j in req.get("job_ids") or []][:500]
        keys = [str(k) for k in req.get("session_keys") or []][:100]
        killed = cancel_jobs(job_ids, keys)
        if _pty_manager is not None:
            # A shell is a job: its process group was killed above; this ends
            # its record, closes the pty and reaps whatever it left behind.
            _pty_manager.close_ids(job_ids, reason="cancelled")
            for key in keys:
                _pty_manager.close_session(key, reason="session stopped")
        ended = []
        manager = containers()
        if manager is not None:
            try:
                killed += manager.cancel(job_ids, keys)
                if req.get("end_session"):
                    ended = [k for k in keys if manager.end(k)]
            except Exception as exc:  # docker errors must not hide the local kill
                self._json(200, {"ok": False, "killed": killed, "error": str(exc)[:200]})
                return
        if req.get("end_session"):
            for key in keys:
                for name in [n for (k, n) in list(_mcp_bridges) if k == key]:
                    bridge = _mcp_bridges.pop((key, name), None)
                    if bridge is not None:
                        bridge.close()
        self._json(200, {"ok": True, "killed": killed, "ended_sessions": ended})

    def _mcp(self) -> None:
        parts = self.path.strip("/").split("/")
        if len(parts) == 2 and parts[1] == "start":
            req = self._body()
            if not isinstance(req, dict):
                return
            self._json(*mcp_start(str(req.get("session_key") or ""), req.get("profile") or {}))
            return
        if len(parts) != 3:
            self._json(404, {"error": "not found"})
            return
        key, name = parts[1], parts[2]
        bridge = _mcp_bridges.get((key, name))
        if bridge is None:
            self._json(404, {"error": "MCP server not started for this session"})
            return
        body = self._body(1_000_000)
        if body is None:
            return
        manager = containers()
        if manager is not None:
            manager.touch_mcp(key, name)  # idle reaping counts from the last call
        try:
            reply = bridge.handle(body, timeout=60)
        except Exception as exc:
            self._json(502, {"error": f"bridge: {exc}"[:200]})
            return
        if reply is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._json(200, reply)

    def _shell(self) -> None:
        op = self.path[len("/shell/"):].strip("/")
        if op not in SHELL_OPS:
            self._json(404, {"error": "not found"})
            return
        req = self._body(32_000)
        if not isinstance(req, dict):
            if req is not None:
                self._json(400, {"error": "invalid shell request"})
            return
        manager = containers()
        if manager is not None:
            # Per-session worker: the shell lives in the session's container.
            key = str(req.get("session_key") or "")
            if not _WORKSPACE_ID.match(key):
                self._json(400, {"error": "invalid session key"})
                return
            try:
                self._json(200, manager.forward(key, f"/shell/{op}", req, 45))
            except Exception as exc:
                self._json(502, {"ok": False, "error": f"sandbox worker unavailable: {exc}"[:300]})
            return
        self._json(*shell_op(op, req))

    def do_POST(self) -> None:
        if self.path == "/cancel":
            if self._authorized():
                self._cancel()
            return
        if self.path.startswith("/mcp/"):
            if self._authorized():
                self._mcp()
            return
        if self.path.startswith("/shell/"):
            if self._authorized():
                self._shell()
            return
        if self.path != "/run":
            self._json(404, {"error": "not found"})
            return
        if not self._authorized():
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_SCRIPT_BYTES + 4096:
            self._json(413, {"error": "bad request size"})
            return
        try:
            req = json.loads(self.rfile.read(length))
            command = str(req.get("command") or "")
            script = "" if command else str(req["script"])
            proxy_url = str(req["proxy_url"])
            browser = bool(req.get("browser")) and not command
            ceiling = MAX_SHELL_TIMEOUT if command or browser else MAX_TIMEOUT
            timeout = max(3.0, min(float(req.get("timeout_sec") or 20), ceiling))
            ca_pem = str(req.get("ca_pem") or "")
            socks_url = str(req.get("socks_url") or "")
            workspace = str(req.get("workspace") or "")
            job_id = str(req.get("job_id") or "")
            session_key = str(req.get("session_key") or "")
            if job_id and not _JOB_ID.match(job_id):
                raise ValueError("invalid job id")
            if session_key and not _WORKSPACE_ID.match(session_key):
                raise ValueError("invalid session key")
            adb = parse_adb(req.get("adb"))
        except (ValueError, KeyError, TypeError):
            self._json(400, {"error": "invalid job"})
            return
        if len(command.encode()) > MAX_COMMAND_BYTES:
            self._json(413, {"error": "command too long"})
            return
        if ca_pem and not ca_pem.startswith("-----BEGIN CERTIFICATE-----"):
            self._json(400, {"error": "invalid CA certificate"})
            return
        manager = containers()
        if manager is not None:
            # Per-session worker container: same job, same proxy credential.
            # A job without a session (self-test, API probes) goes to a shared
            # "unscoped" worker: model-written code never runs in the
            # dispatcher, which holds the Docker socket / the Pod-creating
            # ServiceAccount token.
            # Sessionless jobs come from any organization (self-test, API
            # probes): each gets a fresh one-shot worker, removed afterwards,
            # so no two of them ever share a container or its uid.
            key = session_key or f"{UNSCOPED_SESSION_KEY}-{os.urandom(4).hex()}"
            try:
                result = manager.run(key, req, timeout)
            except Exception as exc:
                result = {"ok": False, "error": f"sandbox worker unavailable: {exc}"[:300],
                          "runner_identity": RUNNER_IDENTITY}
            finally:
                if not session_key:
                    try:
                        manager.end(key)
                    except Exception:  # the reaper removes it as an orphan
                        pass
            self._json(200, result)
            return
        if not _slots.acquire(timeout=30):
            self._json(503, {"error": "runner busy"})
            return
        try:
            self._json(200, run_script(script, timeout, proxy_url, ca_pem, command=command,
                                       socks_url=socks_url, workspace=workspace,
                                       browser=browser, job_id=job_id, session_key=session_key,
                                       adb=adb))
        finally:
            _slots.release()


def mcp_start(session_key: str, profile: dict) -> tuple:
    """Start a task-scoped stdio MCP container and its bridge (docker / kubernetes)."""
    manager = containers()
    if manager is None:
        return 409, {"error": "MCP containers need PROBE_SANDBOX_BACKEND=docker or kubernetes"}
    name = str(profile.get("name") or "")
    if not _WORKSPACE_ID.match(session_key) or not MCP_NAME.match(name) or not profile.get("image"):
        return 400, {"error": "invalid MCP profile"}
    with _mcp_lock:
        if (session_key, name) in _mcp_bridges and not _mcp_bridges[(session_key, name)].closed:
            return 200, {"ok": True, "started": False}
        bridge_mod = _sibling("mcp_bridge")
        try:
            _container_id, stream = manager.start_mcp(session_key, profile)
        except Exception as exc:
            return 502, {"error": f"MCP container failed: {exc}"[:300]}
        key = (session_key, name)
        # docker hands back the raw attach socket; kubernetes a ready channel.
        channel = stream if hasattr(stream, "readline") else bridge_mod.DockerAttachChannel(stream)
        _mcp_bridges[key] = bridge_mod.StdioBridge(
            channel, on_close=lambda: _mcp_bridges.pop(key, None))
    return 200, {"ok": True, "started": True}


def token_ok(authorization: str) -> bool:
    """Bearer token check: plaintext (runner/dispatcher) or SHA-256 (worker)."""
    if RUNNER_TOKEN_SHA256:
        supplied = authorization[7:] if authorization.startswith("Bearer ") else ""
        digest = hashlib.sha256(supplied.encode()).hexdigest()
        return bool(supplied) and hmac.compare_digest(digest.encode(), RUNNER_TOKEN_SHA256.encode())
    return bool(RUNNER_TOKEN) and hmac.compare_digest(authorization.encode(), f"Bearer {RUNNER_TOKEN}".encode())


def make_undumpable() -> bool:
    """PR_SET_DUMPABLE 0: processes of the same uid (jobs in a per-session
    worker) can no longer read this server's /proc/<pid>/environ, mem or
    fds, nor ptrace it. Jobs regain dumpability at their own execve."""
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(4, 0, 0, 0, 0) == 0  # PR_SET_DUMPABLE = 4
    except (OSError, AttributeError):
        return False


def unexpanded_shell_text(value: str) -> bool:
    """True for a token that still holds "$(", "${" or a backtick: a line such as
    TOKEN=$(openssl rand -hex 32) copied into .env, which compose never runs."""
    return "$(" in value or "${" in value or "`" in value


def main() -> None:
    if unexpanded_shell_text(RUNNER_TOKEN):
        sys.exit("PROBE_RUNNER_TOKEN holds an unexpanded shell command or variable; "
                 "run `openssl rand -hex 32` in a shell and paste its output")
    if RUNNER_TOKEN_SHA256:
        if not re.fullmatch(r"[0-9a-f]{64}", RUNNER_TOKEN_SHA256):
            sys.exit("PROBE_RUNNER_TOKEN_SHA256 must be a hex SHA-256")
    elif len(RUNNER_TOKEN) < 24:
        sys.exit("PROBE_RUNNER_TOKEN must be at least 24 characters")
    if not make_undumpable():
        print("probe-runner: PR_SET_DUMPABLE failed", file=sys.stderr, flush=True)
    if WORKER_MODE:
        # Jobs get a constructed env; nothing secret stays in ours either.
        os.environ.pop("PROBE_RUNNER_TOKEN", None)
        os.environ.pop("PROBE_RUNNER_TOKEN_SHA256", None)
    start_dns_pin()
    start_transparent()
    manager = containers()
    if manager is not None:
        manager.reap()  # orphans from a previous dispatcher
        manager.start_reaper()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
