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
import os
import queue
import resource
import secrets
import shutil
import signal
import subprocess
from typing import Optional
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RUNNER_TOKEN = os.environ.get("PROBE_RUNNER_TOKEN", "")
PORT = int(os.environ.get("PROBE_RUNNER_PORT", "8000"))
PROBE_UID = int(os.environ.get("PROBE_UID", "65534"))
PROBE_GID = int(os.environ.get("PROBE_GID", "65534"))
MAX_CONCURRENT = int(os.environ.get("PROBE_MAX_CONCURRENT", "4"))
MAX_SCRIPT_BYTES = 200_000
MAX_OUTPUT = 20_000
MAX_TIMEOUT = 45.0
MAX_SHELL_TIMEOUT = 120.0
MAX_SCANNER_TIMEOUT = float(os.environ.get("PROBE_MAX_SCANNER_TIMEOUT", "600"))
MAX_COMMAND_BYTES = 8000
SHELL = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"

_slots = threading.BoundedSemaphore(MAX_CONCURRENT)
# Headless Chromium is the memory-heavy job type. Two at once (plus shell
# jobs) can exhaust the container's memory, killing every job in flight.
MAX_BROWSER_JOBS = max(1, int(os.environ.get("PROBE_MAX_BROWSER_JOBS", "1")))
_browser_slots = threading.BoundedSemaphore(MAX_BROWSER_JOBS)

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


def _limits(browser: bool = False, cpu: int = 150) -> None:
    if browser:
        # Chromium reserves far more address space than it uses and runs many
        # threads; the container's memory and pids limits bound it instead.
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_NOFILE, (2048, 2048))
        resource.setrlimit(resource.RLIMIT_NPROC, (400, 400))
        # Its shared memory is files in /tmp (--disable-dev-shm-usage). One past
        # the limit kills it with SIGXFSZ, which 16 MB did on larger pages; the
        # size of the /tmp tmpfs bounds the total.
        resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024,) * 2)
    else:
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
        resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
        resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _drop_privileges(uid: int = PROBE_UID, gid: int = PROBE_GID, browser: bool = False,
                     cwd: str = "", cpu: int = 150) -> None:
    os.setsid()
    _limits(browser, cpu)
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


def run_script(script: str, timeout: float, proxy_url: str, ca_pem: str = "",
               *, command: str = "", socks_url: str = "", workspace: str = "",
               browser: bool = False) -> dict:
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
    try:
        path = os.path.join(jobdir, "probe.py")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(script or "")
        ca_path = os.path.join(jobdir, "proxy-ca.pem")
        with open(ca_path, "w", encoding="ascii") as handle:
            handle.write(ca_pem)
        chains_path = os.path.join(jobdir, "proxychains.conf")
        chains = _proxychains_conf(socks_url) if socks_url else ""
        with open(chains_path, "w", encoding="ascii") as handle:
            handle.write(chains)
        # Files first, then their directory; the workspace already belongs to the uid.
        _give([path, ca_path, chains_path, jobdir]
              + ([workdir] if workdir != jobdir and not workspace else []), run_uid, run_gid)
        # All TLS goes through probe-egress, which re-signs with its CA, so the
        # proxy CA is the only trust root a script needs. Each toolchain reads
        # a different variable.
        trust = {
            "SSL_CERT_FILE": ca_path, "REQUESTS_CA_BUNDLE": ca_path,
            "CURL_CA_BUNDLE": ca_path, "NODE_EXTRA_CA_CERTS": ca_path,
            "GIT_SSL_CAINFO": ca_path,
        } if ca_pem else {}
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
            # Playwright's Chromium lives in the image, not in the job's HOME.
            **{name: os.environ[name] for name in ("PLAYWRIGHT_BROWSERS_PATH", "PROWL_CHROMIUM_PATH")
               if os.environ.get(name)},
        }
        argv = [SHELL, "-c", command] if command else [sys.executable, "-I", path]
        process = subprocess.Popen(  # noqa: S603 - isolated container, unprivileged uid
            argv, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=lambda: _drop_privileges(run_uid, run_gid, browser and not command,
                                                cwd=workdir),
        )
        try:
            stdout, stderr = process.communicate(timeout=timeout + 2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                process.kill()
            process.communicate()
            return {"ok": False, "error": f"probe timed out after {timeout}s",
                    "runner_identity": RUNNER_IDENTITY}
        return {
            "ok": process.returncode == 0,
            "exit_code": process.returncode,
            "stdout": stdout.decode("utf-8", "replace")[:MAX_OUTPUT],
            "stderr": stderr.decode("utf-8", "replace")[:2000],
            "runner_identity": RUNNER_IDENTITY,
            **({"workspace": workspace, "workspace_bytes": _dir_bytes(workdir, run_uid)}
               if workspace else {}),
        }
    finally:
        _remove(jobdir)  # the workspace (if any) stays; the per-job files do not


# --------------------------------------------------------------------------
# live browser: a person drives a page through a script that stays running
# --------------------------------------------------------------------------

MAX_LIVE_TIMEOUT = float(os.environ.get("PROBE_MAX_LIVE_TIMEOUT", "900"))
# A page that is no longer being looked at asks for no more pictures.
LIVE_IDLE = float(os.environ.get("PROBE_LIVE_IDLE", "120"))
MAX_LIVE_LINE = 4 * 1024 * 1024
_LIVE_ID = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


class LiveError(Exception):
    pass


class Live:
    """One running script that answers one JSON line with one JSON line.

    Holds a browser slot and a job slot until it ends. What passes through it
    (typed passwords, pictures of pages) is not logged or kept.
    """

    def __init__(self, script: str, timeout: float, proxy_url: str, ca_pem: str):
        self.id = secrets.token_urlsafe(24)
        self._ask = threading.Lock()
        self._close = threading.Lock()
        self._closed = False
        self._lines: queue.Queue = queue.Queue(maxsize=4)
        self.deadline = time.monotonic() + timeout
        self.last = time.monotonic()
        self.dir = tempfile.mkdtemp(prefix="live-")
        try:
            path = os.path.join(self.dir, "probe.py")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(script)
            ca_path = os.path.join(self.dir, "proxy-ca.pem")
            with open(ca_path, "w", encoding="ascii") as handle:
                handle.write(ca_pem)
            _give([path, ca_path, self.dir], PROBE_UID, PROBE_GID)
            env = {
                "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": self.dir,
                "PYTHONDONTWRITEBYTECODE": "1",
                "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url, "ALL_PROXY": proxy_url,
                "NO_PROXY": "", "no_proxy": "",
                **{name: os.environ[name]
                   for name in ("PLAYWRIGHT_BROWSERS_PATH", "PROWL_CHROMIUM_PATH")
                   if os.environ.get(name)},
            }
            self.process = subprocess.Popen(  # noqa: S603 - isolated container, unprivileged uid
                [sys.executable, "-I", path], env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                preexec_fn=lambda: _drop_privileges(browser=True, cwd=self.dir,
                                                    cpu=int(MAX_LIVE_TIMEOUT)),
            )
        except BaseException:
            _remove(self.dir)
            raise
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._watch, daemon=True).start()

    def _read(self) -> None:
        while True:
            line = self.process.stdout.readline(MAX_LIVE_LINE)
            try:
                # Nobody reads the last one if the script was ended by the watch.
                self._lines.put(line, timeout=60)
            except queue.Full:
                return
            if not line:
                return

    def _watch(self) -> None:
        while not self._closed:
            now = time.monotonic()
            if (now > self.deadline or now - self.last > LIVE_IDLE
                    or self.process.poll() is not None):
                self.close()
                return
            time.sleep(1)

    def ask(self, message: dict, timeout: float = 45.0) -> dict:
        with self._ask:
            if self._closed:
                raise LiveError("the browser was closed")
            self.last = time.monotonic()
            try:
                self.process.stdin.write(json.dumps(message).encode() + b"\n")
                self.process.stdin.flush()
                line = self._lines.get(timeout=timeout)
                reply = json.loads(line) if line else None
            except (OSError, ValueError, queue.Empty):
                reply = None
            self.last = time.monotonic()
        if not isinstance(reply, dict):
            # A late answer would be taken for the next one.
            self.close()
            raise LiveError("the browser stopped answering")
        return reply

    def close(self) -> None:
        with self._close:
            if self._closed:
                return
            self._closed = True
        _live.pop(self.id, None)
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except OSError:
            self.process.kill()
        self.process.wait()
        _remove(self.dir)
        _slots.release()
        _browser_slots.release()


_live: dict = {}


def start_live(script: str, timeout: float, proxy_url: str, ca_pem: str) -> Live:
    if not _browser_slots.acquire(timeout=20):
        raise LiveError("runner busy: another browser is open")
    if not _slots.acquire(timeout=20):
        _browser_slots.release()
        raise LiveError("runner busy")
    try:
        live = Live(script, timeout, proxy_url, ca_pem)
    except BaseException:
        _slots.release()
        _browser_slots.release()
        raise
    _live[live.id] = live
    return live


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
            self._json(200, {"ok": True, "runner_identity": RUNNER_IDENTITY})
            return
        self._json(200 if self.path == "/healthz" else 404, {"ok": self.path == "/healthz"})

    def _live(self, req: dict) -> None:
        parts = self.path.strip("/").split("/")
        if len(parts) == 1:
            try:
                script, proxy_url = str(req["script"]), str(req["proxy_url"])
                ca_pem = str(req.get("ca_pem") or "")
                timeout = max(30.0, min(float(req.get("timeout_sec") or 600), MAX_LIVE_TIMEOUT))
            except (ValueError, KeyError, TypeError):
                self._json(400, {"error": "invalid job"})
                return
            try:
                self._json(200, {"id": start_live(script, timeout, proxy_url, ca_pem).id})
            except (LiveError, OSError) as exc:
                self._json(503, {"error": str(exc)})
            return
        live = _live.get(parts[1]) if _LIVE_ID.match(parts[1]) else None
        ending = parts[2:] == ["end"]
        if live is None or (parts[2:] and not ending):
            self._json(404, {"error": "no such browser"})
            return
        try:
            self._json(200, live.ask(req))
        except LiveError as exc:
            self._json(409, {"error": str(exc)})
        finally:
            if ending:
                live.close()

    def do_POST(self) -> None:
        live = self.path == "/live" or self.path.startswith("/live/")
        if self.path != "/run" and not live:
            self._json(404, {"error": "not found"})
            return
        supplied = self.headers.get("Authorization", "")
        if not hmac.compare_digest(supplied.encode(), f"Bearer {RUNNER_TOKEN}".encode()):
            self._json(401, {"error": "unauthorized"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_SCRIPT_BYTES + 4096:
            self._json(413, {"error": "bad request size"})
            return
        if live:
            try:
                req = json.loads(self.rfile.read(length))
            except ValueError:
                req = None
            if not isinstance(req, dict):
                self._json(400, {"error": "invalid job"})
                return
            self._live(req)
            return
        try:
            req = json.loads(self.rfile.read(length))
            command = str(req.get("command") or "")
            script = "" if command else str(req["script"])
            proxy_url = str(req["proxy_url"])
            browser = bool(req.get("browser")) and not command
            scanner = bool(req.get("scanner")) and bool(command)
            ceiling = (MAX_SCANNER_TIMEOUT if scanner
                       else MAX_SHELL_TIMEOUT if command or browser else MAX_TIMEOUT)
            timeout = max(3.0, min(float(req.get("timeout_sec") or 20), ceiling))
            ca_pem = str(req.get("ca_pem") or "")
            socks_url = str(req.get("socks_url") or "")
            workspace = str(req.get("workspace") or "")
        except (ValueError, KeyError, TypeError):
            self._json(400, {"error": "invalid job"})
            return
        if len(command.encode()) > MAX_COMMAND_BYTES:
            self._json(413, {"error": "command too long"})
            return
        if ca_pem and not ca_pem.startswith("-----BEGIN CERTIFICATE-----"):
            self._json(400, {"error": "invalid CA certificate"})
            return
        if browser and not _browser_slots.acquire(timeout=60):
            self._json(503, {"error": "runner busy", "detail": "a browser job is already running"})
            return
        if not _slots.acquire(timeout=30):
            if browser:
                _browser_slots.release()
            self._json(503, {"error": "runner busy"})
            return
        try:
            self._json(200, run_script(script, timeout, proxy_url, ca_pem, command=command,
                                       socks_url=socks_url, workspace=workspace,
                                       browser=browser))
        finally:
            _slots.release()
            if browser:
                _browser_slots.release()


def main() -> None:
    if len(RUNNER_TOKEN) < 24:
        sys.exit("PROBE_RUNNER_TOKEN must be at least 24 characters")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
