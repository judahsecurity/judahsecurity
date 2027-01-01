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
import resource
import shutil
import signal
import subprocess
from typing import Optional
import sys
import tempfile
import threading
import queue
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
# A person may drive David's browser for this long (one job).
MAX_LIVE_TIMEOUT = 900.0
MAX_ASK_BYTES = 64 * 1024
# Writable memory each process of a shell command may allocate.
SHELL_DATA_BYTES = 768 * 1024 * 1024
# Go collects garbage harder near this, so nuclei can index every template
# (about 1.1 GB otherwise) and stay under SHELL_DATA_BYTES.
SHELL_GOMEMLIMIT = "600MiB"
# Runs David's browser steps; built from david/crates/david-browser.
DAVID_BROWSER = os.environ.get("DAVID_BROWSER_PATH", "/usr/local/bin/david-browser")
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
_LIVE_ID = re.compile(r"^[A-Za-z0-9_-]{24,64}$")
# Browsers a person drives now: id to (process, frames, lock). The id is a
# secret that only the caller of the job knows.
_live: dict = {}
_live_lock = threading.Lock()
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
    "nc", "proxychains4", "python3", "playwright", "chromium", "david-browser",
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


def _limits(browser: bool = False, shell: bool = False, live: bool = False,
            scanner: bool = False) -> None:
    if browser:
        # Chromium reserves far more address space than it uses and runs many
        # threads; the container's memory and pids limits bound it instead.
        cpu = int(MAX_LIVE_TIMEOUT) if live else 150
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_NOFILE, (2048, 2048))
        resource.setrlimit(resource.RLIMIT_NPROC, (400, 400))
        # Its shared memory is files in /tmp (--disable-dev-shm-usage). One past
        # the limit kills it with SIGXFSZ, which 16 MB did on larger pages; the
        # size of the /tmp tmpfs bounds the total.
        resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024,) * 2)
    else:
        if shell:
            # Go programs (ffuf, nuclei, httpx, katana, naabu) reserve more than
            # 512 MB of address space before main() and die at once under an
            # RLIMIT_AS that size. RLIMIT_DATA counts writable memory instead.
            resource.setrlimit(resource.RLIMIT_DATA, (SHELL_DATA_BYTES * (2 if scanner else 1),) * 2)
        else:
            resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
        cpu = 300 if scanner else 60
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        # nuclei opens its templates in parallel and panics at 256.
        nofile = 2048 if shell else 256
        if scanner:  # it may load thousands; only root with the capability can pass the hard limit
            hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
            nofile = 8192 if hard == resource.RLIM_INFINITY else min(8192, max(hard, 2048))
        resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
        # Threads count, and jobs without a workspace share one uid.
        nproc = 128 if shell else 64
        resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
        resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _drop_privileges(uid: int = PROBE_UID, gid: int = PROBE_GID, browser: bool = False,
                     cwd: str = "", shell: bool = False, live: bool = False,
                     scanner: bool = False) -> None:
    os.setsid()
    _limits(browser, shell, live, scanner)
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


def _communicate_live(process, live: str, timeout: float) -> tuple:
    """Like ``communicate``, for a browser that a person drives: lines that
    start with a frame answer ``ask_live``, the rest is the job's output."""
    frames: queue.Queue = queue.Queue(maxsize=4)
    rest, errors = [], []

    def read_out() -> None:
        for line in process.stdout:
            if line.startswith(b'{"frame"'):
                try:
                    frames.put_nowait(line)
                except queue.Full:
                    pass  # nobody waits for it any more
            else:
                rest.append(line)

    readers = [threading.Thread(target=read_out, daemon=True),
               threading.Thread(target=lambda: errors.append(process.stderr.read()), daemon=True)]
    for reader in readers:
        reader.start()
    with _live_lock:
        _live[live] = (process, frames, threading.Lock())
    try:
        process.wait(timeout=timeout)
    finally:
        with _live_lock:
            _live.pop(live, None)
    for reader in readers:
        reader.join(timeout=5)
    return b"".join(rest), b"".join(errors)


def ask_live(live: str, ask: dict) -> tuple:
    """Passes one ask to a live browser. (status, JSON bytes)"""
    with _live_lock:
        entry = _live.get(live)
    if entry is None:
        return 404, b'{"error": "no such browser"}'
    process, frames, lock = entry
    with lock:
        while not frames.empty():
            frames.get_nowait()  # answers nobody waited for
        try:
            process.stdin.write(json.dumps(ask).encode() + b"\n")
            process.stdin.flush()
        except (OSError, ValueError):
            return 404, b'{"error": "no such browser"}'
        if ask.get("end"):
            return 200, b'{"ended": true}'
        waited = 0.0
        while waited < 25:
            try:
                return 200, frames.get(timeout=0.5)
            except queue.Empty:
                waited += 0.5
                if process.poll() is not None:
                    return 404, b'{"error": "no such browser"}'
    return 504, b'{"error": "the browser did not answer"}'


def run_script(script: str, timeout: float, proxy_url: str, ca_pem: str = "",
               *, command: str = "", socks_url: str = "", workspace: str = "",
               browser: bool = False, browser_steps: Optional[list] = None,
               browser_session: Optional[dict] = None, browser_live: str = "",
               scanner: bool = False) -> dict:
    """Run a Python probe (script), a shell command (command) or browser steps
    (browser_steps, by the david-browser program) unprivileged.

    Without a workspace, in a fresh directory as PROBE_UID that is deleted
    afterwards. With one, in that workspace's persistent directory as its uid.
    """
    if browser_steps is not None and not os.path.exists(DAVID_BROWSER):
        return {"ok": False, "error": "david-browser is not in this image; rebuild probe-runner",
                "runner_identity": RUNNER_IDENTITY}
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
        steps_path = os.path.join(jobdir, "steps.json")
        with open(steps_path, "w", encoding="utf-8") as handle:
            json.dump({"steps": browser_steps or [], "timeout_sec": timeout,
                       **({"live": True} if browser_live else {}),
                       **({"session": browser_session} if browser_session is not None else {})}, handle)
        ca_path = os.path.join(jobdir, "proxy-ca.pem")
        with open(ca_path, "w", encoding="ascii") as handle:
            handle.write(ca_pem)
        chains_path = os.path.join(jobdir, "proxychains.conf")
        chains = _proxychains_conf(socks_url) if socks_url else ""
        with open(chains_path, "w", encoding="ascii") as handle:
            handle.write(chains)
        # Files first, then their directory; the workspace already belongs to the uid.
        _give([path, steps_path, ca_path, chains_path, jobdir]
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
            **({"GOMEMLIMIT": SHELL_GOMEMLIMIT} if command else {}),
            # Playwright's Chromium lives in the image, not in the job's HOME.
            **{name: os.environ[name] for name in ("PLAYWRIGHT_BROWSERS_PATH", "PROWL_CHROMIUM_PATH")
               if os.environ.get(name)},
        }
        argv = [SHELL, "-c", command] if command else [sys.executable, "-I", path]
        if browser_steps is not None and not command:
            argv = [DAVID_BROWSER, steps_path]
        process = subprocess.Popen(  # noqa: S603 - isolated container, unprivileged uid
            argv, env=env, stdin=subprocess.PIPE if browser_live else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=lambda: _drop_privileges(run_uid, run_gid, browser and not command,
                                                cwd=workdir, shell=bool(command),
                                                live=bool(browser_live), scanner=scanner),
        )
        try:
            stdout, stderr = (_communicate_live(process, browser_live, timeout + 2) if browser_live
                              else process.communicate(timeout=timeout + 2))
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

    def do_POST(self) -> None:
        if self.path not in ("/run", "/live"):
            self._json(404, {"error": "not found"})
            return
        supplied = self.headers.get("Authorization", "")
        if not hmac.compare_digest(supplied.encode(), f"Bearer {RUNNER_TOKEN}".encode()):
            self._json(401, {"error": "unauthorized"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if self.path == "/live":
            if length <= 0 or length > MAX_ASK_BYTES:
                self._json(413, {"error": "bad request size"})
                return
            try:
                req = json.loads(self.rfile.read(length))
                live, ask = str(req["live"]), req["ask"]
                if not isinstance(ask, dict):
                    raise ValueError("ask must be an object")
            except (ValueError, KeyError, TypeError):
                self._json(400, {"error": "invalid ask"})
                return
            code, body = ask_live(live, ask)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if length <= 0 or length > MAX_SCRIPT_BYTES + 4096:
            self._json(413, {"error": "bad request size"})
            return
        try:
            req = json.loads(self.rfile.read(length))
            command = str(req.get("command") or "")
            steps = None if command else req.get("browser_steps")
            if steps is not None and not isinstance(steps, list):
                raise ValueError("browser_steps must be a list")
            session = req.get("browser_session")
            if session is not None and not isinstance(session, dict):
                raise ValueError("browser_session must be an object")
            live = str(req.get("browser_live") or "") if steps is not None else ""
            if live and not _LIVE_ID.match(live):
                raise ValueError("invalid browser_live")
            script = "" if command or steps is not None else str(req["script"])
            proxy_url = str(req["proxy_url"])
            browser = (bool(req.get("browser")) or steps is not None) and not command
            scanner = bool(req.get("scanner")) and bool(command)
            ceiling = (MAX_LIVE_TIMEOUT if live else MAX_SCANNER_TIMEOUT if scanner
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
                                       browser=browser, browser_steps=steps, browser_session=session,
                                       browser_live=live, scanner=scanner))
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
