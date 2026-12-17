"""Bounded CodeAgent: run a one-off HTTP/Python probe in a sandbox.

Not a Kali shell. The source is AST-checked, then executed in a subprocess
with a tiny allowlist (json/re/httpx/...) and DNS/host scope enforcement.
"""

from __future__ import annotations

import ast
import asyncio
import json
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
from typing import Any, Iterable, List, Sequence
from urllib.parse import urlparse

# Collaborator / OOB hosts specialists may hit to prove blind SSRF.
# Lictor still blocks metadata/localhost; this is the allowed SUBMIT path.
OOB_HOST_SUFFIXES = (
    "interact.sh",
    "oast.fun",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.me",
    "oastify.com",
    "burpcollaborator.net",
    "projectdiscovery.io",
)

ALLOWED_MODULES = {
    "json",
    "re",
    "time",
    "math",
    "base64",
    "hashlib",
    "hmac",
    "datetime",
    "collections",
    "typing",
    "decimal",
    "uuid",
    "httpx",
    "urllib",
}
FORBIDDEN_NAMES = {
    "eval",
    "exec",
    "compile",
    "open",
    "__import__",
    "breakpoint",
    "exit",
    "quit",
    "input",
    "memoryview",
    "globals",
    "locals",
    "vars",
    "dir",
    "getattr",
    "setattr",
    "delattr",
    "classmethod",
    "staticmethod",
    "type",
}
MAX_SOURCE_CHARS = 12_000
DEFAULT_TIMEOUT_SEC = 20
MAX_OUTPUT_CHARS = 20_000
MAX_JOB_EXCHANGES = 1000

_RUNNER = r'''
import json, re, time, math, base64, hashlib, hmac, datetime, collections, typing, decimal, uuid, sys
from urllib.parse import urlparse, urljoin, parse_qs, quote, unquote
import httpx

_ALLOWED = json.loads(__ALLOWED_JSON__)
_TIMEOUT = float(__TIMEOUT__)

_OOB = json.loads(__OOB_JSON__)

def _host_ok(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    for raw in list(_ALLOWED) + list(_OOB):
        allowed = (raw or "").lower().lstrip(".").rstrip(".")
        if not allowed:
            continue
        if host == allowed or host.endswith("." + allowed):
            return True
    return False

class _ScopedClient(httpx.Client):
    def request(self, method, url, **kwargs):
        host = (urlparse(str(url)).hostname or "").lower()
        if not _host_ok(host):
            raise PermissionError(f"host not in engagement scope: {host}")
        kwargs.setdefault("timeout", _TIMEOUT)
        kwargs.setdefault("follow_redirects", True)
        return super().request(method, url, **kwargs)

def get(url, **kw):
    with _ScopedClient() as c:
        return c.get(url, **kw)

def post(url, **kw):
    with _ScopedClient() as c:
        return c.post(url, **kw)

def request(method, url, **kw):
    with _ScopedClient() as c:
        return c.request(method, url, **kw)

httpx.Client = _ScopedClient
httpx.get = get
httpx.post = post
httpx.request = request
httpx.put = lambda url, **kw: request("PUT", url, **kw)
httpx.patch = lambda url, **kw: request("PATCH", url, **kw)
httpx.delete = lambda url, **kw: request("DELETE", url, **kw)
httpx.head = lambda url, **kw: request("HEAD", url, **kw)
httpx.options = lambda url, **kw: request("OPTIONS", url, **kw)

class http:
    get = staticmethod(get)
    post = staticmethod(post)
    request = staticmethod(request)

# User probe follows. Print JSON/text to stdout. Use httpx/http against in-scope
# hosts or Interactsh/OAST (never 169.254.169.254 / localhost — Lictor blocks those).
'''


def is_oob_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    for suf in OOB_HOST_SUFFIXES:
        if host == suf or host.endswith("." + suf):
            return True
    return False


def _normalize_hosts(hosts: Iterable[str]) -> List[str]:
    out: List[str] = []
    for raw in hosts or []:
        text = (raw or "").strip()
        if not text:
            continue
        if "://" in text:
            host = urlparse(text).hostname or ""
        else:
            host = text.split("/")[0].split(":")[0]
        host = host.lower().lstrip(".").rstrip(".")
        if host and host not in out:
            out.append(host)
    return out


def validate_probe_source(source: str) -> List[str]:
    errors: List[str] = []
    if not (source or "").strip():
        return ["source is empty"]
    if len(source) > MAX_SOURCE_CHARS:
        return [f"source exceeds {MAX_SOURCE_CHARS} characters"]
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [f"syntax error: {exc}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = (alias.name or "").split(".")[0]
                if root not in ALLOWED_MODULES:
                    errors.append(f"import not allowed: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root = mod.split(".")[0]
            if root not in ALLOWED_MODULES:
                errors.append(f"from-import not allowed: {mod or '*'}")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in FORBIDDEN_NAMES:
                errors.append(f"builtin not allowed: {node.id}")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__"):
                errors.append(f"dunder access not allowed: {node.attr}")
    # de-dupe, keep order
    seen = set()
    uniq = []
    for err in errors:
        if err not in seen:
            seen.add(err)
            uniq.append(err)
    return uniq


def _prepare_probe(
    source: str,
    *,
    allowed_hosts: Sequence[str],
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> tuple[list[str], float, str, dict[str, str]] | dict[str, Any]:
    """Validate scope and source before either probe runner starts a process."""
    hosts = _normalize_hosts(allowed_hosts)
    if not hosts:
        return {
            "ok": False,
            "error": "No in-scope hosts. Pass allowed_hosts or set a primary target first.",
        }
    blocked = validate_probe_source(source)
    if blocked:
        return {"ok": False, "error": "Sandbox rejected source", "violations": blocked}

    timeout_sec = max(3.0, min(float(timeout_sec or DEFAULT_TIMEOUT_SEC), 45.0))
    prelude = (
        _RUNNER.replace("__ALLOWED_JSON__", repr(json.dumps(hosts)))
        .replace("__OOB_JSON__", repr(json.dumps(list(OOB_HOST_SUFFIXES))))
        .replace("__TIMEOUT__", repr(timeout_sec))
    )
    body = textwrap.dedent(source).strip() + "\n"
    script = prelude + "\n" + body

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": "",
        "PYTHONDONTWRITEBYTECODE": "1",
        "HTTP_PROXY": "",
        "HTTPS_PROXY": "",
        "ALL_PROXY": "",
    }
    return hosts, timeout_sec, script, env


def run_custom_probe(
    source: str,
    *,
    allowed_hosts: Sequence[str],
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Synchronous runner for direct callers; the agent uses the async runner."""
    prepared = _prepare_probe(source, allowed_hosts=allowed_hosts, timeout_sec=timeout_sec)
    if isinstance(prepared, dict):
        return prepared
    hosts, timeout_sec, script, env = prepared
    try:
        with tempfile.NamedTemporaryFile("w", suffix="_probe.py", delete=False) as fh:
            fh.write(script)
            path = fh.name
        try:
            proc = subprocess.run(  # noqa: S603 — fixed interpreter, AST-gated source
                [sys.executable, "-I", path],
                capture_output=True,
                text=True,
                timeout=timeout_sec + 2,
                env=env,
                cwd=tempfile.gettempdir(),
            )
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"probe timed out after {timeout_sec}s", "allowed_hosts": hosts}
    except OSError as exc:
        return {"ok": False, "error": f"failed to start sandbox: {exc}"}

    stdout = (proc.stdout or "")[:MAX_OUTPUT_CHARS]
    stderr = (proc.stderr or "")[:2000]
    return {
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "allowed_hosts": hosts,
    }


async def _kill_probe_process(process: asyncio.subprocess.Process | None) -> None:
    if process is None:
        return
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        elif process.returncode is None:
            process.kill()
    except ProcessLookupError:
        pass
    except OSError:
        if process.returncode is None:
            process.kill()
    if process.returncode is None:
        try:
            await asyncio.wait_for(process.wait(), timeout=5)
        except asyncio.TimeoutError:
            pass


async def run_custom_probe_async(
    source: str,
    *,
    allowed_hosts: Sequence[str],
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Run the agent's probe without blocking cancellation of its turn."""
    prepared = _prepare_probe(source, allowed_hosts=allowed_hosts, timeout_sec=timeout_sec)
    if isinstance(prepared, dict):
        return prepared
    hosts, timeout_sec, script, env = prepared
    path = None
    process = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix="_probe.py", delete=False) as fh:
            fh.write(script)
            path = fh.name
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-I", path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            cwd=tempfile.gettempdir(),
            start_new_session=(os.name == "posix"),
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=timeout_sec + 2,
            )
        except asyncio.TimeoutError:
            await _kill_probe_process(process)
            return {"ok": False, "error": f"probe timed out after {timeout_sec}s",
                    "allowed_hosts": hosts}
    except asyncio.CancelledError:
        await asyncio.shield(_kill_probe_process(process))
        raise
    except OSError as exc:
        await _kill_probe_process(process)
        return {"ok": False, "error": f"failed to start sandbox: {exc}"}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
    return {
        "ok": process.returncode == 0,
        "exit_code": process.returncode,
        "stdout": stdout.decode("utf-8", errors="replace")[:MAX_OUTPUT_CHARS],
        "stderr": stderr.decode("utf-8", errors="replace")[:2000],
        "allowed_hosts": hosts,
    }


# --- execution mode / isolated runner client --------------------------------

PROBE_MODES = ("off", "isolated", "inprocess")


def custom_probe_mode() -> str:
    """off | isolated | inprocess. Unknown values fail closed to off."""
    from app.core.config import settings

    mode = str(getattr(settings, "AGENT_CUSTOM_PROBE_MODE", "off") or "off").strip().lower()
    return mode if mode in PROBE_MODES else "off"


async def run_custom_probe_isolated(
    source: str,
    *,
    allowed_hosts: Sequence[str],
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    method_policy: dict | None = None,
    oob_allowed: bool = True,
) -> dict[str, Any]:
    """Run the probe in the probe-runner container via the probe-egress relay.

    The relay registers the scope for this one job, the runner executes the
    script as an unprivileged user on a network whose only exit is the relay's
    scope-enforcing proxy, and the relay returns the result plus its egress log.
    """
    prepared = _prepare_probe(source, allowed_hosts=allowed_hosts, timeout_sec=timeout_sec)
    if isinstance(prepared, dict):
        return prepared
    hosts, timeout_sec, script, _env = prepared
    return await _post_to_relay({"script": script}, hosts, timeout_sec,
                                method_policy=method_policy, oob_allowed=oob_allowed)


# Flags that turn a sandboxed check into a destructive or exfiltrating action
# against the customer's systems. The network sandbox bounds where traffic
# goes; this bounds what in-scope traffic is allowed to do.
SHELL_DENY_PATTERNS = (
    r"--os-(?:shell|pwn|cmd|smbrelay|bof)\b",
    r"--(?:sql-shell|sql-query|file-write|file-dest|reg-add|reg-del|priv-esc)\b",
    r"--dump-all\b",
    r"--risk[ =]?3\b",
    r"\bhydra\b|\bmedusa\b|\bpatator\b",
    r"--script[ =][^\s]*(?:brute|dos|exploit|intrusive|fuzzer|malware)",
)
# Raw-socket work cannot leave the sandbox (no route; SOCKS carries TCP CONNECT
# only), so refuse it with a usable alternative instead of a silent failure.
SHELL_UNSUPPORTED_PATTERNS = (
    (r"\bnmap\b[^|;&]*\s-s[SUANFXWMYZO]\b", "nmap raw scan types are unavailable; use proxychains4 nmap -sT -Pn"),
    (r"\bnmap\b[^|;&]*\s-O\b", "nmap OS detection needs raw sockets; use -sT -sV -Pn"),
    (r"\b(?:masscan|zmap|hping3?)\b", "raw-packet scanners are unavailable; use proxychains4 nmap -sT -Pn"),
)
MAX_SHELL_TIMEOUT_SEC = 120.0


from contextvars import ContextVar

# The persistent probe-runner workspace for the current hunt task, set by the
# hunt engine around each worker. Empty means each call starts fresh.
current_sandbox_workspace: ContextVar[str] = ContextVar("current_sandbox_workspace", default="")


def sandbox_workspace_id(session_id: str, hunt_nonce: str, task_id: str) -> str:
    """Unguessable, per-session, per-task workspace id (runner: [A-Za-z0-9_-]{8,64})."""
    import hashlib

    return "ws-" + hashlib.sha256(f"{session_id}:{hunt_nonce}:{task_id}".encode()).hexdigest()[:24]


MAX_BROWSER_SCRIPT_BYTES = 60_000


async def run_sandbox_browser(
    script: str,
    *,
    allowed_hosts: Sequence[str],
    timeout_sec: float = 90,
    method_policy: dict | None = None,
    oob_allowed: bool = True,
) -> dict[str, Any]:
    """Run a Playwright script in headless Chromium inside probe-runner.

    The runner is the boundary, as for sandbox_shell: Chromium's only route
    out is probe-egress, which scope-checks, counts and records every request.
    The script uses ``prowl_browser.open_page()`` to get a proxied page.
    """
    hosts = _normalize_hosts(allowed_hosts)
    if not hosts:
        return {"ok": False, "error": "No in-scope hosts. Pass allowed_hosts or set a primary target first."}
    if not (script or "").strip():
        return {"ok": False, "error": "script is empty"}
    if len(script.encode()) > MAX_BROWSER_SCRIPT_BYTES:
        return {"ok": False, "error": f"script exceeds {MAX_BROWSER_SCRIPT_BYTES} bytes"}
    timeout_sec = max(10.0, min(float(timeout_sec or 90), MAX_SHELL_TIMEOUT_SEC))
    job: dict[str, Any] = {"script": script, "browser": True}
    workspace = current_sandbox_workspace.get()
    if workspace:
        job["workspace"] = workspace
    result = await _post_to_relay(job, hosts, timeout_sec,
                                  method_policy=method_policy, oob_allowed=oob_allowed)
    if workspace:
        result["workspace"] = workspace
    return result


def shell_command_violations(command: str) -> List[str]:
    import re

    text = command or ""
    if not text.strip():
        return ["command is empty"]
    if len(text.encode()) > 8000:
        return ["command exceeds 8000 bytes"]
    violations = [f"blocked flag or tool: {match.group(0)}"
                  for pattern in SHELL_DENY_PATTERNS
                  for match in [re.search(pattern, text, re.IGNORECASE)] if match]
    violations += [hint for pattern, hint in SHELL_UNSUPPORTED_PATTERNS
                   if re.search(pattern, text)]
    return violations


async def run_sandbox_shell(
    command: str,
    *,
    allowed_hosts: Sequence[str],
    timeout_sec: float = 60,
    method_policy: dict | None = None,
    oob_allowed: bool = True,
) -> dict[str, Any]:
    """Run a shell command in probe-runner; network only via probe-egress."""
    hosts = _normalize_hosts(allowed_hosts)
    if not hosts:
        return {"ok": False, "error": "No in-scope hosts. Pass allowed_hosts or set a primary target first."}
    violations = shell_command_violations(command)
    if violations:
        return {"ok": False, "error": "Sandbox rejected command", "violations": violations}
    timeout_sec = max(3.0, min(float(timeout_sec or 60), MAX_SHELL_TIMEOUT_SEC))
    job: dict[str, Any] = {"command": command}
    workspace = current_sandbox_workspace.get()
    if workspace:
        job["workspace"] = workspace
    result = await _post_to_relay(job, hosts, timeout_sec,
                                  method_policy=method_policy, oob_allowed=oob_allowed)
    if workspace:
        result["workspace"] = workspace
    return result


async def _post_to_relay(job: dict[str, Any], hosts: List[str], timeout_sec: float, *,
                         method_policy: dict | None = None,
                         oob_allowed: bool = True) -> dict[str, Any]:
    """Send one job to probe-egress, metered against the run's request ceiling.

    Under a ceiling, a block of requests is reserved first and passed to the
    relay as a hard per-job cap; the relay reports what it actually sent and
    the rest is refunded, so parallel jobs can never overshoot the ceiling.
    """
    from app.services.agent.request_budget import SANDBOX_JOB_REQUESTS, active

    refusal = await _sandbox_gate()
    if refusal:
        return refusal
    budget = active()
    granted = None
    if budget is not None:
        granted = budget.reserve_block(SANDBOX_JOB_REQUESTS)
        if not granted:
            return {"ok": False, "error": "request_ceiling_reached",
                    "detail": f"The run's request ceiling is spent ({budget.used}/{budget.limit}); "
                              "the sandbox job was not sent."}
        job = {**job, "max_requests": granted}
    try:
        result = await _post_to_relay_once(job, hosts, timeout_sec, method_policy=method_policy,
                                           oob_allowed=oob_allowed)
    except BaseException:
        if budget is not None and granted:
            budget.refund(granted)
        raise
    if budget is not None and granted:
        sent = result.get("requests_sent")
        # A relay that did not report (old image, failure) is charged in full.
        sent = granted if not isinstance(sent, int) else max(0, min(sent, granted))
        budget.refund(granted - sent)
        result["requests_metered"] = sent
    _note_egress(result, hosts)
    return result


def _session_context() -> tuple:
    try:
        from app.services.agent.tools import current_organization_id, current_session_id

        org = current_organization_id.get()
        return str(current_session_id.get() or ""), (int(org) if org else None)
    except Exception:
        return "", None


async def _sandbox_gate() -> dict[str, Any] | None:
    """Refuse a job under an emergency stop or a failed isolation self-test."""
    import asyncio

    _session_id, org = _session_context()
    if org:
        from app.services.agent.kill_switch import UNKNOWN_REFUSAL, refusal_for_org

        try:
            refusal = await asyncio.to_thread(refusal_for_org, org)
        except Exception:
            refusal = UNKNOWN_REFUSAL  # s2: unknown state fails closed
        if refusal:
            return {"ok": False, "requests_sent": 0, "error": "emergency_stop", "detail": refusal}
    from app.services.agent.sandbox_selftest import sandbox_refusal

    refusal = sandbox_refusal()
    if refusal:
        return {"ok": False, "requests_sent": 0, "error": "sandbox_isolation_unverified",
                "detail": refusal}
    return None


def _note_egress(result: dict[str, Any], hosts: List[str]) -> None:
    """Feed the session egress ledger; attach the compact denial note."""
    from app.core.config import settings

    session_id, _org = _session_context()
    if not session_id:
        return
    try:
        from app.services.agent import egress_ledger

        egress_ledger.ingest_sandbox_result(session_id, result, hosts)
        if getattr(settings, "AGENT_EGRESS_DENIAL_NOTES", True):
            note = egress_ledger.agent_note(session_id)
            if note:
                result["egress_note"] = note
    except Exception:
        pass


async def _post_to_relay_once(job: dict[str, Any], hosts: List[str], timeout_sec: float, *,
                              method_policy: dict | None = None,
                              oob_allowed: bool = True) -> dict[str, Any]:
    import httpx

    from app.core.config import settings

    url = str(getattr(settings, "AGENT_PROBE_RUNNER_URL", "") or "").rstrip("/")
    token = str(getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "") or "")
    if not url or not token:
        return {"ok": False, "requests_sent": 0, "error": "probe runner is not configured "
                "(AGENT_PROBE_RUNNER_URL / AGENT_PROBE_RUNNER_TOKEN)"}
    import asyncio
    import secrets as _secrets

    from app.services.agent import sandbox_jobs

    session_id, org = _session_context()
    job_id = "job-" + _secrets.token_hex(12)
    payload = {
        **job,
        "allowed_hosts": hosts,
        "oob_suffixes": list(OOB_HOST_SUFFIXES) if oob_allowed else [],
        "timeout_sec": timeout_sec,
        # Lets the kill switch cancel this job, and the docker backend pick
        # the session's worker container. The key is a hash, not the id.
        "job_id": job_id,
        "session_key": job.get("session_key") or sandbox_jobs.session_key(session_id),
    }
    if method_policy is not None:
        # probe-egress enforces it on every decrypted request and closes the
        # raw-TCP lane, so the sandbox cannot send an unapproved write.
        payload["method_policy"] = method_policy
    sandbox_jobs.register(job_id, session_id=session_id, organization_id=org,
                          task=asyncio.current_task())
    # Header rewrite rules and engagement identification for the sandbox's
    # egress MITM (P11). An older egress image ignores the field.
    try:
        from app.services.agent import traffic_shaping

        await traffic_shaping.prime()
        shaping = traffic_shaping.sandbox_spec(hosts, job_id=job_id)
    except Exception:
        shaping = None
    if shaping:
        payload["shaping"] = shaping
    # d4: per-host pacing and bot-checkpoint cool-down in probe-egress, fed by
    # the org's egress profile. An older egress image ignores the field.
    try:
        from app.services.agent.egress_governor import sandbox_pace

        pace = sandbox_pace(org) if org else None
    except Exception:
        pace = None
    if pace:
        payload["pace"] = pace
    # f7: WebSocket tunnelling (T14) and raw TCP capture (T11) for this job.
    # An older egress image ignores both fields.
    try:
        from app.services.agent.sandbox_streams import job_fields

        payload.update(await asyncio.to_thread(job_fields, org))
    except Exception:
        pass
    # n2 (P77): operator host mappings for hosts in this job's scope, applied
    # by probe-egress's resolver. Unreadable scope with mappings: refused.
    mapping_note = None
    try:
        from app.services.agent import sandbox_host_mappings

        mapped = await asyncio.to_thread(sandbox_host_mappings.job_fields, org, hosts, session_id)
    except Exception as exc:
        sandbox_jobs.unregister(job_id)
        return {"ok": False, "requests_sent": 0, "error": "host_mappings_unverified",
                "detail": f"Sandbox host mappings could not be checked: {str(exc)[:200]}"}
    if mapped.get("host_map"):
        payload["host_map"] = mapped["host_map"]
    if mapped.get("host_map_dropped"):
        mapping_note = mapped["host_map_dropped"]
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=timeout_sec + 15) as client:
            response = await client.post(
                f"{url}/run", json=payload,
                headers={"Authorization": f"Bearer {token}"},
            )
    except httpx.HTTPError as exc:
        return {"ok": False, "error": f"probe runner unreachable: {type(exc).__name__}"}
    finally:
        sandbox_jobs.unregister(job_id)
    if response.status_code != 200:
        return {"ok": False, "error": f"probe runner returned HTTP {response.status_code}"}
    try:
        result = response.json()
    except ValueError:
        return {"ok": False, "error": "probe runner returned invalid JSON"}
    if not isinstance(result, dict):
        return {"ok": False, "error": "probe runner returned invalid JSON"}
    try:
        from app.services.agent.traffic_shaping import note_sandbox_result

        note_sandbox_result(result)
    except Exception:
        pass
    return {
        "ok": bool(result.get("ok")),
        "exit_code": result.get("exit_code"),
        "stdout": str(result.get("stdout") or "")[:MAX_OUTPUT_CHARS],
        "stderr": str(result.get("stderr") or "")[:2000],
        "error": result.get("error"),
        "egress": (result.get("egress") or [])[:200],
        # The relay already bounds a job's recording (8 MB); keep every
        # exchange it sent so the request that showed the issue is citable.
        # Anything cut here is counted, so the model is told to rerun it.
        "exchanges": [item for item in (result.get("exchanges") or [])[:MAX_JOB_EXCHANGES]
                      if isinstance(item, dict)],
        "exchanges_dropped": int(result.get("exchanges_dropped") or 0)
            + max(0, len(result.get("exchanges") or []) - MAX_JOB_EXCHANGES),
        "tcp": result.get("tcp") if isinstance(result.get("tcp"), dict) else {},
        **({"bot_checkpoints": [c for c in result["bot_checkpoints"][:20] if isinstance(c, dict)]}
           if isinstance(result.get("bot_checkpoints"), list) and result["bot_checkpoints"] else {}),
        **({"paced_wait_seconds": float(result["paced_wait_seconds"])}
           if isinstance(result.get("paced_wait_seconds"), (int, float))
           and result["paced_wait_seconds"] else {}),
        **({"udp": result["udp"]} if isinstance(result.get("udp"), dict) else {}),
        # f7 (T14): WebSockets the job's tools opened; recorded by the caller
        # (sandbox_streams.record_sandbox_streams), never shown raw to the model.
        **({"websockets": [w for w in result["websockets"][:20] if isinstance(w, dict)],
            "websockets_dropped": int(result.get("websockets_dropped") or 0)}
           if isinstance(result.get("websockets"), list) and result["websockets"] else {}),
        # n7 (T57): the ADB broker's allow_adb / deny_adb decisions.
        **({"adb": result["adb"]} if isinstance(result.get("adb"), dict) else {}),
        **({"cancelled": True} if result.get("cancelled") else {}),
        "requests_sent": result.get("requests_sent")
            if isinstance(result.get("requests_sent"), int) else None,
        "workspace_bytes": result.get("workspace_bytes")
            if isinstance(result.get("workspace_bytes"), int) else None,
        # Bounded text snapshot of the task workspace (runner.snapshot_workspace),
        # mirrored into the backend session workspace by the caller.
        "workspace_files": [item for item in ((result.get("workspace_snapshot") or {})
                                              .get("files") or [])[:64]
                            if isinstance(item, dict)]
            if isinstance(result.get("workspace_snapshot"), dict) else [],
        "allowed_hosts": hosts,
        "runner_identity": result.get("runner_identity")
            if isinstance(result.get("runner_identity"), dict) else {},
        # "docker" when the job ran in the session's own worker container.
        **({"sandbox_backend": str(result["sandbox_backend"])[:16]}
           if result.get("sandbox_backend") else {}),
        # n2: the job's Landlock policy (mode, kernel ABI, applied) and DNS pinning.
        **({"landlock": result["landlock"]} if isinstance(result.get("landlock"), dict) else {}),
        **({"host_map": sorted(payload["host_map"])} if payload.get("host_map") else {}),
        **({"host_map_dropped": mapping_note} if mapping_note else {}),
    }
