"""Run target-facing scanners in probe-runner, not in the backend (ARTEX A2).

ARTEX runs every worker in a disposable container with no route out except
its task's egress proxy. Prowl did that only for model-written probes
(probe-runner on the internal ``probe_net``, exiting through probe-egress).
Scanners (nuclei, httpx, katana, ffuf, sqlmap, nmap, naabu) ran inside the
backend, where the forward proxy is advisory: a tool that ignores its proxy
flag, or opens raw TCP, reaches the network directly.

With ``AGENT_SCANNER_SANDBOX`` on, ``MCPServer._run_command`` hands those
commands to probe-runner as a shell job through the same relay sandbox_shell
uses, so scope, method policy, the request ceiling, pacing, the recording of
exchanges and the egress audit all apply, and the network itself has no other
way out. HTTP tools get the job's proxy from the environment the runner sets;
nmap and naabu run through proxychains (TCP connect only).

Modes:

* ``off`` (default): scanners run in the backend as before.
* ``prefer``: inside an agent run with a scope, sandbox what can be
  sandboxed; anything else (a local input or output file, a raw-packet scan,
  no runner configured) runs in the backend as before, and is logged.
* ``isolated``: inside an agent run, a target-facing tool that cannot be
  sandboxed is refused instead of running in the backend. That includes the
  tools not in the runner image yet (dalfox, nikto, wpscan, masscan, hydra,
  ...), so turn it on once the runner carries what the playbooks use.

Outside an agent run (scheduled scans, the scanner worker) nothing changes.
"""

from __future__ import annotations

import logging
import os
import shlex
from typing import Any, Dict, List, Optional, Sequence

logger = logging.getLogger(__name__)

MODES = ("off", "prefer", "isolated")
# Tools in the probe-runner image (probe_sandbox/Dockerfile) that only talk to
# the target. Recon tools that resolve public DNS or query third-party APIs
# (subfinder, dnsx, amass, gau) are not on this list: the sandbox has no DNS.
SANDBOXED_TOOLS = frozenset({"nuclei", "httpx", "pd-httpx", "katana", "ffuf", "sqlmap",
                             "nmap", "naabu"})
RAW_TCP_TOOLS = frozenset({"nmap", "naabu"})
# Paths that exist with the same content in the backend and the runner image.
SHARED_PATH_PREFIXES = ("/opt/wordlists/", "/opt/nuclei-templates/")
DEFAULT_TIMEOUT = 600.0


def mode(settings: Any = None) -> str:
    if settings is None:
        from app.core.config import settings as _settings
        settings = _settings
    value = str(getattr(settings, "AGENT_SCANNER_SANDBOX", "off") or "off").strip().lower()
    return value if value in MODES else "off"


def _max_timeout() -> float:
    from app.core.config import settings

    return float(getattr(settings, "AGENT_SCANNER_SANDBOX_TIMEOUT", DEFAULT_TIMEOUT)
                 or DEFAULT_TIMEOUT)


def in_agent_run() -> bool:
    from app.services.agent import egress_governor

    return any(v is not None for v in egress_governor.current_scope())


def scope_hosts() -> List[str]:
    """The hosts this run may reach: the same scope the forward proxy enforces."""
    from app.services.agent import egress_forward_proxy as fwd

    extra, limit_hosts = fwd._context_scope_hosts()
    if limit_hosts:
        return sorted(limit_hosts)
    return sorted(fwd.published_scope(fwd._session_key()) | set(extra))


def blockers(command: Sequence[str]) -> List[str]:
    """Why this command cannot run in the sandbox (empty: it can)."""
    from app.services.agent.egress_forward_proxy import scanner_name

    name = scanner_name(list(command))
    if name not in SANDBOXED_TOOLS:
        return [f"{name or 'command'} is not in the sandbox toolbox"]
    reasons: List[str] = []
    for arg in command[1:]:
        value = str(arg)
        # "-w=/x" and "/x" both name a local path.
        path = value.split("=", 1)[1] if value.startswith("-") and "=" in value else value
        if (path.startswith(("/", "./", "../", "~"))
                and not path.startswith(SHARED_PATH_PREFIXES)):
            reasons.append(f"reads or writes a local file ({path[:80]})")
    if name in RAW_TCP_TOOLS:
        args = [str(a) for a in command]
        if name == "nmap" and any(a in ("-sS", "-sU", "-sA", "-sN", "-sF", "-sX", "-O")
                                  for a in args):
            reasons.append("raw-packet scan types need raw sockets; use -sT -Pn")
        if name == "naabu" and "-s" in args:
            i = args.index("-s")
            if i + 1 >= len(args) or args[i + 1].lower() not in ("c", "connect"):
                reasons.append("naabu SYN scan needs raw sockets; use -s c")
    return reasons


def sandbox_command(command: Sequence[str]) -> str:
    """The shell command probe-runner runs. Raw-TCP tools go through proxychains."""
    from app.services.agent.egress_forward_proxy import scanner_name

    argv = [str(a) for a in command]
    argv[0] = os.path.basename(argv[0])
    if argv[0] == "pd-httpx":
        argv[0] = "httpx"  # ProjectDiscovery's httpx is plain "httpx" in the runner
    name = scanner_name(argv)
    if name == "nmap":
        argv = [a for a in argv if a not in ("-sT", "-Pn")]
        argv[1:1] = ["-sT", "-Pn"]
    if name == "naabu" and "-s" not in argv:
        argv[1:1] = ["-s", "c"]
    if name == "nuclei":
        # The image's pinned templates; the sandbox cannot reach GitHub to update.
        if not any(a in ("-ud", "-update-template-dir") for a in argv):
            argv[1:1] = ["-ud", "/opt/nuclei-templates"]
        if "-duc" not in argv and "-disable-update-check" not in argv:
            argv.insert(1, "-duc")
    proxy_flag = ""
    if name in SANDBOX_PROXY_FLAGS:
        proxy_flag, known = SANDBOX_PROXY_FLAGS[name]
        argv = _drop_flags(argv, known)
    text = shlex.join(argv)
    if proxy_flag:
        # The runner puts the job's probe-egress proxy (with its per-job
        # credential) in $HTTPS_PROXY; only the shell can expand it.
        text += f' {proxy_flag} "$HTTPS_PROXY"'
    return f"proxychains4 -q {text}" if name in RAW_TCP_TOOLS else text


# Each HTTP tool's own proxy flag (they do not all read HTTP(S)_PROXY), and
# every spelling of it to remove first: in the sandbox no other proxy exists.
SANDBOX_PROXY_FLAGS = {
    "nuclei": ("-proxy", ("-proxy", "-p")),
    "katana": ("-proxy", ("-proxy",)),
    "httpx": ("-http-proxy", ("-http-proxy", "-proxy")),
    "ffuf": ("-x", ("-x",)),
    "sqlmap": ("--proxy", ("--proxy",)),
}


def _drop_flags(argv: List[str], flags: Sequence[str]) -> List[str]:
    out: List[str] = []
    skip = False
    for arg in argv:
        if skip:
            skip = False
            continue
        if arg in flags:
            skip = True
            continue
        if any(arg.startswith(f + "=") for f in flags):
            continue
        out.append(arg)
    return out


def _reserve() -> int:
    """Requests reserved from the run's ceiling for one scanner job (refunded unused)."""
    from app.core.config import settings

    return max(1, int(getattr(settings, "AGENT_SCANNER_SANDBOX_REQUESTS", 2000) or 2000))


def _runner_configured() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_PROBE_RUNNER_URL", "")
                and getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", ""))


def decide(command: Sequence[str]) -> Dict[str, Any]:
    """{"route": "local" | "sandbox" | "refuse", "reason": str}."""
    current = mode()
    if current == "off" or not command or not in_agent_run():
        return {"route": "local", "reason": ""}
    reasons = blockers(command)
    if not reasons and not _runner_configured():
        reasons = ["the probe runner is not configured"]
    if not reasons and not scope_hosts():
        reasons = ["no assessment scope is registered for this run"]
    if not reasons:
        return {"route": "sandbox", "reason": ""}
    if current == "isolated" and is_target_facing(command):
        return {"route": "refuse", "reason": "; ".join(reasons)}
    return {"route": "local", "reason": "; ".join(reasons)}


def is_target_facing(command: Sequence[str]) -> bool:
    """A tool that sends traffic to the target: the sandbox toolbox, and every
    tool the forward proxy governs (HTTP scanners and raw-TCP scanners)."""
    from app.services.agent import egress_forward_proxy as fwd

    name = fwd.scanner_name(list(command))
    return (name in SANDBOXED_TOOLS or name in fwd.SCANNER_PROXY_FLAGS
            or name in fwd.RAW_TCP_RATE_FLAGS)


def refusal(command: Sequence[str], reason: str) -> Dict[str, Any]:
    return {
        "success": False, "output": "", "exit_code": -1,
        "error": (f"AGENT_SCANNER_SANDBOX=isolated: {os.path.basename(str(command[0]))} cannot run "
                  f"in the sandbox ({reason}), and scanners do not run outside it during an "
                  "agent run. Drop local file arguments (pass targets inline, read results "
                  "from output) or use a TCP connect scan."),
    }


async def run(command: Sequence[str], *, timeout: float, max_output_chars: int,
              success_exit_codes: Optional[set] = None) -> Dict[str, Any]:
    """Run ``command`` in probe-runner and map the result to _run_command's shape."""
    from app.services.agent.custom_probe import _post_to_relay, shell_command_violations

    text = sandbox_command(command)
    violations = shell_command_violations(text)
    if violations:
        return {"success": False, "output": "", "exit_code": -1,
                "error": "Sandbox rejected command: " + "; ".join(violations)}
    timeout = max(5.0, min(float(timeout or 300), _max_timeout()))
    result = await _post_to_relay({"command": text, "scanner": True}, scope_hosts(), timeout,
                                  reserve=_reserve())
    stdout = str(result.get("stdout") or "")
    stderr = str(result.get("stderr") or "")
    rc = result.get("exit_code")
    rc = rc if isinstance(rc, int) else -1
    ok_codes = success_exit_codes or {0}
    ok = bool(result.get("ok")) and rc in ok_codes
    if len(stdout) > max_output_chars:
        stdout = stdout[:max_output_chars] + "\n\n... (truncated)"
    timed_out = "timed out" in str(result.get("error") or "").lower()
    out: Dict[str, Any] = {
        "success": ok,
        "output": stdout,
        "error": None if ok else (result.get("error") or stderr or f"exit {rc}"),
        "exit_code": rc,
        "stderr": stderr,
        "sandboxed": True,
        "sandbox_requests": result.get("requests_metered", result.get("requests_sent")),
        "sandbox_exchanges": len(result.get("exchanges") or []),
    }
    if timed_out:
        out["timed_out"] = True
    _record_exchanges(result.get("exchanges") or [])
    return out


def _record_exchanges(exchanges: List[Dict[str, Any]]) -> None:
    """Writes the scanner sent are kept on record, as for sandbox_shell."""
    if not exchanges:
        return
    try:
        from app.services.agent.write_ledger import record_exchanges

        record_exchanges(exchanges, source="scanner_sandbox")
    except Exception:
        logger.debug("scanner sandbox exchange recording failed", exc_info=True)
