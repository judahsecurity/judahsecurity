"""Record the HTTP traffic of the agent's CLI scanners through probe-egress.

Sandbox jobs (run_custom_probe, sandbox_shell, sandbox_browser) already send
every request through probe-egress, and every exchange becomes
``http_exchange`` evidence in the run's traffic index. The CLI scanners
(``execute_nuclei``, ``execute_ffuf``, ``execute_sqlmap``, ...) ran outside
it, so a finding they led to had no recorded request to point at.

With ``AGENT_SCANNER_TRAFFIC=record`` each of those calls runs inside a
probe-egress *proxy session*: the relay registers the run's in-scope hosts and
returns a proxy credential, the scanner is started with its own proxy flag
pointing at probe-egress, and when it exits the session's recordings are
stored like sandbox traffic (evidence, traffic index, write ledger, app graph).
probe-egress also enforces the session's scope, so a scanner that follows a
redirect off-scope is refused there.

The proxy flags are added in ``MCPServer._run_command``, after the MCP
chokepoint's argument guards, so a model-written argument can neither name nor
avoid the proxy: any proxy flag it passes is dropped first. If the session
cannot be opened the scanner runs unproxied, and the result says why.

TLS: probe-egress terminates TLS with its own CA and verifies the real
server's certificate upstream. Most of these scanners skip certificate checks
by default; feroxbuster and wpscan are given their insecure flags.

Idea from ARTEX, which records every worker command through its recording
proxy (github.com/BaaRai/ARTEX, docs/SANDBOX.md); independent implementation.
"""

from __future__ import annotations

import logging
import os
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Most exchanges one scanner call turns into evidence; the rest are counted.
MAX_RECORDED_EXCHANGES = 2000
_DEFAULT_TTL = 900.0


@dataclass(frozen=True)
class _ToolSpec:
    binaries: Tuple[str, ...]
    # Flags that take a value and route or authenticate a proxy.
    strip_value_flags: Tuple[str, ...]
    # Flags without a value that would bypass the proxy.
    strip_bare_flags: Tuple[str, ...] = ()
    style: str = "url"  # url | sqlmap | wpscan
    flag: str = "-proxy"
    extra: Tuple[str, ...] = ()


SPECS: Dict[str, _ToolSpec] = {
    "execute_nuclei": _ToolSpec(("nuclei",), ("-proxy", "-p", "--proxy")),
    "execute_katana": _ToolSpec(("katana",), ("-proxy", "--proxy")),
    "execute_httpx": _ToolSpec(("httpx", "pd-httpx"),
                               ("-http-proxy", "-proxy", "--http-proxy", "--proxy"),
                               flag="-http-proxy"),
    "execute_ffuf": _ToolSpec(("ffuf",), ("-x",), flag="-x"),
    "execute_dalfox": _ToolSpec(("dalfox",), ("--proxy",), flag="--proxy"),
    "execute_feroxbuster": _ToolSpec(("feroxbuster",), ("-p", "--proxy"),
                                     flag="--proxy", extra=("-k",)),
    "execute_sqlmap": _ToolSpec(("sqlmap",), ("--proxy", "--proxy-cred", "--proxy-file"),
                                strip_bare_flags=("--tor", "--ignore-proxy"),
                                style="sqlmap"),
    "execute_wpscan": _ToolSpec(("wpscan",), ("--proxy", "--proxy-auth"),
                                style="wpscan", extra=("--disable-tls-checks",)),
}


@dataclass(frozen=True)
class ProxySession:
    tool_name: str
    session: str
    host: str
    port: int
    user: str
    token: str


_ACTIVE: ContextVar[Optional[ProxySession]] = ContextVar("scanner_proxy_session", default=None)


def mode() -> str:
    from app.core.config import settings

    value = str(getattr(settings, "AGENT_SCANNER_TRAFFIC", "off") or "off").strip().lower()
    return "record" if value == "record" else "off"


def proxied(tool_name: str) -> bool:
    return tool_name in SPECS


# --- argument rewriting (called from MCPServer._run_command) ---------------


def _strip(args: List[str], spec: _ToolSpec) -> List[str]:
    out: List[str] = []
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        name = arg.split("=", 1)[0]
        if name in spec.strip_value_flags:
            skip = "=" not in arg
            continue
        if name in spec.strip_bare_flags:
            continue
        out.append(arg)
    return out


def _flags(spec: _ToolSpec, session: ProxySession) -> List[str]:
    plain = f"http://{session.host}:{session.port}"
    if spec.style == "sqlmap":
        flags = ["--proxy", plain, "--proxy-cred", f"{session.user}:{session.token}"]
    elif spec.style == "wpscan":
        flags = ["--proxy", plain, "--proxy-auth", f"{session.user}:{session.token}"]
    else:
        flags = [spec.flag, f"http://{session.user}:{session.token}@{session.host}:{session.port}"]
    extra = [flag for flag in spec.extra]
    return flags + extra


def apply_proxy(command: List[str]) -> List[str]:
    """Route ``command`` through the active session, if it is that tool's binary.

    Any proxy flag already in the command is dropped first. Commands of other
    binaries (help calls, helpers) are returned unchanged.
    """
    session = _ACTIVE.get()
    if session is None or not command:
        return command
    spec = SPECS.get(session.tool_name)
    if spec is None or os.path.basename(str(command[0])) not in spec.binaries:
        return command
    body = _strip(list(command[1:]), spec)
    extra = [flag for flag in spec.extra if flag in body]
    flags = [flag for flag in _flags(spec, session) if flag not in extra]
    return [command[0], *body, *flags]


def redact_command(command: List[str]) -> List[str]:
    """``command`` with any session credential masked, for logs."""
    session = _ACTIVE.get()
    if session is None:
        return command
    return [part.replace(session.token, "[redacted]") for part in command]


# --- the session lifecycle ----------------------------------------------------


def _relay() -> Tuple[str, str]:
    from app.core.config import settings

    url = str(getattr(settings, "AGENT_PROBE_RUNNER_URL", "") or "").rstrip("/")
    token = str(getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "") or "")
    return url, token


def _oob_suffixes(manager: Any) -> List[str]:
    if not getattr(manager, "_oob_callbacks_allowed", False):
        return []
    from app.services.agent.custom_probe import OOB_HOST_SUFFIXES

    suffixes = list(OOB_HOST_SUFFIXES)
    try:
        from app.services.interactsh_service import configured_server

        own = configured_server()
        if own:
            suffixes.append(own.split("://")[-1].split("/")[0].split(":")[0])
    except Exception:  # pragma: no cover - optional
        pass
    return suffixes


async def _post(path: str, payload: Dict[str, Any], timeout: float = 20.0) -> Dict[str, Any]:
    import httpx

    url, token = _relay()
    if not url or not token:
        raise RuntimeError("probe-egress relay is not configured "
                           "(AGENT_PROBE_RUNNER_URL / AGENT_PROBE_RUNNER_TOKEN)")
    async with httpx.AsyncClient(trust_env=False, timeout=timeout) as client:
        response = await client.post(f"{url}{path}", json=payload,
                                     headers={"Authorization": f"Bearer {token}"})
    if response.status_code != 200:
        raise RuntimeError(f"probe-egress returned HTTP {response.status_code} for {path}")
    data = response.json()
    if not isinstance(data, dict):
        raise RuntimeError("probe-egress returned invalid JSON")
    return data


async def open_session(manager: Any, tool_name: str, ttl_sec: float = _DEFAULT_TTL) -> ProxySession:
    from app.services.agent.assessment_scope import allowed_hosts

    hosts = sorted(allowed_hosts(manager))
    if not hosts:
        raise RuntimeError("no in-scope hosts to admit")
    data = await _post("/session", {
        "allowed_hosts": hosts,
        "oob_suffixes": _oob_suffixes(manager),
        "ttl_sec": ttl_sec,
    })
    try:
        return ProxySession(
            tool_name=tool_name, session=str(data["session"]),
            host=str(data["proxy_host"]), port=int(data["proxy_port"]),
            user=str(data.get("proxy_user") or "job"), token=str(data["proxy_token"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError("probe-egress returned an incomplete session") from exc


async def close_session(session: ProxySession) -> Dict[str, Any]:
    return await _post("/session/close", {"session": session.session}, timeout=60.0)


def _scrub(value: Any, secret: str) -> Any:
    """Remove the session credential from a tool result (scanners echo proxies)."""
    if not secret:
        return value
    if isinstance(value, str):
        return value.replace(secret, "[redacted]")
    if isinstance(value, dict):
        return {key: _scrub(item, secret) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub(item, secret) for item in value]
    return value


async def run_recorded(
    manager: Any, tool_name: str, call: Callable[[], Awaitable[Dict[str, Any]]],
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """Run ``call`` (one MCP scanner call) inside a recording proxy session.

    Returns the call's result and a recording summary, or ``None`` when the
    tool is not proxied or recording is off.
    """
    if mode() != "record" or not proxied(tool_name):
        return await call(), None
    try:
        session = await open_session(manager, tool_name)
    except Exception as exc:
        logger.warning("Scanner traffic not recorded for %s: %s", tool_name, exc)
        return await call(), {"recorded": False, "reason": str(exc)[:200]}
    token = _ACTIVE.set(session)
    try:
        result = _scrub(await call(), session.token)
    finally:
        _ACTIVE.reset(token)
        try:
            recording = await close_session(session)
        except Exception as exc:
            logger.warning("Scanner session close failed for %s: %s", tool_name, exc)
            recording = {"error": str(exc)[:200]}
    if recording.get("error"):
        return result, {"recorded": False, "reason": recording["error"]}
    exchanges = [item for item in recording.get("exchanges") or [] if isinstance(item, dict)]
    egress = [item for item in recording.get("egress") or [] if isinstance(item, dict)]
    summary = {
        "recorded": True,
        "requests_sent": int(recording.get("requests_sent") or 0),
        "exchanges": exchanges[:MAX_RECORDED_EXCHANGES],
        "exchanges_dropped": int(recording.get("exchanges_dropped") or 0)
        + max(0, len(exchanges) - MAX_RECORDED_EXCHANGES),
        "refused": int(recording.get("refused")
                       or sum(1 for item in egress if item.get("allowed") is False)),
    }
    return result, summary
