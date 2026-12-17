"""Interactive PTY shells in the probe sandbox (n5, E64).

Five agent tools, mixed into ``ASMToolsManager`` when ``AGENT_SANDBOX_PTY`` is
on (with ``AGENT_CUSTOM_PROBE_MODE=isolated`` and ``AGENT_SANDBOX_SHELL``):

* ``shell_open(name?)``: start a bash on a pseudo-terminal in probe-runner, as
  a long-lived job with the same per-job uid, limits, proxy variables, CA and
  egress scope as a one-shot ``sandbox_shell`` job.
* ``shell_send(id, text, enter=true)``: type a line. The executor runs the
  interception gate on it as ``sandbox_shell`` with ``{"command": text}``
  (``gate_view``), so deny / confirm rules, the risk score, RoE, turbo and
  autonomous approval apply to every line exactly as to a one-shot command.
  The same refused flags (``shell_command_violations``) apply here too.
* ``shell_read(id, wait_ms, max_bytes)``: new output since the last read
  (ANSI stripped by default), plus the HTTP exchanges the shell's proxy
  credential recorded since the previous call, stored as evidence.
* ``shell_close(id)`` and ``shell_list()``.

Shells are session-bound and org-scoped: the registry here maps each shell id
to the (organization, session) that opened it, and probe-runner refuses an id
under another session key. The kill switch (``kill_switch.stop_session``),
the organization emergency stop and session delete (``session_purge``) end
them: they are registered as in-flight sandbox jobs, so ``/cancel`` by job id
or session key revokes the proxy credential in probe-egress and kills and
reaps the shell's processes in probe-runner (D4 uid reaper).
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

PTY_TOOLS = ("shell_open", "shell_send", "shell_read", "shell_close", "shell_list")
# Tools that send nothing to a target: they skip the interception gate (the
# gate applies per line sent; opening a shell is gated under its own name).
UNGATED_PTY_TOOLS = frozenset({"shell_read", "shell_close", "shell_list"})
MAX_SEND_BYTES = 8000

TOOL_DOCS = """
- **shell_open**: Start an interactive bash on a pseudo-terminal in the isolated probe runner (same tools, egress scope and recording as sandbox_shell). Args: **name** (optional label). Returns shell_id. Use it for multi-step interactive work (a REPL, a tool that prompts, a long-running listener-free process); prefer sandbox_shell for one-shot commands. At most a few per session; idle shells are closed after some minutes.
- **shell_send**: Type a line into an open shell. Args: **id** (shell_id), **text**, **enter** (default true; false sends the text without a newline, e.g. "\\u0003" for Ctrl-C). Every line is approved and refused like a sandbox_shell command. Then call shell_read.
- **shell_read**: New output since the last read. Args: **id**, **wait_ms** (default 1500, max 30000), **max_bytes** (default 16384). Returns output (ANSI stripped), more (unread output remains), alive, and exchanges[].evidence_id for HTTP the shell sent.
- **shell_close**: End a shell and every process it started. Args: **id**.
- **shell_list**: Open shells of this session.
"""


def enabled() -> bool:
    from app.core.config import settings
    from app.services.agent.custom_probe import custom_probe_mode

    return (bool(getattr(settings, "AGENT_SANDBOX_PTY", False))
            and bool(getattr(settings, "AGENT_SANDBOX_SHELL", False))
            and custom_probe_mode() == "isolated")


def tool_docs() -> str:
    return "\n### Interactive sandbox shells" + TOOL_DOCS if enabled() else ""


def gate_view(tool_name: str, tool_args: Optional[dict]) -> Optional[Tuple[str, dict]]:
    """What the interception gate sees for a PTY tool call.

    ``shell_send`` is gated as the ``sandbox_shell`` command it types; read,
    close and list send nothing and return ``None`` (no gate). Anything else
    is gated as itself.
    """
    args = tool_args if isinstance(tool_args, dict) else {}
    if tool_name == "shell_send":
        view = {"command": str(args.get("text") or "")}
        if args.get("_confirm_token"):
            view["_confirm_token"] = args["_confirm_token"]
        return "sandbox_shell", view
    if tool_name in UNGATED_PTY_TOOLS:
        return None
    return tool_name, args


# ---------------------------------------------------------------------------
# registry (this process): shell id -> owner and request-budget state
# ---------------------------------------------------------------------------

_shells: Dict[str, Dict[str, Any]] = {}
_lock = threading.Lock()


def _register(shell_id: str, *, organization_id: Optional[int], session_id: str, name: str) -> None:
    with _lock:
        _shells[shell_id] = {"shell_id": shell_id, "organization_id": organization_id,
                             "session_id": session_id, "name": name, "opened_at": time.time(),
                             "sent_seen": 0, "reserved": 0, "cap": 0}


def _forget(shell_id: str) -> Optional[Dict[str, Any]]:
    from app.services.agent import sandbox_jobs

    sandbox_jobs.unregister(shell_id)
    with _lock:
        return _shells.pop(shell_id, None)


def owned(shell_id: str, organization_id: Optional[int], session_id: str) -> Optional[Dict[str, Any]]:
    """The shell's record if it belongs to this org and session, else None."""
    with _lock:
        item = _shells.get(str(shell_id or ""))
    if item is None or item["session_id"] != session_id:
        return None
    if item["organization_id"] != organization_id:
        return None
    return item


def shells_of(session_id: str, organization_id: Optional[int] = None) -> List[Dict[str, Any]]:
    with _lock:
        return [dict(s) for s in _shells.values() if s["session_id"] == session_id
                and (organization_id is None or s["organization_id"] == organization_id)]


# ---------------------------------------------------------------------------
# relay calls
# ---------------------------------------------------------------------------

async def _relay(op: str, payload: Dict[str, Any], timeout: float = 30.0) -> Tuple[int, Dict[str, Any]]:
    import httpx

    from app.core.config import settings

    url = str(getattr(settings, "AGENT_PROBE_RUNNER_URL", "") or "").rstrip("/")
    token = str(getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "") or "")
    if not url or not token:
        return 503, {"ok": False, "error": "probe runner is not configured "
                                           "(AGENT_PROBE_RUNNER_URL / AGENT_PROBE_RUNNER_TOKEN)"}
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=timeout) as client:
            response = await client.post(f"{url}/shell/{op}", json=payload,
                                         headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError as exc:
        return 502, {"ok": False, "error": f"probe runner unreachable: {type(exc).__name__}"}
    try:
        data = response.json()
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    return response.status_code, data


def _context() -> Tuple[str, Optional[int]]:
    from app.services.agent.custom_probe import _session_context

    return _session_context()


def _clean_result(data: Dict[str, Any]) -> Dict[str, Any]:
    """Keep the fields the agent and the evidence path use."""
    from app.services.agent.custom_probe import MAX_JOB_EXCHANGES

    keep = ("ok", "error", "shell_id", "name", "alive", "exit_code", "unread_bytes",
            "output_bytes", "bytes_sent", "lines_sent", "idle_s", "created_age_s",
            "output", "more", "eof", "dropped_bytes", "written", "reason",
            "reaped_processes", "requests_sent")
    out = {k: data[k] for k in keep if k in data}
    if isinstance(out.get("output"), str):
        out["output"] = out["output"][:60_000]
    exchanges = [e for e in (data.get("exchanges") or []) if isinstance(e, dict)]
    out["exchanges"] = exchanges[:MAX_JOB_EXCHANGES]
    out["exchanges_dropped"] = int(data.get("exchanges_dropped") or 0) + max(
        0, len(exchanges) - MAX_JOB_EXCHANGES)
    out["egress"] = [e for e in (data.get("egress") or []) if isinstance(e, dict)][:200]
    if isinstance(data.get("tcp"), dict):
        out["tcp"] = data["tcp"]
    if isinstance(data.get("udp"), dict):
        out["udp"] = data["udp"]
    if isinstance(data.get("websockets"), list) and data["websockets"]:
        out["websockets"] = [w for w in data["websockets"][:20] if isinstance(w, dict)]
    if isinstance(data.get("bot_checkpoints"), list) and data["bot_checkpoints"]:
        out["bot_checkpoints"] = [c for c in data["bot_checkpoints"][:20] if isinstance(c, dict)]
    return out


def _observe(item: Dict[str, Any], sent_total: Any) -> None:
    """Record how many requests the shell's credential has sent so far."""
    if isinstance(sent_total, int):
        item["sent_seen"] = max(int(item.get("sent_seen") or 0), sent_total)


def _top_up(item: Dict[str, Any]) -> int:
    """Raise the shell's request cap so up to one job block is unspent.

    Under a request ceiling the block is reserved from the run's budget (as a
    one-shot job's is); at most one block is outstanding per shell, and what
    is left is refunded when the shell closes. Returns the new cap, or -1
    when the ceiling is spent.
    """
    from app.services.agent.request_budget import SANDBOX_JOB_REQUESTS, active

    sent = int(item.get("sent_seen") or 0)
    cap = max(int(item.get("cap") or 0), sent)
    budget = active()
    if budget is None:
        item["cap"] = sent + SANDBOX_JOB_REQUESTS
        return item["cap"]
    need = SANDBOX_JOB_REQUESTS - (cap - sent)
    if need > 0:
        got = budget.reserve_block(need)
        item["reserved"] = int(item.get("reserved") or 0) + got
        cap += got
    item["cap"] = cap
    return cap if cap > sent else -1


def _refund(item: Dict[str, Any]) -> None:
    from app.services.agent.request_budget import active

    budget = active()
    reserved = int(item.get("reserved") or 0)
    if budget is not None and reserved:
        budget.refund(max(0, reserved - min(int(item.get("sent_seen") or 0), reserved)))
    item["reserved"] = 0


def _note_egress(result: Dict[str, Any], hosts: List[str]) -> None:
    from app.services.agent.custom_probe import _note_egress as note

    note(result, hosts)


# ---------------------------------------------------------------------------
# operations
# ---------------------------------------------------------------------------

async def open_shell(*, hosts: List[str], name: str = "", method_policy: Optional[dict] = None,
                     oob_allowed: bool = True) -> Dict[str, Any]:
    from app.core.config import settings
    from app.services.agent import sandbox_jobs
    from app.services.agent.custom_probe import OOB_HOST_SUFFIXES, _normalize_hosts, _sandbox_gate

    if not enabled():
        return {"ok": False, "error": "sandbox_pty_disabled",
                "detail": "Requires AGENT_SANDBOX_PTY, AGENT_SANDBOX_SHELL and "
                          "AGENT_CUSTOM_PROBE_MODE=isolated."}
    session_id, org = _context()
    if not session_id or not org:
        return {"ok": False, "error": "no agent session in context"}
    hosts = _normalize_hosts(hosts)
    if not hosts:
        return {"ok": False, "error": "No in-scope hosts. Set a primary target first."}
    refusal = await _sandbox_gate()
    if refusal:
        return refusal
    cap = max(1, int(getattr(settings, "AGENT_SANDBOX_PTY_MAX_PER_SESSION", 3) or 3))
    if len(shells_of(session_id, org)) >= cap:
        return {"ok": False, "error": "shell_limit",
                "detail": f"At most {cap} open shells per session; close one with shell_close."}
    shell_id = "pty-" + secrets.token_hex(12)
    payload: Dict[str, Any] = {
        "job_id": shell_id, "session_key": sandbox_jobs.session_key(session_id),
        "name": str(name or "")[:40], "allowed_hosts": hosts,
        "oob_suffixes": list(OOB_HOST_SUFFIXES) if oob_allowed else [],
        # Nothing may be sent before the first approved line raises the cap.
        "max_requests": 0,
    }
    if method_policy is not None:
        payload["method_policy"] = method_policy
    try:
        from app.services.agent.sandbox_streams import job_fields

        payload.update(await asyncio.to_thread(job_fields, org))
    except Exception:
        pass
    # n2 (P77): operator host mappings; unreadable scope with mappings refuses.
    try:
        from app.services.agent import sandbox_host_mappings

        mapped = await asyncio.to_thread(sandbox_host_mappings.job_fields, org, hosts, session_id)
    except Exception as exc:
        return {"ok": False, "error": "host_mappings_unverified",
                "detail": f"Sandbox host mappings could not be checked: {str(exc)[:200]}"}
    if mapped.get("host_map"):
        payload["host_map"] = mapped["host_map"]
    try:
        from app.services.agent import traffic_shaping

        await traffic_shaping.prime()
        shaping = traffic_shaping.sandbox_spec(hosts, job_id=shell_id)
        if shaping:
            payload["shaping"] = shaping
    except Exception:
        pass
    try:
        from app.services.agent.egress_governor import sandbox_pace

        pace = sandbox_pace(org)
        if pace:
            payload["pace"] = pace
    except Exception:
        pass
    _register(shell_id, organization_id=org, session_id=session_id, name=payload["name"])
    # An open shell is an in-flight job for the kill switch and emergency stop.
    sandbox_jobs.register(shell_id, session_id=session_id, organization_id=org, task=None)
    status, data = await _relay("open", payload)
    if status != 200 or not data.get("ok"):
        _forget(shell_id)
        return {"ok": False, "error": data.get("error") or f"probe runner returned HTTP {status}"}
    out = _clean_result(data)
    out["shell_id"] = shell_id
    return out


async def send(shell_id: str, text: str, *, enter: bool = True, hosts: List[str]) -> Dict[str, Any]:
    from app.services.agent.custom_probe import (
        _normalize_hosts, _sandbox_gate, shell_command_violations,
    )
    from app.services.agent.request_budget import active

    session_id, org = _context()
    item = owned(shell_id, org, session_id)
    if item is None:
        return {"ok": False, "error": "no such shell in this session"}
    text = str(text or "")
    if len(text.encode()) > MAX_SEND_BYTES:
        return {"ok": False, "error": f"text exceeds {MAX_SEND_BYTES} bytes"}
    if text.strip():
        violations = shell_command_violations(text)
        if violations:
            return {"ok": False, "error": "Sandbox rejected command", "violations": violations}
    refusal = await _sandbox_gate()
    if refusal:
        return refusal
    cap = _top_up(item)
    if cap < 0:
        budget = active()
        return {"ok": False, "error": "request_ceiling_reached",
                "detail": (f"The run's request ceiling is spent ({budget.used}/{budget.limit})."
                           if budget is not None else "The run's request ceiling is spent.")}
    hosts = _normalize_hosts(hosts)
    status, data = await _relay("send", {
        "job_id": shell_id, "session_key": _session_key(session_id), "text": text,
        "enter": bool(enter), "allowed_hosts": hosts, "max_requests": cap})
    if status == 404:
        _refund(item)
        _forget(shell_id)
        return {"ok": False, "error": "the shell is gone (closed, idle timeout or stopped)"}
    _observe(item, data.get("requests_sent"))
    out = _clean_result(data)
    if status != 200:
        out["ok"] = False
        out.setdefault("error", f"probe runner returned HTTP {status}")
    _note_egress(out, hosts)
    out["hint"] = "Call shell_read(id) to see the output."
    return out


def _session_key(session_id: str) -> str:
    from app.services.agent import sandbox_jobs

    return sandbox_jobs.session_key(session_id)


async def read(shell_id: str, *, wait_ms: int = 1500, max_bytes: int = 16384,
               strip_ansi: bool = True, hosts: Optional[List[str]] = None) -> Dict[str, Any]:
    session_id, org = _context()
    item = owned(shell_id, org, session_id)
    if item is None:
        return {"ok": False, "error": "no such shell in this session"}
    wait_ms = max(0, min(int(wait_ms or 0), 30_000))
    status, data = await _relay("read", {
        "job_id": shell_id, "session_key": _session_key(session_id), "wait_ms": wait_ms,
        "max_bytes": max(256, min(int(max_bytes or 16384), 65536)),
        "strip_ansi": bool(strip_ansi)}, timeout=wait_ms / 1000.0 + 30)
    if status == 404:
        _refund(item)
        _forget(shell_id)
        return {"ok": False, "error": "the shell is gone (closed, idle timeout or stopped)"}
    _observe(item, data.get("requests_sent"))
    out = _clean_result(data)
    if status != 200:
        out["ok"] = False
        out.setdefault("error", f"probe runner returned HTTP {status}")
    if hosts:
        _note_egress(out, hosts)
    return out


async def close(shell_id: str) -> Dict[str, Any]:
    session_id, org = _context()
    item = owned(shell_id, org, session_id)
    if item is None:
        return {"ok": False, "error": "no such shell in this session"}
    status, data = await _relay("close", {"job_id": shell_id,
                                          "session_key": _session_key(session_id)})
    _observe(item, data.get("requests_sent"))
    _refund(item)
    _forget(shell_id)
    out = _clean_result(data)
    out["ok"] = status in (200, 404)
    out["shell_id"] = shell_id
    return out


async def list_shells() -> Dict[str, Any]:
    session_id, org = _context()
    mine = {s["shell_id"]: s for s in shells_of(session_id, org)}
    if not mine:
        return {"ok": True, "shells": []}
    status, data = await _relay("list", {"session_key": _session_key(session_id)})
    live = {s.get("shell_id"): s for s in (data.get("shells") or []) if isinstance(s, dict)}
    if status == 200:
        for gone in [sid for sid in mine if sid not in live]:
            _forget(gone)  # idle-reaped or killed in the runner
    return {"ok": status == 200,
            "shells": [{**live.get(sid, {}), "shell_id": sid, "name": item["name"]}
                       for sid, item in mine.items() if sid in live or status != 200]}


async def close_session(session_id: str, organization_id: Optional[int] = None) -> int:
    """End every shell of a session (purge / stop). Never raises."""
    items = shells_of(session_id, organization_id)
    if not items:
        return 0
    from app.services.agent import sandbox_jobs

    try:
        await sandbox_jobs._relay_post("/cancel", {
            "job_ids": [s["shell_id"] for s in items],
            "session_keys": [sandbox_jobs.session_key(session_id)], "end_session": False})
    except Exception:
        logger.debug("PTY shell cancel failed for %s", session_id, exc_info=True)
    for item in items:
        _forget(item["shell_id"])
    return len(items)


def forget_session(session_id: str) -> int:
    """Drop the registry entries of a session whose jobs were just cancelled."""
    items = shells_of(session_id)
    for item in items:
        _forget(item["shell_id"])
    return len(items)


# ---------------------------------------------------------------------------
# session purge (sec3)
# ---------------------------------------------------------------------------

async def _purge(ctx) -> None:
    await close_session(ctx.session_id, ctx.organization_id)


try:
    from app.services.agent import session_purge as _session_purge

    _session_purge.register("sandbox_pty", _purge)
except Exception:  # pragma: no cover - import order
    logger.debug("sandbox_pty purge registration skipped", exc_info=True)


# ---------------------------------------------------------------------------
# agent tools
# ---------------------------------------------------------------------------

class SandboxPtyTools:
    """Mixed into ASMToolsManager; methods use its scope and evidence helpers."""

    def _pty_result(self, result: Dict[str, Any]) -> str:
        from app.services.agent.sandbox_streams import record_sandbox_streams

        record_sandbox_streams(self, result, tool="shell")
        from app.services.agent.traffic_shaping import note_sandbox_result

        note_sandbox_result(result)
        if result.get("exchanges"):
            result["exchanges"] = self._record_probe_exchanges(result["exchanges"])
            result["hint"] = ("HTTP this shell sent is recorded under exchanges[].evidence_id; "
                              "read it with read_evidence and cite the IDs.")
        elif not result.get("exchanges"):
            result.pop("exchanges", None)
            result.pop("exchanges_dropped", None)
        if not result.get("egress"):
            result.pop("egress", None)
        return self._sandbox_result_text(result)

    async def shell_open(self, name: str = "", **kwargs: Any) -> str:
        """Start an interactive bash on a pty in the isolated probe runner.

        name: optional label. Returns shell_id for shell_send / shell_read."""
        result = await open_shell(hosts=self._probe_scope_hosts(None), name=name,
                                  method_policy=self._probe_method_policy(),
                                  oob_allowed=bool(self._oob_callbacks_allowed))
        return self._pty_result(result)

    async def shell_send(self, id: str = "", text: str = "", enter: bool = True,  # noqa: A002
                         **kwargs: Any) -> str:
        """Type a line into an open shell (approved like a sandbox_shell command).

        id: shell_id; text: what to type; enter: append a newline (default true)."""
        shell_id = id or str(kwargs.get("shell_id") or "")
        if isinstance(enter, str):
            enter = enter.strip().lower() not in ("false", "0", "no")
        result = await send(shell_id, text, enter=bool(enter),
                            hosts=self._probe_scope_hosts(None))
        if result.get("ok"):
            from app.services.agent.probe_provenance import record_sandbox_exec

            try:
                result["provenance"] = record_sandbox_exec(
                    kind="pty", command=text, scope_hosts=self._probe_scope_hosts(None),
                    runner_identity=None)
            except Exception:
                pass
        return self._pty_result(result)

    async def shell_read(self, id: str = "", wait_ms: int = 1500,  # noqa: A002
                         max_bytes: int = 16384, strip_ansi: bool = True, **kwargs: Any) -> str:
        """New output of a shell since the last read.

        id: shell_id; wait_ms: how long to wait for output (max 30000);
        max_bytes: most bytes to return (max 65536)."""
        shell_id = id or str(kwargs.get("shell_id") or "")
        try:
            wait_ms, max_bytes = int(wait_ms), int(max_bytes)
        except (TypeError, ValueError):
            return json.dumps({"ok": False, "error": "wait_ms and max_bytes must be integers"})
        if isinstance(strip_ansi, str):
            strip_ansi = strip_ansi.strip().lower() not in ("false", "0", "no")
        result = await read(shell_id, wait_ms=wait_ms, max_bytes=max_bytes,
                            strip_ansi=bool(strip_ansi), hosts=self._probe_scope_hosts(None))
        return self._pty_result(result)

    async def shell_close(self, id: str = "", **kwargs: Any) -> str:  # noqa: A002
        """End a shell and every process it started. id: shell_id."""
        shell_id = id or str(kwargs.get("shell_id") or "")
        return self._pty_result(await close(shell_id))

    async def shell_list(self, **kwargs: Any) -> str:
        """Open shells of this session."""
        return json.dumps(await list_shells(), default=str)


__all__ = ["PTY_TOOLS", "SandboxPtyTools", "TOOL_DOCS", "UNGATED_PTY_TOOLS", "close_session",
           "enabled", "forget_session", "gate_view", "tool_docs"]
