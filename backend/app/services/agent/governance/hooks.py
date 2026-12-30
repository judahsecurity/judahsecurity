"""Runtime glue between Prowl's tool path and the governance modules.

Shared files call into this module with one line each:

* ``tools.py`` (before the confirmation gate): ``await pre_tool_call(self, name, args)``
  scores the call, records the verdict in the action ledger and audit chain,
  and leaves it for the gate.
* ``confirmation_service.gate``: ``approval_requirement(name, args)`` says
  whether this call must reach a human (risky class or high risk score).
* ``content_shield.shield_tool_output``: ``note_shield_report(name, report)``
  taints the current run when tool output carries a prompt injection.
* ``action_ledger.start_run/finish_run`` and ``create_finding``: ``audit_event``.

Every function here is best-effort: governance bookkeeping never breaks a run.
Credits: risk verdicts, taint and the hash chain follow ARTEX-Ultra
``security/policy`` and ``security/audit`` (independent implementation).
"""

from __future__ import annotations

import asyncio
import logging
import os
from contextvars import ContextVar
from typing import Any, Dict, Optional, Tuple

from app.services.agent.governance.risk_scorer import CallContext, RiskVerdict, TaintTracker, assess

logger = logging.getLogger(__name__)

MODES = ("off", "shadow", "enforce")
RISKY_CLASSES = ("state_change_production", "credential_testing", "destructive", "oob_callback",
                 "high_risk_score")

# (tool_name, args signature, verdict) for the call currently passing the gate.
current_verdict: ContextVar[Optional[Tuple[str, str, RiskVerdict]]] = ContextVar(
    "governance_current_verdict", default=None)

_TAINT: Optional[TaintTracker] = None


def _settings() -> Any:
    from app.core.config import settings

    return settings


def mode(flag: str, default: str = "shadow") -> str:
    try:
        value = str(getattr(_settings(), flag, default) or default).strip().lower()
    except Exception:
        value = default
    return value if value in MODES else default


def taint_tracker() -> TaintTracker:
    global _TAINT
    if _TAINT is None:
        try:
            ttl = float(getattr(_settings(), "AGENT_RISK_TAINT_TTL_SECONDS", 1800) or 1800)
        except (TypeError, ValueError):
            ttl = 1800.0
        _TAINT = TaintTracker(ttl=ttl)
    return _TAINT


# Set by the fireteam around each specialist (its own asyncio task, so the
# value never leaks to siblings). An injection a specialist reads taints that
# specialist, not every teammate running in parallel.
current_worker: ContextVar[str] = ContextVar("governance_current_worker", default="")


def run_key() -> str:
    """The run (or, outside a ledgered run, the session), ignoring the worker."""
    token = current_worker.set("")
    try:
        return task_key()
    finally:
        current_worker.reset(token)


def task_key() -> str:
    """The worker, run or (outside a ledgered run) session the current call belongs to."""
    worker = current_worker.get()
    try:
        from app.services.agent.action_ledger import active_run_id

        run_id = active_run_id.get()
        if run_id:
            return f"run:{run_id}:worker:{worker}" if worker else f"run:{run_id}"
    except Exception:
        pass
    try:
        from app.services.agent.tools import current_session_id

        session = current_session_id.get()
        if session:
            return f"session:{session}"
    except Exception:
        pass
    return ""


def _context_ids() -> Dict[str, Any]:
    out: Dict[str, Any] = {"run_id": "", "session_id": "", "organization_id": None, "user_id": None}
    try:
        from app.services.agent.action_ledger import active_run_id

        out["run_id"] = active_run_id.get() or ""
    except Exception:
        pass
    try:
        from app.services.agent.tools import (
            current_organization_id, current_session_id, current_user_id,
        )

        out["session_id"] = current_session_id.get() or ""
        out["organization_id"] = current_organization_id.get()
        out["user_id"] = current_user_id.get()
    except Exception:
        pass
    return out


def _csv(value: Any) -> Tuple[str, ...]:
    return tuple(p.strip() for p in str(value or "").split(",") if p.strip())


def _signature(tool_name: str, tool_args: Any) -> str:
    from app.services.agent.declined_actions import action_signature

    args = {k: v for k, v in (tool_args or {}).items() if k != "_confirm_token"} \
        if isinstance(tool_args, dict) else {"_raw": str(tool_args)}
    return action_signature(tool_name, args)


def build_context(executor: Any, tool_name: str) -> CallContext:
    settings = _settings()
    scope = set()
    if executor is not None:
        try:
            scope = {str(h) for h in (getattr(executor, "_assessment_scope", None) or ())}
        except Exception:
            scope = set()
    try:
        from app.services.agent.confirmation_service import READONLY_TOOLS

        readonly = tool_name in READONLY_TOOLS or tool_name.endswith("_help")
    except Exception:
        readonly = False
    # A worker is escalated by its own taint and by the run's (the commander
    # read the injection before dispatching it); siblings stay clean.
    tainted, reason, severity = taint_tracker().active(task_key())
    if not tainted and current_worker.get():
        tainted, reason, severity = taint_tracker().active(run_key())
    try:
        threshold = float(getattr(settings, "AGENT_RISK_APPROVAL_THRESHOLD", 0.65) or 0.65)
    except (TypeError, ValueError):
        threshold = 0.65
    return CallContext(
        scope_hosts=sorted(scope), tainted=tainted, taint_reason=reason, taint_severity=severity,
        indicators=_csv(getattr(settings, "AGENT_RISK_INDICATORS", "")),
        nonproduction_patterns=_csv(getattr(settings, "AGENT_NONPRODUCTION_HOST_PATTERNS", "")),
        readonly=readonly, threshold=threshold,
    )


def score(executor: Any, tool_name: str, tool_args: Any,
          honeypots: Optional[Dict[str, str]] = None) -> Optional[RiskVerdict]:
    """Score a call (no side effects). None when both governance flags are off."""
    if mode("AGENT_RISK_SCORER") == "off" and mode("AGENT_RISKY_ACTION_APPROVAL") == "off":
        return None
    try:
        context = build_context(executor, tool_name)
        context.honeypots = honeypots or {}
        return assess(tool_name, tool_args, context)
    except Exception:
        logger.exception("Risk scorer failed for %s", tool_name)
        return None


def _honeypots(tool_args: Any) -> Dict[str, str]:
    """Hosts this call names that Judah's scans suggest are honeypots."""
    from app.services import honeypot_service
    from app.services.agent.governance.risk_scorer import hosts_in

    hosts = hosts_in(tool_args)
    if not hosts:
        return {}
    flagged = honeypot_service.lookup(_context_ids()["organization_id"], hosts)
    return {host: honeypot_service.reasons(v) for host, v in flagged.items()}


async def pre_tool_call(executor: Any, tool_name: str, tool_args: Any) -> Optional[RiskVerdict]:
    """Score the call, keep the verdict for the gate, record it. Never raises."""
    honeypots: Dict[str, str] = {}
    if mode("AGENT_RISK_SCORER") != "off":
        try:
            honeypots = await asyncio.to_thread(_honeypots, tool_args)
        except Exception:
            logger.warning("honeypot lookup failed for %s", tool_name, exc_info=True)
    verdict = score(executor, tool_name, tool_args, honeypots)
    if verdict is None:
        current_verdict.set(None)
        return None
    try:
        current_verdict.set((tool_name, _signature(tool_name, tool_args), verdict))
    except Exception:
        current_verdict.set(None)
    if verdict.signals or verdict.risk_classes:
        try:
            await asyncio.to_thread(_record_verdict, tool_name, tool_args, verdict, _context_ids())
        except Exception:
            logger.debug("risk verdict record failed", exc_info=True)
    return verdict


def _target(tool_args: Any) -> str:
    if isinstance(tool_args, dict):
        for key in ("url", "target", "host"):
            if isinstance(tool_args.get(key), str) and tool_args[key]:
                return tool_args[key]
    from app.services.agent.governance.risk_scorer import hosts_in

    hosts = hosts_in(tool_args)
    return hosts[0] if hosts else ""


def _record_verdict(tool_name: str, tool_args: Any, verdict: RiskVerdict, ids: Dict[str, Any]) -> None:
    from app.services.agent.action_ledger import append_action, safe_target

    target = safe_target(_target(tool_args))
    summary = (f"risk {verdict.level} {verdict.score:.2f} "
               f"[{','.join(verdict.risk_classes) or '-'}] "
               f"mode={mode('AGENT_RISK_SCORER')}: " + "; ".join(s.title for s in verdict.signals))
    try:
        append_action(ids["run_id"] or None, os.urandom(16).hex(), "risk_assessed",
                      f"risk:{tool_name}"[:128], target=target, phase="governance",
                      detail=summary)
    except Exception:
        logger.debug("ledger risk receipt failed", exc_info=True)
    if verdict.risk_classes or verdict.level in ("medium", "high", "critical"):
        from app.services.audit_chain import append

        append("agent.tool_risk", organization_id=ids["organization_id"], user_id=ids["user_id"],
               actor="prowl-agent", run_id=ids["run_id"], session_id=ids["session_id"],
               target=target, outcome="flagged" if verdict.requires_approval else "success",
               risk_class=",".join(verdict.risk_classes),
               detail={"tool": tool_name, **verdict.to_dict(),
                       "scorer_mode": mode("AGENT_RISK_SCORER"),
                       "approval_mode": mode("AGENT_RISKY_ACTION_APPROVAL")})


def approval_requirement(tool_name: str, tool_args: Any) -> Dict[str, Any]:
    """Whether the gate must send this call to a human, and why.

    Uses the verdict ``pre_tool_call`` computed for this exact call when
    present; otherwise scores it now without executor context.
    """
    try:
        held = current_verdict.get()
        verdict = None
        if held and held[0] == tool_name and held[1] == _signature(tool_name, tool_args):
            verdict = held[2]
        if verdict is None:
            verdict = score(None, tool_name, tool_args)
        if verdict is None:
            return {"required": False}
        settings = _settings()
        gated_classes = set(_csv(getattr(settings, "AGENT_APPROVAL_CLASSES", ",".join(RISKY_CLASSES))))
        approval_mode = mode("AGENT_RISKY_ACTION_APPROVAL")
        scorer_mode = mode("AGENT_RISK_SCORER")
        triggered = sorted(set(verdict.risk_classes) & gated_classes - {"high_risk_score"})
        by_class = approval_mode == "enforce" and bool(triggered)
        by_score = scorer_mode == "enforce" and verdict.requires_approval
        would = bool(triggered) or verdict.requires_approval
        return {
            "required": bool(by_class or by_score),
            "would_require": would,
            "risk_classes": list(verdict.risk_classes),
            "triggered_classes": triggered + (["high_risk_score"] if verdict.requires_approval else []),
            "verdict": verdict.to_dict(),
            "scorer_mode": scorer_mode,
            "approval_mode": approval_mode,
            "task_key": task_key(),
        }
    except Exception:
        logger.exception("approval requirement evaluation failed for %s", tool_name)
        return {"required": False}


def note_shield_report(tool_name: str, report: Any) -> None:
    """Taint the current run when content_shield found a prompt injection."""
    try:
        if not getattr(report, "injection", False):
            return
        if mode("AGENT_RISK_SCORER") == "off":
            return
        key = task_key()
        if not key:
            return
        categories = ",".join(getattr(report, "categories", []) or [])
        severity = str(getattr(report, "severity", "low") or "low")
        taint_tracker().mark(key, f"{tool_name} output: {categories}", severity)
        ids = _context_ids()
        from app.services.audit_chain import append

        append("agent.taint", organization_id=ids["organization_id"], user_id=ids["user_id"],
               actor="prowl-agent", run_id=ids["run_id"], session_id=ids["session_id"],
               target=tool_name, outcome="flagged", risk_class="prompt_injection",
               detail={"categories": categories, "severity": severity,
                       "snippets": list(getattr(report, "snippets", []) or [])[:3]})
    except Exception:
        logger.debug("taint marking failed", exc_info=True)


def audit_event(event_type: str, **fields: Any) -> None:
    """Append a chained audit record for an agent lifecycle event. Never raises."""
    try:
        from app.services.audit_chain import append

        ids = _context_ids()
        for key, value in ids.items():
            if not fields.get(key):
                fields[key] = value
        fields.setdefault("actor", "prowl-agent")
        append(event_type, **fields)
    except Exception:
        logger.debug("audit event failed", exc_info=True)


__all__ = ["approval_requirement", "audit_event", "build_context", "current_verdict", "mode",
           "note_shield_report", "pre_tool_call", "score", "task_key", "taint_tracker", "current_worker", "run_key"]
