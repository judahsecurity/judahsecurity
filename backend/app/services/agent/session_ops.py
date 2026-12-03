"""CAI-style session compact, prior-hunt reload, and spend-cap helpers."""

from __future__ import annotations

import json
import hashlib
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.services.agent.observability import redact_string

_KEEP_RECENT = 8
_MAX_BRIEF = 6000
_MAX_EVIDENCE_REFS = 24
_MAX_DEAD_ENDS = 12


def session_cost_usd(token_usage: Optional[Dict[str, Any]]) -> float:
    if not isinstance(token_usage, dict):
        return 0.0
    try:
        return float(token_usage.get("cost_usd") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def price_limit_usd(session_override: Optional[float] = None) -> float:
    if session_override is not None:
        try:
            return max(0.0, float(session_override))
        except (TypeError, ValueError):
            pass
    return max(0.0, float(getattr(settings, "AGENT_PRICE_LIMIT_USD", 0) or 0))


def over_budget(token_usage: Optional[Dict[str, Any]], limit_usd: float) -> bool:
    if limit_usd <= 0:
        return False
    return session_cost_usd(token_usage) >= limit_usd


def prior_identical_browser_action(
    trace: List[Dict[str, Any]], tool_args: Dict[str, Any], *, across_run: bool = False,
) -> Optional[Dict[str, Any]]:
    """Reuse only passive browser observations; proof and writes need fresh runs."""
    wanted = _passive_browser_signature(tool_args)
    if not wanted:
        return None
    steps = reversed(trace if across_run else trace[-24:])
    for step in steps:
        if across_run and wanted in (step.get("passive_browser_signatures") or []):
            return step
        if step.get("tool_name") != "execute_browser" or not step.get("success"):
            if across_run:
                continue
            break
        if _passive_browser_signature(step.get("tool_args") or {}) == wanted:
            return step
        if not across_run:
            break
    return None


def _passive_browser_signature(tool_args: Dict[str, Any]) -> str:
    try:
        spec = json.loads(tool_args.get("args") or "{}")
        actions = spec.get("actions")
        if not isinstance(actions, list) or not actions:
            return ""
        # A matching URL is not a duplicate proof: check_xss needs a fresh
        # execution nonce, while clicks, form submits and JS can change state.
        passive = {"navigate", "get_source", "check_response"}
        if any(not isinstance(action, dict) or action.get("action") not in passive
               for action in actions):
            return ""
        identity = spec.get("identity") or tool_args.get("identity") or "anonymous"
        signature = json.dumps(
            [identity, actions], sort_keys=True, separators=(",", ":"),
        )
        return hashlib.sha256(signature.encode()).hexdigest()
    except (TypeError, ValueError, AttributeError):
        return ""


def _step_target(step: Dict[str, Any]) -> str:
    args = step.get("tool_args")
    if not isinstance(args, dict):
        return ""
    for key in ("url", "target", "domain", "host", "url_template"):
        value = args.get(key)
        if isinstance(value, str) and value:
            return redact_string(value)[:120]
    return ""


def compact_execution_trace(
    trace: List[Dict[str, Any]],
    *,
    keep_recent: int = _KEEP_RECENT,
) -> Tuple[List[Dict[str, Any]], str]:
    """Collapse older steps into one summary step. Returns (new_trace, brief).

    The summary keeps what the next steps need and cannot re-derive cheaply:
    tool counts, actionable notes, failed approaches (so they are not retried)
    and evidence IDs of dropped outputs (so they can be re-read with
    read_evidence / search_evidence_lines instead of re-running the tool).
    A previous summary step is folded in, so repeated compaction accumulates
    rather than forgets.
    """
    steps = [s for s in (trace or []) if isinstance(s, dict)]
    if len(steps) <= keep_recent + 4:
        return steps, ""

    older, recent = steps[:-keep_recent], steps[-keep_recent:]
    tools: Counter = Counter()
    findings: List[str] = []
    passive_signatures: set[str] = set()
    evidence_refs: List[Dict[str, str]] = []
    dead_ends: List[str] = []

    def add_ref(ref: Dict[str, str]) -> None:
        if ref.get("id") and all(r.get("id") != ref["id"] for r in evidence_refs):
            evidence_refs.append(ref)

    def add_dead_end(text: str) -> None:
        if text and text not in dead_ends:
            dead_ends.append(text)

    for step in older:
        passive_signatures.update(step.get("passive_browser_signatures") or [])
        if step.get("tool_name") == "compact_context":
            tools.update({str(k): int(v) for k, v in (step.get("tool_counts") or {}).items()})
            for ref in step.get("evidence_refs") or []:
                if isinstance(ref, dict):
                    add_ref(ref)
            for text in step.get("dead_ends") or []:
                add_dead_end(str(text))
        else:
            if step.get("tool_name") == "execute_browser" and step.get("success"):
                signature = _passive_browser_signature(step.get("tool_args") or {})
                if signature:
                    passive_signatures.add(signature)
            name = step.get("tool_name")
            if name:
                tools[str(name)] += 1
            if name and step.get("artifact_id"):
                add_ref({
                    "id": str(step["artifact_id"]),
                    "tool": str(name),
                    "target": _step_target(step),
                    "iteration": str(step.get("iteration") or ""),
                })
            if name and step.get("success") is False:
                reason = redact_string(str(step.get("error_message") or "failed"))[:120]
                target = _step_target(step)
                add_dead_end(f"{name}{' ' + target if target else ''}: {reason}")
        for finding in step.get("actionable_findings") or []:
            text = redact_string(str(finding))[:240]
            if text and text not in findings:
                findings.append(text)

    # Newest references and failures are the most useful; keep a bounded tail.
    evidence_refs = evidence_refs[-_MAX_EVIDENCE_REFS:]
    dead_ends = dead_ends[-_MAX_DEAD_ENDS:]
    tool_line = ", ".join(f"{n}×{c}" for n, c in tools.most_common(16)) or "none"
    finding_line = "; ".join(findings[:12]) or "none recorded"
    lines = [
        f"Compacted {len(older)} earlier steps. Tools: {tool_line}.",
        f"Actionable notes: {finding_line}.",
    ]
    if dead_ends:
        lines.append("Failed attempts (do not repeat unchanged): " + "; ".join(dead_ends) + ".")
    if evidence_refs:
        refs = "; ".join(
            f"{r['tool']}{' ' + r['target'] if r.get('target') else ''} -> {r['id']}"
            for r in evidence_refs
        )
        lines.append(
            "Earlier outputs are stored, not lost; re-read with "
            "search_evidence_lines(id, pattern) or read_evidence(id) instead of "
            f"re-running: {refs}."
        )
    brief = "\n".join(lines)[:_MAX_BRIEF]

    compact_step = {
        "iteration": older[-1].get("iteration") or 0,
        "phase": older[-1].get("phase") or "informational",
        "thought": "Context compacted to keep the hunt in-window",
        "reasoning": "CAI-style /compact — older tool output dropped, summary retained",
        "tool_name": "compact_context",
        "tool_output": brief,
        "success": True,
        "actionable_findings": findings[:8],
        "passive_browser_signatures": sorted(passive_signatures)[:100],
        "tool_counts": dict(tools),
        "evidence_refs": evidence_refs,
        "dead_ends": dead_ends,
    }
    return [compact_step, *recent], brief


def trace_output_chars(trace: List[Any]) -> int:
    """Characters of tool output and reasoning the trace puts in the prompt."""
    total = 0
    for step in trace or []:
        if not isinstance(step, dict):
            continue
        for key in ("tool_output", "output_analysis", "thought"):
            value = step.get(key)
            if isinstance(value, str):
                total += len(value)
    return total


def should_auto_compact(
    trace: List[Any],
    threshold: Optional[int] = None,
    char_threshold: Optional[int] = None,
) -> bool:
    """Compact on step count, or earlier when the trace's text gets large.

    A few big scanner outputs can fill the context window long before the step
    limit is reached, so size is checked as well as length.
    """
    limit = threshold if threshold is not None else int(
        getattr(settings, "AGENT_COMPACT_TRACE_STEPS", 24) or 24
    )
    char_limit = char_threshold if char_threshold is not None else int(
        getattr(settings, "AGENT_COMPACT_TRACE_CHARS", 0) or 0
    )
    steps = [s for s in (trace or []) if isinstance(s, dict)]
    if limit > 0 and len(steps) >= limit:
        return True
    # Size compaction needs older steps to fold; below this nothing can shrink.
    if char_limit > 0 and len(steps) > _KEEP_RECENT + 4:
        return trace_output_chars(steps) >= char_limit
    return False


def format_prior_hunt_brief(
    *,
    source_session_id: str,
    title: Optional[str] = None,
    execution_summary: Optional[str] = None,
    engagement_replay: Optional[List[Any]] = None,
    messages: Optional[List[Any]] = None,
) -> str:
    """Build an in-context brief from a saved conversation (CAI /load analog)."""
    lines = [f"## Prior hunt loaded from session {source_session_id[:12]}"]
    if title:
        lines.append(f"Title: {redact_string(str(title))[:200]}")
    if execution_summary:
        lines.append(redact_string(str(execution_summary))[:1500])

    replay_lines: List[str] = []
    for step in (engagement_replay or [])[-12:]:
        if not isinstance(step, dict):
            continue
        tool = step.get("tool_name") or "thought"
        thought = redact_string(str(step.get("thought") or ""))[:160]
        evidence = step.get("evidence") or []
        ev = "; ".join(redact_string(str(e))[:120] for e in evidence[:3] if e)
        bit = f"- {tool}: {thought}"
        if ev:
            bit += f" | {ev}"
        replay_lines.append(bit)
    if replay_lines:
        lines.append("Recent steps:")
        lines.extend(replay_lines)

    last_user = ""
    for msg in reversed(messages or []):
        if isinstance(msg, dict) and msg.get("role") == "user":
            last_user = redact_string(str(msg.get("content") or ""))[:400]
            break
    if last_user:
        lines.append(f"Last operator prompt: {last_user}")

    lines.append(
        "Use this as starting context. Do not re-run the same scanners unless "
        "the operator asked you to. Pivot from open hypotheses and leftovers."
    )
    return "\n".join(lines)[:_MAX_BRIEF]


def load_prior_conversation_brief(
    db,
    organization_id: int,
    source_session_id: str,
) -> str:
    """Load a prior AgentConversation for this org into a compact brief."""
    from app.models.agent_conversation import AgentConversation

    conv = (
        db.query(AgentConversation)
        .filter(
            AgentConversation.session_id == source_session_id,
            AgentConversation.organization_id == organization_id,
        )
        .first()
    )
    if not conv:
        return ""
    return format_prior_hunt_brief(
        source_session_id=source_session_id,
        title=conv.title,
        execution_summary=conv.execution_summary,
        engagement_replay=conv.engagement_replay,
        messages=conv.messages,
    )
