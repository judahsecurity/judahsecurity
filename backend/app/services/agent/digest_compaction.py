"""Graph-aware digest compaction with expand (E22).

The default compaction (``session_ops.compact_execution_trace``) collapses
older trace steps into one deterministic line and drops their output. With
``AGENT_DIGEST_COMPACTION`` on, compaction instead:

* keeps **hot** steps in the window: older steps that mention a hypothesis
  still open in the engagement brain stay uncollapsed, because the planner
  is still acting on them;
* asks the cheap ``recon`` model for a digest of the **cold** block (what
  was tried, what it showed, ids worth keeping), falling back to the
  deterministic brief on any error;
* keeps the originals: each digest is stored in the run state
  (``compaction_archive``, part of the persisted snapshot) under a digest id,
  and ``expand_digest(digest_id)`` returns the original steps, paged.

The archive is mirrored into a per-session in-process map on each planner
turn so the tool can read it without the graph state.

Idea borrowed from ARTEX (agent/coldgraph.go, agent/compaction.go);
independent implementation.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import threading
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

MAX_ARCHIVE = 12
STEP_OUTPUT_CHARS = 6000
DIGEST_CHARS = 1500
CALL_TIMEOUT_SECONDS = 60

_archives: Dict[Tuple[Any, str], List[Dict[str, Any]]] = {}
_lock = threading.RLock()

DIGEST_PROMPT = (
    "Summarize these earlier steps of an authorized security assessment for the planner that "
    "will keep working on it. Keep: what was tried (tool and target), what each showed, "
    "evidence ids, hypothesis ids, identities, and dead ends with their exact conditions. "
    "Drop raw output. No speculation. At most 15 short lines."
)


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_DIGEST_COMPACTION", False))


def remember(organization_id: Any, session_id: str, archive: Optional[List[Dict[str, Any]]]) -> None:
    if not session_id:
        return
    with _lock:
        _archives[(organization_id, str(session_id))] = list(archive or [])[-MAX_ARCHIVE:]
        if len(_archives) > 500:
            _archives.pop(next(iter(_archives)))


def archive_for(organization_id: Any, session_id: str) -> List[Dict[str, Any]]:
    with _lock:
        return list(_archives.get((organization_id, str(session_id))) or [])


def _hot(step: Dict[str, Any], open_ids: set) -> bool:
    if not open_ids:
        return False
    blob = json.dumps(step.get("tool_args") or {}, default=str)
    return any(hid and hid in blob for hid in open_ids)


def split_cold(trace: List[Dict[str, Any]], *, keep_recent: int,
               open_hypothesis_ids: set) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(cold steps to digest, steps kept in order). Hot older steps are kept."""
    steps = [s for s in trace or [] if isinstance(s, dict)]
    if len(steps) <= keep_recent + 4:
        return [], steps
    older, recent = steps[:-keep_recent], steps[-keep_recent:]
    cold = [s for s in older if not _hot(s, open_hypothesis_ids)]
    hot = [s for s in older if _hot(s, open_hypothesis_ids)]
    if len(cold) < 5:
        return [], steps
    return cold, hot + recent


def _clip_step(step: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(step)
    text = str(out.get("tool_output") or "")
    if len(text) > STEP_OUTPUT_CHARS:
        out["tool_output"] = text[:STEP_OUTPUT_CHARS] + f"… [{len(text) - STEP_OUTPUT_CHARS} chars cut]"
    return out


def _render_for_model(cold: List[Dict[str, Any]]) -> str:
    from app.services.agent.observability import redact_string

    lines = []
    for step in cold:
        args = json.dumps(step.get("tool_args") or {}, default=str)[:300]
        output = " ".join(str(step.get("tool_output") or "").split())[:500]
        ok = "ok" if step.get("success") else "failed"
        lines.append(redact_string(f"- {step.get('tool_name')}({args}) {ok}: {output}"))
    return "\n".join(lines)[:20000]


def _resolve_llm(organization_id: int) -> Any:
    from app.services.agent import engine_store
    from app.services.agent.model_router import LLMTask, get_llm_for_task

    with engine_store.session() as db:
        return get_llm_for_task(db, organization_id, LLMTask.RECON, temperature=0,
                                max_tokens=700, timeout=CALL_TIMEOUT_SECONDS, max_retries=0)


async def model_digest(cold: List[Dict[str, Any]], organization_id: Optional[int], *,
                       llm: Any = None) -> str:
    if not organization_id and llm is None:
        return ""
    from langchain_core.messages import HumanMessage, SystemMessage

    try:
        if llm is None:
            llm = await asyncio.to_thread(_resolve_llm, int(organization_id))
        response = await asyncio.wait_for(
            llm.ainvoke([SystemMessage(content=DIGEST_PROMPT),
                         HumanMessage(content=_render_for_model(cold))]),
            timeout=CALL_TIMEOUT_SECONDS)
        content = getattr(response, "content", response)
        if isinstance(content, list):
            content = "".join(str(p.get("text", "")) if isinstance(p, dict) else str(p)
                              for p in content)
        return str(content or "").strip()[:DIGEST_CHARS]
    except Exception:
        logger.info("digest compaction: model digest unavailable, using deterministic brief")
        return ""


async def digest_compact(trace: List[Dict[str, Any]], *, organization_id: Optional[int],
                         open_hypothesis_ids: set, keep_recent: int = 8,
                         llm: Any = None) -> Tuple[List[Dict[str, Any]], str, Optional[Dict[str, Any]]]:
    """Return (new trace, brief, archive entry or None)."""
    from app.services.agent.session_ops import compact_execution_trace

    cold, kept = split_cold(trace, keep_recent=keep_recent, open_hypothesis_ids=open_hypothesis_ids)
    if not cold:
        return [s for s in trace or [] if isinstance(s, dict)], "", None
    # The deterministic brief (tool counts, actionable notes, passive-browser
    # signatures) is still computed so nothing the old path kept is lost.
    collapsed, brief = compact_execution_trace(cold + kept, keep_recent=len(kept))
    base_step = collapsed[0] if collapsed and collapsed[0].get("tool_name") == "compact_context" else {}
    text = await model_digest(cold, organization_id, llm=llm)
    digest_id = "dg-" + hashlib.sha1(
        json.dumps([s.get("tool_name") for s in cold] + [len(cold)], default=str).encode()
        + str(cold[0].get("iteration")).encode()).hexdigest()[:12]
    summary = text or brief
    note = (f"[digest {digest_id}] {summary}\n(expand_digest(\"{digest_id}\") restores the "
            f"{len(cold)} original steps.)")
    step = dict(base_step) if base_step else {
        "iteration": cold[-1].get("iteration") or 0, "phase": cold[-1].get("phase") or "informational",
        "success": True}
    step.update({"tool_name": "compact_context", "tool_output": note,
                 "thought": "Cold steps digested; originals kept for expand_digest",
                 "reasoning": "graph-aware digest compaction", "digest_id": digest_id})
    entry = {"id": digest_id, "steps": [_clip_step(s) for s in cold], "digest": summary,
             "model_digest": bool(text), "count": len(cold)}
    return [step, *kept], note[:2000], entry


def expand(organization_id: Any, session_id: str, digest_id: str, *, offset: int = 0,
           limit: int = 10) -> Dict[str, Any]:
    for entry in archive_for(organization_id, session_id):
        if entry.get("id") == str(digest_id or "").strip():
            steps = entry.get("steps") or []
            offset = max(0, int(offset or 0))
            limit = max(1, min(int(limit or 10), 25))
            page = steps[offset:offset + limit]
            return {"ok": True, "digest_id": entry["id"], "total_steps": len(steps),
                    "offset": offset,
                    "next_offset": offset + limit if offset + limit < len(steps) else None,
                    "steps": [{k: s.get(k) for k in ("iteration", "tool_name", "tool_args",
                                                     "success", "tool_output")} for s in page]}
    known = [e.get("id") for e in archive_for(organization_id, session_id)]
    return {"ok": False, "error": "unknown digest id", "known_digests": known}


__all__ = ["archive_for", "digest_compact", "enabled", "expand", "remember", "split_cold"]
