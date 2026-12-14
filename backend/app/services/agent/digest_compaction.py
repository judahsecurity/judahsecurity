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


DIGEST_MAX_TOKENS = 700


def _resolve_llm(organization_id: int) -> Any:
    from app.services.agent import engine_store
    from app.services.agent.model_router import LLMTask, get_llm_for_task

    # A profile whose output cap is above DIGEST_MAX_TOKENS raises the digest's
    # cap to it: a model that spends output tokens on thinking can otherwise
    # run out before the digest is written (P16, ARTEX #1415).
    with engine_store.session() as db:
        return get_llm_for_task(db, organization_id, LLMTask.RECON, temperature=0,
                                max_tokens=DIGEST_MAX_TOKENS, timeout=CALL_TIMEOUT_SECONDS,
                                max_retries=0, use_profile_output_cap=True)


_TRUNCATED = {"length", "max_tokens", "max_output_tokens", "model_length"}


def _truncated(response: Any) -> bool:
    """True when the provider says the reply stopped at its token cap."""
    meta = dict(getattr(response, "response_metadata", None) or {})
    reason = meta.get("finish_reason") or meta.get("stop_reason") or ""
    return str(reason).lower() in _TRUNCATED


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
        if _truncated(response):
            # A digest cut at the cap is a partial summary: use the
            # deterministic brief instead (the originals are archived either way).
            logger.info("digest compaction: model digest hit its token cap, using deterministic brief")
            return ""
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


def _refers_to(step: Dict[str, Any], digest_id: str) -> bool:
    """``step`` is the trace step of digest ``digest_id``."""
    if not isinstance(step, dict) or not digest_id:
        return False
    if step.get("digest_id") == digest_id:
        return True
    return (step.get("tool_name") == "compact_context"
            and f"[digest {digest_id}]" in str(step.get("tool_output") or ""))


def append_entry(archive: Optional[List[Dict[str, Any]]], entry: Dict[str, Any],
                 trace: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """The archive with ``entry`` added and at most ``MAX_ARCHIVE`` entries,
    without losing an original step that can still be reached (P16).

    Trimming used to drop the oldest entry outright. Its digest step is
    usually folded into a later digest by then, so ``expand_digest`` on that
    later digest led to an id whose originals were gone. Now, oldest first:

    * an entry whose digest step sits inside a later entry is merged into it
      (its original steps replace that step, and the later entry records the
      absorbed id);
    * an entry nothing refers to and whose step is no longer in ``trace`` is
      dropped (nothing can reach it);
    * an entry whose step is still in ``trace`` is kept, even over the cap.

    The new trace and the new archive are returned to the caller together and
    written in one state update, so neither is ever half applied.
    """
    out = [dict(e) for e in (archive or []) if isinstance(e, dict)] + [dict(entry)]
    steps_in_trace = [s for s in (trace or []) if isinstance(s, dict)]
    while len(out) > MAX_ARCHIVE:
        evicted = False
        for index, old in enumerate(out[:-1]):
            old_id = str(old.get("id") or "")
            holder = next((e for e in out[index + 1:]
                           if any(_refers_to(s, old_id) for s in e.get("steps") or [])), None)
            if holder is not None:
                merged: List[Dict[str, Any]] = []
                for step in holder.get("steps") or []:
                    if _refers_to(step, old_id):
                        merged.extend(old.get("steps") or [])
                    else:
                        merged.append(step)
                holder["steps"] = merged
                holder["count"] = len(merged)
                holder["absorbed"] = list(dict.fromkeys(
                    [*(holder.get("absorbed") or []), old_id, *(old.get("absorbed") or [])]))
                out.pop(index)
                evicted = True
                break
            if not any(_refers_to(s, old_id) for s in steps_in_trace):
                out.pop(index)
                evicted = True
                break
        if not evicted:
            break
    return out


def expand(organization_id: Any, session_id: str, digest_id: str, *, offset: int = 0,
           limit: int = 10) -> Dict[str, Any]:
    wanted = str(digest_id or "").strip()
    archive = archive_for(organization_id, session_id)
    entry = next((e for e in archive if e.get("id") == wanted), None) or next(
        (e for e in archive if wanted and wanted in (e.get("absorbed") or [])), None)
    if entry is None:
        return {"ok": False, "error": "unknown digest id",
                "known_digests": [e.get("id") for e in archive]}
    steps = entry.get("steps") or []
    offset = max(0, int(offset or 0))
    limit = max(1, min(int(limit or 10), 25))
    page = steps[offset:offset + limit]
    merged_note = ({"merged_into": entry["id"],
                    "note": f"{wanted} was merged into {entry['id']}; its original "
                            "steps are part of this listing."}
                   if entry.get("id") != wanted else {})
    return {"ok": True, "digest_id": entry["id"], **merged_note, "total_steps": len(steps),
            "offset": offset,
            "next_offset": offset + limit if offset + limit < len(steps) else None,
            "steps": [{k: s.get(k) for k in ("iteration", "tool_name", "tool_args",
                                             "success", "tool_output")} for s in page]}


__all__ = ["append_entry", "archive_for", "digest_compact", "enabled", "expand", "remember", "split_cold"]
