"""Dreamer: background reflection over a long run's new activity (E43).

Off unless ``AGENT_DREAMER`` is on *and* the session's own switch is on
(``AgentDreamerState.enabled``, set through the API). When both hold, one
background loop per process looks at sessions with a live run in this
process and, at most every ``AGENT_DREAMER_INTERVAL_SECONDS`` and at most
``AGENT_DREAMER_DAILY_CAP`` times per UTC day per session:

1. takes the session's lease (a conditional UPDATE, so two workers never
   reflect on one session at once);
2. reads the specialist traces and facts recorded since its cursor (bounded),
   never its own earlier output, with credentials redacted;
3. makes one tool-free model call (the cheap ``recon`` task model) asking
   for at most a few cross-cutting conclusions and next-step hints;
4. re-checks that the switch is still on and its generation unchanged, then
   writes the conclusions as facts with ``origin=dreamer`` (always
   ``inferred`` and unverified) and the hints as graph ``hint`` nodes with
   ``origin=dreamer``, advances the cursor and releases the lease.

q5: the lease is renewed every ``HEARTBEAT_SECONDS`` while the pass runs (a
DB call in its own thread, with a timeout). When a renewal fails, times out
or finds the lease taken, or the local deadline passes, the model call is
cancelled and nothing is published; the publish step also re-checks, under a
row lock, that this worker still holds an unexpired lease.

Dreamer output never becomes a finding, never sends traffic, never changes
the run's budget or state, and is labelled ``dreamer-unverified`` wherever
the planner sees it. A failed pass leaves the cursor where it was.

Idea borrowed from ARTEX (agent/dreamer.go, docs/dreamer-*.md);
independent implementation.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from datetime import timedelta
from typing import Any, Dict, List, Optional

from app.services.agent import engine_store
from app.services.agent.engine_store import clip, iso, now

logger = logging.getLogger(__name__)

TRACE_WINDOW = 20
FACT_WINDOW = 10
RECENT_FACTS = 4
EXCERPT_CHARS = 600
MAX_OUT_FACTS = 5
MAX_OUT_HINTS = 5
LEASE_SECONDS = 300
HEARTBEAT_SECONDS = 30.0
CALL_TIMEOUT_SECONDS = 120
_WORKER_ID = f"{os.getpid()}-{os.urandom(4).hex()}"

MIN_EXCERPT_CHARS = 12
MAX_CITATIONS = 4

SYSTEM_PROMPT = (
    "You review recent activity from an authorized security assessment and write down what "
    "it implies. You have no tools and cannot contact any system. Only use what the activity "
    "shows; never invent endpoints, credentials or results. Each activity line starts with "
    "its source id in brackets, such as [trace:12] or [fact:7]. Reply with one JSON object: "
    '{"facts":[{"summary":"...","outcome":"positive|negative|neutral","detail":"...",'
    '"sources":[{"id":"trace:12","excerpt":"words copied exactly from that line"}]}],'
    '"hints":[{"title":"next step worth trying","why":"which activity suggests it",'
    '"sources":[{"id":"fact:7","excerpt":"words copied exactly from that line"}]}]}. '
    "Every fact and hint must cite at least one source id from the activity, with an "
    f"excerpt of at least {MIN_EXCERPT_CHARS} characters copied character for character from "
    "that line; anything without a matching citation is discarded. "
    f"At most {MAX_OUT_FACTS} facts and {MAX_OUT_HINTS} hints; an empty list is fine. "
    "A negative only holds for the identity, method and path it was seen with: say so."
)


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_DREAMER", False))


def _settings_int(name: str, default: int) -> int:
    from app.core.config import settings

    try:
        return max(1, int(getattr(settings, name, default) or default))
    except (TypeError, ValueError):
        return default


def daily_cap() -> int:
    return _settings_int("AGENT_DREAMER_DAILY_CAP", 24)


def interval_seconds() -> int:
    return _settings_int("AGENT_DREAMER_INTERVAL_SECONDS", 600)


def _model():
    from app.models.agent_engine_memory import AgentDreamerState

    return AgentDreamerState


def state_to_dict(row: Any) -> Dict[str, Any]:
    return {
        "session_id": row.session_id,
        "enabled": bool(row.enabled),
        "generation": int(row.generation or 0),
        "last_run_at": iso(row.last_run_at),
        "runs_today": int(row.runs_today or 0) if row.day == now().strftime("%Y-%m-%d") else 0,
        "daily_cap": daily_cap(),
        "total_runs": int(row.total_runs or 0),
        "last_error": row.last_error or "",
        "last_output": row.last_output or None,
        "updated_by": row.updated_by or "",
        "updated_at": iso(row.updated_at),
        "global_enabled": enabled(),
    }


def get_state(organization_id: int, session_id: str, db: Any = None) -> Dict[str, Any]:
    model = _model()
    with engine_store.session(db) as s:
        row = (s.query(model).filter(model.organization_id == int(organization_id),
                                     model.session_id == str(session_id)).first())
        if row is None:
            return {"session_id": session_id, "enabled": False, "generation": 0,
                    "last_run_at": None, "runs_today": 0, "daily_cap": daily_cap(),
                    "total_runs": 0, "last_error": "", "last_output": None, "updated_by": "",
                    "updated_at": None, "global_enabled": enabled()}
        return state_to_dict(row)


def set_enabled(organization_id: int, session_id: str, value: bool, *, updated_by: str = "",
                db: Any = None) -> Dict[str, Any]:
    """Toggle the per-session switch. Each toggle bumps the generation, which
    invalidates a pass already in flight."""
    model = _model()
    with engine_store.session(db) as s:
        row = (s.query(model).filter(model.organization_id == int(organization_id),
                                     model.session_id == str(session_id)).first())
        if row is None:
            row = model(organization_id=int(organization_id), session_id=str(session_id),
                        enabled=False, generation=0, runs_today=0, total_runs=0,
                        cursor_trace_id=0, cursor_fact_id=0)
            s.add(row)
        if bool(row.enabled) != bool(value):
            row.generation = int(row.generation or 0) + 1
        row.enabled = bool(value)
        row.updated_by = clip(updated_by, 200) or None
        row.updated_at = now()
        s.commit()
        s.refresh(row)
        return state_to_dict(row)


def _acquire(organization_id: int, session_id: str, db: Any) -> Optional[Dict[str, Any]]:
    """Take the lease when the session is due and under its daily cap."""
    model = _model()
    stamp = now()
    today = stamp.strftime("%Y-%m-%d")
    row = (db.query(model).filter(model.organization_id == int(organization_id),
                                  model.session_id == str(session_id)).first())
    if row is None or not row.enabled:
        return None
    if row.last_run_at and stamp - row.last_run_at < timedelta(seconds=interval_seconds()):
        return None
    runs_today = int(row.runs_today or 0) if row.day == today else 0
    if runs_today >= daily_cap():
        return None
    lease_free = (model.lease_until.is_(None)) | (model.lease_until < stamp)
    taken = (db.query(model)
             .filter(model.id == row.id, model.enabled.is_(True),
                     model.generation == row.generation, lease_free)
             .update({"lease_owner": _WORKER_ID,
                      "lease_until": stamp + timedelta(seconds=LEASE_SECONDS)},
                     synchronize_session=False))
    db.commit()
    if not taken:
        return None
    return {"id": row.id, "generation": int(row.generation or 0),
            "cursor_trace_id": int(row.cursor_trace_id or 0),
            "cursor_fact_id": int(row.cursor_fact_id or 0)}


def _release(db: Any, state_id: int, *, generation: int, error: str = "",
             cursor_trace_id: Optional[int] = None, cursor_fact_id: Optional[int] = None,
             output: Optional[dict] = None) -> bool:
    """Release the lease; on success also advance cursors and count the run.

    Returns False when the switch was turned off or toggled meanwhile (the
    pass's output must then be discarded)."""
    model = _model()
    row = db.query(model).filter(model.id == state_id).first()
    if row is None:
        return False
    if row.lease_owner != _WORKER_ID:
        # q5: the lease was lost (and maybe taken by another worker): this
        # pass writes nothing, not even its run count.
        return False
    current = bool(row.enabled) and int(row.generation or 0) == generation \
        and row.lease_owner == _WORKER_ID
    stamp = now()
    today = stamp.strftime("%Y-%m-%d")
    if row.lease_owner == _WORKER_ID:
        row.lease_owner = None
        row.lease_until = None
    row.last_run_at = stamp
    if row.day != today:
        row.day, row.runs_today = today, 0
    row.runs_today = int(row.runs_today or 0) + 1
    row.last_error = clip(error, 500) or None
    if current and not error:
        row.total_runs = int(row.total_runs or 0) + 1
        if cursor_trace_id is not None:
            row.cursor_trace_id = max(int(row.cursor_trace_id or 0), cursor_trace_id)
        if cursor_fact_id is not None:
            row.cursor_fact_id = max(int(row.cursor_fact_id or 0), cursor_fact_id)
        if output is not None:
            row.last_output = output
    db.commit()
    return current


def _renew(state_id: int) -> bool:
    """Extend this worker's lease (blocking). False when it is no longer ours."""
    model = _model()
    with engine_store.session() as s:
        changed = (s.query(model).filter(model.id == state_id, model.lease_owner == _WORKER_ID)
                   .update({"lease_until": now() + timedelta(seconds=LEASE_SECONDS)},
                           synchronize_session=False))
        s.commit()
        return changed == 1


def _redact(text: Any) -> str:
    try:
        from app.services.agent.observability import redact_string

        return redact_string(str(text or ""))
    except Exception:
        return re.sub(r"(?i)(bearer|token|password|secret|cookie)[^\s]*\s*[:=]?\s*\S+",
                      r"\1 [redacted]", str(text or ""))


def collect_activity(organization_id: int, session_id: str, *, cursor_trace_id: int,
                     cursor_fact_id: int, db: Any) -> Dict[str, Any]:
    from app.models.agent_engine_memory import AgentFact, AgentSpecialistTrace

    traces = (db.query(AgentSpecialistTrace)
              .filter(AgentSpecialistTrace.organization_id == int(organization_id),
                      AgentSpecialistTrace.session_id == str(session_id),
                      AgentSpecialistTrace.id > int(cursor_trace_id))
              .order_by(AgentSpecialistTrace.id).limit(TRACE_WINDOW).all())
    new_facts = (db.query(AgentFact)
                 .filter(AgentFact.organization_id == int(organization_id),
                         AgentFact.session_id == str(session_id),
                         AgentFact.id > int(cursor_fact_id), AgentFact.origin != "dreamer")
                 .order_by(AgentFact.id).limit(FACT_WINDOW).all())
    recent = (db.query(AgentFact)
              .filter(AgentFact.organization_id == int(organization_id),
                      AgentFact.session_id == str(session_id),
                      AgentFact.id <= int(cursor_fact_id), AgentFact.origin != "dreamer")
              .order_by(AgentFact.id.desc()).limit(RECENT_FACTS).all())
    from app.services.agent.fact_store import scope_phrase, to_dict as fact_dict

    lines: List[str] = []
    sources: Dict[str, str] = {}
    for row in traces:
        label = row.tool if row.kind == "tool" else "REPORT"
        ok = "ok" if row.success else "failed"
        body = _redact(row.summary or row.error or "")[:EXCERPT_CHARS]
        text = f"{row.specialist} {label} {ok}: {' '.join(body.split())}"
        sources[f"trace:{row.id}"] = text
        lines.append(f"[trace:{row.id}] {text}")
    for row in list(reversed(recent)) + list(new_facts):
        fact = fact_dict(row)
        scope = scope_phrase(fact)
        text = (f"{fact['outcome']}/{fact['source']}: "
                f"{_redact(fact['summary'])[:300]}{(' [' + scope + ']') if scope else ''}")
        sources[f"fact:{fact['id']}"] = text
        lines.append(f"[fact:{fact['id']}] {text}")
    return {
        "lines": lines,
        "sources": sources,
        "max_trace_id": traces[-1].id if traces else int(cursor_trace_id),
        "max_fact_id": new_facts[-1].id if new_facts else int(cursor_fact_id),
        "new_records": len(traces) + len(new_facts),
    }


def _sources_of(item: Dict[str, Any]) -> List[Dict[str, str]]:
    raw = item.get("sources") or item.get("citations") or []
    if isinstance(raw, dict):
        raw = [raw]
    out = []
    for cite in raw[:MAX_CITATIONS * 2] if isinstance(raw, list) else []:
        if isinstance(cite, dict) and cite.get("id"):
            out.append({"id": str(cite.get("id"))[:40].strip().strip("[]"),
                        "excerpt": str(cite.get("excerpt") or cite.get("quote") or "")[:400]})
    return out


def parse_output(text: str) -> Dict[str, List[Dict[str, Any]]]:
    """Pull the JSON object out of the model's reply; anything malformed is dropped."""
    raw = str(text or "")
    start, end = raw.find("{"), raw.rfind("}")
    if start < 0 or end <= start:
        return {"facts": [], "hints": []}
    try:
        data = json.loads(raw[start:end + 1])
    except ValueError:
        return {"facts": [], "hints": []}
    facts, hints = [], []
    for item in (data.get("facts") or [])[:MAX_OUT_FACTS] if isinstance(data, dict) else []:
        if isinstance(item, dict) and str(item.get("summary") or "").strip():
            outcome = str(item.get("outcome") or "neutral").lower()
            facts.append({"summary": clip(item["summary"], 400),
                          "outcome": outcome if outcome in ("positive", "negative", "neutral")
                          else "neutral",
                          "detail": clip(item.get("detail"), 1000),
                          "sources": _sources_of(item)})
    for item in (data.get("hints") or [])[:MAX_OUT_HINTS] if isinstance(data, dict) else []:
        if isinstance(item, dict) and str(item.get("title") or "").strip():
            hints.append({"title": clip(item["title"], 300), "why": clip(item.get("why"), 600),
                          "sources": _sources_of(item)})
    return {"facts": facts, "hints": hints}


def _norm(text: str) -> str:
    return " ".join(str(text or "").split()).casefold()


def verify_citations(output: Dict[str, Any], sources: Dict[str, str]) -> Dict[str, Any]:
    """Keep only candidates with at least one citation whose excerpt is literally
    in the cited source of this pass (whitespace and case folded).

    Returns ``{"facts", "hints", "dropped": {"facts": n, "hints": n}}``; each
    kept candidate's ``sources`` holds only its verified citations.
    """
    normalized = {key: _norm(value) for key, value in (sources or {}).items()}
    kept: Dict[str, Any] = {"facts": [], "hints": [], "dropped": {"facts": 0, "hints": 0}}
    for kind in ("facts", "hints"):
        for item in output.get(kind) or []:
            good = []
            for cite in item.get("sources") or []:
                body = normalized.get(cite.get("id", ""))
                excerpt = _norm(cite.get("excerpt", ""))
                if body is None or not excerpt:
                    continue
                if len(excerpt) < min(MIN_EXCERPT_CHARS, len(body)):
                    continue
                if excerpt in body:
                    good.append({"id": cite["id"], "excerpt": clip(cite["excerpt"], 240)})
            if good:
                kept[kind].append({**item, "sources": good[:MAX_CITATIONS]})
            else:
                kept["dropped"][kind] += 1
    return kept


def _resolve_llm(organization_id: int) -> Any:
    from app.services.agent.model_router import LLMTask, get_llm_for_task

    with engine_store.session() as db:
        return get_llm_for_task(db, organization_id, LLMTask.RECON, temperature=0,
                                max_tokens=1200, timeout=CALL_TIMEOUT_SECONDS, max_retries=0)


def publish(organization_id: int, session_id: str, output: Dict[str, Any]) -> Dict[str, int]:
    from app.services.agent import exploration_graph, fact_store

    written = {"facts": 0, "hints": 0}
    for fact in output.get("facts") or []:
        cited = "; ".join(f"{c['id']} \"{c['excerpt']}\"" for c in fact.get("sources") or [])
        detail = fact.get("detail", "")
        if cited:
            detail = (detail + "\n" if detail else "") + "Cites: " + cited
        try:
            fact_store.record_fact(organization_id, session_id, summary=fact["summary"],
                                   outcome=fact["outcome"], detail=detail,
                                   source="inference", origin="dreamer",
                                   origin_detail="dreamer")
            written["facts"] += 1
        except Exception:
            logger.debug("dreamer fact skipped", exc_info=True)
    for hint in output.get("hints") or []:
        try:
            exploration_graph.upsert_node(
                organization_id, session_id,
                ref="hint:dreamer:" + engine_store.digest(hint["title"])[:20], kind="hint",
                title=hint["title"], status="unverified", origin="dreamer",
                payload={"why": hint.get("why", ""), "unverified": True,
                         "citations": list(hint.get("sources") or [])})
            written["hints"] += 1
        except Exception:
            logger.debug("dreamer hint skipped", exc_info=True)
    return written


async def run_pass(organization_id: int, session_id: str, *, llm: Any = None) -> Dict[str, Any]:
    """One lease-guarded reflection pass. Returns what happened (never raises)."""
    def _take():
        with engine_store.session() as s:
            lease = _acquire(organization_id, session_id, s)
            if lease is None:
                return None, None
            activity = collect_activity(organization_id, session_id,
                                        cursor_trace_id=lease["cursor_trace_id"],
                                        cursor_fact_id=lease["cursor_fact_id"], db=s)
            return lease, activity

    granted_at = time.monotonic()
    try:
        lease, activity = await asyncio.to_thread(_take)
    except Exception as exc:
        logger.debug("dreamer lease failed", exc_info=True)
        return {"status": "error", "error": type(exc).__name__}
    if lease is None:
        return {"status": "skipped"}

    from app.services.lease_keeper import LeaseKeeper, LeaseLost, cancel_task_threadsafe

    lost: Dict[str, str] = {}
    holder: Dict[str, Any] = {}

    def on_lost(why: str) -> None:
        lost["reason"] = why
        cancel = holder.get("cancel")
        if cancel is not None:
            cancel(why)

    keeper = LeaseKeeper(lambda: _renew(lease["id"]), lease_seconds=LEASE_SECONDS,
                         interval=HEARTBEAT_SECONDS, granted_at=granted_at,
                         name=f"dreamer-{session_id}", on_lost=on_lost)
    work = asyncio.ensure_future(_work(organization_id, session_id, lease, activity, llm, keeper))
    holder["cancel"] = cancel_task_threadsafe(asyncio.get_running_loop(), work)
    keeper.start()
    try:
        # asyncio.wait does not re-raise the work's own cancellation (a lost
        # lease); a cancellation of this pass itself still propagates.
        try:
            await asyncio.wait({work})
        except asyncio.CancelledError:
            work.cancel()
            raise
        if work.cancelled():
            return {"status": "lost_lease", "error": lost.get("reason", "cancelled")}
        try:
            return work.result()
        except LeaseLost as exc:
            return {"status": "lost_lease", "error": str(exc)}
    finally:
        await asyncio.to_thread(keeper.stop)


async def _work(organization_id: int, session_id: str, lease: Dict[str, Any],
                activity: Dict[str, Any], llm: Any, keeper: Any) -> Dict[str, Any]:
    def _finish(**kwargs):
        keeper.check()
        with engine_store.session() as s:
            return _release(s, lease["id"], generation=lease["generation"], **kwargs)

    if not activity["new_records"]:
        await asyncio.to_thread(_finish, error="", cursor_trace_id=activity["max_trace_id"],
                                cursor_fact_id=activity["max_fact_id"])
        return {"status": "idle"}
    from langchain_core.messages import HumanMessage, SystemMessage

    messages = [SystemMessage(content=SYSTEM_PROMPT),
                HumanMessage(content="<activity>\n" + "\n".join(activity["lines"])[:16000]
                             + "\n</activity>")]
    try:
        if llm is None:
            llm = await asyncio.to_thread(_resolve_llm, organization_id)
        response = await asyncio.wait_for(llm.ainvoke(messages), timeout=CALL_TIMEOUT_SECONDS)
        content = getattr(response, "content", response)
        if isinstance(content, list):
            content = "".join(str(p.get("text", "")) if isinstance(p, dict) else str(p)
                              for p in content)
        candidates = parse_output(str(content or ""))
        output = verify_citations(candidates, activity.get("sources") or {})
        dropped = output.pop("dropped")
        if dropped["facts"] or dropped["hints"]:
            logger.info("dreamer %s: dropped %d fact(s) and %d hint(s) without a verified "
                        "citation", session_id, dropped["facts"], dropped["hints"])
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.info("dreamer pass failed for %s: %s", session_id, type(exc).__name__)
        await asyncio.to_thread(_finish, error=f"model call failed: {type(exc).__name__}")
        return {"status": "error", "error": type(exc).__name__}

    def _commit():
        keeper.check()
        with engine_store.session() as s:
            model = _model()
            row = s.query(model).filter(model.id == lease["id"]).with_for_update().first()
            if row is None or row.lease_owner != _WORKER_ID or row.lease_until is None \
                    or row.lease_until <= now():
                return None  # q5: the lease is gone; another worker may own the session
            if not row.enabled or int(row.generation or 0) != lease["generation"]:
                _release(s, lease["id"], generation=lease["generation"], error="toggled during pass")
                return None
        written = publish(organization_id, session_id, output)
        with engine_store.session() as s:
            _release(s, lease["id"], generation=lease["generation"],
                     cursor_trace_id=activity["max_trace_id"],
                     cursor_fact_id=activity["max_fact_id"],
                     output={"at": now().isoformat(), "written": written,
                             "records": activity["new_records"],
                             "dropped_uncited": dropped})
        return written

    written = await asyncio.to_thread(_commit)
    if written is None:
        return {"status": "discarded"}
    return {"status": "ok", "written": written, "records": activity["new_records"],
            "dropped_uncited": dropped}


def _eligible_sessions() -> List[tuple]:
    from app.services.agent.run_control import has_running_task

    model = _model()
    with engine_store.session() as s:
        rows = s.query(model.organization_id, model.session_id).filter(model.enabled.is_(True)).limit(500).all()
    return [(int(org), str(sid)) for org, sid in rows if has_running_task(str(sid))]


async def dreamer_loop(poll_seconds: float = 60.0) -> None:
    """Sequential background worker; one pass at a time per process."""
    while True:
        try:
            if enabled():
                for org_id, session_id in await asyncio.to_thread(_eligible_sessions):
                    await run_pass(org_id, session_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug("dreamer loop iteration failed", exc_info=True)
        await asyncio.sleep(poll_seconds)


__all__ = ["collect_activity", "daily_cap", "dreamer_loop", "enabled", "get_state",
           "parse_output", "publish", "run_pass", "set_enabled", "verify_citations"]
