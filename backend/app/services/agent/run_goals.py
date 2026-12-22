"""Run goals that close only on proof (ARTEX's task goals).

ARTEX starts every task from a goal template and ends it "done" when each goal
is met by proof, which is also what lets a run stop early. Prowl had one
objective sentence restated in prompts and no list that closed on evidence.

Here the code decides, never the model:

* A run carries a short list of goals, each satisfied by a set of
  vulnerability classes (``proof_policy.PROOFS_BY_CLASS`` names), optionally
  narrowed by a title pattern.
* A goal is met only by a candidate the independent verifier marked
  ``confirmed`` that cites at least one evidence_id recorded in this run's
  evidence store (ARTEX bench-v2 rule R2: a sentence is not evidence).
* A confirmed candidate whose evidence is not in this run's store does not
  close the goal. It is listed as ``unbound`` so the gap between found and
  counted is visible instead of silently dropped.
* Met goals stay met (with the candidate and evidence that closed them).

Modes (``AGENT_RUN_GOALS``): ``off``; ``track`` (default: goals are evaluated,
saved in the brain, shown to the hunt planner, and the hunt stops once every
goal is met); ``enforce`` (also: all goals met lets ``complete`` pass the
methodology gate, as ARTEX's run ends when its goals are met).
"""

from __future__ import annotations

import re
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

MODES = ("off", "track", "enforce")
MAX_GOALS = 10
SPEC_CACHE_SECONDS = 10.0
_spec_cache: Dict[str, tuple] = {}
_spec_lock = threading.Lock()


@dataclass
class Goal:
    id: str
    title: str
    classes: List[str]
    # Optional: the candidate's title or description must also match.
    pattern: str = ""
    status: str = "open"  # open | met
    met_by: str = ""  # candidate id
    met_title: str = ""
    evidence_ids: List[str] = field(default_factory=list)
    unbound: List[str] = field(default_factory=list)  # confirmed, no in-run evidence

    def brief(self) -> Dict[str, Any]:
        return asdict(self)


# A web application assessment. Hygiene classes (missing_hsts, cookie flags,
# autocomplete) and known_cve close no goal on purpose.
TEMPLATES: Dict[str, List[Dict[str, Any]]] = {
    "web": [
        {"id": "G1", "title": "Bypass authentication or forge a session",
         "classes": ["jwt", "authorization", "sql_injection", "nosql"],
         "pattern": r"auth\w*\s+bypass|login|log in|sign[ -]?in|session|token|jwt|"
                    r"account takeover|default (?:admin )?cred|credential"},
        {"id": "G2", "title": "Access another user's data or a privileged function",
         "classes": ["authorization"]},
        {"id": "G3", "title": "Server-side injection",
         "classes": ["sql_injection", "nosql", "command_injection", "ssti", "xxe",
                     "path_traversal", "ssrf"]},
        {"id": "G4", "title": "Client-side code execution or redirection",
         "classes": ["xss", "dom_open_redirect", "client_template_injection",
                     "client_prototype_pollution", "open_redirect", "crlf", "csrf"]},
        {"id": "G5", "title": "Sensitive data exposed without authorization",
         "classes": ["exposure"]},
    ],
}


def mode(settings: Any = None) -> str:
    if settings is None:
        from app.core.config import settings as _settings
        settings = _settings
    value = str(getattr(settings, "AGENT_RUN_GOALS", "track") or "track").strip().lower()
    return value if value in MODES else "track"


def goals_from_spec(spec: Iterable[Mapping[str, Any]]) -> List[Goal]:
    goals: List[Goal] = []
    for i, row in enumerate(spec or []):
        if not isinstance(row, Mapping):
            continue
        classes = [str(c).strip().lower() for c in row.get("classes") or [] if str(c).strip()]
        title = str(row.get("title") or "").strip()
        if not title or not classes:
            continue
        goals.append(Goal(id=str(row.get("id") or f"G{i + 1}"), title=title[:200],
                          classes=classes, pattern=str(row.get("pattern") or "")))
    return goals


def template(name: str = "web") -> List[Goal]:
    return goals_from_spec(TEMPLATES.get(name) or TEMPLATES["web"])


def load(raw: Any, default_template: str = "web") -> List[Goal]:
    """Goals saved in the brain, or a fresh template when none are."""
    if isinstance(raw, Mapping):
        raw = raw.get("goals")
    if isinstance(raw, list) and raw:
        goals = goals_from_spec(raw)
        for goal, row in zip(goals, [r for r in raw if isinstance(r, Mapping)]):
            if row.get("status") == "met":
                goal.status = "met"
                goal.met_by = str(row.get("met_by") or "")
                goal.met_title = str(row.get("met_title") or "")
                goal.evidence_ids = [str(x) for x in row.get("evidence_ids") or []]
            goal.unbound = [str(x) for x in row.get("unbound") or []]
        if goals:
            return goals
    return template(default_template)


def _matches(goal: Goal, cand: Mapping[str, Any]) -> bool:
    cls = str(cand.get("vulnerability_class") or "").strip().lower()
    if not cls:
        try:
            from app.services.agent.proof_policy import inferred_vulnerability_class

            class _C:  # inferred_vulnerability_class reads attributes
                title = str(cand.get("title") or "")
                description = str(cand.get("description") or "")

            cls = inferred_vulnerability_class(_C())
        except Exception:
            cls = ""
    if cls not in goal.classes:
        return False
    if goal.pattern:
        text = f"{cand.get('title') or ''} {cand.get('description') or ''}"
        return bool(re.search(goal.pattern, text, re.IGNORECASE))
    return True


def evaluate(goals: List[Goal], brain: Any,
             known_evidence: Optional[Callable[[str], bool]] = None) -> List[Goal]:
    """Close open goals from confirmed candidates with in-run evidence."""
    cands = (brain or {}).get("candidates") if isinstance(brain, Mapping) else None
    confirmed = [c for c in cands or []
                 if isinstance(c, Mapping) and str(c.get("status") or "") == "confirmed"]
    for goal in goals:
        if goal.status == "met":
            continue
        for cand in confirmed:
            if not _matches(goal, cand):
                continue
            cid = str(cand.get("id") or "")
            ids = [str(x) for x in cand.get("evidence_ids") or [] if str(x)]
            bound = [i for i in ids if known_evidence is None or known_evidence(i)]
            if bound:
                goal.status = "met"
                goal.met_by = cid
                goal.met_title = str(cand.get("title") or "")[:200]
                goal.evidence_ids = bound[:8]
                goal.unbound = [u for u in goal.unbound if u != cid]
                break
            if cid and cid not in goal.unbound:
                goal.unbound.append(cid)
    return goals


def all_met(goals: List[Goal]) -> bool:
    return bool(goals) and all(g.status == "met" for g in goals)


def progress(goals: List[Goal]) -> Dict[str, Any]:
    met = sum(1 for g in goals if g.status == "met")
    return {"met": met, "total": len(goals), "all_met": all_met(goals),
            "goals": [g.brief() for g in goals]}


def progress_text(goals: List[Goal]) -> str:
    if not goals:
        return ""
    met = sum(1 for g in goals if g.status == "met")
    lines = [f"Run goals ({met}/{len(goals)} met; a goal closes only when the verifier "
             "confirms a finding with evidence recorded in this run):"]
    for g in goals:
        if g.status == "met":
            lines.append(f"- [x] {g.id} {g.title} (by {g.met_by}: {g.met_title[:80]})")
        else:
            note = (f" ({len(g.unbound)} confirmed without in-run evidence: bind it)"
                    if g.unbound else "")
            lines.append(f"- [ ] {g.id} {g.title}{note}")
    return "\n".join(lines)


def update_brain(brain: Any, known_evidence: Optional[Callable[[str], bool]] = None,
                 template_name: str = "web", session_id: Optional[str] = None) -> List[Goal]:
    """Evaluate the goals saved in ``brain`` and save them back. Returns them.

    An operator spec for the session (PUT /agent/sessions/{id}/run-goals)
    replaces the goals whenever its version differs from the one the brain
    was built from; met goals then start over against the new list.
    """
    if not isinstance(brain, dict):
        return []
    spec = operator_spec(session_id if session_id is not None else _current_session())
    current = brain.get("run_goals") if isinstance(brain.get("run_goals"), dict) else {}
    if spec and current.get("spec_version") != spec["version"]:
        goals = goals_from_spec(spec["goals"])
    elif not spec and current.get("spec_version"):
        goals = template(template_name)  # the operator spec was removed
    else:
        goals = load(current, template_name)
    goals = evaluate(goals, brain, known_evidence)
    brain["run_goals"] = progress(goals)
    if spec:
        brain["run_goals"]["spec_version"] = spec["version"]
    return goals


# -- operator goals per session -------------------------------------------------
def validate_spec(rows: Any) -> List[Dict[str, Any]]:
    """Check an operator goal list; raise ValueError with a reason when it is wrong."""
    from app.services.agent.proof_policy import PROOFS_BY_CLASS

    if not isinstance(rows, list) or not rows:
        raise ValueError("goals must be a non-empty list")
    if len(rows) > MAX_GOALS:
        raise ValueError(f"at most {MAX_GOALS} goals")
    clean: List[Dict[str, Any]] = []
    seen = set()
    for i, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise ValueError(f"goal {i + 1} is not an object")
        title = str(row.get("title") or "").strip()
        classes = [str(c).strip().lower() for c in row.get("classes") or [] if str(c).strip()]
        if not title or len(title) > 200:
            raise ValueError(f"goal {i + 1}: title is required (at most 200 characters)")
        unknown = [c for c in classes if c not in PROOFS_BY_CLASS]
        if not classes or unknown:
            raise ValueError(f"goal {i + 1}: classes must name proof classes"
                             + (f" (unknown: {', '.join(unknown)})" if unknown else ""))
        pattern = str(row.get("pattern") or "")
        if pattern:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"goal {i + 1}: bad pattern ({exc})") from exc
        goal_id = str(row.get("id") or f"G{i + 1}").strip().upper()[:16]
        if goal_id in seen:
            raise ValueError(f"goal id {goal_id} is used twice")
        seen.add(goal_id)
        clean.append({"id": goal_id, "title": title, "classes": classes, "pattern": pattern})
    return clean


def _current_session() -> str:
    try:
        from app.services.agent.tools import current_session_id

        return str(current_session_id.get() or "")
    except Exception:
        return ""


def operator_spec(session_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """{"goals", "version"} saved for the session, or None. Cached briefly."""
    if not session_id:
        return None
    now = time.monotonic()
    with _spec_lock:
        hit = _spec_cache.get(session_id)
        if hit and now - hit[0] < SPEC_CACHE_SECONDS:
            return hit[1]
    spec = None
    try:
        from app.db.database import SessionLocal
        from app.models.agent_run_ledger import AgentRunGoalSpec

        with SessionLocal() as db:
            row = db.get(AgentRunGoalSpec, str(session_id))
            if row is not None and row.goals:
                spec = {"goals": list(row.goals), "version": row.version}
    except Exception:
        return None
    with _spec_lock:
        _spec_cache[session_id] = (now, spec)
    return spec


def save_spec(session_id: str, organization_id: int, rows: Any) -> Dict[str, Any]:
    from datetime import datetime

    from app.db.database import SessionLocal
    from app.models.agent_run_ledger import AgentRunGoalSpec

    goals = validate_spec(rows)
    version = uuid.uuid4().hex[:16]
    with SessionLocal() as db:
        row = db.get(AgentRunGoalSpec, session_id)
        if row is None:
            row = AgentRunGoalSpec(session_id=session_id, organization_id=organization_id)
            db.add(row)
        row.goals, row.version, row.updated_at = goals, version, datetime.utcnow()
        db.commit()
    with _spec_lock:
        _spec_cache.pop(session_id, None)
    return {"goals": goals, "version": version}


def clear_spec(session_id: str) -> None:
    from app.db.database import SessionLocal
    from app.models.agent_run_ledger import AgentRunGoalSpec

    with SessionLocal() as db:
        row = db.get(AgentRunGoalSpec, session_id)
        if row is not None:
            db.delete(row)
            db.commit()
    with _spec_lock:
        _spec_cache.pop(session_id, None)
