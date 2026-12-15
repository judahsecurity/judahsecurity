"""Run goals: decomposition, prompt anchor, proof, waiver and the completion gate.

Rows E2-E5 of docs/PROWL_ARTEX_PARITY.md (see docs/parity/p9-runs.md).

* At run start (``AGENT_GOALS``) a cheap model splits the objective into 1-6
  goals that can each be verified on their own. The answer must be strict
  JSON; one corrective retry, then a single fallback goal equal to the
  objective.
* Goals are stored per session (``agent_run_goals``). The commander prompt and
  every specialist prompt end with an anchor block that restates the goals and
  points back at the operator constraints.
* ``prove_goal`` closes a goal only when every cited evidence id or finding id
  belongs to this session. A person may waive a goal (audited, with reason).
* With the flag on, completion needs every goal proven or waived. Model text
  cannot override it (unlike the tester-loop ``force complete``).

The ambiguity gate (E4) lives here too: ``objective_gate_error``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from contextvars import ContextVar
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

GOAL_OPEN = "open"
GOAL_PROVEN = "proven"
GOAL_WAIVED = "waived"
GOAL_WITHDRAWN = "withdrawn"  # f4a: removed by an operator (kept for the record)
MAX_GOALS_TOTAL = 12  # model goals plus operator goals, withdrawn ones included
MAX_TITLE = 300
MAX_VERIFY = 600
MAX_NOTE = 2000
MAX_REFS = 20
DECOMPOSE_TIMEOUT_SECONDS = 45.0
# The goal the current fireteam dispatch cites ({"id", "title"}); specialists
# started inside the dispatch inherit it and show it in their directive.
current_goal: ContextVar[Optional[Dict[str, str]]] = ContextVar("prowl_run_goal", default=None)

# ---------------------------------------------------------------------------
# Ambiguity gate (E4)
# ---------------------------------------------------------------------------

_URL = re.compile(r"\bhttps?://[^\s/$.?#][^\s]*", re.I)
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_IPV6 = re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b", re.I)
_ASSET_ID = re.compile(r"\basset(?:[ _-]?id)?\s*[:#=]?\s*#?\d+\b", re.I)
_LOCALHOST = re.compile(r"\blocalhost(?::\d+)?\b", re.I)
# Words that look like domains but are file names or code.
_NOT_DOMAIN_SUFFIX = {"py", "js", "ts", "tsx", "jsx", "md", "txt", "json", "yaml", "yml", "html",
                      "css", "php", "go", "rs", "java", "sh", "log", "csv", "xml", "png", "jpg"}


def names_concrete_target(text: str) -> bool:
    """True when the text names a URL, domain, IP address or asset id."""
    text = str(text or "")
    if _URL.search(text) or _IPV4.search(text) or _ASSET_ID.search(text) or _LOCALHOST.search(text):
        return True
    for match in _IPV6.finditer(text):
        if match.group(0).count(":") >= 2 and any(c.isdigit() for c in match.group(0)):
            return True
    for match in _DOMAIN.finditer(text):
        suffix = match.group(0).rsplit(".", 1)[-1].lower()
        if suffix not in _NOT_DOMAIN_SUFFIX:
            return True
    return False


def objective_gate_error(objective: str, *, target: Optional[str] = None, targetless: bool = False,
                         min_chars: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """A 422 detail for an objective too vague to start a run on, else None."""
    if targetless:
        return None
    if target and str(target).strip():
        return None
    if min_chars is None:
        from app.core.config import settings

        min_chars = int(getattr(settings, "AGENT_OBJECTIVE_GATE_MIN_CHARS", 60) or 0)
    text = str(objective or "").strip()
    if names_concrete_target(text) or len(text) >= int(min_chars):
        return None
    return {
        "code": "objective_ambiguous",
        "message": (
            "This objective does not name what to test. Add a concrete target (a URL such as "
            "https://app.example.com, a host name, an IP address, or an asset id like "
            "\"asset 42\"), or fill in the Target field. For analysis that has no target, "
            "set targetless=true."
        ),
        "min_chars": int(min_chars),
        "length": len(text),
        "examples": [
            "Find IDOR on https://app.example.com/api/orders as two different users",
            "Check api.example.com for exposed admin endpoints and default credentials",
        ],
    }


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _model():
    from app.models.agent_run_objects import AgentRunGoal

    return AgentRunGoal


def _view(row: Any) -> Dict[str, Any]:
    return {
        "id": row.goal_key,
        "title": row.title,
        "verify": row.verify or "",
        "status": row.status,
        "source": row.source,
        "evidence_ids": list(row.evidence_ids or []),
        "finding_ids": list(row.finding_ids or []),
        "note": row.note or "",
        "scope": dict(getattr(row, "scope", None) or {}),
        "warning": getattr(row, "warning", None) or "",
        "proven_at": row.proven_at.isoformat() if row.proven_at else None,
        "waived_by": row.waived_by,
        "waiver_reason": row.waiver_reason,
        "waived_at": row.waived_at.isoformat() if row.waived_at else None,
    }


def list_goals(organization_id: int, session_id: str) -> List[Dict[str, Any]]:
    model = _model()
    with _session() as db:
        rows = (db.query(model)
                .filter(model.organization_id == int(organization_id),
                        model.session_id == str(session_id))
                .order_by(model.id).all())
        return [_view(r) for r in rows]


def store_goals(organization_id: int, session_id: str, goals: Iterable[Dict[str, Any]], *,
                source: str = "model", warning: str = "") -> List[Dict[str, Any]]:
    """Write goals once; an existing set for the session is returned unchanged."""
    model = _model()
    with _session() as db:
        existing = (db.query(model)
                    .filter(model.organization_id == int(organization_id),
                            model.session_id == str(session_id))
                    .order_by(model.id).all())
        if existing:
            return [_view(r) for r in existing]
        rows = []
        for index, goal in enumerate(list(goals)[:_max_goals()], start=1):
            row = model(organization_id=int(organization_id), session_id=str(session_id),
                        goal_key=f"G{index}", title=str(goal.get("title") or "")[:MAX_TITLE],
                        verify=str(goal.get("verify") or "")[:MAX_VERIFY], status=GOAL_OPEN,
                        source=source, evidence_ids=[], finding_ids=[], note="",
                        scope=goal.get("scope") or None,
                        warning=str(warning or "")[:1000] or None,
                        created_at=datetime.utcnow())
            db.add(row)
            rows.append(row)
        db.commit()
        return [_view(r) for r in rows]


def _max_goals() -> int:
    from app.core.config import settings

    return max(1, min(6, int(getattr(settings, "AGENT_GOALS_MAX", 6) or 6)))


def goals_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_GOALS", False))


# ---------------------------------------------------------------------------
# Decomposition (E2)
# ---------------------------------------------------------------------------

DECOMPOSE_SYSTEM = (
    "You turn a security assessment request into the outcomes the requester wants. "
    "List between 1 and {max_goals} goals. Each goal is an end result that someone can check "
    "on its own (for example: 'Show whether an unauthenticated user can read another "
    "customer's order on https://shop.example.com'). Do not list activities such as "
    "reconnaissance, scanning or enumeration as goals, and never add outcomes the request "
    "does not ask for. If the request has one outcome, return one goal. Keep any concrete "
    "host, URL or IP from the request inside the goal text.\n"
    "Reply with JSON only, no prose and no code fence, exactly in this shape:\n"
    '{{"goals": [{{"title": "<the outcome>", "verify": "<what evidence would settle it>"}}]}}'
)


def parse_goals(raw: Any, max_goals: Optional[int] = None) -> Optional[List[Dict[str, str]]]:
    """Strictly parse the decomposer's answer; None when it breaks the contract."""
    max_goals = max_goals or _max_goals()
    if isinstance(raw, list):
        raw = "".join(str(p.get("text", "")) if isinstance(p, dict) else str(p) for p in raw)
    text = str(raw or "").strip()
    fence = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or set(data) != {"goals"} or not isinstance(data["goals"], list):
        return None
    goals = data["goals"]
    if not 1 <= len(goals) <= max_goals:
        return None
    out: List[Dict[str, str]] = []
    seen = set()
    for goal in goals:
        if not isinstance(goal, dict):
            return None
        title = goal.get("title")
        verify = goal.get("verify", "")
        if not isinstance(title, str) or not title.strip() or not isinstance(verify, str):
            return None
        key = title.strip().lower()
        if key in seen:
            return None
        seen.add(key)
        out.append({"title": title.strip()[:MAX_TITLE], "verify": verify.strip()[:MAX_VERIFY]})
    return out


def fallback_goals(objective: str) -> List[Dict[str, str]]:
    return [{"title": (str(objective or "").strip() or "Complete the requested assessment")[:MAX_TITLE],
             "verify": "Evidence or a confirmed finding from this run that answers the objective."}]


# Second attempt: a fresh, stricter prompt (not a follow-up turn), so a model
# that drifted into prose the first time starts again from the contract.
STRICT_DECOMPOSE_SYSTEM = (
    "Output exactly one JSON object and nothing else: no prose, no markdown, no code fence. "
    'Its only key is "goals", a list of 1 to {max_goals} objects. Each object has exactly two '
    'string keys: "title" (one checkable outcome of the request, keeping any host, URL or IP it '
    'names) and "verify" (the evidence that would settle it). Titles must be distinct. Example: '
    '{{"goals": [{{"title": "Show whether user B can read user A\'s orders on '
    'https://shop.example.com", "verify": "two-identity request pair with the response"}}]}}'
)


def objective_scope(objective: str) -> Dict[str, List[Any]]:
    """Hosts, URLs and asset ids the objective names (validated, de-duplicated)."""
    from urllib.parse import urlsplit

    text = str(objective or "")
    urls: List[str] = []
    hosts: List[str] = []

    def _add_host(value: str) -> None:
        host = str(value or "").strip().lower().rstrip(".")
        if host and host not in hosts:
            hosts.append(host)

    for match in _URL.finditer(text):
        url = match.group(0).rstrip(".,;:)]}>'\"")
        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
        except ValueError:
            continue
        if not host:
            continue
        clean = f"{parts.scheme}://{host}{(':' + str(parts.port)) if parts.port else ''}{parts.path}"
        if clean not in urls:
            urls.append(clean[:300])
        _add_host(host)
    stripped = _URL.sub(" ", text)
    for match in _IPV4.finditer(stripped):
        _add_host(match.group(0))
    for match in _DOMAIN.finditer(stripped):
        if match.group(0).rsplit(".", 1)[-1].lower() not in _NOT_DOMAIN_SUFFIX:
            _add_host(match.group(0))
    if _LOCALHOST.search(stripped):
        _add_host("localhost")
    asset_ids: List[int] = []
    for match in _ASSET_ID.finditer(text):
        digits = re.findall(r"\d+", match.group(0))
        if digits and int(digits[-1]) not in asset_ids:
            asset_ids.append(int(digits[-1]))
    return {"hosts": hosts[:20], "urls": urls[:20], "asset_ids": asset_ids[:20]}


def attach_scope(goals: List[Dict[str, Any]], objective: str) -> List[Dict[str, Any]]:
    """Give each goal the objective's assets it names, or all of them when it names none."""
    scope = objective_scope(objective)
    if not any(scope.values()):
        return [dict(g) for g in goals]
    out = []
    for goal in goals:
        text = f"{goal.get('title', '')} {goal.get('verify', '')}".lower()
        hosts = [h for h in scope["hosts"] if h in text]
        if hosts:
            own = {"hosts": hosts,
                   "urls": [u for u in scope["urls"]
                            if any(f"//{h}" in u for h in hosts)],
                   "asset_ids": list(scope["asset_ids"])}
        else:
            own = {k: list(v) for k, v in scope.items()}
        out.append({**goal, "scope": own})
    return out


async def decompose_detailed(objective: str, llm: Any) -> Dict[str, Any]:
    """Decompose with one stricter retry; an explicit, recorded fallback after that.

    Returns ``{"goals", "source", "warning", "attempts"}``; ``source`` is
    ``model`` or ``fallback``, and a fallback always carries a ``warning``
    that says why. Goals carry the objective's asset scope. Never raises.
    """
    from langchain_core.messages import HumanMessage, SystemMessage

    max_goals = _max_goals()
    request = HumanMessage(content=f"<request>\n{str(objective or '')[:6000]}\n</request>")
    if llm is None:
        return {"goals": attach_scope(fallback_goals(objective), objective), "source": "fallback",
                "warning": "goal decomposition skipped: no model available; using the "
                           "objective as a single goal", "attempts": 0}
    problems: List[str] = []
    prompts = (DECOMPOSE_SYSTEM, STRICT_DECOMPOSE_SYSTEM)
    for attempt, system in enumerate(prompts, start=1):
        messages = [SystemMessage(content=system.format(max_goals=max_goals)), request]
        try:
            response = await asyncio.wait_for(llm.ainvoke(messages), timeout=DECOMPOSE_TIMEOUT_SECONDS)
        except Exception as exc:
            problems.append(f"attempt {attempt}: model call failed ({type(exc).__name__})")
            continue
        goals = parse_goals(getattr(response, "content", response), max_goals)
        if goals:
            return {"goals": attach_scope(goals, objective), "source": "model", "warning": "",
                    "attempts": attempt}
        problems.append(f"attempt {attempt}: reply broke the JSON contract")
    warning = ("goal decomposition failed (" + "; ".join(problems) + "); using the objective "
               "as a single goal")
    logger.warning("%s", warning)
    return {"goals": attach_scope(fallback_goals(objective), objective), "source": "fallback",
            "warning": warning, "attempts": len(prompts)}


async def decompose(objective: str, llm: Any) -> tuple:
    """(goals, source) where source is ``model`` or ``fallback``. Never raises."""
    result = await decompose_detailed(objective, llm)
    return result["goals"], result["source"]


def _resolve_llm(organization_id: int) -> Any:
    from app.services.agent.model_router import LLMTask, get_llm_for_task

    with _session() as db:
        return get_llm_for_task(db, organization_id, LLMTask.RECON, temperature=0,
                                max_tokens=900, timeout=60, max_retries=1)


async def ensure_goals(organization_id: int, session_id: str, objective: str, *,
                       llm: Any = None) -> List[Dict[str, Any]]:
    """Decompose and store the session's goals on its first run. Never raises."""
    try:
        existing = await asyncio.to_thread(list_goals, organization_id, session_id)
        if existing:
            return existing
        if llm is None:
            try:
                llm = await asyncio.to_thread(_resolve_llm, organization_id)
            except Exception:
                logger.debug("goal decomposer model unavailable", exc_info=True)
                llm = None
        result = await decompose_detailed(objective, llm)
        return await asyncio.to_thread(store_goals, organization_id, session_id, result["goals"],
                                       source=result["source"], warning=result["warning"])
    except Exception:
        logger.warning("goal setup failed for session %s", session_id, exc_info=True)
        return []


# ---------------------------------------------------------------------------
# Prompt anchor (E5)
# ---------------------------------------------------------------------------


def _quote(text: str) -> str:
    # Goal text came from a model reading the operator's objective: keep it on
    # one line so it cannot close or fake the frame.
    return re.sub(r"\s+", " ", str(text or "")).replace("===", "= = =")[:MAX_TITLE]


def goals_block(goals: List[Dict[str, Any]], *, audience: str = "commander") -> str:
    goals = [g for g in goals or [] if (g.get("status") or GOAL_OPEN) != GOAL_WITHDRAWN]
    if not goals:
        return ""
    lines = ["=== RUN GOALS (anchor) ==="]
    for goal in goals:
        status = goal.get("status") or GOAL_OPEN
        line = f"- {goal['id']} [{status}] {_quote(goal.get('title'))}"
        if goal.get("verify") and status == GOAL_OPEN:
            line += f" | proof: {_quote(goal.get('verify'))}"
        scope = goal.get("scope") or {}
        if scope.get("hosts") or scope.get("asset_ids"):
            assets = [*scope.get("hosts", [])[:6],
                      *[f"asset {a}" for a in scope.get("asset_ids", [])[:6]]]
            line += f" | scope: {_quote(', '.join(assets))}"
        lines.append(line)
    open_ids = [g["id"] for g in goals if (g.get("status") or GOAL_OPEN) == GOAL_OPEN]
    if open_ids and audience == "specialist":
        lines.append(
            "Your directive serves the run goal it names. Put the evidence ids that settle it in "
            "your summary; the commander closes goals with prove_goal.")
    elif open_ids:
        lines.append(
            "Work only toward these goals. Cite the goal id (goal_id) in every fireteam_dispatch. "
            "When you have proof, call prove_goal(goal_id, evidence_ids or finding_ids, note) "
            "with evidence ids or finding ids from THIS run. Open: " + ", ".join(open_ids) + ".")
        lines.append("The run cannot complete while a goal is open; only an operator can waive one.")
    else:
        lines.append("Every goal is proven or waived; write the final report.")
    if any(g.get("warning") for g in goals):
        lines.append("Note: the objective could not be split into goals; the single goal is "
                     "the objective itself.")
    lines.append("Operator constraints above still apply and a deny rule wins over any goal.")
    lines.append("=== END RUN GOALS ===")
    return "\n".join(lines)


async def goals_block_async(organization_id: Optional[int], session_id: Optional[str], *,
                            audience: str = "commander") -> str:
    if not goals_enabled() or not organization_id or not session_id:
        return ""
    try:
        goals = await asyncio.to_thread(list_goals, int(organization_id), str(session_id))
    except Exception:
        logger.debug("goals block skipped", exc_info=True)
        return ""
    return goals_block(goals, audience=audience)


def find_goal(goals: List[Dict[str, Any]], goal_id: str) -> Optional[Dict[str, Any]]:
    key = str(goal_id or "").strip().upper()
    return next((g for g in goals if g["id"] == key), None)


# ---------------------------------------------------------------------------
# Proof and waiver (E3)
# ---------------------------------------------------------------------------


def _clean_refs(values: Any, *, numeric: bool = False) -> list:
    if values is None or values == "":
        return []
    if isinstance(values, (str, int)):
        values = [values]
    if not isinstance(values, (list, tuple)):
        raise ValueError("references must be a list")
    out: list = []
    for value in list(values)[:MAX_REFS]:
        if numeric:
            try:
                number = int(str(value).lstrip("#"))
            except (TypeError, ValueError):
                raise ValueError(f"finding id {value!r} is not a number") from None
            if number not in out:
                out.append(number)
        else:
            text = str(value or "").strip().lower()
            if text and text not in out:
                out.append(text[:80])
    return out


def run_evidence_ids(db: Any, organization_id: int, session_id: str) -> set:
    """Evidence ids recorded by this session's ledger receipts."""
    from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger

    ids: set = set()
    rows = (db.query(AgentActionReceipt.evidence_ids)
            .join(AgentRunLedger, AgentRunLedger.id == AgentActionReceipt.run_id)
            .filter(AgentRunLedger.organization_id == int(organization_id),
                    AgentRunLedger.session_id == str(session_id)).all())
    for (values,) in rows:
        for value in values or []:
            ids.add(str(value).strip().lower())
    return ids


def session_finding_ids(db: Any, organization_id: int, session_id: str,
                        candidates: List[int]) -> set:
    """Which of ``candidates`` are findings of this org created by this session."""
    if not candidates:
        return set()
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    rows = (db.query(Vulnerability.id, Vulnerability.metadata_)
            .join(Asset, Asset.id == Vulnerability.asset_id)
            .filter(Asset.organization_id == int(organization_id),
                    Vulnerability.id.in_(candidates)).all())
    out = set()
    for vid, meta in rows:
        meta = meta if isinstance(meta, dict) else {}
        sessions = {str(meta.get("session_id") or "")}
        sessions |= {str(r.get("session_id") or "") for r in meta.get("retests") or []
                     if isinstance(r, dict)}
        if str(session_id) in sessions:
            out.add(int(vid))
    return out


def prove_goal(organization_id: int, session_id: str, goal_id: str, *,
               evidence_ids: Any = None, finding_ids: Any = None, note: str = "",
               live_evidence_ids: Optional[set] = None) -> Dict[str, Any]:
    """Mark a goal proven. Raises ValueError when a citation is not from this run."""
    evidence = _clean_refs(evidence_ids)
    findings = _clean_refs(finding_ids, numeric=True)
    if not evidence and not findings:
        raise ValueError("prove_goal needs at least one evidence id or finding id from this run")
    note = str(note or "").strip()[:MAX_NOTE]
    model = _model()
    from app.services.agent.evidence_store import read_persisted_record

    with _session() as db:
        row = (db.query(model)
               .filter(model.organization_id == int(organization_id),
                       model.session_id == str(session_id),
                       model.goal_key == str(goal_id or "").strip().upper()).first())
        if row is None:
            raise ValueError(f"no goal {goal_id!r} in this run")
        if row.status != GOAL_OPEN:
            raise ValueError(f"goal {row.goal_key} is already {row.status}")
        known = set(live_evidence_ids or set()) | run_evidence_ids(db, organization_id, session_id)
        foreign = [e for e in evidence if e not in known
                   and read_persisted_record(organization_id, session_id, e) is None]
        if foreign:
            raise ValueError("evidence not recorded in this run: " + ", ".join(foreign[:5]))
        owned = session_finding_ids(db, organization_id, session_id, findings)
        missing = [f for f in findings if f not in owned]
        if missing:
            raise ValueError("findings not created or retested by this run: "
                             + ", ".join(f"#{m}" for m in missing[:5]))
        row.status = GOAL_PROVEN
        row.evidence_ids = evidence
        row.finding_ids = findings
        row.note = note
        row.proven_at = datetime.utcnow()
        db.commit()
        out = _view(row)
        remaining = (db.query(model.id)
                     .filter(model.organization_id == int(organization_id),
                             model.session_id == str(session_id),
                             model.status.notin_([GOAL_PROVEN, GOAL_WITHDRAWN])).count())
    if remaining == 0:
        # d3: every goal of the run is proven (waived goals do not count).
        try:
            from app.services.agent.run_triggers import emit_run_event

            emit_run_event(int(organization_id), "goal.met", session_id=str(session_id),
                           title="All run goals proven")
        except Exception:
            logger.debug("goal.met trigger event skipped", exc_info=True)
    return out


def waive_goal(organization_id: int, session_id: str, goal_id: str, *, user_id: int,
               reason: str) -> Dict[str, Any]:
    reason = str(reason or "").strip()
    if len(reason) < 5:
        raise ValueError("a waiver needs a reason (at least 5 characters)")
    model = _model()
    with _session() as db:
        row = (db.query(model)
               .filter(model.organization_id == int(organization_id),
                       model.session_id == str(session_id),
                       model.goal_key == str(goal_id or "").strip().upper()).first())
        if row is None:
            raise LookupError(f"no goal {goal_id!r} in this run")
        if row.status != GOAL_OPEN:
            raise ValueError(f"goal {row.goal_key} is already {row.status}")
        row.status = GOAL_WAIVED
        row.waived_by = int(user_id) if user_id is not None else None
        row.waiver_reason = reason[:MAX_NOTE]
        row.waived_at = datetime.utcnow()
        db.commit()
        return _view(row)


def completion_block(organization_id: Optional[int], session_id: Optional[str]) -> Optional[str]:
    """A block message while goals are open (flag on), else None."""
    if not goals_enabled() or not organization_id or not session_id:
        return None
    goals = list_goals(int(organization_id), str(session_id))
    open_goals = [g for g in goals if g["status"] == GOAL_OPEN]
    if not open_goals:
        return None
    lines = "\n".join(f"- {g['id']}: {g['title']}" for g in open_goals[:6])
    return (
        "Cannot complete yet: run goals are still open.\n"
        f"{lines}\n"
        "Prove each with prove_goal(goal_id, evidence_ids or finding_ids, note) citing evidence "
        "from this run, or keep working toward it. Only an operator can waive a goal; "
        "completion text cannot."
    )


# ---------------------------------------------------------------------------
# Operator goal CRUD (f4a)
# ---------------------------------------------------------------------------


def clean_scope(scope: Any) -> Optional[Dict[str, List[Any]]]:
    """``{"hosts", "urls", "asset_ids"}`` from operator input, or None when empty."""
    if not scope:
        return None
    if not isinstance(scope, dict):
        raise ValueError("scope must be an object with hosts, urls and asset_ids")
    hosts = [str(h).strip().lower().rstrip(".")[:253] for h in scope.get("hosts") or [] if str(h).strip()]
    urls = [str(u).strip()[:300] for u in scope.get("urls") or [] if str(u).strip()]
    for url in urls:
        if not re.match(r"^https?://[^\s/]+", url, re.I):
            raise ValueError(f"not an http(s) URL: {url[:80]}")
    try:
        asset_ids = [int(a) for a in scope.get("asset_ids") or []]
    except (TypeError, ValueError) as exc:
        raise ValueError("asset_ids must be integers") from exc
    out = {"hosts": list(dict.fromkeys(hosts))[:20], "urls": list(dict.fromkeys(urls))[:20],
           "asset_ids": list(dict.fromkeys(asset_ids))[:20]}
    return out if any(out.values()) else None


def _goal_row(db: Any, organization_id: int, session_id: str, goal_id: str) -> Any:
    model = _model()
    row = (db.query(model)
           .filter(model.organization_id == int(organization_id),
                   model.session_id == str(session_id),
                   model.goal_key == str(goal_id or "").strip().upper()).first())
    if row is None:
        raise LookupError(f"no goal {goal_id!r} in this run")
    return row


def add_goal(organization_id: int, session_id: str, *, title: str, verify: str = "",
             scope: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    title = re.sub(r"\s+", " ", str(title or "")).strip()
    if len(title) < 3:
        raise ValueError("a goal needs a title (at least 3 characters)")
    model = _model()
    with _session() as db:
        rows = (db.query(model)
                .filter(model.organization_id == int(organization_id),
                        model.session_id == str(session_id)).all())
        if len(rows) >= MAX_GOALS_TOTAL:
            raise ValueError(f"a run has at most {MAX_GOALS_TOTAL} goals")
        numbers = [int(r.goal_key[1:]) for r in rows if re.fullmatch(r"G\d+", r.goal_key or "")]
        row = model(organization_id=int(organization_id), session_id=str(session_id),
                    goal_key=f"G{max(numbers, default=0) + 1}", title=title[:MAX_TITLE],
                    verify=str(verify or "").strip()[:MAX_VERIFY], status=GOAL_OPEN,
                    source="operator", evidence_ids=[], finding_ids=[], note="",
                    scope=scope or None, created_at=datetime.utcnow())
        db.add(row)
        db.commit()
        return _view(row)


def update_goal(organization_id: int, session_id: str, goal_id: str, *,
                changes: Dict[str, Any]) -> Dict[str, Any]:
    """Edit an open goal's title, proof text or scope."""
    with _session() as db:
        row = _goal_row(db, organization_id, session_id, goal_id)
        if row.status != GOAL_OPEN:
            raise ValueError(f"goal {row.goal_key} is {row.status}; only open goals can be edited")
        if "title" in changes and changes["title"] is not None:
            title = re.sub(r"\s+", " ", str(changes["title"])).strip()
            if len(title) < 3:
                raise ValueError("a goal needs a title (at least 3 characters)")
            row.title = title[:MAX_TITLE]
        if "verify" in changes and changes["verify"] is not None:
            row.verify = str(changes["verify"]).strip()[:MAX_VERIFY]
        if "scope" in changes:
            row.scope = changes["scope"] or None
        db.commit()
        return _view(row)


def withdraw_goal(organization_id: int, session_id: str, goal_id: str, *, by: str,
                  reason: str = "") -> Dict[str, Any]:
    """Withdraw an open goal: it no longer blocks completion or appears in prompts."""
    with _session() as db:
        row = _goal_row(db, organization_id, session_id, goal_id)
        if row.status != GOAL_OPEN:
            raise ValueError(f"goal {row.goal_key} is already {row.status}")
        row.status = GOAL_WITHDRAWN
        note = f"withdrawn by {by}" + (f": {reason.strip()}" if (reason or "").strip() else "")
        row.note = ((row.note + "\n") if row.note else "") + note[:MAX_NOTE]
        db.commit()
        return _view(row)
