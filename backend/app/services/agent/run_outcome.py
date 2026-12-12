"""What a run produced and what it cost, recorded when the run ends.

Each finished run in ``agent_run_ledger`` gets an ``outcome`` JSON document:

* ``wall_seconds``, ``status`` and ``reason``;
* tool calls by event (completed, failed, interrupted) and by tool;
* hypothesis coverage by status;
* findings filed in the run by severity and verification level, filings the
  gates refused, and retest verdicts;
* model tokens, cost and calls by task;
* capability misses: tools the agent asked for that do not exist, scanners
  whose binary is not installed, skill packs that are missing;
* the ``AGENT_*`` settings the run used (secrets excluded), so runs made with
  different flags can be compared.

Counters that only exist in memory (tokens, findings, misses) are kept per run
id while the run is live and written by ``action_ledger.finish_run``. A process
restart loses the live counters of a run that was in flight; the parts read
from the database (tool calls, coverage) are still recorded.

``skill_gaps`` aggregates the misses of an organization's recent runs into a
backlog: what agents reached for and the platform did not provide. It is read
only: nothing creates a skill or changes a prompt from it.

Ideas from ARTEX's task outcome endpoint and skill-gap backlog
(github.com/BaaRai/ARTEX, RSI.md, server/task_outcome.go, server/skill_gaps.go);
independent implementation.
"""

from __future__ import annotations

import threading
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional

OUTCOME_VERSION = 1
MISS_KINDS = frozenset({"unknown_tool", "missing_binary", "missing_skill"})
_MAX_LIVE_RUNS = 512
_MAX_MISSES = 200
_MAX_FINDINGS = 200
# Setting names that hold credentials or locations, never copied into outcomes.
_SECRET_MARKERS = ("TOKEN", "KEY", "SECRET", "PASSWORD", "URL", "FINGERPRINT",
                   "ROOT", "RULES", "CONFIG", "DSN")


@dataclass
class _Live:
    started: float = field(default_factory=time.monotonic)
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cost_usd: float = 0.0
    calls_by_task: Counter = field(default_factory=Counter)
    models: Counter = field(default_factory=Counter)
    misses: Counter = field(default_factory=Counter)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    refused: Counter = field(default_factory=Counter)
    retests: Counter = field(default_factory=Counter)


_LOCK = threading.Lock()
_LIVE: "OrderedDict[str, _Live]" = OrderedDict()


def _current_run_id() -> Optional[str]:
    try:
        from app.services.agent.action_ledger import active_run_id
    except Exception:  # pragma: no cover - import cycle during startup
        return None
    return active_run_id.get()


def _live(run_id: Optional[str], create: bool = True) -> Optional[_Live]:
    if not run_id:
        return None
    with _LOCK:
        item = _LIVE.get(run_id)
        if item is None and create:
            item = _Live()
            _LIVE[run_id] = item
            while len(_LIVE) > _MAX_LIVE_RUNS:
                _LIVE.popitem(last=False)
        return item


def begin(run_id: str) -> None:
    """Start counting for ``run_id`` (the wall clock starts here)."""
    if not run_id:
        return
    with _LOCK:
        _LIVE[run_id] = _Live()
        while len(_LIVE) > _MAX_LIVE_RUNS:
            _LIVE.popitem(last=False)


def take(run_id: Optional[str]) -> Optional[_Live]:
    """Remove and return the live counters of ``run_id``."""
    if not run_id:
        return None
    with _LOCK:
        return _LIVE.pop(run_id, None)


def peek_findings(run_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Findings published so far in ``run_id`` (the live counters stay)."""
    item = _live(run_id or _current_run_id(), create=False)
    if item is None:
        return []
    with _LOCK:
        return [dict(row) for row in item.findings]


def reset() -> None:
    with _LOCK:
        _LIVE.clear()


# --- recording, all no-ops outside a run -----------------------------------


def note_usage(usage: Dict[str, Any], *, task: str = "", model: str = "",
               run_id: Optional[str] = None) -> None:
    """Add one model call's usage (``record_llm_usage``'s return shape)."""
    item = _live(run_id or _current_run_id())
    if item is None or not isinstance(usage, dict):
        return
    with _LOCK:
        item.input_tokens += int(usage.get("input_tokens") or 0)
        item.output_tokens += int(usage.get("output_tokens") or 0)
        item.cache_read_tokens += int(usage.get("cache_read_tokens") or 0)
        item.cost_usd += float(usage.get("cost_usd") or 0.0)
        item.calls_by_task[task or "unknown"] += 1
        if model:
            item.models[model] += 1


def note_miss(kind: str, name: str, *, run_id: Optional[str] = None) -> None:
    """Record that the agent reached for a capability the platform lacks."""
    if kind not in MISS_KINDS:
        return
    name = str(name or "").strip()[:128]
    if not name:
        return
    item = _live(run_id or _current_run_id())
    if item is None:
        return
    with _LOCK:
        if len(item.misses) < _MAX_MISSES or (kind, name) in item.misses:
            item.misses[(kind, name)] += 1


def note_finding(finding_id: Any, severity: str, verification_level: str = "",
                 *, run_id: Optional[str] = None) -> None:
    item = _live(run_id or _current_run_id())
    if item is None:
        return
    with _LOCK:
        if len(item.findings) < _MAX_FINDINGS:
            item.findings.append({
                "id": finding_id,
                "severity": str(severity or "unknown").lower(),
                "verification_level": str(verification_level or "none"),
            })


def note_finding_refused(reason: str, *, run_id: Optional[str] = None) -> None:
    item = _live(run_id or _current_run_id())
    if item is None:
        return
    with _LOCK:
        item.refused[str(reason or "other")[:48]] += 1


def note_retest(verdict: str, *, run_id: Optional[str] = None) -> None:
    item = _live(run_id or _current_run_id())
    if item is None:
        return
    with _LOCK:
        item.retests[str(verdict or "unknown")[:24]] += 1


# --- building the record ----------------------------------------------------


def flag_snapshot(settings_obj: Any = None) -> Dict[str, Any]:
    """Every scalar ``AGENT_*`` setting, without credentials or locations."""
    if settings_obj is None:
        from app.core.config import settings as settings_obj  # type: ignore[no-redef]
    names: Iterable[str]
    fields_ = getattr(type(settings_obj), "model_fields", None)
    names = list(fields_) if isinstance(fields_, dict) else dir(settings_obj)
    out: Dict[str, Any] = {}
    for name in sorted(names):
        if not name.startswith("AGENT_"):
            continue
        if any(marker in name for marker in _SECRET_MARKERS):
            continue
        value = getattr(settings_obj, name, None)
        if isinstance(value, (bool, int, float)) or (
            isinstance(value, str) and len(value) <= 120
        ):
            out[name] = value
    return out


def build_outcome(
    *,
    status: str,
    reason: str,
    started_at: Optional[datetime],
    ended_at: Optional[datetime],
    receipts: Iterable[Any] = (),
    hypotheses: Iterable[Any] = (),
    live: Optional[_Live] = None,
    flags: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Assemble the outcome document. Pure: no database or global reads
    except the default ``flags``."""
    by_event: Counter = Counter()
    by_tool: Dict[str, Counter] = {}
    for receipt in receipts:
        event = str(getattr(receipt, "event", "") or "")
        tool = str(getattr(receipt, "tool_name", "") or "")
        if event == "started":
            continue
        by_event[event] += 1
        by_tool.setdefault(tool, Counter())[event] += 1
    tools_failed = Counter({tool: counts.get("failed", 0) for tool, counts in by_tool.items()})
    hyp_status = Counter(str(getattr(h, "status", "") or "pending") for h in hypotheses)

    wall = None
    if started_at and ended_at:
        wall = max(0.0, round((ended_at - started_at).total_seconds(), 1))

    findings = list(live.findings) if live else []
    outcome: Dict[str, Any] = {
        "version": OUTCOME_VERSION,
        "status": status,
        "reason": (reason or "")[:300],
        "wall_seconds": wall,
        "tool_calls": {
            "total": sum(by_event.values()),
            "by_event": dict(by_event),
            "distinct_tools": len(by_tool),
            "most_failed": [
                {"tool": tool, "failed": n}
                for tool, n in tools_failed.most_common(5) if n
            ],
        },
        "hypotheses": {"total": sum(hyp_status.values()), "by_status": dict(hyp_status)},
        "findings": {
            "filed": len(findings),
            "by_severity": dict(Counter(f["severity"] for f in findings)),
            "by_verification": dict(Counter(f["verification_level"] for f in findings)),
            "ids": [f["id"] for f in findings][:50],
            "refused": dict(live.refused) if live else {},
        },
        "retests": dict(live.retests) if live else {},
        "tokens": {
            "input": live.input_tokens if live else 0,
            "output": live.output_tokens if live else 0,
            "cache_read": live.cache_read_tokens if live else 0,
            "cost_usd": round(live.cost_usd, 6) if live else 0.0,
            "calls_by_task": dict(live.calls_by_task) if live else {},
            "models": dict(live.models) if live else {},
            "counted": live is not None,
        },
        "skill_misses": [
            {"kind": kind, "name": name, "count": count}
            for (kind, name), count in (live.misses.most_common() if live else [])
        ],
        "flags": flags if flags is not None else flag_snapshot(),
    }
    return outcome


def outcome_matches_flag(outcome: Any, flag: str) -> bool:
    """True when ``outcome`` was recorded with setting ``NAME=value``.

    Booleans compare case-insensitively against true/false/1/0/on/off.
    """
    if not isinstance(outcome, dict) or "=" not in (flag or ""):
        return False
    name, _, want = flag.partition("=")
    flags = outcome.get("flags") or {}
    name = name.strip()
    if name not in flags:
        return False
    have = flags[name]
    want = want.strip()
    if isinstance(have, bool):
        truthy = want.lower() in ("true", "1", "on", "yes")
        falsy = want.lower() in ("false", "0", "off", "no")
        return (have and truthy) or (not have and falsy)
    return str(have).lower() == want.lower()


# --- the backlog --------------------------------------------------------------


def aggregate_skill_gaps(outcomes: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Fold run outcomes into one row per (kind, name), most runs first."""
    rows: Dict[tuple, Dict[str, Any]] = {}
    for outcome in outcomes:
        if not isinstance(outcome, dict):
            continue
        seen_in_run = set()
        for miss in outcome.get("skill_misses") or []:
            if not isinstance(miss, dict):
                continue
            key = (str(miss.get("kind") or ""), str(miss.get("name") or ""))
            if key[0] not in MISS_KINDS or not key[1]:
                continue
            row = rows.setdefault(key, {"kind": key[0], "name": key[1],
                                        "runs": 0, "requests": 0})
            row["requests"] += int(miss.get("count") or 1)
            if key not in seen_in_run:
                row["runs"] += 1
                seen_in_run.add(key)
    return sorted(rows.values(), key=lambda r: (-r["runs"], -r["requests"], r["kind"], r["name"]))


def skill_gaps(db, organization_id: int, *, days: int = 30, limit: int = 100) -> Dict[str, Any]:
    """The capability backlog for one organization's runs in the last ``days``."""
    from app.models.agent_run_ledger import AgentRunLedger

    since = datetime.utcnow() - timedelta(days=max(1, int(days)))
    rows = db.query(AgentRunLedger.outcome).filter(
        AgentRunLedger.organization_id == organization_id,
        AgentRunLedger.ended_at.isnot(None),
        AgentRunLedger.started_at >= since,
    ).all()
    outcomes = [row[0] for row in rows if row and row[0]]
    gaps = aggregate_skill_gaps(outcomes)
    return {
        "days": int(days),
        "runs_with_outcome": len(outcomes),
        "gaps": gaps[: max(1, int(limit))],
    }
