"""David's Judah layer: the Prowl machinery David can run on top of its core.

David's core (goals, planner, workers, leases, budgets, proof gate) follows
ARTEX's design and calls Judah only through its ports: the guarded tool
chokepoint and the model router. Everything here is an *improvement layer*
that a run can switch on or off, so the benchmark can measure each one
against the core alone:

* ``map_surface``: run Prowl's deterministic mapping steps before planning
  (``david/mapping.py``);
* ``worker_path``: run intents as Prowl specialists, either through
  ``fireteam_dispatch`` (leased coverage cells, assigned probes) or directly,
  instead of David's own generic worker;
* ``publish``: independently verify candidates and file them as platform
  findings (``independent_verify`` + ``create_finding``).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List

from app.core.config import settings
from app.services.agent.david.state import WorkerReport

logger = logging.getLogger(__name__)

WORKER_PATHS = ("generic", "dispatch", "direct")


@dataclass(frozen=True)
class JudahLayer:
    """Which Judah improvements a run uses on top of David's core."""

    map_surface: bool = True
    worker_path: str = "dispatch"   # generic (core) | dispatch | direct
    publish: bool = True

    @property
    def uses_specialists(self) -> bool:
        return self.worker_path in ("dispatch", "direct")

    @classmethod
    def from_settings(cls) -> "JudahLayer":
        path = str(getattr(settings, "AGENT_DAVID_WORKER_PATH", "dispatch") or "dispatch").lower()
        if path not in WORKER_PATHS:
            logger.warning("david: unknown AGENT_DAVID_WORKER_PATH %r; using dispatch", path)
            path = "dispatch"
        return cls(
            map_surface=bool(getattr(settings, "AGENT_DAVID_MAP_SURFACE", True)),
            worker_path=path,
            publish=bool(getattr(settings, "AGENT_DAVID_PUBLISH", True)),
        )

    @classmethod
    def core_only(cls) -> "JudahLayer":
        """ARTEX-parity David with no Judah improvement switched on."""
        return cls(map_surface=False, worker_path="generic", publish=False)


async def submit_generic_candidate(tools_manager: Any, spec: Dict[str, Any], rows: List[Any]) -> tuple[str, str]:
    """Hand a core-verified generic-worker finding to the platform pipeline.

    The candidate cites the worker's recorded exchanges by evidence id, so
    independent verification re-derives the proof from the same traffic.
    Returns (candidate id, note); the id is "" when the platform refused it
    and the note says why, so the worker can correct and resubmit.
    """
    evidence_ids = [str(r.evidence_id) for r in rows if getattr(r, "evidence_id", "")]
    quotes = [str(q) for q in spec.get("quotes") or []][:5]
    args: Dict[str, Any] = {
        "title": str(spec.get("title") or "")[:300],
        "description": str(spec.get("description") or spec.get("title") or "")[:4000],
        "severity": str(spec.get("severity") or "medium"),
        "target": str(spec.get("target") or ""),
        "evidence": "Verbatim response quotes: " + " | ".join(quotes),
        "evidence_ids": evidence_ids,
        "vulnerability_class": str(spec.get("vuln_class") or ""),
    }
    if isinstance(spec.get("challenge"), dict):
        args["challenge"] = spec["challenge"]
    result = await tools_manager.execute("submit_finding_candidate", args)
    raw = str((result or {}).get("output") or "")
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return "", raw[:300] or "platform returned no candidate"
    if not isinstance(data, dict):
        return "", "platform returned no candidate"
    cand = data.get("candidate")
    if isinstance(cand, dict) and cand.get("id"):
        return str(cand["id"]), "submitted for independent verification"
    detail = data.get("detail") or data.get("error") or "platform refused the candidate"
    missing = data.get("missing")
    if missing:
        detail = f"{detail} (missing: {', '.join(str(m) for m in missing)})"
    return "", str(detail)[:600]


async def no_publish(_tools_manager: Any) -> List[dict]:
    """The core's verifier hook when publishing is off: nothing to lift."""
    return []


async def _default_specialist_runner(
    *, profile: Any, mission: str, targets: List[str], llm: Any, tools_manager: Any,
):
    """Run one intent as a fireteam specialist (the real, guarded path)."""
    from app.services.agent.fireteam_service import _run_specialist

    return await _run_specialist(
        profile=profile,
        mission=mission,
        targets=targets,
        llm=llm,
        tools_manager=tools_manager,
    )


async def dispatch_specialist_runner(
    *, profile: Any, mission: str, targets: List[str], llm: Any, tools_manager: Any,
):
    """Run one intent through ``fireteam_dispatch``, Prowl's own scheduler.

    Dispatch leases a mapped coverage cell to the specialist and hands it an
    operation directive, so the assigned probes
    (``scoped_injection_probe_assigned`` and friends) can prove the cell. It
    also lifts the specialist's candidates and runs the independent verifier
    on them. Calling ``_run_specialist`` directly skips all of that, and a
    specialist without a leased cell has nothing it can prove.

    Spend is not read from the report: the specialists record their own
    usage, which the run's meter drains.
    """
    res = await tools_manager.execute("fireteam_dispatch", {
        "specialists": [profile.name],
        "mode": "attack",
        "targets": list(targets or []),
        "mission": mission,
        "max_parallel": 1,
    })
    return dispatch_report(profile.name, res)


def _specialist_runner():
    """The worker path: ``dispatch`` (default) or ``direct`` (no cell leases).

    Dispatch waves share the tool manager's engagement brain, so one run sends
    them one at a time; direct specialists may still run concurrently.
    """
    path = JudahLayer.from_settings().worker_path
    if path == "direct":
        return _default_specialist_runner
    lock = asyncio.Lock()

    async def run(**kwargs: Any) -> WorkerReport:
        async with lock:
            return await dispatch_specialist_runner(**kwargs)

    return run


def dispatch_report(specialist: str, res: Any) -> WorkerReport:
    """Turn a ``fireteam_dispatch`` result into the report the worker reads."""
    ok = isinstance(res, dict) and bool(res.get("success"))
    raw = res.get("output") if isinstance(res, dict) else res
    try:
        data = raw if isinstance(raw, dict) else json.loads(raw or "{}")
    except Exception:
        data = {}
    if not ok or not isinstance(data, dict):
        reason = (str(res.get("error") or raw) if isinstance(res, dict) else str(raw))[:300]
        return WorkerReport(
            summary=f"dispatch failed: {reason}", key_findings=[], verdict="blocked",
            stop_reason="error", error=reason, rewrite_hint=reason, tool_calls=[], token_usage={},
        )
    reports = [r for r in data.get("reports") or [] if isinstance(r, dict)]
    rows = [r for r in (data.get("wave_changes") or {}).get("specialists") or [] if isinstance(r, dict)]
    mine = [r for r in reports if r.get("specialist") == specialist] or reports
    if mine:
        r = mine[0]
        return WorkerReport(
            summary=str(r.get("summary") or "")[:2000],
            key_findings=list(r.get("key_findings") or [])[:20],
            verdict=str(r.get("verdict") or "inconclusive"),
            stop_reason="",
            error=str(r.get("error") or ""),
            rewrite_hint="",
            tool_calls=list(r.get("tool_calls") or []) or [1],
            token_usage={},
        )
    mine = [r for r in rows if r.get("specialist") == specialist] or rows
    if mine:
        r = mine[0]
        return WorkerReport(
            summary=str(r.get("result") or r.get("progress") or "")[:2000],
            key_findings=[], verdict=str(r.get("verdict") or "inconclusive"),
            stop_reason=str(r.get("stop_reason") or ""), error="", rewrite_hint="",
            tool_calls=[1], token_usage={},
        )
    # Nothing ran: the scheduler had no new work for this specialist (for
    # example the hypothesis revision was already dispatched).
    source = str(data.get("selection_source") or "nothing to dispatch")
    return WorkerReport(
        summary=f"no {specialist} work was dispatched ({source})", key_findings=[],
        verdict="inconclusive", stop_reason="exhausted", error="", rewrite_hint="",
        tool_calls=[], token_usage={},
    )


def _brain_candidates(tools_manager: Any) -> List[dict]:
    brain = getattr(tools_manager, "_engagement_brain", None) or {}
    cands = brain.get("candidates") if isinstance(brain, dict) else None
    return [c for c in (cands or []) if isinstance(c, dict)]


def _publish_severity(candidate: dict) -> str:
    try:
        from app.services.agent.independent_verify import (
            candidate_from_dict,
            publication_severity,
        )

        fc = candidate_from_dict(candidate)
        if fc is not None:
            return publication_severity(fc)
    except Exception:
        logger.debug("david: publication_severity failed", exc_info=True)
    return str(candidate.get("severity") or "medium")


_DUPLICATE_FINDING = re.compile(r"^DUPLICATE FINDING: finding #(\d+) \(open\)")


def make_verify_and_publish():
    """Build the worker's verify step: verify, then file confirmed findings.

    1. ``independent_verify`` re-tests pending candidates in a fresh context.
    2. Each confirmed candidate not yet filed goes to ``create_finding`` with
       its exact title and target, so the verifier's receipt matches.
    3. The brain is re-read: a candidate counts as verified only once
       ``create_finding`` recorded a platform finding id for it. A gate
       rejection leaves it unverified, so it can never prove a goal.
       One exception: when the platform reports that an open finding already
       covers the same class, host, endpoint and parameter, this run's
       independently verified candidate is linked to that finding instead.

    Both steps go through ``tools_manager.execute`` (scope, guards, ledger).
    One lock per runner: parallel workers share a session's brain, and two
    concurrent verify passes would race on the same candidates.
    """
    lock = asyncio.Lock()
    existing: dict = {}  # candidate id -> id of the open finding that covers it

    async def verify_and_publish(tools_manager: Any) -> List[dict]:
        async with lock:
            if any(c.get("status") == "pending" for c in _brain_candidates(tools_manager)):
                try:
                    await tools_manager.execute("independent_verify", {})
                except Exception:
                    logger.debug("david: independent_verify failed", exc_info=True)

            for c in _brain_candidates(tools_manager):
                if c.get("status") != "confirmed" or c.get("finding_id") or c.get("id") in existing:
                    continue
                args = {
                    "title": c.get("title", ""),
                    "target": c.get("target", ""),
                    "description": c.get("description") or c.get("verifier_summary") or c.get("title", ""),
                    "severity": _publish_severity(c),
                }
                if c.get("vulnerability_class"):
                    args["vulnerability_class"] = c["vulnerability_class"]
                try:
                    res = await tools_manager.execute("create_finding", args)
                except Exception:
                    logger.debug("david: create_finding failed", exc_info=True)
                    continue
                out = (res or {}).get("output", "") if isinstance(res, dict) else str(res)
                dup = _DUPLICATE_FINDING.match(str(out))
                if dup and c.get("id"):
                    existing[c["id"]] = dup.group(1)
                elif not str(out).startswith("Finding created"):
                    logger.info("david: create_finding refused %r: %s", args["title"][:80], str(out)[:200])

            confirmed: List[dict] = []
            for c in _brain_candidates(tools_manager):
                if c.get("status") != "confirmed":
                    continue
                fid = str(c.get("finding_id") or existing.get(c.get("id"), ""))
                confirmed.append(
                    {
                        "title": c.get("title", ""),
                        "severity": c.get("severity", "medium"),
                        "vuln_class": c.get("vulnerability_class", ""),
                        "finding_id": fid,
                        "candidate_id": c.get("id", ""),
                        "target": c.get("target", ""),
                        "verified": bool(fid),
                    }
                )
            return confirmed

    return verify_and_publish
