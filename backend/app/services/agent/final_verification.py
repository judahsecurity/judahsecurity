"""Verify what the run found before it stops on a budget.

AntiFox gives a worker that hits its budget one last turn to write down what
it found. Prowl already saves unwritten leads (settlement.py), but a run that
stopped on its request ceiling, spend cap, time budget or a planning stall
left every candidate it *had* submitted unverified: the fourth Gin & Juice
run paused with four detections and none were verified.

Before the final report this:

1. replays every open candidate that has a receipt or cited exchanges
   (replay_verify.py), which marks the reproducible ones;
2. runs the independent verifier on the best-supported pending ones
   (reproduced, receipt, complete proof packet), a few at a time;

inside a wall-clock limit, spending only the request reserve the budget held
back for this (request_budget.final_reserve) and the share of the spend cap
the planner left unused (AGENT_FINAL_VERIFY_SPEND_SHARE). Nothing here can
publish: the verifier's verdict rules are unchanged.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

STOP_MARKERS = ("time budget", "iteration budget", "planning stalled", "request ceiling",
                "spend cap", "lean run finished")
MAX_REPLAYS = 12


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_FINAL_VERIFY", True))


def applies(completion_reason: str) -> bool:
    reason = (completion_reason or "").lower()
    return any(marker in reason for marker in STOP_MARKERS)


def _priority(candidate: Dict[str, Any]) -> int:
    from app.services.agent.tester_loop import verification_priority

    priority = verification_priority(candidate)
    if priority > 1 and (candidate.get("receipt") or {}).get("evidence_id"):
        return 1
    return priority


def _open(brain: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [c for c in (brain.get("candidates") or [])
            if isinstance(c, dict) and c.get("id") and c.get("status") == "pending"]


def _primary_target(tools_manager: Any) -> str:
    cmap = getattr(tools_manager, "_capability_map", None) or {}
    target = str((cmap.get("target") if isinstance(cmap, dict) else "") or "")
    return target or str(getattr(tools_manager, "_fallback_target", "") or "")


async def verify_before_stop(tools_manager: Any, completion_reason: str) -> Dict[str, Any]:
    """Replay and verify open candidates; returns counts for the report. Never raises."""
    from app.core.config import settings

    summary: Dict[str, Any] = {"replayed": 0, "reproduced": 0, "verified": 0, "confirmed": 0}
    if tools_manager is None or not enabled() or not applies(completion_reason):
        return summary
    if getattr(tools_manager, "_final_verification_done", False):
        return summary
    tools_manager._final_verification_done = True

    from app.services.agent.request_budget import final_phase

    token = final_phase.set(True)
    timeout = float(getattr(settings, "AGENT_FINAL_VERIFY_SECONDS", 480) or 480)
    try:
        await asyncio.wait_for(_run(tools_manager, summary), timeout=timeout)
    except asyncio.TimeoutError:
        summary["timed_out"] = True
        logger.warning("final verification hit its %.0fs limit", timeout)
    except Exception:
        logger.warning("final verification failed", exc_info=True)
    finally:
        final_phase.reset(token)
    logger.info("final verification: %s", summary)
    return summary


async def _run(tools_manager: Any, summary: Dict[str, Any]) -> None:
    from app.core.config import settings
    from app.services.agent.engagement_brain import engagement_brain_from_dict
    from app.services.agent.independent_verify import (
        candidate_from_dict, run_independent_verifiers,
    )
    from app.services.agent.replay_verify import reproduce_open_candidates

    brain = dict(getattr(tools_manager, "_engagement_brain", None) or {})
    replay_ids = [str(c["id"]) for c in _open(brain)
                  if (c.get("receipt") or {}).get("evidence_id") or c.get("evidence_ids")
                  ][:MAX_REPLAYS]
    if replay_ids:
        results = await reproduce_open_candidates(tools_manager, replay_ids)
        summary["replayed"] = len(results)
        summary["reproduced"] = sum(1 for r in results if r.get("status") == "reproduced")

    brain = dict(getattr(tools_manager, "_engagement_brain", None) or {})
    ranked = sorted((c for c in _open(brain) if _priority(c) <= 2), key=_priority)
    limit = max(0, int(getattr(settings, "AGENT_FINAL_VERIFY_CANDIDATES", 6) or 0))
    chosen_ids = [str(c["id"]) for c in ranked[:limit]]
    if not chosen_ids:
        return
    live = engagement_brain_from_dict(getattr(tools_manager, "_engagement_brain", None))
    cands = [c for c in (candidate_from_dict(r) for r in live.candidates or [])
             if c and c.id in chosen_ids and c.status == "pending"]
    if not cands:
        return
    target = _primary_target(tools_manager)
    results = await run_independent_verifiers(
        cands, llm=tools_manager._cheap_llm(), tools_manager=tools_manager,
        targets=[target] if target else None, max_parallel=3)
    summary["verified"] = len(results or [])
    after = dict(getattr(tools_manager, "_engagement_brain", None) or {})
    summary["confirmed"] = sum(1 for c in (after.get("candidates") or [])
                               if isinstance(c, dict) and c.get("id") in chosen_ids
                               and c.get("status") == "confirmed")


def report_note(summary: Dict[str, Any]) -> str:
    if not any(summary.get(k) for k in ("replayed", "verified")):
        return ""
    return (
        f"\n\nFINAL VERIFICATION BEFORE STOPPING: replayed {summary.get('replayed', 0)} open "
        f"candidates ({summary.get('reproduced', 0)} reproduced) and ran the independent "
        f"verifier on {summary.get('verified', 0)} ({summary.get('confirmed', 0)} confirmed)"
        + ("; it hit its time limit" if summary.get("timed_out") else "")
        + ". Report only confirmed candidates as findings; reproduced ones are leads for review."
    )
