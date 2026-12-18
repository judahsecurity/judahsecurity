"""Test observed inputs while the crawl is still mapping the application.

The pipeline used to crawl first and test afterwards, so a long crawl could
spend the run's budget before a single input was tested. On ginandjuice.shop
the catalog ``category`` parameter was discovered early, yet its SQLi
true/false check never ran.

While ``execute_deep_crawl`` runs, the crawl reports each harvested page here.
One background task, the only writer of the engagement brain during the
crawl, turns the partial crawl into a capability map, seeds coverage cells
for new inputs, and runs a small bounded first-pass batch
(``run_observed_input_batch``) through the normal tool path, so scope,
method policy, the request ceiling and the publication gate all still apply.
Remaining inputs are tested by the normal pipeline after the crawl returns.

Hunting during the crawl (``AGENT_HUNT_DURING_CRAWL``, live_hunt.py): once
the partial map holds a lead, the hunt engine starts in the background, and
each time the map grows it is woken to plan over the new facts. When the
crawl returns, a few more first-pass batches run beside the hunt, and the
crawl tool waits for the hunt before it returns, so the orchestrator still
runs one tool at a time and keeps everything the hunt found.

Gated by ``AGENT_STREAMING_FIRST_PASS``. Off in the bounded pilot.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from contextvars import ContextVar
from typing import Any, Awaitable, Callable, Dict, Optional

logger = logging.getLogger(__name__)

# Called by the deep crawl with its live CrawlResult after each harvested page.
crawl_progress_hook: ContextVar[Optional[Callable[[Any], None]]] = ContextVar(
    "crawl_progress_hook", default=None)

BATCH_CHECKS = 8
BATCH_SECONDS = 60
# After the crawl returns, let an in-flight batch finish (it holds leases).
DRAIN_SECONDS = BATCH_SECONDS + 15
# First-pass batches allowed beside a hunt that outlives the crawl.
POST_CRAWL_BATCHES = 3
# Blocks that only mean "the crawl has not captured this input's original
# request yet"; the post-crawl pass must still try these inputs.
_PREMATURE_BLOCKS = frozenset({"observed_query_baseline_missing"})


def streaming_enabled() -> bool:
    from app.core.config import settings
    from app.services.agent.pilot_policy import current_pilot

    return bool(getattr(settings, "AGENT_STREAMING_FIRST_PASS", False)) and current_pilot() is None


def report_crawl_progress(result: Any) -> None:
    hook = crawl_progress_hook.get()
    if hook is None:
        return
    try:
        hook(result)
    except Exception:  # the crawl must never fail because of the tester
        logger.debug("streaming first-pass hook failed", exc_info=True)


class StreamingFirstPass:
    def __init__(self, manager: Any, target: str):
        self.manager = manager
        self.target = target
        self.started_at = time.time()
        self._latest: Any = None
        self._event = asyncio.Event()
        self._done = False
        self._signature = ""
        self.batches = 0
        self.inputs_seen = 0
        self.results: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self.hunt_task: Optional[asyncio.Task] = None
        self.hunt_started_at = 0.0

    # -- called from the crawl ------------------------------------------------
    def notify(self, crawl_result: Any) -> None:
        self._latest = crawl_result
        self._event.set()

    def crawl_done(self) -> None:
        self._done = True
        self._event.set()

    # -- background task --------------------------------------------------------
    async def run(self) -> None:
        while not self._done:
            await self._event.wait()
            self._event.clear()
            if self._done:
                break
            try:
                if self._seed_new_inputs():
                    self._maybe_start_hunt()
                    self._poke_hunt()
                    await self._run_batch()
                    # First-pass signals can make the hunt ready.
                    self._maybe_start_hunt()
            except Exception as exc:
                self.errors.append(type(exc).__name__)
                logger.warning("streaming first pass step failed: %s", type(exc).__name__)

    # -- the hunt during the crawl ---------------------------------------------
    def _maybe_start_hunt(self) -> None:
        from app.services.agent.live_hunt import hunt_during_crawl_enabled

        if self.hunt_task is not None or not hunt_during_crawl_enabled():
            return
        from app.services.agent.tester_loop import hunt_auto_args

        state = {"engagement_brain": getattr(self.manager, "_engagement_brain", None) or {},
                 "capability_map": getattr(self.manager, "_capability_map", None) or {},
                 "mode": "agent"}
        args = hunt_auto_args(state, self.target)
        if args is None:
            return
        self.hunt_started_at = time.time()
        self.hunt_task = asyncio.create_task(self.manager.run_hunt_engine(**args))
        logger.info("hunt started during the crawl with %s lead(s)", args.get("signal_count"))

    @staticmethod
    def _poke_hunt() -> None:
        from app.services.agent.live_hunt import inbox

        box = inbox(create=False)
        if box is not None:
            box.poke()

    async def finish_with_hunt(self) -> Optional[Dict[str, Any]]:
        """After the crawl: test more inputs beside the hunt, then wait for it."""
        if self.hunt_task is None:
            return None
        batches = 0
        while not self.hunt_task.done() and batches < POST_CRAWL_BATCHES:
            from app.services.agent.observed_input_batch import pending_first_pass_cells

            if not pending_first_pass_cells(getattr(self.manager, "_engagement_brain", None) or {},
                                            target=self.target):
                break
            try:
                await self._run_batch()
            except Exception as exc:
                self.errors.append(type(exc).__name__)
                break
            batches += 1
            self._poke_hunt()
        try:
            return await self.hunt_task
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.errors.append(f"hunt_{type(exc).__name__}")
            return None

    def _seed_new_inputs(self) -> bool:
        """Merge the partial map and seed cells; True when the input set grew."""
        from app.services.agent.capability_map import (
            build_capability_map_from_crawl, merge_capability_maps,
        )
        from app.services.agent.coverage_cells import seed_parameter_coverage_cells
        from app.services.agent.engagement_brain import engagement_brain_from_dict
        from app.services.agent.parameter_inventory import collect_parameter_inventory

        if self._latest is None:
            return False
        partial = build_capability_map_from_crawl(self._latest).to_dict()
        inventory = collect_parameter_inventory(partial)
        signature = hashlib.sha256(json.dumps(
            inventory, sort_keys=True, default=str).encode()).hexdigest()[:16]
        if signature == self._signature:
            return False
        self._signature = signature
        self.inputs_seen = len(inventory) if hasattr(inventory, "__len__") else self.inputs_seen
        # Union only: the final crawl result is merged on top of this.
        self.manager._capability_map = merge_capability_maps(
            getattr(self.manager, "_capability_map", None), partial)
        brain = engagement_brain_from_dict(getattr(self.manager, "_engagement_brain", None))
        seed_parameter_coverage_cells(brain, inventory)
        self.manager._engagement_brain = brain.to_dict()
        return True

    async def _run_batch(self) -> None:
        from app.services.agent.observed_input_batch import (
            pending_first_pass_cells, run_observed_input_batch,
        )

        from app.services.agent.server_injection_screen import (
            pending_screen_cells, screen_enabled,
        )

        brain = getattr(self.manager, "_engagement_brain", None) or {}
        if not pending_first_pass_cells(brain, target=self.target) and not (
                screen_enabled() and pending_screen_cells(brain, target=self.target)):
            return
        batch = await run_observed_input_batch(
            self.manager, target=self.target, max_checks=BATCH_CHECKS,
            max_seconds=BATCH_SECONDS,
        )
        self.batches += 1
        self.results.extend(row for row in batch.get("results") or [] if isinstance(row, dict))
        self.results.extend(
            row for row in (batch.get("server_injection_screen") or {}).get("results") or []
            if isinstance(row, dict))
        self._reopen_premature_blocks()

    def _reopen_premature_blocks(self) -> None:
        from app.services.agent.engagement_brain import engagement_brain_from_dict

        brain = engagement_brain_from_dict(getattr(self.manager, "_engagement_brain", None))
        reopened = 0
        for cell in brain.coverage_cells:
            if (cell.get("first_pass_blocked_reason") in _PREMATURE_BLOCKS
                    and float(cell.get("first_pass_at") or 0) >= self.started_at):
                cell["status"] = "untested"
                for key in ("reason", "first_pass_blocked_reason", "first_pass_outcome",
                            "first_pass_reason", "first_pass_at"):
                    cell.pop(key, None)
                reopened += 1
        if reopened:
            self.manager._engagement_brain = brain.to_dict()

    def summary(self) -> Dict[str, Any]:
        outcomes: Dict[str, int] = {}
        for row in self.results:
            outcome = str(row.get("outcome") or "unknown")
            outcomes[outcome] = outcomes.get(outcome, 0) + 1
        return {
            "batches": self.batches,
            "checks": len(self.results),
            "outcomes": outcomes,
            "candidates": sorted({str(row.get("candidate_id")) for row in self.results
                                  if row.get("candidate_id")}),
            "errors": self.errors[:5],
        }


async def run_with_streaming_first_pass(
    manager: Any, target: str, crawl: Callable[[], Awaitable[Dict[str, Any]]],
) -> Dict[str, Any]:
    """Run the crawl with first-pass testing alongside; return the crawl result."""
    if not target or not streaming_enabled():
        return await crawl()
    stream = StreamingFirstPass(manager, target)
    token = crawl_progress_hook.set(stream.notify)
    tester = asyncio.create_task(stream.run())
    try:
        result = await crawl()
    except BaseException:
        if stream.hunt_task is not None:
            stream.hunt_task.cancel()  # the crawl failed; do not leave a hunt behind
        raise
    finally:
        crawl_progress_hook.reset(token)
        stream.crawl_done()
        try:
            await asyncio.wait_for(asyncio.shield(tester), timeout=DRAIN_SECONDS)
        except asyncio.TimeoutError:
            tester.cancel()
            stream.errors.append("drain_timeout")
        except Exception:
            stream.errors.append("tester_failed")
    hunt = None
    if stream.hunt_task is not None and isinstance(result, dict) and isinstance(
            result.get("capability_map"), dict):
        # Give the running hunt the crawl's whole map, not just the partial one.
        from app.services.agent.capability_map import merge_capability_maps

        try:
            manager._capability_map = merge_capability_maps(
                getattr(manager, "_capability_map", None), result["capability_map"])
            stream._poke_hunt()
        except Exception:
            stream.errors.append("final_map_merge")
    try:
        hunt = await stream.finish_with_hunt()
    except asyncio.CancelledError:
        if stream.hunt_task is not None:
            stream.hunt_task.cancel()
        raise
    summary = stream.summary()
    if isinstance(result, dict) and isinstance(hunt, dict):
        result["hunt_during_crawl"] = {
            "started_after_s": round(stream.hunt_started_at - stream.started_at, 1),
            **{k: v for k, v in (hunt.get("hunt") or {}).items()
               if k in ("rounds", "by_status", "stop_reason", "leads_received", "spend_usd",
                        "elapsed_seconds")},
        }
        if isinstance(result.get("output"), str):
            result["output"] += ("\n\n## Hunt started during the crawl\n"
                                 f"Started {result['hunt_during_crawl']['started_after_s']}s into "
                                 "the crawl.\n" + str(hunt.get("output") or "")[:6000])
    if isinstance(result, dict):
        result["streaming_first_pass"] = summary
        if summary["checks"] and isinstance(result.get("output"), str):
            outcomes = ", ".join(f"{k}={v}" for k, v in sorted(summary["outcomes"].items()))
            result["output"] += (
                f"\n\n## First pass during the crawl\n{summary['checks']} input checks ran while "
                f"mapping ({outcomes}). Candidates: {', '.join(summary['candidates']) or 'none'}. "
                "Untested inputs continue in the normal first pass."
            )
    return result
