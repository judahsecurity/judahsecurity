"""Map the target with Prowl's own deterministic pipeline before planning.

Prowl's proof tools (``scoped_injection_probe_assigned`` and friends) only
test parameters that its mapping captured into the engagement brain as
coverage cells; ``fireteam_dispatch`` then leases those cells to
specialists. A David worker sent at an unmapped target has nothing it can
prove. So each round, before planning, David asks the pipeline
(``tester_loop.forced_next_step``) what to run next and runs it through the
tool chokepoint, as long as it is a mapping or recon step.

It stops at the steps David owns itself: dispatch (its workers), candidate
submission, verification and publication. Steps are bounded per round and
per run. Nothing here calls a model directly.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Pipeline steps the mapper may run. Anything else ends the mapping pass.
MAP_TOOLS = frozenset({
    "execute_deep_crawl",
    "scoped_browser_assessment",
    "execute_interceptor",
    "execute_browser",
    "spawn_recon_workers",
    "wait_recon_workers",
    "sync_engagement_brain",
    "probe_observed_input_batch",
    "fingerprint_api",
    "fetch_lazy_chunks",
    "extract_js_endpoints",
    "scan_source_leads",
})

MAX_STEPS_PER_ROUND = 8
MAX_STEPS_PER_RUN = 30
# One pipeline step that keeps failing is not retried forever.
MAX_FAILURES_PER_TOOL = 2


class SurfaceMapper:
    def __init__(
        self,
        tools_manager: Any,
        *,
        target: str,
        objective: str,
        max_steps_per_round: int = MAX_STEPS_PER_ROUND,
        max_steps_per_run: int = MAX_STEPS_PER_RUN,
        next_step: Any = None,
    ) -> None:
        self.tools_manager = tools_manager
        self.target = target
        self.objective = objective
        self.max_steps_per_round = max_steps_per_round
        self.max_steps_per_run = max_steps_per_run
        self.trace: List[Dict[str, Any]] = []
        self._failures: Dict[str, int] = {}
        self._next_step = next_step  # injectable for tests

    def _pipeline_next(self) -> Optional[Dict[str, Any]]:
        if self._next_step is not None:
            return self._next_step(self._state())
        from app.services.agent.tester_loop import forced_next_step

        return forced_next_step(self._state())

    def _state(self) -> Dict[str, Any]:
        tm = self.tools_manager
        return {
            "mode": "agent",
            "original_objective": self.objective,
            "objective": self.objective,
            "target_info": {"primary_target": self.target},
            "execution_trace": self.trace,
            "capability_map": getattr(tm, "_capability_map", None),
            "engagement_brain": getattr(tm, "_engagement_brain", None),
        }

    async def map_round(self) -> List[Dict[str, Any]]:
        """Run pipeline mapping steps until it wants something David owns."""
        steps: List[Dict[str, Any]] = []
        if not self.target:
            return steps
        while len(steps) < self.max_steps_per_round and len(self.trace) < self.max_steps_per_run:
            try:
                step = self._pipeline_next()
            except Exception:
                logger.warning("david: pipeline next step failed", exc_info=True)
                break
            if not step:
                break
            name = str(step.get("tool_name") or "")
            if name not in MAP_TOOLS or self._failures.get(name, 0) >= MAX_FAILURES_PER_TOOL:
                break
            args = step.get("tool_args") or {}
            try:
                res = await self.tools_manager.execute(name, args)
            except Exception as exc:
                res = {"success": False, "output": f"{type(exc).__name__}: {exc}"}
            ok = bool(res.get("success")) if isinstance(res, dict) else False
            out = res.get("output") if isinstance(res, dict) else res
            out_text = out if isinstance(out, str) else json.dumps(out, default=str)
            if not ok:
                self._failures[name] = self._failures.get(name, 0) + 1
            self.trace.append({
                "tool_name": name,
                "tool_args": args,
                "tool_output": out_text[:20000],
                "success": ok,
                "iteration": len(self.trace),
            })
            steps.append({"tool": name, "success": ok, "summary": _summarize(name, out_text)})
        return steps

    def surface(self) -> List[Dict[str, Any]]:
        """Value-free parameter checks from the engagement brain, for the planner."""
        brain = getattr(self.tools_manager, "_engagement_brain", None) or {}
        cells = brain.get("coverage_cells") if isinstance(brain, dict) else None
        out = []
        for c in cells or []:
            if not isinstance(c, dict):
                continue
            out.append({
                "id": str(c.get("id") or ""),
                "test_type": str(c.get("test_type") or ""),
                "method": str(c.get("method") or "GET"),
                "path": str(c.get("path") or "/")[:200],
                "parameter": str(c.get("parameter") or "")[:120],
                "status": str(c.get("status") or ""),
            })
        return out[:200]


def _summarize(tool: str, output: str) -> str:
    """A short, value-light line per step for the graph and the planner."""
    try:
        data = json.loads(output)
    except Exception:
        return output.replace("\n", " ")[:300]
    if not isinstance(data, dict):
        return str(data)[:300]
    if tool == "scoped_browser_assessment":
        pages = data.get("pages") or []
        return f"crawled {len(pages)} page(s) on {data.get('final_origin') or ''}"
    if tool == "sync_engagement_brain":
        cov = data.get("parameter_coverage") or {}
        return f"brain synced; phase={data.get('phase')}; coverage={json.dumps(cov)[:200]}"
    keys = ", ".join(list(data)[:8])
    return f"{tool} returned {{{keys}}}"[:300]
