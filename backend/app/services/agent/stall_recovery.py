"""Stall recovery: dispatch the top open cells instead of ending the run (parity j1, G5).

The planner's stall stop (orchestrator ``_guarded_think_node``) ended a run
after AGENT_MAX_IDLE_PLANNING_TURNS planning steps in a row started no tool,
even while coverage cells were open and the request and iteration budgets
were unspent. Rejected "complete" decisions count as idle turns, so a model
that kept trying to finish early hit the stop and the run ended incomplete.

Here, when the stop would fire, the open coverage cells are ranked by stage
(discovery first, then authorization, then injection and logic) and the top
ones become one ``fireteam_dispatch`` call with their specialists, in place
of the planner's empty decision. It is bounded: at most
AGENT_STALL_RECOVERY_WAVES such waves per run, never when no cell is open,
never when the request ceiling is reached or fewer than two iterations
remain. After that the stall stop ends the run exactly as before.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

MAX_CELLS = 6
MAX_SPECIALISTS = 4
_OPEN = frozenset({"untested", "inconclusive"})
_DISCOVERY = frozenset({"surface_review", "js_secret_review", "discovery", "content_discovery",
                        "parameter_discovery", "api_docs", "method_matrix"})
_AUTHZ_HINTS = ("authz", "authorization", "idor", "bola", "bfla", "auth", "csrf", "privilege",
                "tenant", "mass_assignment")


def stage(test_type: str, check: str = "") -> int:
    kind = str(test_type or "").lower()
    if kind in _DISCOVERY or kind.endswith("_discovery"):
        return 0
    # s9: a business_logic cell carrying the mass_assignment check is an
    # authorization test (api_authz), so it ranks with the authorization stage.
    if any(h in kind or h == str(check or "").lower() for h in _AUTHZ_HINTS):
        return 1
    return 2


def open_cells(brain: Any) -> List[Dict[str, Any]]:
    cells = (brain or {}).get("coverage_cells") if isinstance(brain, dict) else getattr(
        brain, "coverage_cells", None)
    out = []
    for cell in cells or []:
        if not isinstance(cell, dict) or cell.get("requires_device"):
            continue
        status = str(cell.get("status") or "")
        if status not in _OPEN:
            continue
        if status == "inconclusive" and int(cell.get("attempts") or 0) >= 2:
            continue
        out.append(cell)
    return out


def _rank(cell: Dict[str, Any]) -> int:
    try:
        return int(cell.get("priority_rank", 2))
    except (TypeError, ValueError):
        return 2


def _line(cell: Dict[str, Any]) -> str:
    line = (f"- {cell.get('method') or 'GET'} {cell.get('host') or ''}{cell.get('path') or ''} "
            f"[{cell.get('parameter') or 'endpoint'} / {cell.get('test_type')}] cell {cell.get('id')}")
    if cell.get("source") == "identity_matrix":
        line += (f" (identity matrix: replay as {cell.get('identity')} against "
                 f"{cell.get('matrix_baseline_identity') or 'the observed request'} with "
                 "compare_requests)")
    return line


def top_cells(brain: Any, limit: int = MAX_CELLS) -> List[Dict[str, Any]]:
    cells = open_cells(brain)
    cells.sort(key=lambda c: (stage(c.get("test_type"), c.get("check") or ""),
                              0 if c.get("status") == "untested" else 1,
                              int(c.get("attempts") or 0),
                              # k1: writes and object-id identity-matrix cells first.
                              _rank(c),
                              str(c.get("id") or "")))
    return cells[:limit]


def recovery_args(state: Dict[str, Any], brain: Any, *, waves_done: int, max_waves: int,
                  budget_exhausted: bool = False) -> Optional[Dict[str, Any]]:
    """fireteam_dispatch arguments for one recovery wave, or None (then the run ends)."""
    if max_waves <= 0 or waves_done >= max_waves or budget_exhausted:
        return None
    iteration = int(state.get("current_iteration") or 0)
    max_iterations = int(state.get("max_iterations") or 0)
    if max_iterations and max_iterations - iteration < 2:
        return None
    cells = top_cells(brain)
    if not cells:
        return None
    specialists: List[str] = []
    for cell in cells:
        name = str(cell.get("specialist") or "")
        if name and name not in specialists:
            specialists.append(name)
    if not specialists:
        return None
    target = str((state.get("target_info") or {}).get("primary_target") or "")
    lines = [_line(c) for c in cells]
    mission = ("Stall recovery: the planner stopped starting checks while these coverage cells "
               "are still open. Test each one and record its outcome (finding, tested_clean with "
               "evidence, or skipped with a reason):\n" + "\n".join(lines))
    args: Dict[str, Any] = {"mission": mission, "specialists": specialists[:MAX_SPECIALISTS],
                            "max_parallel": min(MAX_SPECIALISTS, len(specialists))}
    if target:
        args["targets"] = [target]
    return args
