"""Compact planner control-state view (h1, ``AGENT_PLANNER_COMPACT_VIEW``).

With the flag off (default) the commander's turn input is unchanged. With it
on, the turn keeps the control state the planner acts on each turn:

* run goals (the closing anchor) and operator constraints;
* queue state: open hypotheses, the task graph, pending candidates and risk
  assessments;
* coverage and methodology progress, gate constants, the capability ledger
  (guard state);
* frontier *counts* (untested in-scope assets, open planning checkpoints);
* the observation blind-spot block.

It drops the historical lists that grow with the run (recent facts, proven
hypothesis titles, tried approaches, planning-checkpoint and untested-asset
lists) and says so. The planner pulls them on demand with the engine-memory
read tools it already has. A failure to read the planning checkpoints is shown
rather than hidden, so a missing list is never mistaken for an empty one.

The tool docs and the turn text are generated from the same constants below so
they agree in both modes (``tests/test_h1_planner_compact_view.py``).

Idea from ARTEX (agent/planner_control.go); independent implementation.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Read tools the compact view points at; all are commander tools.
ON_DEMAND_TOOLS = ("list_facts", "graph_overview", "get_node", "list_planning_waits",
                   "list_untested_assets", "get_engagement_brain")
OMITTED_LISTS = ("recent facts", "proven hypothesis titles", "tried approaches",
                 "planning checkpoint list", "untested-asset list")

COMPACT_NOTE = (
    "## Compact control-state view\n"
    "This turn shows control state only: goals, queue, coverage, findings, guard state, "
    "frontier counts and open blind spots. Historical lists ("
    + ", ".join(OMITTED_LISTS)
    + ") are left out on purpose; a missing list is not an empty one. Pull them on demand: "
    "list_facts (facts), graph_overview (graph history and counts), get_node (one node in "
    "full), list_planning_waits (parked work), list_untested_assets (frontier), "
    "get_engagement_brain (tried approaches, proven hypotheses)."
)

GRAPH_OVERVIEW_DOC_DEFAULT = (
    "- **graph_overview**: Counts and newest nodes of the session's exploration graph "
    "(goals, intents, facts, findings, hints, capabilities, waits). Args: kind, limit."
)
GRAPH_OVERVIEW_DOC_COMPACT = (
    "- **graph_overview**: Exploration-graph history that the compact turn view leaves out "
    "(counts and newest goals, intents, facts, findings, hints, capabilities, waits); call it "
    "on demand, with list_facts, get_node and list_planning_waits for detail. Args: kind, limit."
)
_GRAPH_OVERVIEW_LINE = re.compile(r"^- \*\*graph_overview\*\*:.*$", re.MULTILINE)


def compact_enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return False
    return bool(getattr(settings, "AGENT_PLANNER_COMPACT_VIEW", False))


def graph_overview_doc(compact: bool) -> str:
    return GRAPH_OVERVIEW_DOC_COMPACT if compact else GRAPH_OVERVIEW_DOC_DEFAULT


def apply_tool_docs(tool_docs: str, compact: bool) -> str:
    """Phase tool docs with the graph_overview line for the current mode."""
    if not isinstance(tool_docs, str):
        return tool_docs
    line = graph_overview_doc(compact)
    return _GRAPH_OVERVIEW_LINE.sub(lambda _m: line, tool_docs)


def turn_note(compact: bool) -> str:
    return COMPACT_NOTE if compact else ""


# ---------------------------------------------------------------------------
# memory block (blocking: run in a worker thread)
# ---------------------------------------------------------------------------


def checkpoints_line(organization_id: int, session_id: str) -> str:
    """Open planning checkpoint count, or the read error (never silent)."""
    try:
        from app.services.agent import exploration_graph

        waits = exploration_graph.open_planning_waits(int(organization_id), str(session_id),
                                                      limit=500)
    except Exception as exc:
        logger.debug("planning checkpoints unreadable", exc_info=True)
        return (f"Open planning checkpoints: unavailable this turn (error: {type(exc).__name__}); "
                "call list_planning_waits before assuming none are open.")
    if not waits:
        return "Open planning checkpoints: 0."
    return f"Open planning checkpoints: {len(waits)} (list_planning_waits)."


def frontier_line(result: Dict[str, Any]) -> str:
    untested = result.get("untested") or []
    total = int(result.get("total") or 0)
    if total < 2 or not untested:
        return ""
    return f"Untested in-scope assets: {len(untested)} of {total} (list_untested_assets)."


def compact_memory_block(organization_id: int, session_id: str, frontier: Optional[Dict[str, Any]],
                         capabilities_text: str) -> str:
    parts: List[str] = ["## Engine memory (compact)", checkpoints_line(organization_id, session_id)]
    if isinstance(frontier, dict):
        line = frontier_line(frontier)
        if line:
            parts.append(line)
    if capabilities_text:
        parts.append(capabilities_text)
    return "\n".join(p for p in parts if p)


__all__ = ["COMPACT_NOTE", "GRAPH_OVERVIEW_DOC_COMPACT", "GRAPH_OVERVIEW_DOC_DEFAULT",
           "ON_DEMAND_TOOLS", "apply_tool_docs", "checkpoints_line", "compact_enabled",
           "compact_memory_block", "frontier_line", "graph_overview_doc", "turn_note"]
