"""Full tool docs for what the planner is working on (index mode).

In index mode the planner sees one line per tool and must call describe_tools
before using a tool it does not know. Its open hypotheses already say which
specialist lane each belongs to, and every lane has a fixed tool list, so the
tools it is about to need are predictable: this unlocks their full docs up
front and saves a describe_tools step per tool.

The focus is the lanes of the top open hypotheses (in progress first, then by
priority). Only tools available in the current phase are unlocked, at most
``MAX_UNLOCKED`` of them, sorted, so the cached tools block changes only when
the focus changes.
"""

from __future__ import annotations

from typing import Any, Iterable, List

MAX_FOCUS_LANES = 3
MAX_UNLOCKED = 20
HEADING = "### Full docs for tools of your current focus"

_PRIORITY = {"high": 0, "medium": 1, "low": 2}


def focus_lanes(brain: Any, limit: int = MAX_FOCUS_LANES) -> List[str]:
    """Specialist lanes of the planner's top open hypotheses."""
    hypotheses = (brain or {}).get("hypotheses") if isinstance(brain, dict) else None
    ranked = []
    for index, hyp in enumerate(hypotheses or []):
        if not isinstance(hyp, dict) or hyp.get("status") not in ("open", "in_progress"):
            continue
        lane = str(hyp.get("specialist") or "").strip()
        if not lane:
            continue
        ranked.append((hyp.get("status") != "in_progress",
                       _PRIORITY.get(str(hyp.get("priority") or "").lower(), 3), index, lane))
    lanes: List[str] = []
    for *_, lane in sorted(ranked):
        if lane not in lanes:
            lanes.append(lane)
        if len(lanes) >= limit:
            break
    return lanes


def lane_tools(lanes: Iterable[str]) -> List[str]:
    from app.services.agent.fireteam_service import _SPECIALISTS_BY_NAME

    tools: List[str] = []
    for lane in lanes:
        profile = _SPECIALISTS_BY_NAME.get(lane)
        for name in (profile.allowed_tools if profile else []):
            if name not in tools:
                tools.append(name)
    return tools


def focus_tool_docs(brain: Any, phase_tool_docs: str, already_loaded: Iterable[str] = ()) -> str:
    """Full doc lines for the focus lanes' tools that this phase offers."""
    from app.services.agent.prompts import tool_doc_entries

    lanes = focus_lanes(brain)
    if not lanes:
        return ""
    docs = tool_doc_entries(phase_tool_docs)
    skip = set(already_loaded)
    names = [name for name in lane_tools(lanes) if name in docs and name not in skip]
    if not names:
        return ""
    lines = list(dict.fromkeys(docs[name] for name in sorted(names[:MAX_UNLOCKED])))
    return f"\n\n{HEADING} ({', '.join(lanes)})\n" + "\n".join(lines)
