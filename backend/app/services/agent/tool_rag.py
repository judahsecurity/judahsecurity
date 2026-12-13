"""Tool RAG: per-turn relevance projection of the planner's tool docs (E26).

Phase gating (``prompts.get_phase_tools``) decides which tools *may* run.
With ``AGENT_TOOL_RAG`` on, the planner's tool list is further projected per
turn: every tool doc is scored with BM25 against the turn's query (objective,
the newest planner thoughts and the last tools used) and only the top
``AGENT_TOOL_RAG_TOP_K`` are listed, plus an always-kept set (the core tools,
the tools used recently, and the engine-memory read tools). Section headings
stay. A closing note tells the planner that other phase tools exist and can
be loaded with ``describe_tools``.

This only changes which docs are shown: a call to a hidden tool still
passes the phase gate and runs, so a projection miss costs a
``describe_tools`` round trip, never a capability.

Idea borrowed from ARTEX (agent/toolrag.go); independent implementation.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, Iterable, List, Sequence

ALWAYS_KEEP = frozenset({
    "describe_tools", "graph_overview", "get_node", "record_fact", "record_planning_wait",
    "list_planning_waits", "search_specialist_traces", "knowledge_lookup",
})
NOTE = ("(Tool list projected for this turn: {hidden} other tools of this phase are not shown. "
        "Load any by name with describe_tools(names=[...]); they still run.)")
_TOKEN = re.compile(r"[a-z0-9]+")
_K1, _B = 1.4, 0.75


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_TOOL_RAG", False))


def top_k() -> int:
    from app.core.config import settings

    try:
        return max(5, int(getattr(settings, "AGENT_TOOL_RAG_TOP_K", 30) or 30))
    except (TypeError, ValueError):
        return 30


def tokens(text: str) -> List[str]:
    return [t for t in _TOKEN.findall(str(text or "").lower().replace("_", " ")) if len(t) > 1]


def bm25_scores(docs: Dict[str, str], query: str) -> Dict[str, float]:
    """BM25 score of each doc (name -> text) for the query."""
    terms = set(tokens(query))
    if not docs or not terms:
        return {name: 0.0 for name in docs}
    tokenized = {name: tokens(name + " " + text) for name, text in docs.items()}
    avg = sum(len(t) for t in tokenized.values()) / max(1, len(tokenized))
    df: Counter = Counter()
    for toks in tokenized.values():
        df.update(set(toks) & terms)
    n = len(tokenized)
    scores = {}
    for name, toks in tokenized.items():
        tf = Counter(toks)
        score = 0.0
        for term in terms:
            if not tf[term]:
                continue
            idf = math.log(1 + (n - df[term] + 0.5) / (df[term] + 0.5))
            norm = tf[term] * (_K1 + 1) / (tf[term] + _K1 * (1 - _B + _B * len(toks) / max(1.0, avg)))
            score += idf * norm
        scores[name] = score
    return scores


def project_tool_docs(tool_docs: str, query: str, *, k: int, keep: Iterable[str] = ()) -> str:
    """Keep headings, the always-kept tools and the k most relevant tool blocks."""
    from app.services.agent.prompts import CORE_TOOL_NAMES, _tool_blocks

    blocks = list(_tool_blocks(tool_docs))
    docs: Dict[str, str] = {}
    for names, first, detail in blocks:
        for name in names or ():
            docs.setdefault(name, " ".join([first, *detail]))
    if len(docs) <= k:
        return tool_docs
    keep_set = set(CORE_TOOL_NAMES) | set(ALWAYS_KEEP) | set(keep or ())
    scores = bm25_scores(docs, query)
    ranked = [name for name, score in sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
              if score > 0 and name not in keep_set]
    chosen = keep_set | set(ranked[:k])
    out: List[str] = []
    hidden = 0
    for names, first, detail in blocks:
        if names is None:
            out.append(first)
            continue
        if chosen.intersection(names):
            out.append(first)
            out.extend(detail)
        else:
            hidden += 1
    if hidden:
        out.append("")
        out.append(NOTE.format(hidden=hidden))
    return "\n".join(out)


def turn_query(objective: str, trace: Sequence[dict], todo: Sequence[dict] = ()) -> str:
    """Objective + newest thoughts and tool names + open todo items."""
    parts = [str(objective or "")]
    for step in list(trace or [])[-4:]:
        if isinstance(step, dict):
            parts.append(str(step.get("thought") or "")[:400])
            parts.append(str(step.get("tool_name") or ""))
    for item in list(todo or [])[:6]:
        if isinstance(item, dict) and item.get("status") != "completed":
            parts.append(str(item.get("description") or item.get("content") or "")[:200])
    return " ".join(parts)


def recent_tools(trace: Sequence[dict], n: int = 6) -> List[str]:
    names: List[str] = []
    for step in reversed(list(trace or [])):
        if isinstance(step, dict) and step.get("tool_name") and step["tool_name"] not in names:
            names.append(step["tool_name"])
        if len(names) >= n:
            break
    return names


__all__ = ["bm25_scores", "enabled", "project_tool_docs", "recent_tools", "top_k", "turn_query"]
