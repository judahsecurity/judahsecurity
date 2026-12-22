"""Tool RAG: rank the planner's tools by relevance to what it is doing now.

The planner's tool index lists ~180 tools in one line each. With
``AGENT_TOOL_RAG_TOP_K`` above 0, only the core tools and the ``top_k`` tools
most relevant to the run (BM25 over each tool's name and documentation,
queried with the objective, the phase and the latest steps) keep their index
line; every other tool is listed by name only. ``search_tools(query)`` ranks
the whole catalog on demand, and ``describe_tools`` still returns any tool's
full docs, so nothing becomes unreachable.

Idea from ARTEX's Tool RAG (github.com/BaaRai/ARTEX, agent/toolrag.go, BM25
over tool name, description and parameters, off by default there too);
independent implementation.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, Iterable, List, Sequence, Tuple

_TOKEN = re.compile(r"[a-z0-9]+")
_K1 = 1.4
_B = 0.75
_STOP = frozenset(
    "a an and are as at be by for from has have if in into is it its of on or the this "
    "to was with use used uses using can may run runs tool tools call calls pass returns "
    "one each any all only when not no".split())


def tokens(text: str) -> List[str]:
    out = []
    for raw in _TOKEN.findall(str(text or "").lower()):
        if raw in _STOP or len(raw) < 2:
            continue
        out.append(raw)
    return out


def _doc_tokens(name: str, doc: str) -> List[str]:
    # The name counts three times: "sqlmap" in a tool name says more than in prose.
    name_parts = tokens(name.replace("_", " "))
    return name_parts * 3 + tokens(doc)


def rank(query: str, docs: Dict[str, str]) -> List[Tuple[str, float]]:
    """(name, score) for every tool with a positive BM25 score, best first."""
    q = tokens(query)
    if not q or not docs:
        return []
    corpus = {name: _doc_tokens(name, doc) for name, doc in docs.items()}
    n = len(corpus)
    avg = sum(len(t) for t in corpus.values()) / max(1, n)
    df: Counter = Counter()
    for toks in corpus.values():
        df.update(set(toks))
    q_terms = Counter(q)
    scored = []
    for name, toks in corpus.items():
        tf = Counter(toks)
        length = len(toks) or 1
        score = 0.0
        for term, q_count in q_terms.items():
            if term not in tf:
                continue
            idf = math.log(1 + (n - df[term] + 0.5) / (df[term] + 0.5))
            freq = tf[term]
            score += q_count * idf * freq * (_K1 + 1) / (freq + _K1 * (1 - _B + _B * length / avg))
        if score > 0:
            scored.append((name, score))
    scored.sort(key=lambda item: (-item[1], item[0]))
    return scored


def select(query: str, docs: Dict[str, str], top_k: int,
           always: Iterable[str] = ()) -> frozenset:
    """Names to keep in the index: ``always`` plus the ``top_k`` best matches."""
    keep = set(always)
    for name, _score in rank(query, docs)[:max(0, int(top_k))]:
        keep.add(name)
    return frozenset(keep)


def run_query(objective: str, phase: str, steps: Sequence[dict], max_steps: int = 4) -> str:
    """What the planner is working on: objective, phase and the newest steps."""
    parts = [str(objective or "")[:800], str(phase or "")]
    for step in list(steps or [])[-max_steps:]:
        if not isinstance(step, dict):
            continue
        parts.append(str(step.get("thought") or step.get("reasoning") or "")[:300])
        parts.append(str(step.get("tool_name") or ""))
        parts.append(str(step.get("output_analysis") or step.get("analysis") or "")[:300])
    return " ".join(p for p in parts if p)


__all__ = ["rank", "select", "run_query", "tokens"]
