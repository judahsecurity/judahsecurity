"""Small tool results: counts, pointers and what matters, not everything.

AntiFox keeps tool results short: traffic search returns a few rows of
method/url/status/length, a full exchange is fetched on request, and large
command output goes to a file with a pointer. Prowl's results were the
opposite in two places:

* eleven engagement tools returned the whole engagement brain (tens of KB)
  with every call, then cut the JSON at AGENT_TOOL_OUTPUT_MAX_CHARS, so the
  part the model needed could be lost and each call cost thousands of tokens;
* sandbox_shell/sandbox_browser returned stdout, the full egress log and the
  index of every recorded exchange in one string cut at the same limit, so on
  a busy job (sqlmap, ffuf) the evidence ids after the cut never reached the
  model.

``brain_digest`` replaces the brain with counts and the newest items;
``compact_sandbox_result`` keeps stdout (spilling the rest to evidence),
blocked egress only, and the notable exchanges, and always returns valid JSON
within the limit. Everything dropped stays in the evidence store
(search_evidence / read_evidence) or behind get_engagement_brain.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

MAX_EXCHANGE_ROWS = 30
MAX_BLOCKED_EGRESS = 10


def _status_counts(rows: Any) -> Dict[str, int]:
    return dict(Counter(str((r or {}).get("status") or "unknown") for r in rows or []
                        if isinstance(r, dict)))


def _hypothesis_rows(brain: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [h for h in (brain.get("hypotheses") or []) if isinstance(h, dict)]


def brain_digest(brain: Dict[str, Any], *, recent: int = 5) -> Dict[str, Any]:
    """Counts and the newest items of the engagement brain."""
    brain = brain if isinstance(brain, dict) else {}
    hypotheses = _hypothesis_rows(brain)
    candidates = [c for c in (brain.get("candidates") or []) if isinstance(c, dict)]
    open_hyp = [h for h in hypotheses if h.get("status") in ("open", "testing", "in_progress")]
    return {
        "phase": brain.get("phase"),
        "hypotheses": _status_counts(hypotheses),
        "open_hypotheses": [{"id": h.get("id"), "title": str(h.get("title") or "")[:120],
                             "specialist": h.get("specialist"), "priority": h.get("priority")}
                            for h in open_hyp[:recent]],
        "candidates": _status_counts(candidates),
        "recent_candidates": [{"id": c.get("id"), "title": str(c.get("title") or "")[:120],
                               "status": c.get("status"),
                               "review_status": c.get("review_status") or None}
                              for c in candidates[-recent:]],
        "coverage_cells": _status_counts(brain.get("coverage_cells")),
        "confirmed_findings": len(brain.get("confirmed_findings") or []),
        "next_steps": [str(s)[:200] for s in (brain.get("next_steps") or [])[:3]],
        "full_state": "get_engagement_brain",
    }


def _notable(row: Dict[str, Any]) -> bool:
    status = row.get("status")
    return not isinstance(status, int) or status == 0 or status >= 300


def select_exchanges(rows: List[Dict[str, Any]], limit: int = MAX_EXCHANGE_ROWS) -> List[Dict[str, Any]]:
    """Up to ``limit`` exchange index rows: non-2xx first, then the first
    request to each distinct method+path, then the last ones sent."""
    rows = [r for r in rows or [] if isinstance(r, dict)]
    if len(rows) <= limit:
        return rows
    chosen: Dict[int, Dict[str, Any]] = {}
    for i, row in enumerate(rows):
        if len(chosen) >= limit // 2:
            break
        if _notable(row):
            chosen[i] = row
    seen = set()
    for i, row in enumerate(rows):
        if len(chosen) >= limit - 5:
            break
        try:
            key = (row.get("method"), urlsplit(str(row.get("url") or "")).path)
        except ValueError:
            key = (row.get("method"), str(row.get("url")))
        if key not in seen:
            seen.add(key)
            chosen.setdefault(i, row)
    for i in range(len(rows) - 1, -1, -1):
        if len(chosen) >= limit:
            break
        chosen.setdefault(i, rows[i])
    return [chosen[i] for i in sorted(chosen)]


def compact_sandbox_result(result: Dict[str, Any], *, max_chars: int,
                           spill: Optional[Callable[[str], str]] = None) -> str:
    """Valid JSON within ``max_chars``; dropped detail stays in evidence."""
    out = dict(result or {})
    egress = [e for e in (out.pop("egress", None) or []) if isinstance(e, dict)]
    if egress:
        blocked = [e for e in egress if e.get("allowed") is False]
        out["egress"] = {"requests": len(egress), "blocked": len(blocked),
                         "blocked_examples": [{k: e.get(k) for k in ("method", "host", "port", "reason")}
                                              for e in blocked[:MAX_BLOCKED_EGRESS]]}
    exchanges = [e for e in (out.get("exchanges") or []) if isinstance(e, dict)]
    dropped = int(out.get("exchanges_dropped") or 0)
    if exchanges or dropped:
        shown = select_exchanges(exchanges)
        out["exchanges"] = shown
        out["exchanges_recorded"] = len(exchanges)
        if len(shown) < len(exchanges):
            out["exchanges_note"] = (
                f"{len(exchanges)} exchanges recorded; {len(shown)} listed (non-2xx, one per "
                "endpoint, the last ones). Find the rest with search_evidence (a term from the "
                "URL or response) and read one with read_evidence.")
        if dropped:
            out["exchanges_dropped_note"] = (
                f"{dropped} more exchanges were not recorded (per-job recording limit). Rerun "
                "the step that matters on its own so its request becomes citable evidence.")
    stdout = str(out.get("stdout") or "")

    def _dump(body: Dict[str, Any]) -> str:
        return json.dumps(body, default=str)

    if len(_dump(out)) <= max_chars:
        return _dump(out)
    # Spill the full stdout to evidence and keep its head and tail, sized by
    # the encoded length (JSON escaping makes text longer than it looks).
    pointer = spill(stdout) if spill and stdout else ""
    if pointer:
        out["stdout_evidence_id"] = pointer
        out["stdout_note"] = "Full stdout: read_evidence(stdout_evidence_id, offset)."
    room = len(stdout)
    text = _dump(out)
    while len(text) > max_chars and room > 500:
        room = int(room * min(0.8, max_chars / max(1, len(text))))
        head, tail = stdout[: room * 3 // 4], stdout[len(stdout) - room // 4:]
        out["stdout"] = head + f"\n...[{len(stdout) - len(head) - len(tail)} chars omitted]...\n" + tail
        out["stdout_truncated"] = True
        text = _dump(out)
    limit = MAX_EXCHANGE_ROWS
    while len(text) > max_chars and len(out.get("exchanges") or []) > 5:
        limit = max(5, limit // 2)
        out["exchanges"] = select_exchanges(exchanges, limit=limit)
        text = _dump(out)
    if len(text) > max_chars:
        out.pop("provenance", None)
        out["stdout"] = str(out.get("stdout") or "")[: max(0, max_chars // 8)]
        text = _dump(out)
    return text
