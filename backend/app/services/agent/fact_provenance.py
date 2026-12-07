"""Bind a hunter's evidence quotes to bytes the platform actually recorded.

A finding candidate's ``evidence`` is model-written text. A hallucinated or
paraphrased observation reads exactly like a real one, and text planted by
the target can be echoed back as if the agent had seen it. This module checks
that every quote the hunter offers appears word for word (whitespace
normalised) in a recorded exchange the hunter cites by evidence ID: the
redacted evidence-store record, or the encrypted private capture for scoped
browser exchanges.

Explicit ``evidence_quotes`` are enforced (an unmatched quote rejects the
submission). Quotes extracted from the free-text ``evidence`` field are only
labelled, because free text also quotes payloads, headers the hunter sent, and
prose. The resulting provenance is stored on the candidate and shown to the
independent verifier.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional

PROVENANCE_RECORDED = "recorded"      # every quote found in cited evidence
PROVENANCE_PARTIAL = "partial"        # some quotes found
PROVENANCE_UNVERIFIED = "unverified"  # quotes given, none found
PROVENANCE_NONE = "no_quotes"         # nothing quotable to check

MIN_QUOTE_CHARS = 8
MAX_QUOTES = 8
_MAX_SOURCE_CHARS = 2_000_000

_QUOTED = re.compile(
    r'"([^"\n]{%d,400})"|`([^`\n]{%d,400})`|^\s*>\s?(.{%d,400})$'
    % (MIN_QUOTE_CHARS, MIN_QUOTE_CHARS, MIN_QUOTE_CHARS),
    re.MULTILINE,
)


def _squash(text: str) -> str:
    return " ".join(str(text or "").split())


def extract_quotes(text: str) -> List[str]:
    """Quoted spans ("..", `..` or '> ' lines) from free-text evidence."""
    quotes: List[str] = []
    for match in _QUOTED.finditer(str(text or "")):
        quote = _squash(next(group for group in match.groups() if group))
        if len(quote) >= MIN_QUOTE_CHARS and quote not in quotes:
            quotes.append(quote)
        if len(quotes) >= MAX_QUOTES:
            break
    return quotes


def clean_quotes(quotes: Optional[Iterable[Any]]) -> List[str]:
    out: List[str] = []
    if isinstance(quotes, str):
        quotes = [quotes]
    for quote in quotes or []:
        text = _squash(quote)
        if text and text not in out:
            out.append(text[:400])
    return out[:MAX_QUOTES]


def _strings(value: Any, out: List[str], budget: List[int]) -> None:
    if budget[0] <= 0:
        return
    if isinstance(value, dict):
        for item in value.values():
            _strings(item, out, budget)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _strings(item, out, budget)
    elif isinstance(value, (bytes, bytearray)):
        _strings(bytes(value).decode("utf-8", "replace"), out, budget)
    elif isinstance(value, str):
        stripped = value.strip()
        if stripped[:1] in "{[":
            try:
                _strings(json.loads(stripped), out, budget)
            except (TypeError, ValueError):
                pass
        out.append(value[: budget[0]])
        budget[0] -= len(value)
    elif value is not None:
        out.append(str(value))


def source_texts(store: Any, evidence_ids: Iterable[str]) -> List[str]:
    """Every recorded string reachable from the cited evidence IDs."""
    texts: List[str] = []
    budget = [_MAX_SOURCE_CHARS]
    records = getattr(store, "records", {}) or {}
    for evidence_id in list(dict.fromkeys(evidence_ids or []))[:16]:
        record = records.get(evidence_id) if hasattr(records, "get") else None
        if not record:
            continue
        _strings(record.get("payload"), texts, budget)
        if record.get("kind") == "scoped_browser_exchange":
            try:
                from app.services.agent.private_capture_store import load_capture

                _strings(load_capture(store.namespace, evidence_id), texts, budget)
            except Exception:
                pass
    return texts


def _redacted(quote: str) -> str:
    try:
        from app.services.agent.observability import redact_value

        return _squash(redact_value(quote))
    except Exception:
        return quote


def check_quotes(quotes: Iterable[str], texts: Iterable[str]) -> Dict[str, List[str]]:
    corpus = "\n".join(_squash(text) for text in texts)
    matched: List[str] = []
    unmatched: List[str] = []
    for quote in quotes:
        # Evidence is stored redacted; compare a secret-bearing quote in the
        # same redacted form it was persisted in.
        if quote in corpus or _redacted(quote) in corpus:
            matched.append(quote)
        else:
            unmatched.append(quote)
    return {"matched": matched, "unmatched": unmatched}


def assess(
    *, store: Any, evidence_ids: Iterable[str], explicit_quotes: Optional[Iterable[Any]] = None,
    evidence_text: str = "",
) -> Dict[str, Any]:
    """Provenance verdict for a candidate's quotes against its cited evidence."""
    explicit = clean_quotes(explicit_quotes)
    quotes = explicit or extract_quotes(evidence_text)
    if not quotes:
        return {"status": PROVENANCE_NONE, "explicit": False, "matched": [], "unmatched": []}
    result = check_quotes(quotes, source_texts(store, evidence_ids))
    if not result["unmatched"]:
        status = PROVENANCE_RECORDED
    elif result["matched"]:
        status = PROVENANCE_PARTIAL
    else:
        status = PROVENANCE_UNVERIFIED
    return {"status": status, "explicit": bool(explicit), **result}
