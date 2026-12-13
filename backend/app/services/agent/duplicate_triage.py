"""Semantic duplicate triage for agent findings (advisory).

``finding_fingerprint`` only catches a duplicate when class, host and endpoint
are all clear and identical. Two write-ups of the same bug often differ on
one axis ("IDOR on order lookup" at ``/api/orders/{id}`` vs "broken access
control" at ``/api/orders``), or the fingerprint is empty. When the
fingerprint finds no match, this module:

1. ranks the asset's open agent findings by lexical similarity to the new one
   (title, component, endpoint and class tokens) and keeps the top N above a
   small floor;
2. asks a cheap model one closed question: is the new finding the same
   vulnerability as one of these, answer with an id or null and a confidence;
3. reports ``likely_duplicate`` only at or above the confidence threshold.

The result is stored in the finding's metadata (``triage``) and mentioned in
the tool output. It never blocks filing: any model or parsing error yields a
``verdict: "error"`` record and the finding is filed as usual (fail-open).

Behind ``AGENT_FINDING_TRIAGE`` (default off). Idea from ARTEX's triage;
independent implementation.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Iterable, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

_TOKEN = re.compile(r"[a-z0-9]{3,}")
_STOP = frozenset({
    "the", "and", "for", "with", "via", "from", "that", "this", "allows", "allow", "can",
    "http", "https", "www", "com", "api", "endpoint", "parameter", "vulnerability",
    "issue", "finding", "agent", "unauthenticated", "authenticated",
})
MIN_SIMILARITY = 0.08
_DESCRIPTION_CHARS = 600
_ACTIVE = ("open", "in_progress")


def triage_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_FINDING_TRIAGE", False))


def _settings_number(name: str, default: float) -> float:
    from app.core.config import settings

    try:
        return float(getattr(settings, name, default))
    except (TypeError, ValueError):
        return default


def _stem(token: str) -> str:
    """Crude plural folding so "orders" and "order" match."""
    if len(token) > 4 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 4 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


@dataclass
class FindingSummary:
    id: Optional[int]
    title: str
    description: str = ""
    target: str = ""
    component: str = ""
    vulnerability_class: str = ""
    status: str = "open"

    def tokens(self) -> set[str]:
        path = urlparse(self.target if "://" in self.target else f"//{self.target}").path
        text = " ".join([self.title, self.component, path.replace("/", " "),
                         self.vulnerability_class, self.description[:300]]).lower()
        return {_stem(t) for t in _TOKEN.findall(text) if t not in _STOP and not t.isdigit()}

    def prompt_view(self) -> dict:
        return {
            "id": self.id,
            "title": self.title[:200],
            "target": self.target[:300],
            "component": self.component[:200],
            "class": self.vulnerability_class[:80],
            "description": self.description[:_DESCRIPTION_CHARS],
        }


def summary_from_row(row: Any) -> FindingSummary:
    meta = getattr(row, "metadata_", None) or {}
    trace = meta.get("trace") if isinstance(meta, dict) and isinstance(meta.get("trace"), dict) else {}
    status = getattr(row, "status", "") or ""
    return FindingSummary(
        id=getattr(row, "id", None),
        title=str(getattr(row, "title", "") or ""),
        description=str(getattr(row, "description", "") or ""),
        target=str(getattr(row, "affected_component", "") or ""),
        component=str(getattr(row, "affected_component", "") or ""),
        vulnerability_class=str(trace.get("vulnerability_class") or ""),
        status=str(getattr(status, "value", status) or "").lower(),
    )


def similarity(a: FindingSummary, b: FindingSummary) -> float:
    ta, tb = a.tokens(), b.tokens()
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def top_candidates(new: FindingSummary, existing: Iterable[FindingSummary], *,
                   limit: int = 5, floor: float = MIN_SIMILARITY) -> list[tuple[FindingSummary, float]]:
    scored = [(row, similarity(new, row)) for row in existing
              if row.status in _ACTIVE and row.id is not None]
    scored = [item for item in scored if item[1] >= floor]
    scored.sort(key=lambda item: item[1], reverse=True)
    return scored[:max(1, int(limit))]


TRIAGE_SYSTEM = (
    "You compare security findings for duplicates. Two findings are duplicates only if "
    "they describe the same vulnerability in the same place: same weakness, same "
    "affected endpoint or function, same root cause. A different endpoint, parameter, "
    "privilege level or weakness class is NOT a duplicate. Reply with one JSON object "
    'only: {"duplicate_of": <existing id or null>, "confidence": <0.0-1.0>, '
    '"reason": "<one sentence>"}.'
)


def build_prompt(new: FindingSummary, candidates: list[tuple[FindingSummary, float]]) -> str:
    return json.dumps({
        "new_finding": new.prompt_view(),
        "existing_open_findings": [row.prompt_view() for row, _ in candidates],
        "question": "Is new_finding the same vulnerability as one of existing_open_findings?",
    }, default=str)


def parse_answer(text: str, allowed_ids: set) -> tuple[Optional[int], float, str]:
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object in triage answer")
    data = json.loads(text[start:end + 1])
    raw = data.get("duplicate_of")
    duplicate_of = None
    if raw not in (None, "", "null"):
        duplicate_of = int(raw)
        if duplicate_of not in allowed_ids:
            raise ValueError("triage answer names an id that was not offered")
    confidence = max(0.0, min(1.0, float(data.get("confidence") or 0.0)))
    return duplicate_of, confidence, str(data.get("reason") or "")[:300]


async def triage_duplicate(
    new: FindingSummary,
    existing: Iterable[FindingSummary],
    ask: Callable[[str, str], Awaitable[str]],
    *,
    top_n: Optional[int] = None,
    threshold: Optional[float] = None,
    timeout: float = 30.0,
    model: str = "",
) -> Optional[dict]:
    """Advisory duplicate check. Returns a metadata record, or None when
    there is nothing similar enough to ask about. Never raises."""
    top_n = int(top_n or _settings_number("AGENT_FINDING_TRIAGE_TOP_N", 5))
    threshold = float(threshold if threshold is not None
                      else _settings_number("AGENT_FINDING_TRIAGE_CONFIDENCE", 0.8))
    candidates = top_candidates(new, existing, limit=top_n)
    if not candidates:
        return None
    record = {
        "checked": [{"id": row.id, "similarity": round(score, 3)} for row, score in candidates],
        "model": model,
        "threshold": threshold,
        "advisory": True,
    }
    try:
        text = await asyncio.wait_for(ask(TRIAGE_SYSTEM, build_prompt(new, candidates)), timeout)
        duplicate_of, confidence, reason = parse_answer(str(text or ""),
                                                        {row.id for row, _ in candidates})
    except Exception as exc:  # fail-open: filing never depends on the model
        logger.info("finding triage skipped: %s", type(exc).__name__)
        record.update({"verdict": "error", "error": type(exc).__name__})
        return record
    likely = duplicate_of is not None and confidence >= threshold
    record.update({
        "verdict": "likely_duplicate" if likely else "distinct",
        "duplicate_of": duplicate_of if likely else None,
        "model_answer": duplicate_of,
        "confidence": round(confidence, 3),
        "reason": reason,
    })
    return record


def triage_note(record: Optional[dict]) -> str:
    if not record or record.get("verdict") != "likely_duplicate":
        return ""
    return (f" Triage: possibly the same issue as finding #{record['duplicate_of']} "
            f"(confidence {record['confidence']:.2f}); review and extend that finding "
            "if so. This check is advisory; the finding was filed.")


def model_asker(llm: Any, *, usage_sink: Optional[list] = None,
                task: str = "recon") -> Callable[[str, str], Awaitable[str]]:
    """Wrap a LangChain chat model as ``ask(system, user) -> text``."""
    from langchain_core.messages import HumanMessage, SystemMessage

    async def ask(system: str, user: str) -> str:
        response = await llm.ainvoke([SystemMessage(content=system), HumanMessage(content=user)])
        if usage_sink is not None:
            try:
                from app.services.agent.model_router import resolved_model_label
                from app.services.agent.observability import record_llm_usage

                bucket: dict = {}
                record_llm_usage(bucket, response, task=task, model=resolved_model_label(llm))
                usage_sink.append({**bucket["token_usage"]["calls"][-1], "agent": "finding_triage"})
            except Exception:
                logger.debug("triage usage record skipped", exc_info=True)
        content = getattr(response, "content", "")
        if isinstance(content, list):
            content = " ".join(str(p.get("text") or "") if isinstance(p, dict) else str(p)
                               for p in content)
        return str(content or "")

    return ask
