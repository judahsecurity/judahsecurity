"""Keep a fireteam specialist's transcript bounded.

A specialist's conversation is append-only: every turn adds the model's reply
and a tool-results message of up to 6000 characters per tool. A long hunt
therefore re-sends tens of thousands of tokens of stale tool output on every
turn. Once the transcript passes ``AGENT_SPECIALIST_COMPACTION_CHARS``, the
tool-results messages older than the last ``AGENT_SPECIALIST_COMPACTION_KEEP_TURNS``
turns are replaced by digests: tool, success, the first few hundred
characters, evidence ids, and a pointer to the full output. The full text is
kept ("spilled") in memory and the specialist can pull it back with the local
``recall_tool_output`` tool, or through ``read_evidence`` / ``search_evidence``
when the output was recorded as evidence.

Compaction runs in coarse steps: it only fires when at least ``keep_turns``
uncompacted old turns have accumulated, and then compacts all of them at once.
Between two compactions the transcript stays append-only, so the cached
prompt prefix (``prompt_cache.conversation_breakpoints``) keeps hitting; a
compaction rewrites the prefix once instead of on every turn.

Idea borrowed from ARTEX's worker compaction and tool-output spill
(github.com/BaaRai/ARTEX, agent/compaction.go); this is an independent
implementation.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from langchain_core.messages import HumanMessage

from app.core.config import settings

RECALL_TOOL = "recall_tool_output"
RECALL_CONTRACT = (
    f"- {RECALL_TOOL}(ref): return the full text of an older tool result that was "
    "shortened to a digest (its \"ref\" field). Answered locally; does not use "
    "your tool budget. For results with evidence_ids, read_evidence works too."
)
_RECALL_CHARS = 6000
_RECALL_MAX = 6


def compaction_enabled() -> bool:
    return bool(getattr(settings, "AGENT_SPECIALIST_COMPACTION", True))


def _setting_int(name: str, default: int, floor: int) -> int:
    try:
        value = int(getattr(settings, name, default))
    except (TypeError, ValueError):
        value = default
    return max(floor, value)


def _content_chars(message: Any) -> int:
    content = getattr(message, "content", "")
    if isinstance(content, str):
        return len(content)
    if isinstance(content, list):
        return sum(len(str(part.get("text") or "")) if isinstance(part, dict) else len(str(part))
                   for part in content)
    return len(str(content or ""))


def transcript_chars(messages: list) -> int:
    """A cheap size estimate (characters; roughly four per token)."""
    return sum(_content_chars(m) for m in messages)


def _tool_feedback(message: Any) -> Optional[dict]:
    """The parsed payload of an uncompacted tool-results message, else None."""
    if not isinstance(message, HumanMessage) or not isinstance(message.content, str):
        return None
    text = message.content
    if not text.startswith("{") or '"tool_results"' not in text:
        return None
    try:
        payload = json.loads(text)
    except ValueError:
        return None
    if not isinstance(payload, dict) or payload.get("compacted"):
        return None
    if not isinstance(payload.get("tool_results"), list):
        return None
    return payload


class TranscriptCompactor:
    """Per-specialist compaction state: thresholds and the spill store."""

    def __init__(
        self,
        *,
        max_chars: Optional[int] = None,
        keep_turns: Optional[int] = None,
        digest_chars: Optional[int] = None,
    ) -> None:
        self.max_chars = max_chars or _setting_int("AGENT_SPECIALIST_COMPACTION_CHARS", 80000, 4000)
        self.keep_turns = keep_turns or _setting_int("AGENT_SPECIALIST_COMPACTION_KEEP_TURNS", 4, 1)
        self.digest_chars = digest_chars or _setting_int("AGENT_SPECIALIST_COMPACTION_DIGEST_CHARS", 300, 80)
        self.spill: dict[str, str] = {}
        self.compactions = 0
        self.recalls_left = _RECALL_MAX

    def _digest_row(self, row: dict) -> dict:
        if not isinstance(row, dict):
            return row
        summary = str(row.get("summary") or "")
        out: dict = {"tool": row.get("tool"), "success": row.get("success")}
        evidence = list(row.get("evidence_ids") or [])
        if len(summary) > self.digest_chars:
            ref = f"r{len(self.spill) + 1}"
            self.spill[ref] = summary
            out["summary"] = summary[: self.digest_chars] + "…"
            out["ref"] = ref
            out["full_output"] = (
                f"{RECALL_TOOL}(ref={ref!r})"
                + (" or read_evidence(evidence_id) for the evidence ids" if evidence else "")
            )
        else:
            out["summary"] = summary
        if evidence:
            out["evidence_ids"] = evidence
        if row.get("error"):
            out["error"] = str(row["error"])[:200]
        return out

    def maybe_compact(self, messages: list) -> bool:
        """Compact old tool results in place when the transcript is too large.

        Returns True when the transcript was rewritten.
        """
        if not compaction_enabled() or transcript_chars(messages) <= self.max_chars:
            return False
        feedback_idx = [i for i, m in enumerate(messages) if _tool_feedback(m) is not None]
        # Uncompacted results that are older than the last keep_turns turns.
        candidates = feedback_idx[: max(0, len(feedback_idx) - self.keep_turns)]
        # Coarse steps: wait until a whole batch has aged, so the cached prefix
        # is rewritten once per batch rather than on every turn.
        if len(candidates) < self.keep_turns:
            return False
        for index in candidates:
            payload = _tool_feedback(messages[index]) or {}
            digest = {
                "compacted": True,
                "tool_results": [self._digest_row(row) for row in payload.get("tool_results") or []],
            }
            peers = payload.get("peer_results")
            if peers:
                digest["peer_results"] = (
                    f"{len(peers)} peer search result(s) omitted; search_peer_traces again if needed"
                )
            messages[index] = HumanMessage(content=json.dumps(digest))
        self.compactions += 1
        return True

    def recall(self, args: Any) -> dict:
        ref = str((args or {}).get("ref") or "").strip() if isinstance(args, dict) else ""
        if self.recalls_left <= 0:
            return {"tool": RECALL_TOOL, "error": "recall limit reached; use read_evidence/search_evidence"}
        self.recalls_left -= 1
        text = self.spill.get(ref)
        if text is None:
            return {"tool": RECALL_TOOL, "ref": ref, "error": "unknown ref"}
        return {"tool": RECALL_TOOL, "ref": ref, "summary": text[:_RECALL_CHARS]}


__all__ = [
    "RECALL_CONTRACT",
    "RECALL_TOOL",
    "TranscriptCompactor",
    "compaction_enabled",
    "transcript_chars",
]
