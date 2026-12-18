"""Reporter drafts on findings: evidence digest, staleness and use in deliverables (q4).

The reporter agent (f5) stores its Markdown draft on the finding's metadata
as ``report_draft``. This module ties a draft to the evidence it was written
from and gives exporters one way to read an analyst-accepted draft.

* ``draft_evidence_digest(vuln)``: SHA-256 over the evidence a draft is
  written from: the bound snapshot digest and the finding's own evidence,
  proof-of-concept and reproduction text. The reporter stores it on the
  draft as ``evidence_digest``.
* ``draft_view(vuln)``: the stored draft plus ``evidence_digest_current`` and
  ``stale`` (True when the evidence changed after the draft was written,
  None for a draft stored before digests existed).
* ``accepted_draft(vuln)``: the accepted draft text for reports and exports,
  or None.
* ``truncate_markdown`` cuts Markdown and closes a code fence left open, so
  the rest of a document is not swallowed into a code block.
* ``embed_markdown`` prepares draft Markdown for inclusion in a larger
  Markdown document: raw HTML is escaped, headings are pushed below the host
  document's own levels and script-like link targets are disabled.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, Optional

TRUNCATED_NOTE = "_(truncated)_"
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_HEADING = re.compile(r"^( {0,3})(#{1,6})(?=\s|$)")
_UNSAFE_LINK = re.compile(r"(\]\(\s*<?)\s*(javascript|vbscript|data|file)\s*:", re.I)
_UNSAFE_REF = re.compile(r"^( {0,3}\[[^\]]+\]:\s*<?)\s*(javascript|vbscript|data|file)\s*:", re.I)


def _meta(vuln: Any) -> Dict[str, Any]:
    meta = getattr(vuln, "metadata_", None)
    return meta if isinstance(meta, dict) else {}


def draft_evidence_digest(vuln: Any) -> str:
    """Digest of the evidence a report draft is written from."""
    bound = None
    try:
        from app.services.agent.finding_evidence import evidence_digest

        bound = evidence_digest(_meta(vuln))
    except Exception:
        bound = None
    payload = {
        "bound": bound,
        "evidence": getattr(vuln, "evidence", None) or "",
        "proof_of_concept": getattr(vuln, "proof_of_concept", None) or "",
        "steps_to_reproduce": getattr(vuln, "steps_to_reproduce", None) or "",
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()


def stored_draft(vuln: Any) -> Optional[Dict[str, Any]]:
    draft = _meta(vuln).get("report_draft")
    return draft if isinstance(draft, dict) else None


def draft_view(vuln: Any) -> Optional[Dict[str, Any]]:
    """The stored draft with ``evidence_digest_current`` and ``stale``."""
    draft = stored_draft(vuln)
    if draft is None:
        return None
    current = draft_evidence_digest(vuln)
    written = draft.get("evidence_digest")
    out = dict(draft)
    out["evidence_digest_current"] = current
    out["stale"] = None if not written else written != current
    return out


def accepted_draft(vuln: Any, *, limit: int = 20_000) -> Optional[Dict[str, Any]]:
    """The accepted draft for deliverables: ``{markdown, stale, reviewed_by, reviewed_at}``."""
    view = draft_view(vuln)
    if not view or view.get("status") != "accepted":
        return None
    text = str(view.get("markdown") or "").strip()
    if not text:
        return None
    return {"markdown": truncate_markdown(text, limit), "stale": view.get("stale"),
            "reviewed_by": view.get("reviewed_by"), "reviewed_at": view.get("reviewed_at")}


def open_fence(text: str) -> Optional[str]:
    """The fence that is still open at the end of ``text`` (e.g. "```"), else None."""
    opened: Optional[tuple] = None
    for line in text.split("\n"):
        match = _FENCE.match(line)
        if not match:
            continue
        marker, rest = match.group(1), match.group(2)
        if opened is None:
            if marker[0] == "`" and "`" in rest:
                continue  # a backtick fence's info string cannot contain backticks
            opened = (marker[0], len(marker))
        elif marker[0] == opened[0] and len(marker) >= opened[1] and not rest.strip():
            opened = None
    return opened[0] * opened[1] if opened else None


def truncate_markdown(text: str, limit: int) -> str:
    """Cut Markdown to about ``limit`` characters, closing a code fence left open."""
    text = str(text or "").replace("\r\n", "\n")
    if len(text) <= limit:
        return text
    cut = text[:max(0, limit)]
    newline = cut.rfind("\n")
    if newline > limit // 2:
        cut = cut[:newline]
    fence = open_fence(cut)
    if fence:
        cut = cut.rstrip("\n") + "\n" + fence
    return cut.rstrip() + "\n\n" + TRUNCATED_NOTE


def embed_markdown(text: str, *, limit: int = 20_000, heading_floor: int = 4) -> str:
    """Draft Markdown made safe to place inside another Markdown document."""
    text = truncate_markdown(str(text or ""), limit)
    out = []
    fence: Optional[tuple] = None
    for line in text.split("\n"):
        match = _FENCE.match(line)
        if fence is not None:
            if match and match.group(1)[0] == fence[0] and len(match.group(1)) >= fence[1] \
                    and not match.group(2).strip():
                fence = None
            out.append(line)
            continue
        if match and not (match.group(1)[0] == "`" and "`" in match.group(2)):
            fence = (match.group(1)[0], len(match.group(1)))
            out.append(line)
            continue
        line = line.replace("<", "&lt;")
        heading = _HEADING.match(line)
        if heading:
            level = min(6, max(heading_floor, len(heading.group(2)) + heading_floor - 1))
            line = heading.group(1) + "#" * level + line[heading.end():]
        line = _UNSAFE_LINK.sub(lambda m: f"{m.group(1)}blocked-{m.group(2).lower()}-", line)
        line = _UNSAFE_REF.sub(lambda m: f"{m.group(1)}blocked-{m.group(2).lower()}-", line)
        out.append(line)
    if fence is not None:
        out.append(fence[0] * fence[1])
    return "\n".join(out)


__all__ = ["TRUNCATED_NOTE", "accepted_draft", "draft_evidence_digest", "draft_view",
           "embed_markdown", "open_fence", "stored_draft", "truncate_markdown"]
