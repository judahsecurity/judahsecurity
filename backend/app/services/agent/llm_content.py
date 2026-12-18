"""Model reply content as text (q1).

LangChain keeps a provider's typed content blocks as a list: Anthropic with
extended thinking, OpenAI-compatible servers that return content chunk lists,
Mistral reasoning chunks. Code that parses a reply must read it through
:func:`llm_text`, never assume ``str``.
"""

from __future__ import annotations

from typing import Any, List

# Model reasoning is not part of the answer: a brace in a thinking block must
# not become the JSON a caller parses.
_REASONING_TYPES = frozenset({"thinking", "redacted_thinking", "reasoning", "reasoning_content"})


def llm_text(content: Any) -> str:
    """Normalize LangChain message content (str | list | None) to a string."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                if str(block.get("type") or "") in _REASONING_TYPES:
                    continue
                parts.append(str(block.get("text") or block.get("content") or ""))
            else:
                if str(getattr(block, "type", "") or "") in _REASONING_TYPES:
                    continue
                text = getattr(block, "text", None)
                if text:
                    parts.append(str(text))
        return "\n".join(p for p in parts if p)
    return str(content)


def reply_text(reply: Any) -> str:
    """Text of a model reply object (or of a bare string / content list)."""
    if isinstance(reply, (str, list)) or reply is None:
        return llm_text(reply)
    return llm_text(getattr(reply, "content", reply))
