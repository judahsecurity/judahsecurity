"""Cache-friendly system messages for the agent's planning calls.

The planner's system prompt is ~22k tokens, almost all of it the same on
every step of a run (instructions and the phase's tool docs). We send it as
ordered blocks — static instructions, tool docs, then per-step state — so:

* Anthropic models get ``cache_control`` breakpoints on the first two blocks
  and bill repeated prefixes as cache reads (about a tenth of input price).
* Other providers get one plain string with the same stable prefix, which
  providers with automatic prefix caching (OpenAI, DeepSeek) can reuse.

``adapt_messages`` converts block messages for whichever concrete model a
fallback wrapper ends up calling, so cache markers never reach a provider
that would reject them.
"""

from __future__ import annotations

from typing import Any, List, Sequence

from langchain_core.messages import BaseMessage, SystemMessage

CACHE_MARKER = {"type": "ephemeral"}


def cache_marker() -> dict:
    """The cache_control block; AGENT_PROMPT_CACHE_TTL="1h" keeps the prefix
    cached across long tool steps (writes cost 2x instead of 1.25x)."""
    try:
        from app.core.config import settings

        ttl = str(getattr(settings, "AGENT_PROMPT_CACHE_TTL", "") or "").strip().lower()
    except Exception:  # pragma: no cover - settings unavailable
        ttl = ""
    return {**CACHE_MARKER, "ttl": "1h"} if ttl == "1h" else dict(CACHE_MARKER)


def is_anthropic(llm: Any) -> bool:
    try:
        from langchain_anthropic import ChatAnthropic
    except ImportError:  # pragma: no cover - dependency guard
        return False
    return isinstance(llm, ChatAnthropic)


def build_system_message(static: str, tools: str, dynamic: str) -> SystemMessage:
    """Ordered text blocks; the first two are marked as cache breakpoints."""
    blocks = []
    for text, cache in ((static, True), (tools, True), (dynamic, False)):
        if not text:
            continue
        block = {"type": "text", "text": text}
        if cache:
            block["cache_control"] = cache_marker()
        blocks.append(block)
    return SystemMessage(content=blocks)


def _flatten(content: Any) -> Any:
    if not isinstance(content, list):
        return content
    if not all(isinstance(part, dict) and part.get("type") == "text" for part in content):
        return content  # images or tool blocks: leave for the provider adapter
    return "\n\n".join(str(part.get("text") or "") for part in content)


def adapt_messages(llm: Any, messages: Sequence[BaseMessage]) -> List[BaseMessage]:
    """Keep cache blocks for Anthropic; flatten text blocks for anything else."""
    if is_anthropic(llm):
        return list(messages)
    adapted = []
    for message in messages:
        flat = _flatten(message.content)
        adapted.append(message if flat is message.content
                       else message.model_copy(update={"content": flat}))
    return adapted


def system_message_for(llm: Any, static: str, tools: str, dynamic: str) -> SystemMessage:
    """Blocks for Anthropic or a fallback wrapper (which adapts per model), else a string."""
    from app.services.agent.model_router import ResilientFallbackChatModel

    message = build_system_message(static, tools, dynamic)
    if is_anthropic(llm) or isinstance(llm, ResilientFallbackChatModel):
        return message
    return adapt_messages(llm, [message])[0]


def _with_marker(message: BaseMessage) -> BaseMessage:
    """A copy of ``message`` whose last text block is a cache breakpoint."""
    content = message.content
    if isinstance(content, str):
        if not content:
            return message
        blocks = [{"type": "text", "text": content, "cache_control": dict(CACHE_MARKER)}]
    elif isinstance(content, list) and content and isinstance(content[-1], dict) \
            and content[-1].get("type") == "text":
        blocks = [dict(part) if isinstance(part, dict) else part for part in content]
        blocks[-1]["cache_control"] = dict(CACHE_MARKER)
    else:
        return message
    return message.model_copy(update={"content": blocks})


def conversation_breakpoints(llm: Any, messages: Sequence[BaseMessage]) -> List[BaseMessage]:
    """Cache a growing, append-only conversation (specialists, hunt workers, verifier).

    Two breakpoints: the system prompt (role, rules and tool contracts, the
    same on every turn) and the newest message. Each turn then reads the
    whole earlier conversation from cache instead of paying full input price
    for it again, which is most of a long worker's cost. Anthropic allows
    four breakpoints; this uses two. Only for Anthropic models or a fallback
    wrapper (``adapt_messages`` strips the markers for any other provider);
    the stored history is never modified, so the breakpoint moves each turn.
    """
    from app.services.agent.model_router import ResilientFallbackChatModel

    out = list(messages)
    if not out or not (is_anthropic(llm) or isinstance(llm, ResilientFallbackChatModel)):
        return out
    if isinstance(out[0], SystemMessage):
        out[0] = _with_marker(out[0])
    if len(out) > 1:
        out[-1] = _with_marker(out[-1])
    return out
