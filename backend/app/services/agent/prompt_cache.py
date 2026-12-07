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


def cache_marker(ttl: str | None = None) -> dict:
    """The cache_control block; AGENT_PROMPT_CACHE_TTL="1h" keeps the prefix
    cached across long tool steps (writes cost 2x instead of 1.25x).

    ``ttl`` overrides the setting (e.g. the specialist TTL)."""
    if ttl is None:
        try:
            from app.core.config import settings

            ttl = str(getattr(settings, "AGENT_PROMPT_CACHE_TTL", "") or "")
        except Exception:  # pragma: no cover - settings unavailable
            ttl = ""
    ttl = str(ttl or "").strip().lower()
    return {**CACHE_MARKER, "ttl": "1h"} if ttl == "1h" else dict(CACHE_MARKER)


def is_anthropic(llm: Any) -> bool:
    try:
        from langchain_anthropic import ChatAnthropic
    except ImportError:  # pragma: no cover - dependency guard
        return False
    return isinstance(llm, ChatAnthropic)


def build_system_message(static: str, tools: str, dynamic: str, tools_extra: str = "",
                         ttl: str | None = None) -> SystemMessage:
    """Ordered text blocks; every block before ``dynamic`` is a cache breakpoint.

    ``tools_extra`` holds tool text that grows during a run (docs loaded with
    describe_tools, recon guidance). It gets its own breakpoint so a change
    there re-writes only that block, not the larger tools prefix.
    """
    blocks = []
    for text, cache in ((static, True), (tools, True), (tools_extra, True), (dynamic, False)):
        if not text:
            continue
        block = {"type": "text", "text": text}
        if cache:
            block["cache_control"] = cache_marker(ttl)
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


def _wants_blocks(llm: Any) -> bool:
    from app.services.agent.model_router import ResilientFallbackChatModel

    return is_anthropic(llm) or isinstance(llm, ResilientFallbackChatModel)


def planner_messages(
    llm: Any, *, static: str, tools: str, tools_extra: str, dynamic: str, user_text: str,
) -> List[BaseMessage]:
    """System = byte-stable instructions + tool docs; user = per-step state + ask.

    Per-step state (trace, target data, brain) changes every call and carries
    target-controlled text, so it goes in the user turn: the system prompt
    stays identical across steps and caches whole, and untrusted data never
    sits in the system role. Pilot prompts (no static part) stay one system
    block, as before.
    """
    from langchain_core.messages import HumanMessage

    if not static and not tools and not tools_extra:
        system = build_system_message("", "", dynamic)
        human = HumanMessage(content=user_text)
    else:
        system = build_system_message(static, tools, "", tools_extra=tools_extra)
        human = HumanMessage(content=(dynamic + "\n\n" + user_text) if dynamic else user_text)
    messages = [system, human]
    return messages if _wants_blocks(llm) else adapt_messages(llm, messages)


def with_rolling_cache(llm: Any, messages: Sequence[BaseMessage],
                       ttl: str | None = None) -> List[BaseMessage]:
    """Mark the newest user turn as a cache breakpoint (agent-loop caching).

    Each call then reads the whole earlier conversation from cache and writes
    only the newest turn. Only the last user message carries the marker, so
    a long loop never exceeds the provider's breakpoint limit. Non-Anthropic
    models get the messages unchanged (flattened).
    """
    out = list(messages)
    if not _wants_blocks(llm):
        return adapt_messages(llm, out)
    for index in range(len(out) - 1, -1, -1):
        message = out[index]
        if message.type != "human":
            continue
        content = message.content
        if isinstance(content, str):
            blocks = [{"type": "text", "text": content}]
        elif isinstance(content, list) and content and isinstance(content[-1], dict):
            blocks = [dict(part) for part in content]
        else:
            break
        blocks[-1]["cache_control"] = cache_marker(ttl)
        out[index] = message.model_copy(update={"content": blocks})
        break
    return out
