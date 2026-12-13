"""Context-window guard: never send a request the provider must reject.

Before a model call the message list is split into

* the protected part: system messages, bound tool schemas and the last user
  turn (what the model needs to answer at all), and
* the middle: earlier assistant/user/tool turns.

When the estimated input exceeds the model's context window minus its
maximum output, the oldest middle turns are dropped (an assistant turn with
tool calls is dropped together with its tool results, so no dangling
tool_call ids are left) and a one-line marker says how many were dropped. If
the protected part alone does not fit, the last user turn is cut in the
middle when the rest still leaves room, otherwise :class:`ContextWindowExceeded`
is raised with a clear message instead of a provider 400.

Token counts are estimated from characters (``chars / 3.5``); the window
table is by model-name prefix and ``AGENT_CONTEXT_WINDOW_TOKENS`` overrides it.
Unknown models are not guarded. Behind ``AGENT_CONTEXT_GUARD`` (default on:
it only changes requests that would otherwise fail).
"""

from __future__ import annotations

import json
import logging
import math
from typing import Any, Optional, Sequence

logger = logging.getLogger(__name__)

CHARS_PER_TOKEN = 3.5
_DEFAULT_MAX_OUTPUT = 4096
_MESSAGE_OVERHEAD = 4
_MIN_USER_TOKENS = 1024

# (model-name prefix, context window in tokens); first match wins.
_WINDOWS: tuple[tuple[str, int], ...] = (
    ("claude-", 200_000),
    ("gpt-4.1", 1_000_000),
    ("gpt-4o", 128_000),
    ("gpt-4-turbo", 128_000),
    ("gpt-5", 400_000),
    ("o1", 200_000),
    ("o3", 200_000),
    ("o4", 200_000),
    ("gpt-4", 8_192),
    ("gpt-3.5", 16_385),
    ("deepseek-", 64_000),
    ("llama-3", 128_000),
    ("qwen2.5", 32_768),
    ("gemini-", 1_000_000),
    ("kimi-", 128_000),
    ("moonshot-", 128_000),
)


class ContextWindowExceeded(ValueError):
    """The protected prompt does not fit the model's context window."""


def guard_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_CONTEXT_GUARD", True))


def _model_name(llm: Any) -> str:
    target = getattr(llm, "primary", None) or llm
    target = getattr(target, "bound", None) or target
    for attr in ("model_name", "model", "model_id"):
        value = getattr(target, attr, None)
        if isinstance(value, str) and value:
            return value.split(":", 1)[-1] if value.split(":", 1)[0] in {
                "anthropic", "openai", "deepseek", "groq", "kimi", "ollama", "gemini", "openrouter",
            } else value
    return ""


def context_window_for(llm: Any) -> Optional[int]:
    from app.core.config import settings

    override = int(getattr(settings, "AGENT_CONTEXT_WINDOW_TOKENS", 0) or 0)
    if override > 0:
        return override
    name = _model_name(llm).lower().rsplit("/", 1)[-1]
    if name.endswith("[1m]"):
        return 1_000_000
    for prefix, window in _WINDOWS:
        if name.startswith(prefix):
            return window
    return None


def max_output_for(llm: Any) -> int:
    target = getattr(llm, "primary", None) or llm
    target = getattr(target, "bound", None) or target
    for attr in ("max_tokens", "max_output_tokens", "max_tokens_to_sample"):
        value = getattr(target, attr, None)
        if isinstance(value, int) and value > 0:
            return value
    return _DEFAULT_MAX_OUTPUT


def _text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict):
                if part.get("type") in ("image", "image_url"):
                    parts.append("x" * 4000)  # ~1.1k tokens per image, a rough floor
                else:
                    parts.append(str(part.get("text") or part.get("content") or ""))
            else:
                parts.append(str(part))
        return "".join(parts)
    return str(content or "")


def estimate_tokens(message: Any) -> int:
    chars = len(_text_of(getattr(message, "content", message)))
    calls = getattr(message, "tool_calls", None)
    if calls:
        chars += len(json.dumps(calls, default=str))
    return int(math.ceil(chars / CHARS_PER_TOKEN)) + _MESSAGE_OVERHEAD


def _tools_tokens(llm: Any) -> int:
    kwargs = getattr(llm, "kwargs", None)
    tools = (kwargs.get("tools") or kwargs.get("decision_tool")) if isinstance(kwargs, dict) else None
    if not tools:
        return 0
    return int(math.ceil(len(json.dumps(tools, default=str)) / CHARS_PER_TOKEN))


def _role(message: Any) -> str:
    return str(getattr(message, "type", "") or "")


def _drop_groups(middle: list) -> list[list]:
    """Group an assistant turn with the tool results that answer it."""
    groups: list[list] = []
    for message in middle:
        if _role(message) == "tool" and groups and _role(groups[-1][0]) == "ai":
            groups[-1].append(message)
        else:
            groups.append([message])
    return groups


def _cut_middle(text: str, keep_chars: int) -> str:
    if len(text) <= keep_chars:
        return text
    head = keep_chars * 2 // 3
    tail = keep_chars - head
    dropped = len(text) - keep_chars
    return (text[:head] + f"\n\n[... {dropped} characters removed to fit the model's "
            "context window ...]\n\n" + text[-tail:])


def guard_messages(llm: Any, messages: Sequence[Any]) -> list:
    """Return messages that fit ``llm``'s window, or raise ContextWindowExceeded."""
    messages = list(messages)
    if not guard_enabled() or not messages:
        return messages
    window = context_window_for(llm)
    if not window:
        return messages
    budget = window - max_output_for(llm) - _tools_tokens(llm)
    total = sum(estimate_tokens(m) for m in messages)
    if total <= budget:
        return messages

    last_user = max((i for i, m in enumerate(messages) if _role(m) == "human"), default=len(messages) - 1)
    head = [m for m in messages[:last_user] if _role(m) == "system"]
    middle = [m for m in messages[:last_user] if _role(m) != "system"]
    tail = messages[last_user:]
    protected = sum(estimate_tokens(m) for m in head + tail)
    model = _model_name(llm) or "this model"

    if protected > budget:
        system_tokens = sum(estimate_tokens(m) for m in head) + sum(
            estimate_tokens(m) for m in tail[1:])
        room = budget - system_tokens
        user = tail[0]
        if room < _MIN_USER_TOKENS or not isinstance(getattr(user, "content", None), str):
            raise ContextWindowExceeded(
                f"Prompt too large for {model}: the system prompt, tools and latest "
                f"turn need ~{protected:,} tokens but the context window leaves "
                f"{budget:,} after reserving {max_output_for(llm):,} for the reply. "
                "Compact the run (shorter trace or tool output) or use a model with a "
                "larger context window."
            )
        keep_chars = int((room - _MESSAGE_OVERHEAD) * CHARS_PER_TOKEN) - 200
        trimmed = user.model_copy(update={"content": _cut_middle(user.content, keep_chars)})
        logger.warning("context guard: cut the latest turn for %s (%d -> ~%d tokens)",
                       model, estimate_tokens(user), estimate_tokens(trimmed))
        return head + [trimmed] + tail[1:]

    groups = _drop_groups(middle)
    used = protected + sum(estimate_tokens(m) for m in middle)
    dropped = 0
    marker_cost = 40
    while groups and used + marker_cost > budget:
        group = groups.pop(0)
        used -= sum(estimate_tokens(m) for m in group)
        dropped += len(group)
    kept = [m for group in groups for m in group]
    if dropped:
        from langchain_core.messages import HumanMessage

        logger.warning("context guard: dropped %d earlier turns for %s", dropped, model)
        note = HumanMessage(content=(
            f"[{dropped} earlier turns were removed to fit the model's context window; "
            "rely on the shared engagement state and evidence ids above.]"
        ))
        # Keep user/assistant alternation: fold the note into the next user turn.
        following = kept if kept else tail
        first = following[0] if following else None
        if first is not None and _role(first) == "human" and isinstance(first.content, str):
            merged = note.content + "\n\n" + first.content
            following[0] = first.model_copy(update={"content": merged})
        else:
            kept.insert(0, note)
    return head + kept + tail
