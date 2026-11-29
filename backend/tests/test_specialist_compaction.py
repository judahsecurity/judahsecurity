import json

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from app.services.agent.fireteam_service import (
    _COMPACTION_MARKER,
    compact_specialist_messages,
)


def _history(turns):
    messages = [SystemMessage(content="system"), HumanMessage(content="opening")]
    for n in range(turns):
        messages.append(AIMessage(content=json.dumps({
            "tool_calls": [{"tool": "execute_curl", "args": {"url": f"https://app.test/{n}"}}],
        })))
        messages.append(HumanMessage(content=json.dumps({"tool_results": [{
            "tool": "execute_curl", "success": n % 2 == 0, "summary": f"result {n}",
            "evidence_ids": [f"ev-{n}"], "error": None if n % 2 == 0 else "timeout",
        }]})))
    return messages


def test_short_history_is_unchanged():
    messages = _history(12)
    assert compact_specialist_messages(messages, 8) is messages


def test_long_history_keeps_recent_turns_and_digests_the_rest():
    messages = _history(20)
    compacted = compact_specialist_messages(messages, 8)
    assert compacted[0] is messages[0]
    assert compacted[2:] == messages[-16:]
    opening = compacted[1].content
    assert opening.startswith("opening" + _COMPACTION_MARKER)
    # Every folded turn keeps its tool, outcome and evidence id.
    for n in range(12):
        assert f"https://app.test/{n}" in opening
        assert f"ev-{n}" in opening
    assert "failed: timeout" in opening
    assert "ev-12" not in opening


def test_repeated_compaction_extends_one_digest():
    messages = compact_specialist_messages(_history(20), 8)
    for n in range(20, 33):
        messages.append(AIMessage(content=json.dumps({"tool_calls": [{"tool": "t", "args": {"n": n}}]})))
        messages.append(HumanMessage(content=json.dumps({"tool_results": [{
            "tool": "t", "success": True, "summary": "", "evidence_ids": [f"late-{n}"],
        }]})))
    again = compact_specialist_messages(messages, 8)
    opening = again[1].content
    assert opening.count(_COMPACTION_MARKER) == 1
    assert "ev-0" in opening and "late-20" in opening
    assert sum(isinstance(m, AIMessage) for m in again) == 8


def test_zero_keep_turns_disables_compaction():
    messages = _history(40)
    assert compact_specialist_messages(messages, 0) is messages
