"""Index mode unlocks full docs for the tools of the planner's current focus."""

from app.services.agent.fireteam_service import _SPECIALISTS_BY_NAME
from app.services.agent.prompts import (
    get_phase_tools, loaded_tool_docs, loaded_tool_names, tool_doc_entries,
)
from app.services.agent.tool_unlocks import (
    HEADING, MAX_UNLOCKED, focus_lanes, focus_tool_docs,
)


def _hyp(lane, status="open", priority="medium"):
    return {"specialist": lane, "status": status, "priority": priority}


def test_focus_prefers_in_progress_then_priority_and_skips_closed():
    brain = {"hypotheses": [
        _hyp("ssrf", priority="low"),
        _hyp("xss", status="confirmed", priority="high"),
        _hyp("sqli", priority="high"),
        _hyp("idor_lane_missing", status="killed"),
        _hyp("auth_logic", status="in_progress", priority="low"),
        _hyp("sqli", priority="high"),
        _hyp("file_upload", priority="medium"),
    ]}
    assert focus_lanes(brain) == ["auth_logic", "sqli", "file_upload"]
    assert focus_lanes({}) == [] and focus_lanes(None) == [] and focus_lanes("x") == []


def test_unlocked_docs_are_the_focus_lanes_phase_tools_and_stable():
    phase_docs = get_phase_tools("exploitation")
    docs = tool_doc_entries(phase_docs)
    brain = {"hypotheses": [_hyp("ssrf", status="in_progress")]}
    text = focus_tool_docs(brain, phase_docs)
    assert text.startswith(f"\n\n{HEADING} (ssrf)\n")
    expected = sorted(t for t in _SPECIALISTS_BY_NAME["ssrf"].allowed_tools if t in docs)
    assert text.count("\n- **") == len(expected)
    assert all(docs[name] in text for name in expected)
    assert focus_tool_docs(brain, phase_docs) == text


def test_unlock_skips_loaded_tools_respects_phase_and_caps():
    phase_docs = get_phase_tools("exploitation")
    brain = {"hypotheses": [_hyp("injection"), _hyp("content_api"), _hyp("js_secrets")]}
    text = focus_tool_docs(brain, phase_docs)
    assert text.count("\n- **") <= MAX_UNLOCKED

    first = sorted(tool_doc_entries(phase_docs))[0]
    lane_tool = next(t for t in _SPECIALISTS_BY_NAME["ssrf"].allowed_tools
                     if t in tool_doc_entries(phase_docs))
    one = {"hypotheses": [_hyp("ssrf")]}
    assert tool_doc_entries(phase_docs)[lane_tool] in focus_tool_docs(one, phase_docs)
    assert tool_doc_entries(phase_docs)[lane_tool] not in focus_tool_docs(
        one, phase_docs, already_loaded=[lane_tool])
    assert focus_tool_docs(one, "### Informational Phase Tools\n") == ""
    assert first  # phase has docs at all


def test_loaded_tool_names_matches_loaded_docs():
    trace = [{"tool_name": "describe_tools", "success": True,
              "tool_args": {"names": "search_cve, query_ports"}},
             {"tool_name": "describe_tools", "success": False,
              "tool_args": {"names": ["execute_nuclei"]}}]
    assert loaded_tool_names(trace) == ["query_ports", "search_cve"]
    assert "execute_nuclei" not in loaded_tool_docs(trace)
