"""The completion gate no longer invites a model override it then ignores.

Model-written completion_reason text cannot skip coverage gates, so the block
message must not tell the model to write "force complete". Repeated refused
completions hand off to the operator instead of burning iterations, and the
operator's answer to that question is a valid override.
"""

from app.services.agent.orchestrator import _escalate_blocked_complete
from app.services.agent.tester_loop import (
    COMPLETE_GATE_QUESTION_ID,
    complete_blocked_reason,
    completion_override_allowed,
)


def _incomplete_state(**extra):
    return {"original_objective": "https://app.example.com", "execution_trace": [], **extra}


def test_block_message_does_not_offer_a_model_override():
    reason = complete_blocked_reason(_incomplete_state())
    assert reason
    assert "set completion_reason" not in reason
    assert "only the operator can defer" in reason
    # And the model text really is ignored.
    assert complete_blocked_reason(_incomplete_state(), completion_reason="force complete")


def _gate_answer(answer):
    return {"question": {"question": "q", "question_id": COMPLETE_GATE_QUESTION_ID},
            "answer": {"question_id": COMPLETE_GATE_QUESTION_ID, "answer": answer}}


def test_operator_answer_to_gate_question_allows_completion():
    deferred = _incomplete_state(qa_history=[_gate_answer("defer methodologies and finish")])
    assert completion_override_allowed(deferred)
    assert complete_blocked_reason(deferred) is None

    kept = _incomplete_state(qa_history=[_gate_answer("continue testing")])
    assert not completion_override_allowed(kept)


def test_unrelated_question_answer_is_not_an_override():
    other = {"question": {"question": "creds?", "question_id": "123"},
             "answer": {"question_id": "123", "answer": "force complete"}}
    assert not completion_override_allowed(_incomplete_state(qa_history=[other]))


def _blocked_updates():
    return {"_decision": {"action": "use_tool", "tool_name": None}}


def test_escalation_counts_then_asks_operator(monkeypatch):
    from app.services.agent import orchestrator as orch

    monkeypatch.setattr(orch.settings, "AGENT_BLOCKED_COMPLETE_ESCALATE", 3)
    state = {"mode": "agent"}

    updates = _blocked_updates()
    _escalate_blocked_complete(state, updates, "dir_brute missing", "exploitation")
    assert updates["blocked_complete_count"] == 1
    assert "pending_question" not in updates

    state["blocked_complete_count"] = 2
    updates = _blocked_updates()
    _escalate_blocked_complete(state, updates, "dir_brute missing", "exploitation")
    question = updates["pending_question"]
    assert question["question_id"] == COMPLETE_GATE_QUESTION_ID
    assert "defer methodologies and finish" in question["options"]
    assert question["context"] == "dir_brute missing"
    assert updates["awaiting_user_question"] is True
    assert updates["_decision"]["action"] == "ask_user"
    assert updates["blocked_complete_count"] == 0


def test_escalation_disabled_and_pilot(monkeypatch):
    from app.services.agent import orchestrator as orch

    monkeypatch.setattr(orch.settings, "AGENT_BLOCKED_COMPLETE_ESCALATE", 0)
    updates = _blocked_updates()
    _escalate_blocked_complete({"blocked_complete_count": 9}, updates, "x", "informational")
    assert "pending_question" not in updates

    monkeypatch.setattr(orch.settings, "AGENT_BLOCKED_COMPLETE_ESCALATE", 1)
    updates = _blocked_updates()
    _escalate_blocked_complete({"mode": "pilot"}, updates, "x", "informational")
    assert "pending_question" not in updates
