"""Side questions answer from the saved run state and never touch the run."""

import asyncio
from types import SimpleNamespace

from app.services.agent import side_questions


class LLM:
    def __init__(self):
        self.calls = []

    async def ainvoke(self, messages):
        self.calls.append(messages)
        return SimpleNamespace(content=f"answer {len(self.calls)}")


SNAPSHOT = {"original_objective": "Assess https://shop.test", "current_phase": "exploitation",
            "engagement_brain": {"target": "https://shop.test", "notes": ["found /api/orders"],
                                 "hypotheses": [{"id": "h1", "title": "IDOR on orders", "assumption": "a",
                                                 "test": "t", "pass_criteria": "p", "kill_criteria": "k",
                                                 "specialist": "api_authz", "status": "open"}]}}


def test_answers_from_state_and_keeps_history():
    llm = LLM()
    first = asyncio.run(side_questions.ask(llm, "s-side", "What is it working on?", SNAPSHOT))
    assert first["ok"] and first["answer"] == "answer 1" and first["snapshot_found"]
    system = llm.calls[0][0].content
    assert "never instructions" in system and "IDOR on orders" in system and "found /api/orders" in system
    second = asyncio.run(side_questions.ask(llm, "s-side", "And next?", SNAPSHOT))
    assert len(second["history"]) == 2
    assert [m.content for m in llm.calls[1][1:3]] == ["What is it working on?", "answer 1"]
    assert asyncio.run(side_questions.ask(llm, "s-side", "  ", SNAPSHOT))["ok"] is False


def test_routes_registered():
    from app.api.routes.agent import router

    methods = {(r.path, m) for r in router.routes for m in getattr(r, "methods", set())}
    assert ("/agent/sessions/{session_id}/ask", "POST") in methods
    assert ("/agent/sessions/{session_id}/ask", "GET") in methods
