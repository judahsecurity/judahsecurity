"""AGENT_CHECKPOINTER: in-memory default, Postgres checkpoints that survive a restart.

The Postgres tests need a database and are skipped unless
``AGENT_TEST_POSTGRES_URL`` is set, e.g.
``AGENT_TEST_POSTGRES_URL=postgresql://postgres@127.0.0.1:5432/ckpt_test``.
They create LangGraph's checkpoint tables in that database.
"""

import asyncio
import logging
import os
import uuid

import pytest
from langchain_core.messages import HumanMessage
from langgraph.checkpoint.memory import MemorySaver
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.db.url import libpq_database_url
from app.services.agent import checkpointer as ckpt
from app.services.agent import orchestrator as orch_module
from app.services.agent.orchestrator import AgentOrchestrator

POSTGRES_URL = os.environ.get("AGENT_TEST_POSTGRES_URL")
needs_postgres = pytest.mark.skipif(
    not POSTGRES_URL, reason="set AGENT_TEST_POSTGRES_URL to run Postgres checkpointer tests",
)


@pytest.fixture(autouse=True)
def _fresh_checkpointer_module(monkeypatch):
    """Each test starts as a freshly started process would."""
    monkeypatch.setattr(ckpt, "_saver", None)
    monkeypatch.setattr(ckpt, "_pool", None)
    monkeypatch.setattr(ckpt, "_failed", False)
    monkeypatch.setattr(ckpt, "_lock", None)
    monkeypatch.setattr(ckpt, "_memory", MemorySaver())


# ---------------------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------------------


def test_setting_defaults_to_memory_and_rejects_unknown_values():
    assert Settings.model_fields["AGENT_CHECKPOINTER"].default == "memory"
    assert Settings(AGENT_CHECKPOINTER=" Postgres ").AGENT_CHECKPOINTER == "postgres"
    with pytest.raises(ValidationError):
        Settings(AGENT_CHECKPOINTER="redis")


def test_libpq_url_drops_sqlalchemy_driver():
    assert libpq_database_url("postgresql+psycopg2://u:p@db:5432/asm") == "postgresql://u:p@db:5432/asm"
    assert libpq_database_url("postgresql://u:p@db/asm") == "postgresql://u:p@db/asm"
    assert libpq_database_url("sqlite:///x.db") == "sqlite:///x.db"


def test_memory_setting_never_touches_postgres(monkeypatch):
    async def must_not_connect(_url):
        raise AssertionError("memory checkpointer must not connect to Postgres")

    monkeypatch.setattr(settings, "AGENT_CHECKPOINTER", "memory")
    monkeypatch.setattr(ckpt, "open_postgres_checkpointer", must_not_connect)
    saver = asyncio.run(ckpt.init_checkpointer())
    assert isinstance(saver, MemorySaver)
    assert ckpt.active_backend() == "memory"

    orchestrator = AgentOrchestrator()
    orchestrator._build_graph()
    assert orchestrator.graph.checkpointer is saver


def test_postgres_setting_opens_once_and_graph_compiles_with_it(monkeypatch):
    opened = []
    sentinel = MemorySaver()  # stands in for the Postgres saver

    async def fake_open(url):
        opened.append(url)
        return sentinel, None

    monkeypatch.setattr(settings, "AGENT_CHECKPOINTER", "postgres")
    monkeypatch.setattr(settings, "DATABASE_URL", "postgresql+psycopg2://u:p@db:5432/asm")
    monkeypatch.setattr(ckpt, "open_postgres_checkpointer", fake_open)

    async def scenario():
        first = await ckpt.init_checkpointer()
        second = await ckpt.init_checkpointer()
        return first, second

    first, second = asyncio.run(scenario())
    assert first is sentinel and second is sentinel
    assert opened == ["postgresql+psycopg2://u:p@db:5432/asm"]
    assert ckpt.active_backend() == "postgres"

    orchestrator = AgentOrchestrator()
    orchestrator._build_graph()
    assert orchestrator.graph.checkpointer is sentinel


def test_orchestrator_initialize_sets_up_checkpointer_before_compiling(monkeypatch):
    order = []

    async def fake_init():
        order.append("init_checkpointer")
        return MemorySaver()

    monkeypatch.setattr(ckpt, "init_checkpointer", fake_init)
    monkeypatch.setattr("app.services.agent.model_router.global_runtime_model_spec", lambda: object())
    orchestrator = AgentOrchestrator()
    monkeypatch.setattr(orchestrator, "_setup_llm", lambda: None)
    monkeypatch.setattr(orchestrator, "_setup_tools", lambda: None)
    monkeypatch.setattr(orchestrator, "_build_graph", lambda: order.append("build_graph"))
    asyncio.run(orchestrator.initialize())
    assert order == ["init_checkpointer", "build_graph"]


def test_postgres_failure_falls_back_to_memory_without_retrying(monkeypatch, caplog):
    attempts = []

    async def broken_open(_url):
        attempts.append(1)
        raise OSError("connection refused")

    monkeypatch.setattr(settings, "AGENT_CHECKPOINTER", "postgres")
    monkeypatch.setattr(ckpt, "open_postgres_checkpointer", broken_open)

    async def scenario():
        await ckpt.init_checkpointer()
        return await ckpt.init_checkpointer()

    with caplog.at_level(logging.ERROR, logger=ckpt.logger.name):
        saver = asyncio.run(scenario())
    assert isinstance(saver, MemorySaver)
    assert ckpt.active_backend() == "memory"
    assert attempts == [1]
    assert "falling back to in-memory" in caplog.text


# ---------------------------------------------------------------------------
# Postgres: interrupted runs resume in a fresh orchestrator after a "restart"
# ---------------------------------------------------------------------------


class ScriptedOrchestrator(AgentOrchestrator):
    """The real graph, routing and approval/question nodes; scripted LLM and tools.

    Script: probe tool -> request phase transition (approval) -> ask a question
    -> complete. ``tool_gate`` lets a test hold the tool call open so the run can
    be interrupted while it is in flight.
    """

    def __init__(self, tool_gate=None):
        super().__init__()
        self.calls = []
        self.tool_gate = tool_gate
        self._initialized = True

    async def _initialize_node(self, state, config=None):
        self.calls.append("initialize")
        if state.get("user_approval_response") and state.get("phase_transition_pending"):
            return {}
        if state.get("user_question_answer") and state.get("pending_question"):
            return {}
        return {
            "current_iteration": 0,
            "max_iterations": 20,
            "current_phase": "informational",
            "phase_history": [{"phase": "informational"}],
            "execution_trace": [],
            "qa_history": [],
            "task_complete": False,
            # Tool output can carry NUL into string channels; Postgres jsonb
            # rejects it, so the saver strips it.
            "kickoff_brief": "robots.txt\x00 Disallow: /admin",
        }

    async def _think_node(self, state, config=None):
        iteration = state.get("current_iteration", 0) + 1
        self.calls.append(f"think:{iteration}")
        update = {"current_iteration": iteration}
        trace = state.get("execution_trace") or []
        if not trace:
            update["_decision"] = {"action": "use_tool", "tool_name": "probe"}
        elif state.get("current_phase") == "informational":
            update["_decision"] = {"action": "transition_phase"}
            update["phase_transition_pending"] = {
                "from_phase": "informational", "to_phase": "exploitation",
                "reason": "probe found an admin panel",
            }
        elif not state.get("qa_history"):
            update["_decision"] = {"action": "ask_user"}
            update["pending_question"] = {
                "question_id": "q1", "question": "Which account should be tested?",
                "context": "", "format": "text",
            }
        else:
            update["_decision"] = {"action": "complete"}
            update["task_complete"] = True
            update["completion_reason"] = "done"
        return update

    async def _execute_tool_node(self, state, config=None):
        self.calls.append("execute_tool")
        if self.tool_gate is not None:
            await self.tool_gate.wait()
        trace = list(state.get("execution_trace") or [])
        trace.append({"tool_name": "probe", "tool_output": "admin panel at /admin"})
        return {"execution_trace": trace}

    async def _analyze_output_node(self, state, config=None):
        self.calls.append("analyze_output")
        return {}

    # The real approval/question nodes, recorded.
    async def _await_approval_node(self, state, config=None):
        self.calls.append("await_approval")
        return await super()._await_approval_node(state, config)

    async def _process_approval_node(self, state, config=None):
        self.calls.append("process_approval")
        return await super()._process_approval_node(state, config)

    async def _await_question_node(self, state, config=None):
        self.calls.append("await_question")
        return await super()._await_question_node(state, config)

    async def _process_answer_node(self, state, config=None):
        self.calls.append("process_answer")
        return await super()._process_answer_node(state, config)

    async def _generate_response_node(self, state, config=None):
        from langchain_core.messages import AIMessage

        self.calls.append("generate_response")
        return {"messages": [AIMessage(content="Assessment complete.")], "task_complete": True}


async def _restart():
    """Drop every in-process checkpointer object and open a new pool, as a restart would."""
    await ckpt.close_checkpointer()
    return await ckpt.init_checkpointer()


@pytest.fixture
def postgres_settings(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CHECKPOINTER", "postgres")
    monkeypatch.setattr(settings, "DATABASE_URL", POSTGRES_URL)

    # The resume methods record runs in the action ledger and re-arm pilot
    # policy from the app database; neither is under test here.
    import app.services.agent.action_ledger as ledger

    monkeypatch.setattr(ledger, "start_run", lambda **kw: uuid.uuid4().hex)
    monkeypatch.setattr(ledger, "finish_run", lambda *a, **kw: None)

    async def no_background(_run_id):
        return None

    monkeypatch.setattr(orch_module, "_cancel_background_executions", no_background)

    async def no_pilot(self, config, organization_id, session_id):
        return None

    monkeypatch.setattr(AgentOrchestrator, "_arm_autonomous_from_state", no_pilot)
    monkeypatch.setattr(AgentOrchestrator, "_persist_palace_brain", lambda *a, **kw: None)


@needs_postgres
def test_interrupted_run_resumes_from_postgres_after_restart(postgres_settings):
    session_id = f"ckpt-test-{uuid.uuid4().hex}"
    config = {"configurable": {"thread_id": session_id}}

    async def scenario():
        # --- process 1: start a run and kill it while the tool is running ---
        saver = await ckpt.init_checkpointer()
        assert ckpt.active_backend() == "postgres"
        first = ScriptedOrchestrator(tool_gate=asyncio.Event())  # gate never opens
        first._build_graph()
        run = asyncio.create_task(first.graph.ainvoke({
            "messages": [HumanMessage(content="assess https://app.example")],
            "user_id": "7", "organization_id": 1, "session_id": session_id, "mode": "agent",
        }, config))
        # Wait until the checkpoint before the tool call is in Postgres.
        for _ in range(200):
            snap = await saver.aget_tuple(config)
            if snap and snap.checkpoint["channel_values"].get("current_iteration") == 1:
                break
            await asyncio.sleep(0.02)
        else:
            raise AssertionError("checkpoint before execute_tool was never written")
        run.cancel()
        with pytest.raises(asyncio.CancelledError):
            await run
        assert first.calls == ["initialize", "think:1", "execute_tool"]

        # --- process 2: a fresh orchestrator continues from that checkpoint ---
        await _restart()
        second = ScriptedOrchestrator()
        second._build_graph()
        snap = await second.graph.aget_state(config)
        assert snap.next == ("execute_tool",)
        assert snap.values["kickoff_brief"] == "robots.txt Disallow: /admin"
        paused = await second.graph.ainvoke(None, config)
        # No re-initialize and no repeated think:1: it resumed, it did not restart.
        assert second.calls == ["execute_tool", "analyze_output", "think:2", "await_approval"]
        assert paused["awaiting_user_approval"] is True
        assert paused["phase_transition_pending"]["to_phase"] == "exploitation"

        # --- process 3: approval arrives after another restart ---
        await _restart()
        third = ScriptedOrchestrator()
        third._build_graph()
        response = await third.resume_after_approval(
            session_id=session_id, user_id="7", organization_id=1, decision="approve",
        )
        assert response.error is None
        assert response.awaiting_question is True
        assert response.question_request["question_id"] == "q1"
        assert response.current_phase == "exploitation"
        assert third.calls == [
            "initialize", "process_approval", "think:3", "await_question",
        ]

        # --- process 4: the answer arrives after another restart ---
        await _restart()
        fourth = ScriptedOrchestrator()
        fourth._build_graph()
        response = await fourth.resume_after_answer(
            session_id=session_id, user_id="7", organization_id=1, answer="alice@example.com",
        )
        assert response.error is None
        assert response.task_complete is True
        assert response.answer == "Assessment complete."
        assert fourth.calls == [
            "initialize", "process_answer", "think:4", "generate_response",
        ]
        final = (await fourth.graph.aget_state(config)).values
        assert final["qa_history"][0]["answer"]["answer"] == "alice@example.com"
        assert [step["tool_name"] for step in final["execution_trace"]] == ["probe"]
        await ckpt.close_checkpointer()

    asyncio.run(scenario())


@needs_postgres
def test_postgres_setup_is_idempotent(postgres_settings):
    async def scenario():
        for _ in range(2):
            saver, pool = await ckpt.open_postgres_checkpointer(POSTGRES_URL)
            assert saver is not None
            await pool.close()

    asyncio.run(scenario())
