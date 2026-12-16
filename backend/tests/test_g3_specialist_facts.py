"""G3: specialists' record_fact (AGENT_SPECIALIST_FACTS), server-set specialist origin."""

import asyncio
import json

from app.core.config import settings
from app.services.agent import fact_store, fireteam_service
from tests.test_engine_memory_tools import _ctx, factory  # noqa: F401  (fixture)


def test_flag_off_adds_nothing(monkeypatch):
    # On by default in the ARTEX profile (test_l1_artex_profile.py); off here.
    monkeypatch.setattr(settings, "AGENT_SPECIALIST_FACTS", False)
    tools = ["execute_curl"]
    assert fireteam_service._with_specialist_facts(tools) == "" and tools == ["execute_curl"]


def test_flag_on_adds_record_fact_once(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SPECIALIST_FACTS", True)
    tools = ["execute_curl"]
    guidance = fireteam_service._with_specialist_facts(tools)
    assert tools == ["execute_curl", "record_fact"] and "observation_scope" in guidance
    assert fireteam_service._with_specialist_facts(tools) == "" and tools.count("record_fact") == 1


def test_specialist_fact_origin_is_server_set(factory):  # noqa: F811
    from app.services.agent import specialist_control
    from app.services.agent.tools import ASMToolsManager

    async def _go():
        _ctx("s-sf")
        manager = ASMToolsManager()
        handle = specialist_control.SpecialistHandle(id="h", session_id="s-sf", organization_id=7,
                                                     specialist="sqli")
        token = specialist_control.current_handle.set(handle)
        try:
            # The model cannot claim another origin: extra arguments are ignored.
            ok = json.loads(await manager.record_fact(
                summary="search param reflects quotes unescaped", source="target_response",
                outcome="positive", origin="human", origin_detail="operator",
                observation_scope={"host": "a.test", "path": "/search", "method": "GET"}))
            negative = json.loads(await manager.record_fact(
                summary="no SQL error on id", source="target_response", outcome="negative",
                observation_scope={"path": "/item"}))
            bad_scope = json.loads(await manager.record_fact(
                summary="x", source="tool_output", observation_scope={"cookie": "secret"}))
        finally:
            specialist_control.current_handle.reset(token)
        return ok, negative, bad_scope

    ok, negative, bad_scope = asyncio.run(_go())
    assert ok["ok"] and negative["ok"] and negative["results"][0]["warnings"]
    assert bad_scope["ok"] is False
    facts = {f["summary"]: f for f in fact_store.list_facts(7, "s-sf")}
    fact = facts["search param reflects quotes unescaped"]
    assert fact["origin"] == "specialist" and fact.get("origin_detail") == "sqli"
