"""Agent workflow plans: normalize, compile to a runnable graph, draft via LLM."""

import json

import pytest

from app.services.workflow.dag import topological_levels
from app.services.workflow.plan import PlanError, compile_plan, draft_plan, normalize_plan


def _plan():
    return {
        "title": "Exposure to ticket",
        "summary": "Find live exposures and route them to owners.",
        "inputs": [{"name": "domain", "type": "STRING"}],
        "steps": [
            {"title": "Discover", "tool_id": "subfinder_discovery", "role": "Recon"},
            {"title": "Probe", "tool_id": "http_probe"},
            {"title": "Scan", "tool_id": "nuclei", "params": {"severity": "critical", "bogus": 1}},
            {
                "title": "Open tickets in the right alerting platform",
                "tool_id": None,
                "role": "The Fixer",
                "tools": ["Jira MCP", "ServiceNow MCP"],
                "inputs": ["findings", "asset registry"],
                "outputs": ["tickets[]"],
                "action": "Open tickets in Jira / ServiceNow",
            },
        ],
    }


def test_normalize_uses_catalog_ports_and_drops_unknown_params():
    plan = normalize_plan(_plan())
    discover, probe, scan, fixer = plan["steps"]
    assert discover["inputs"] == ["domain", "domains"]
    assert probe["outputs"] == ["urls", "hosts"]
    assert scan["params"] == {"severity": "critical"}
    assert scan["tools"][0] == "Nuclei Scan"
    assert fixer["tool_id"] is None
    assert fixer["inputs"] == ["findings", "asset_registry"]
    assert fixer["outputs"] == ["tickets"]
    # Consumed but never produced → becomes a workflow input.
    assert [p["name"] for p in plan["inputs"]] == ["domain", "asset_registry"]


def test_unknown_tool_id_becomes_manual_step():
    raw = {"steps": [{"title": "Pwn", "tool_id": "rm_rf", "inputs": ["x"], "outputs": ["y"]}]}
    plan = normalize_plan(raw)
    assert plan["steps"][0]["tool_id"] is None
    graph, _, warnings = compile_plan(plan)
    assert [n["type"] for n in graph["nodes"]] == ["primitive", "manual"]
    assert any("manual step" in w for w in warnings)


def test_compile_wires_ports_in_order_and_is_runnable():
    plan = normalize_plan(_plan())
    graph, input_ports, warnings = compile_plan(plan)
    edges = {(e["source"], e["sourceHandle"], e["target"], e["targetHandle"]) for e in graph["edges"]}
    assert ("in_domain", "domain", "s1", "domain") in edges
    assert ("s1", "hosts", "s2", "hosts") in edges
    assert ("s2", "urls", "s3", "urls") in edges
    assert ("s2", "hosts", "s3", "hosts") in edges
    assert ("s3", "findings", "s4", "findings") in edges
    assert ("in_asset_registry", "asset_registry", "s4", "asset_registry") in edges
    assert [p["name"] for p in input_ports] == ["domain", "asset_registry"]
    levels = topological_levels(graph)
    assert levels[-1] == ["s4"]
    assert len(warnings) == 1  # only the manual-step notice


def test_rejects_empty_plan():
    with pytest.raises(PlanError):
        normalize_plan({"steps": []})
    with pytest.raises(PlanError):
        normalize_plan("nope")


class _FakeLLM:
    def __init__(self, text):
        self.text = text
        self.messages = None

    def invoke(self, messages):
        self.messages = messages

        class R:
            content = self.text

        return R()


def test_draft_plan_parses_fenced_json_and_lists_catalog():
    llm = _FakeLLM("Here you go:\n```json\n" + json.dumps(_plan()) + "\n```")
    plan = draft_plan(None, 1, "turn exposures into tickets", llm=llm)
    assert len(plan["steps"]) == 4
    assert "http_probe" in llm.messages[0].content


def test_draft_plan_rejects_non_json():
    with pytest.raises(PlanError):
        draft_plan(None, 1, "anything", llm=_FakeLLM("I cannot help"))
