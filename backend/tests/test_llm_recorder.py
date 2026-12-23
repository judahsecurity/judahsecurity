"""Opt-in LLM wire recorder: redacted, per session, off by default."""

import gzip
import json
from types import SimpleNamespace

from langchain_core.messages import HumanMessage, SystemMessage

from app.services.agent import llm_recorder


def test_off_by_default():
    assert llm_recorder.enabled() is False
    assert llm_recorder.record("s", "k", "m", []) is None


def test_records_redacted_calls(monkeypatch, tmp_path):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_LLM_RECORD", True)
    monkeypatch.setattr(settings, "AGENT_LLM_RECORD_DIR", str(tmp_path))
    path = llm_recorder.record(
        "sess/1", "agent_planner", "anthropic:claude",
        [SystemMessage(content="rules"),
         HumanMessage(content="Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456")],
        SimpleNamespace(content="next step"))
    assert path and "sess_1" in path
    with gzip.open(path, "rt") as handle:
        data = json.load(handle)
    assert data["kind"] == "agent_planner" and data["response"] == "next step"
    assert [m["role"] for m in data["messages"]] == ["system", "human"]
    assert "abcdefghijklmnopqrstuvwxyz123456" not in json.dumps(data)
