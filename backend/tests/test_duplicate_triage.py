"""Semantic duplicate triage for agent findings (E36): advisory, fail-open."""

import asyncio
import json
from types import SimpleNamespace

from langchain_core.messages import AIMessage

from app.core.config import settings
from app.services.agent import model_router
from app.services.agent.duplicate_triage import (
    FindingSummary,
    model_asker,
    parse_answer,
    summary_from_row,
    top_candidates,
    triage_duplicate,
    triage_note,
)

NEW = FindingSummary(id=None, title="IDOR on order lookup exposes other customers' orders",
                     description="GET /api/orders/{id} returns any order", target="https://shop.test/api/orders/42",
                     vulnerability_class="idor")
SAME = FindingSummary(id=7, title="Broken access control: orders readable across customers",
                      description="orders endpoint missing ownership check",
                      target="https://shop.test/api/orders", vulnerability_class="bola")
OTHER = FindingSummary(id=9, title="Reflected XSS in search", description="q parameter",
                       target="https://shop.test/search", vulnerability_class="xss")
CLOSED = FindingSummary(id=11, title="IDOR on order lookup", target="https://shop.test/api/orders",
                        status="resolved")


def _asker(answer, calls=None):
    async def ask(system, user):
        if calls is not None:
            calls.append(json.loads(user))
        if isinstance(answer, Exception):
            raise answer
        return answer
    return ask


def test_candidates_ranked_and_filtered():
    ranked = top_candidates(NEW, [OTHER, SAME, CLOSED], limit=5)
    assert [row.id for row, _ in ranked] == [7]   # xss below floor, resolved excluded


def test_likely_duplicate_above_threshold():
    calls = []
    record = asyncio.run(triage_duplicate(
        NEW, [SAME, OTHER], _asker('{"duplicate_of": 7, "confidence": 0.92, "reason": "same"}', calls),
        threshold=0.8, top_n=5, model="anthropic:haiku"))
    assert record["verdict"] == "likely_duplicate" and record["duplicate_of"] == 7
    assert record["advisory"] is True and record["model"] == "anthropic:haiku"
    assert calls[0]["existing_open_findings"][0]["id"] == 7
    assert "finding #7" in triage_note(record)


def test_low_confidence_is_distinct():
    record = asyncio.run(triage_duplicate(
        NEW, [SAME], _asker('{"duplicate_of": 7, "confidence": 0.5}'), threshold=0.8))
    assert record["verdict"] == "distinct" and record["duplicate_of"] is None
    assert record["model_answer"] == 7
    assert triage_note(record) == ""


def test_fail_open_on_model_error_bad_json_or_unknown_id():
    for answer in (RuntimeError("provider down"), "not json", '{"duplicate_of": 999, "confidence": 1}'):
        record = asyncio.run(triage_duplicate(NEW, [SAME], _asker(answer), threshold=0.8))
        assert record["verdict"] == "error"
        assert triage_note(record) == ""


def test_timeout_fails_open():
    async def slow(system, user):
        await asyncio.sleep(1)
        return "{}"
    record = asyncio.run(triage_duplicate(NEW, [SAME], slow, threshold=0.8, timeout=0.01))
    assert record["verdict"] == "error" and record["error"] == "TimeoutError"


def test_nothing_similar_means_no_model_call():
    calls = []
    assert asyncio.run(triage_duplicate(NEW, [OTHER], _asker("{}", calls))) is None
    assert calls == []


def test_parse_answer_null():
    assert parse_answer('```json\n{"duplicate_of": null, "confidence": 0.1}\n```', {1}) == (None, 0.1, "")


def test_summary_from_row():
    row = SimpleNamespace(id=3, title="t", description="d", affected_component="https://h/x",
                          status=SimpleNamespace(value="open"),
                          metadata_={"trace": {"vulnerability_class": "sqli"}})
    summary = summary_from_row(row)
    assert summary.status == "open" and summary.vulnerability_class == "sqli"


def test_model_asker_records_usage():
    class LLM:
        model = "claude-haiku-4-5"

        async def ainvoke(self, messages):
            return AIMessage(content='{"duplicate_of": null}',
                             usage_metadata={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15})

    sink = []
    text = asyncio.run(model_asker(LLM(), usage_sink=sink)("s", "u"))
    assert "duplicate_of" in text
    assert sink and sink[0]["agent"] == "finding_triage"


class _Query:
    def __init__(self, rows):
        self.rows = rows

    def filter(self, *a, **k):
        return self

    def order_by(self, *a, **k):
        return self

    def limit(self, *a, **k):
        return self

    def all(self):
        return self.rows


def test_manager_triage_is_flagged_and_fails_open(monkeypatch):
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager.__new__(ASMToolsManager)
    row = SimpleNamespace(id=7, title=SAME.title, description=SAME.description,
                          affected_component=SAME.target, status=SimpleNamespace(value="open"),
                          metadata_={})
    db = SimpleNamespace(query=lambda *_: _Query([row]))

    class LLM:
        model = "claude-haiku-4-5"

        async def ainvoke(self, messages):
            return AIMessage(content='{"duplicate_of": 7, "confidence": 0.95}')

    monkeypatch.setattr(model_router, "get_llm_for_task", lambda *a, **k: LLM())
    kwargs = dict(title=NEW.title, description=NEW.description, target=NEW.target,
                  component="", vulnerability_class="idor")

    monkeypatch.setattr(settings, "AGENT_FINDING_TRIAGE", False, raising=False)
    assert asyncio.run(manager._triage_new_finding(db, 1, 5, **kwargs)) is None

    monkeypatch.setattr(settings, "AGENT_FINDING_TRIAGE", True, raising=False)
    record = asyncio.run(manager._triage_new_finding(db, 1, 5, **kwargs))
    assert record["verdict"] == "likely_duplicate" and record["duplicate_of"] == 7

    def boom(*a, **k):
        raise RuntimeError("no key")

    monkeypatch.setattr(model_router, "get_llm_for_task", boom)
    assert asyncio.run(manager._triage_new_finding(db, 1, 5, **kwargs)) is None
