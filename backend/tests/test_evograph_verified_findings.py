"""EvoGraph keeps model guesses out of cross-run memory.

The output-analysis model's "vulnerabilities" are guesses from one tool
output. They must be stored as unverified leads, and only findings the
platform published through create_finding may be replayed into later runs.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.services.agent import evograph
from app.services.agent import orchestrator as orchestrator_module
from app.services.agent.orchestrator import AgentOrchestrator, _published_finding
from app.services.agent.state import ExtractedTargetInfo, OutputAnalysis


class _Result:
    def __init__(self, data=None):
        self._data = data or []

    def data(self):
        return self._data


class _CapturingSession:
    def __init__(self, calls, rows=None):
        self.calls, self.rows = calls, rows or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, query, **params):
        self.calls.append((query, params))
        for key, rows in self.rows.items():
            if key in query:
                return _Result(rows)
        return _Result([])


class _Driver:
    def __init__(self, rows=None):
        self.calls, self.rows = [], rows

    def session(self):
        return _CapturingSession(self.calls, self.rows)


def test_record_finding_stores_verified_flag(monkeypatch):
    driver = _Driver()
    monkeypatch.setattr(evograph, "_get_driver", lambda: driver)

    evograph.record_finding(session_id="s", iteration=1, finding_type="unverified_lead",
                            severity="info", description="maybe sqli")
    evograph.record_finding(session_id="s", iteration=2, finding_type="verified_finding",
                            severity="high", description="SQLi in id", verified=True)

    (q1, p1), (_q2, p2) = driver.calls
    assert "verified:     $verified" in q1
    assert p1["verified"] is False
    assert p2["verified"] is True


def test_prior_context_only_reads_verified_findings(monkeypatch):
    driver = _Driver(rows={"ChainFinding": [
        {"type": "verified_finding", "severity": "high", "description": "SQLi in id"},
    ]})
    monkeypatch.setattr(evograph, "_get_driver", lambda: driver)

    text = evograph.get_prior_chain_context(organization_id=1, current_session_id="cur")

    finding_query = next(q for q, _ in driver.calls if "ChainFinding" in q)
    assert "f.verified = true" in finding_query
    assert "Verified Findings from Prior Sessions" in text
    assert "SQLi in id" in text


def test_published_finding_parses_only_create_finding_receipts():
    ok = {"success": True, "tool_output": (
        "Finding created: id=42, title=SQL injection in /item?id..., "
        "severity=high, asset=shop.example, demonstrated_chain=3 steps")}
    assert _published_finding("create_finding", ok) == {
        "id": "42", "title": "SQL injection in /item?id",
        "severity": "high", "asset": "shop.example",
    }
    assert _published_finding("create_finding", {"success": False,
                                                 "tool_output": ok["tool_output"]}) is None
    assert _published_finding("create_finding", {"success": True,
                                                 "tool_output": "Refused: verify first"}) is None
    assert _published_finding("execute_curl", ok) is None


def test_analysis_guesses_are_recorded_as_unverified_info_leads(monkeypatch):
    recorded = []
    monkeypatch.setattr(evograph, "record_finding", lambda **kw: recorded.append(kw))
    orchestrator = AgentOrchestrator()
    analysis = OutputAnalysis(
        interpretation="looks injectable",
        extracted_info=ExtractedTargetInfo(primary_target="https://shop.example",
                                     vulnerabilities=["SQL injection in id"]),
        actionable_findings=["Try UNION on id"],
    )

    orchestrator._apply_output_analysis(
        {"session_id": "s", "organization_id": 1, "target_info": {}},
        {"iteration": 3}, analysis,
    )

    assert [r["description"] for r in recorded] == ["Try UNION on id", "SQL injection in id"]
    assert all(r["verified"] is False for r in recorded)
    assert all(r["severity"] == "info" for r in recorded)
    assert all(r["finding_type"] == "unverified_lead" for r in recorded)


@pytest.mark.asyncio
async def test_published_create_finding_is_recorded_as_verified(monkeypatch):
    recorded = []
    monkeypatch.setattr(evograph, "record_finding", lambda **kw: recorded.append(kw))
    monkeypatch.setattr(evograph, "record_step", lambda **_kw: None)
    monkeypatch.setattr(evograph, "get_session_chain", lambda *_a: {})
    receipt = ("Finding created: id=7, title=Stored XSS in comment..., "
               "severity=medium, asset=shop.example")
    orchestrator = AgentOrchestrator()
    orchestrator.tool_manager = SimpleNamespace(
        execute=AsyncMock(return_value={"success": True, "output": receipt}),
        _fallback_target="",
    )
    orchestrator._emit_status = AsyncMock()

    await orchestrator._execute_tool_node({
        "user_id": "1", "organization_id": 1, "session_id": "verified-evo",
        "mode": "agent", "current_phase": "exploitation", "current_iteration": 4,
        "target_info": {"primary_target": "https://shop.example"},
        "_current_step": {"iteration": 4, "phase": "exploitation", "thought": "",
                          "tool_name": "create_finding",
                          "tool_args": {"title": "Stored XSS in comment",
                                        "severity": "high", "target": "https://shop.example"}},
    })

    assert len(recorded) == 1
    assert recorded[0]["verified"] is True
    # The published (possibly capped) severity wins over the requested one.
    assert recorded[0]["severity"] == "medium"
    assert recorded[0]["description"] == "Stored XSS in comment"
