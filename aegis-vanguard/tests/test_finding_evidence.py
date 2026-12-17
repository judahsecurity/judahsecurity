"""Evidence reaches the report, findings stay in one language, and a
confirmation suggests the cheap follow-up steps (ARTEX Juice Shop lessons)."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent import agents
from agent.output_language import drifted, is_off_language, language_directive
from agent.parallel_subagents import ParallelVulnPhase, _has_evidence
from agent.request_ledger import get_request_ledger
from reporter import PentestReporter


def _confirm():
    fn = agents.confirm_vulnerability_poc
    return getattr(fn, "__wrapped__", fn)


@pytest.fixture(autouse=True)
def fresh_bridge(monkeypatch):
    monkeypatch.delenv("ASM_API_URL", raising=False)
    monkeypatch.delenv("AEGIS_FINDINGS_SINK", raising=False)
    from asm_bridge import ASMBridge
    bridge = ASMBridge(api_url="", api_key="")
    monkeypatch.setattr(agents, "_get_bridge", lambda: bridge)
    return bridge


def _record(url, status, body):
    return get_request_ledger().record(
        "GET", url, {"Accept": "application/json"}, "", False,
        {"status": status, "headers": {"content-type": "application/json"}, "body": body},
    )["request_id"]


def test_medium_confirmation_without_evidence_is_rejected(fresh_bridge):
    out = json.loads(_confirm()(
        host="lab", finding_title="SQL injection in search", vuln_type="sqli",
        endpoint="/rest/products/search?q=", payload="' OR 1=1--",
    ))
    assert out["confirmed"] is False and out["error"] == "evidence_required"
    assert fresh_bridge.confirmed_findings == []


def test_ledger_ids_fill_request_response_and_control(fresh_bridge):
    proof = _record("http://lab/rest/products/search?q=%27))--", 200, '{"data":[56 rows]}')
    control = _record("http://lab/rest/products/search?q=%27))AND+1=0--", 200, '{"data":[]}')
    out = json.loads(_confirm()(
        host="lab", finding_title="SQL injection in product search", vuln_type="sqli",
        endpoint="/rest/products/search", payload="')) OR 1=1--",
        request_ids=proof, control_request_id=control,
    ))
    assert out["confirmed"] is True
    ev = out["evidence"]
    assert ev["request_ids"] == [proof]
    assert "GET http://lab/rest/products/search" in ev["request_raw"]
    assert "HTTP 200" in ev["response_snippet"] and "56 rows" in ev["response_snippet"]
    assert ev["has_control"] and "AND+1%3D0" in ev["control_request_raw"]
    # Follow-through: reuse the injection on other identities and siblings.
    assert any("other identities" in s for s in out["next_steps"])
    stored = fresh_bridge.confirmed_findings[0]
    assert stored["evidence_complete"] and stored["poc"]["control_request_id"] == control


def test_off_language_title_is_rejected():
    out = json.loads(_confirm()(
        host="lab", finding_title="产品搜索中的SQL注入", vuln_type="sqli",
        endpoint="/x", payload="'", request_raw="GET /x", response_snippet="HTTP 500",
    ))
    assert out["error"] == "wrong_language"


def test_language_helpers(monkeypatch):
    assert is_off_language("产品搜索中的SQL注入")
    assert not is_off_language("SQL injection in product search")
    assert drifted(["Basket IDOR", "购物篮越权访问"]) == ["购物篮越权访问"]
    monkeypatch.setenv("AEGIS_REPORT_LANGUAGE", "Japanese")
    assert "Japanese" in language_directive()
    assert not is_off_language("検索のSQLインジェクション")


def test_fan_in_keeps_evidence():
    payload = {
        "confirmed": True, "finding": "Basket IDOR", "poc_endpoint": "/rest/basket/2",
        "vuln_type": "idor", "evidence": {"request_raw": "GET /rest/basket/2", "response_snippet": "HTTP 200"},
    }
    result = type("R", (), {"messages": [{"role": "user", "content": [
        {"type": "tool_result", "content": json.dumps(payload)}]}]})()
    findings = ParallelVulnPhase._extract_findings(result)
    confirmed = [f for f in findings if f.get("source") == "confirm_vulnerability_poc"]
    assert confirmed and _has_evidence(confirmed[0])


def test_report_renders_evidence_and_flags_gaps():
    confirmed = [
        {"title": "Unsigned JWT accepted", "vuln_type": "jwt", "severity": "critical",
         "evidence_complete": True,
         "poc": {"endpoint": "/rest/user/whoami", "payload": "alg=none", "tool": "manual",
                 "request_raw": "GET /rest/user/whoami\nAuthorization: Bearer eyJ...",
                 "response_snippet": "HTTP 200 {\"email\":\"admin\"}",
                 "control_request_raw": "GET /rest/user/whoami", "control_response_snippet": "HTTP 401"}},
        {"title": "购物篮越权访问", "vuln_type": "idor", "severity": "medium",
         "evidence_complete": False, "poc": {"endpoint": "/rest/basket/2"}},
    ]
    md = PentestReporter("http://lab", "lab", "", {}, {}, {}, {}, {}, confirmed_findings=confirmed).generate()
    assert "## Confirmed Findings: Evidence" in md
    assert "**1/2** confirmed findings carry" in md
    assert "**Control response**" in md and "HTTP 401" in md
    assert "Evidence incomplete" in md
    assert "Language check" in md
