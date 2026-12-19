"""Phase 7e: oracle severity cap, measured impact, scanner failures, guidance."""
import pytest

from app.services.agent.finding_gate import (
    cap_standalone_oracle_severity,
    normalize_measured_impact,
    standalone_oracle_class,
)
from app.services.agent.tester_loop import normalized_tools_run, scanner_run_failed


@pytest.mark.parametrize("title,cls", [
    ("Username enumeration via login error messages", "user_enumeration"),
    ("Account existence oracle on /api/reset", "user_enumeration"),
    ("Email enumeration in signup", "user_enumeration"),
    ("Timing side-channel reveals valid usernames", "timing_oracle"),
    ("Permissive CORS policy reflects arbitrary Origin", "permissive_cors"),
    ("SQL injection in /search", ""),
    ("IDOR on /api/orders/{id}", ""),
])
def test_oracle_classes(title, cls):
    assert standalone_oracle_class(title) == cls


def test_oracle_capped_unless_chained():
    assert cap_standalone_oracle_severity("Username enumeration", "medium") == \
        ("low", True, "user_enumeration")
    assert cap_standalone_oracle_severity("Username enumeration", "high", "account_takeover") == \
        ("high", False, "user_enumeration")
    assert cap_standalone_oracle_severity(
        "CORS misconfiguration", "high", {"outcome": "mass_data_exposure", "evidence": "e1"}) == \
        ("high", False, "permissive_cors")
    assert cap_standalone_oracle_severity("CORS misconfiguration", "high", "bad") == \
        ("low", True, "permissive_cors")
    # Already low, or not an oracle: untouched.
    assert cap_standalone_oracle_severity("Username enumeration", "low") == \
        ("low", False, "user_enumeration")
    assert cap_standalone_oracle_severity("Stored XSS", "high") == ("high", False, "")


def test_oracle_cap_can_be_disabled(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_ORACLE_SEVERITY_CAP", False)
    assert cap_standalone_oracle_severity("Username enumeration", "medium")[:2] == ("medium", False)


def test_measured_impact():
    assert normalize_measured_impact("") is None
    assert normalize_measured_impact("3 of 20 payloads returned other-tenant rows") == \
        {"text": "3 of 20 payloads returned other-tenant rows", "measured": True}
    assert normalize_measured_impact("412 records exposed")["measured"] is True
    assert normalize_measured_impact("attacker can dump the table")["measured"] is False


def test_failed_scanner_runs_do_not_count_as_coverage():
    trace = [
        {"tool_name": "execute_nmap", "success": True,
         "tool_output": "You requested a scan type which requires root privileges.\nQUITTING!"},
        {"tool_name": "execute_ffuf", "success": True,
         "tool_output": "flag provided but not defined: -bogus"},
        {"tool_name": "execute_feroxbuster", "success": True,
         "tool_output": "200 GET /admin\n301 GET /assets"},
        {"tool_name": "execute_curl", "success": True,
         "tool_output": "Traceback (most recent call last): target page"},
    ]
    assert scanner_run_failed(trace[0]) and scanner_run_failed(trace[1])
    assert not scanner_run_failed(trace[2]) and not scanner_run_failed(trace[3])
    names = normalized_tools_run(trace)
    assert "execute_nmap" not in names and "execute_ffuf" not in names
    assert {"execute_feroxbuster", "execute_curl"} <= names


def test_guidance_reaches_commander_and_specialists():
    from app.services.agent import fireteam_service
    from app.services.agent.prompts import FINDING_QUALITY_GUIDANCE, REACT_SYSTEM_PROMPT

    assert "chains_into" in FINDING_QUALITY_GUIDANCE
    assert "at most three objects" in FINDING_QUALITY_GUIDANCE
    assert "FINDING_QUALITY_GUIDANCE" in open(fireteam_service.__file__).read()
    # Kept out of the commander template, which has its own size limit.
    assert "chains_into" not in REACT_SYSTEM_PROMPT


@pytest.mark.asyncio
async def test_create_finding_applies_the_cap_before_filing(monkeypatch):
    """The cap runs after the publish gate and before the proof/DB steps."""
    from app.services.agent import finding_evidence, independent_verify, tools

    seen = {}
    monkeypatch.setattr(tools, "get_tenant_context", lambda: (1, 1))
    monkeypatch.setattr(independent_verify, "finding_publish_allowed",
                        lambda *a, **k: seen.setdefault("gate", k["severity"]) and (True, "ok"))

    def stop(meta, *, target, severity, verification_level, exempt):
        seen["filed"] = severity
        return "stopped before db"

    monkeypatch.setattr(finding_evidence, "missing_required_proof", stop)
    manager = tools.ASMToolsManager()
    out = await manager.create_finding(
        title="Username enumeration on /login", description="different errors",
        severity="medium", target="https://a.example.com/login")
    assert out == "stopped before db"
    assert seen == {"gate": "medium", "filed": "low"}

    seen.clear()
    await manager.create_finding(
        title="Username enumeration on /login", description="leads to takeover",
        severity="medium", target="https://a.example.com/login",
        chains_into="account_takeover")
    assert seen["filed"] == "medium"
