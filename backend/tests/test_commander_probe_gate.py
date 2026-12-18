"""Commander gate: no kickoff-duplicate recon, exploit probes go to specialists."""
import pytest

from app.services.agent import recon_workers
from app.services.agent.commander_probe_gate import (
    check_commander_call,
    host_key,
    target_hosts,
)
from app.services.agent.tester_loop import normalized_tools_run

SID = "gate-test-session"


def _stream(kind: str, url: str, status: str) -> None:
    rec = recon_workers.WorkerRecord(id=f"{kind}-{status}", kind=kind, url=url)
    rec.status = status
    recon_workers._registry.setdefault(SID, {})[rec.id] = rec


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    recon_workers._registry.pop(SID, None)
    monkeypatch.delenv("AGENT_COMMANDER_RECON_DEDUP", raising=False)
    monkeypatch.delenv("AGENT_COMMANDER_PROBE_GATE", raising=False)
    yield
    recon_workers._registry.pop(SID, None)


def test_host_key_drops_default_port_only():
    assert host_key("https://Example.com:443/x") == "example.com"
    assert host_key("https://example.com:8443") == "example.com:8443"
    assert host_key("example.com") == "example.com"


def test_target_hosts_reads_urls_and_bare_hosts_not_files():
    assert target_hosts({"args": "-u https://a.example.com -json -o out.json"}) == {"a.example.com"}
    assert target_hosts({"args": "-d example.com -silent"}) == {"example.com"}
    assert target_hosts({"args": "-l hosts.txt -json"}) is None
    assert target_hosts({"args": "-json -tech-detect"}) is None


@pytest.mark.parametrize("status", ["running", "completed", "queued"])
def test_refuses_httpx_covered_by_kickoff_stream(status):
    _stream("httpx_tech", "https://app.example.com", status)
    verdict = check_commander_call(
        "execute_httpx", {"args": "-u https://app.example.com -json -tech-detect"},
        session_id=SID,
    )
    assert verdict and verdict.rule == "kickoff_duplicate"
    assert "httpx_tech" in verdict.message


def test_allows_failed_stream_other_host_port_and_list_input():
    _stream("httpx_tech", "https://app.example.com", "failed")
    assert check_commander_call("execute_httpx", {"args": "-u https://app.example.com"},
                                session_id=SID) is None
    _stream("waf_probe", "https://app.example.com", "completed")
    assert check_commander_call("execute_wafw00f", {"args": "-a https://other.example.com"},
                                session_id=SID) is None
    assert check_commander_call("execute_wafw00f", {"args": "-a https://app.example.com:8443"},
                                session_id=SID) is None
    assert check_commander_call("execute_wafw00f", {"args": "-a https://app.example.com"},
                                session_id=SID).rule == "kickoff_duplicate"
    assert check_commander_call("execute_wafw00f", {"args": "-i targets.txt"},
                                session_id=SID) is None


def test_mixed_hosts_run_when_any_host_is_uncovered():
    _stream("whatweb", "https://app.example.com", "completed")
    assert check_commander_call(
        "execute_whatweb", {"args": "https://app.example.com https://api.example.com"},
        session_id=SID) is None


def test_pilot_mode_is_not_gated():
    _stream("httpx_tech", "https://app.example.com", "completed")
    args = {"args": "-u https://app.example.com"}
    assert check_commander_call("execute_httpx", args, session_id=SID, mode="pilot") is None


def test_recon_dedup_can_be_disabled(monkeypatch):
    monkeypatch.setenv("AGENT_COMMANDER_RECON_DEDUP", "false")
    _stream("httpx_tech", "https://app.example.com", "completed")
    assert check_commander_call("execute_httpx", {"args": "-u https://app.example.com"},
                                session_id=SID) is None


BRAIN = {"hypotheses": [{"id": "h1", "status": "open"}, {"id": "h2", "status": "killed"}]}


def test_hunt_probe_shadow_by_default_logs_only(caplog):
    caplog.set_level("INFO")
    assert check_commander_call("execute_curl", {"args": "-s https://a.example.com"},
                                session_id=SID, brain=BRAIN) is None
    assert "commander_probe_gate shadow" in caplog.text


def test_hunt_probe_enforced(monkeypatch):
    monkeypatch.setenv("AGENT_COMMANDER_PROBE_GATE", "enforce")
    verdict = check_commander_call("replay_http_request", {}, session_id=SID, brain=BRAIN)
    assert verdict and verdict.rule == "hunt_probe" and "fireteam_dispatch" in verdict.message
    # No open cards: the commander may still probe while the map is being built.
    assert check_commander_call("replay_http_request", {}, session_id=SID,
                                brain={"hypotheses": [{"status": "killed"}]}) is None
    # compare_requests stays with the commander.
    assert check_commander_call("compare_requests", {}, session_id=SID, brain=BRAIN) is None


def test_refused_duplicate_and_drained_stream_count_as_run():
    trace = [
        {"tool_name": "execute_httpx", "success": False,
         "error_message": "commander_gate:kickoff_duplicate"},
        {"tool_name": "recon_worker:waf_probe", "success": True},
        {"tool_name": "recon_worker:whatweb", "success": False},
    ]
    names = normalized_tools_run(trace)
    assert {"execute_httpx", "execute_wafw00f"} <= names
    assert "execute_whatweb" not in names
