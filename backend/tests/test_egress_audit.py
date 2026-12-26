"""Every egress decision is written to a hash chain per run, and tampering shows."""

import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger
from app.services.agent import egress_audit


@pytest.fixture
def sessions(monkeypatch):
    from app.db import database as db_module

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    AgentRunLedger.__table__.create(engine)
    AgentActionReceipt.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(db_module, "SessionLocal", factory)
    with factory() as db:
        db.add(AgentRunLedger(id="run-1", session_id="s1", organization_id=1, user_id=1,
                              objective="https://shop.test", mode="agent", status="running"))
        db.commit()
    egress_audit.forget("run-1")
    yield factory
    egress_audit.forget("run-1")
    engine.dispose()


def _rows(factory):
    with factory() as db:
        rows = (db.query(AgentActionReceipt).filter(AgentActionReceipt.phase == "egress")
                .order_by(AgentActionReceipt.id).all())
        return [{"id": r.id, "detail": r.detail, "fingerprint": r.fingerprint, "event": r.event,
                 "target": r.target, "tool_name": r.tool_name} for r in rows]


def _decisions():
    egress_audit.record(source="forward_proxy", host="shop.test", port=443, method="CONNECT",
                        allowed=True, run_id="run-1")
    egress_audit.record(source="forward_proxy", host="evil.test", port=443, method="CONNECT",
                        allowed=False, reason="host not in scope", run_id="run-1")
    egress_audit.record(source="in_process", host="shop.test", port=443, method="GET",
                        allowed=True, run_id="run-1")
    egress_audit.flush()


def test_decisions_are_written_and_chain_verifies(sessions):
    _decisions()
    rows = _rows(sessions)
    assert [r["event"] for r in rows] == ["egress_allow", "egress_deny", "egress_allow"]
    assert rows[1]["target"] == "evil.test:443" and rows[1]["tool_name"] == "forward_proxy"
    assert json.loads(rows[0]["detail"])["prev"] == egress_audit.GENESIS
    assert egress_audit.verify(rows) == []
    report = egress_audit.verify_run("run-1")
    assert report == {"rows": 3, "allowed": 2, "denied": 1, "intact": True, "problems": []}
    summary = egress_audit.summary("run-1")
    assert summary["allowed"] == 2 and summary["denied"] == 1
    assert summary["denied_hosts"] == [{"host": "evil.test", "count": 1}]


def test_edited_row_breaks_the_chain(sessions):
    _decisions()
    with sessions() as db:
        row = db.query(AgentActionReceipt).filter(AgentActionReceipt.event == "egress_deny").one()
        detail = json.loads(row.detail)
        detail["allowed"] = True
        row.detail = json.dumps(detail)
        row.event = "egress_allow"
        db.commit()
    report = egress_audit.verify_run("run-1")
    assert not report["intact"]
    assert any("changed after it was written" in p for p in report["problems"])


def test_deleted_row_breaks_the_chain(sessions):
    _decisions()
    with sessions() as db:
        db.query(AgentActionReceipt).filter(AgentActionReceipt.event == "egress_deny").delete()
        db.commit()
    report = egress_audit.verify_run("run-1")
    assert not report["intact"]
    assert any("row missing or reordered" in p or "previous hash" in p for p in report["problems"])


def test_chain_resumes_after_restart(sessions):
    _decisions()
    egress_audit.forget("run-1")  # a new process: the chain is read back from the ledger
    egress_audit.record(source="forward_proxy", host="shop.test", port=80, method="GET",
                        allowed=True, run_id="run-1")
    egress_audit.flush()
    report = egress_audit.verify_run("run-1")
    assert report["rows"] == 4 and report["intact"]


def test_allowed_rows_past_the_cap_are_only_counted(sessions, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_EGRESS_AUDIT_MAX", 2, raising=False)
    _decisions()
    egress_audit.record(source="forward_proxy", host="evil2.test", port=443, allowed=False,
                        reason="host not in scope", run_id="run-1")
    egress_audit.flush()
    rows = _rows(sessions)
    # Two allowed + deny + the second deny; the third allowed decision is only counted.
    assert [r["event"] for r in rows] == ["egress_allow", "egress_deny", "egress_deny"]
    assert egress_audit.summary("run-1")["unwritten"] == 1
    assert egress_audit.verify(rows) == []


def test_probe_relay_log_is_chained(sessions):
    n = egress_audit.record_relay_log([
        {"method": "GET", "host": "shop.test", "port": 443, "at": 1.0},
        {"method": "GET", "host": "10.0.0.1", "port": 80, "at": 2.0,
         "allowed": False, "reason": "host not in scope"},
        {"method": "GET"},  # no host: skipped
    ], run_id="run-1")
    egress_audit.flush()
    assert n == 2
    rows = _rows(sessions)
    assert [r["event"] for r in rows] == ["egress_allow", "egress_deny"]
    assert {r["tool_name"] for r in rows} == {"probe_egress"}


def test_no_run_means_no_record():
    assert egress_audit.record(source="in_process", host="x.test", allowed=True, run_id="") is None


def test_disabled_writes_nothing(sessions, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_EGRESS_AUDIT", False, raising=False)
    assert egress_audit.record(source="in_process", host="x.test", allowed=True,
                               run_id="run-1") is None
    egress_audit.flush()
    assert _rows(sessions) == []
