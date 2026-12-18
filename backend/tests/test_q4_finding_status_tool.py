"""q4 (E91): set_finding_status proposes, a person approves, the change is one transaction.
Also: an approval token only approves the call it was issued for."""

from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.asset import Asset, AssetType
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.project_settings import default_agent_config
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services.agent import confirmation_service as confirmation
from app.services.agent import finding_status_tool as fst
from app.services.agent import interception_store
from app.services.agent.interception_rules import needs_person

ORG, OTHER = 7, 8
SID = "run-1"


@pytest.fixture
def db_env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (Asset, Vulnerability):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([Asset(id=1, name="a", value="a.test", asset_type=AssetType.DOMAIN, organization_id=ORG),
                    Asset(id=2, name="b", value="b.test", asset_type=AssetType.DOMAIN, organization_id=OTHER)])
        db.flush()
        db.add_all([
            Vulnerability(id=1, title="XSS", severity=Severity.HIGH, asset_id=1, metadata_={"session_id": SID}),
            Vulnerability(id=2, title="XSS again", severity=Severity.HIGH, asset_id=1,
                          metadata_={"session_id": SID}),
            Vulnerability(id=3, title="Other run", severity=Severity.LOW, asset_id=1,
                          metadata_={"session_id": "run-2"}),
            Vulnerability(id=4, title="Other org", severity=Severity.LOW, asset_id=2,
                          metadata_={"session_id": SID}),
        ])
        db.commit()
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", factory)
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    notes = []
    import app.services.notification_service as notifications

    monkeypatch.setattr(notifications, "emit_finding_status_changed", lambda *a, **k: notes.append(k))
    return SimpleNamespace(factory=factory, audits=audits, notes=notes)


def _status(env, vid):
    with env.factory() as db:
        row = db.get(Vulnerability, vid)
        return row.status.value if row.status else None, dict(row.metadata_ or {})


def test_normalize_rules():
    assert fst.normalize({"finding_ids": [1], "status": "fixed", "reason": "short"})[1]
    assert fst.normalize({"finding_ids": [], "status": "fixed", "reason": "x" * 20})[1]
    assert fst.normalize({"finding_ids": list(range(1, 52)), "status": "fixed", "reason": "x" * 20})[1]
    assert fst.normalize({"finding_ids": [1], "status": "deleted", "reason": "x" * 20})[1]
    assert "duplicate_of" in fst.normalize({"finding_ids": [1], "status": "duplicate", "reason": "x" * 20})[1]
    assert fst.normalize({"finding_ids": [1], "status": "duplicate", "duplicate_of": 1, "reason": "x" * 20})[1]
    clean, err = fst.normalize({"finding_id": "2", "status": "False positive", "reason": "the 500 was a WAF page",
                                "evidence": "ev-1"})
    assert err == "" and clean["finding_ids"] == [2] and clean["status"] == "false_positive"
    assert clean["evidence"] == ["ev-1"]


def test_gate_view_refuses_findings_of_other_runs_and_orgs(db_env):
    base = {"status": "fixed", "reason": "retest returns 403 for the payload"}
    for ids in ([3], [4], [999], [1, 3]):
        out = fst.gate_view(ORG, SID, {**base, "finding_ids": ids})
        assert out["refused"]["error"] == "finding_status_refused"
        assert "not findings filed by this run" in out["refused"]["output"]
    # Another org's finding as the original of a duplicate is refused too.
    out = fst.gate_view(ORG, SID, {"finding_ids": [2], "status": "duplicate", "duplicate_of": 4,
                                   "reason": "same parameter, same sink"})
    assert "not a finding of this organization" in out["refused"]["output"]
    view = fst.gate_view(ORG, SID, {**base, "finding_ids": [1, 2]})
    assert view["args"]["proposal"] == [
        {"id": 1, "title": "XSS", "from": "open", "to": "resolved"},
        {"id": 2, "title": "XSS again", "from": "open", "to": "resolved"}]
    assert fst.gate_view(None, SID, {**base, "finding_ids": [1]})["refused"]


def test_apply_is_one_transaction_and_audited(db_env):
    out = fst.apply(ORG, SID, {"finding_ids": [2], "status": "duplicate", "duplicate_of": 1,
                               "reason": "same parameter and sink as #1", "evidence": ["ev-9"]})
    assert out["success"] and out["changed"] == [2]
    status, meta = _status(db_env, 2)
    assert status == "false_positive" and meta["duplicate_of"] == 1
    assert meta["status_history"][-1]["proposed"] == "duplicate"
    assert meta["status_history"][-1]["approved_by"] == "person"
    assert db_env.audits[-1][0] == "finding.status_by_agent"
    assert db_env.audits[-1][1]["organization_id"] == ORG
    assert db_env.notes and db_env.notes[0]["finding_id"] == 2
    # One foreign id: nothing changes for any id.
    out = fst.apply(ORG, SID, {"finding_ids": [1, 3], "status": "fixed", "reason": "retest returns 403 now"})
    assert out["success"] is False
    assert _status(db_env, 1)[0] == "open" and _status(db_env, 3)[0] == "open"
    # Re-open clears the duplicate marker; fixed sets resolved_at.
    assert fst.apply(ORG, SID, {"finding_ids": [2], "status": "open", "reason": "not the same sink after all"})["success"]
    assert "duplicate_of" not in _status(db_env, 2)[1]
    assert fst.apply(ORG, SID, {"finding_ids": [1], "status": "fixed", "reason": "retest returns 403 now"})["success"]
    with db_env.factory() as db:
        assert db.get(Vulnerability, 1).resolved_at is not None


def test_apply_rolls_back_on_a_write_error(db_env, monkeypatch):
    original = VulnerabilityStatus

    def boom(value):
        if value == "accepted":
            raise RuntimeError("write failed")
        return original(value)

    import app.models.vulnerability as vmod

    monkeypatch.setattr(vmod, "VulnerabilityStatus", boom)
    out = fst.apply(ORG, SID, {"finding_ids": [1, 2], "status": "accepted_risk",
                               "reason": "business accepted the risk"})
    assert out["success"] is False and "nothing was changed" in out["output"]
    assert _status(db_env, 1)[0] == "open" and "status_history" not in _status(db_env, 1)[1]


@pytest.mark.asyncio
async def test_tool_refuses_without_a_persons_approval(db_env, monkeypatch):
    from app.services.agent import tools as tools_mod
    from app.services.agent.confirmation_service import human_approved_tool

    manager = tools_mod.ASMToolsManager.__new__(tools_mod.ASMToolsManager)
    monkeypatch.setattr(tools_mod, "get_tenant_context", lambda: (1, ORG))
    sid = tools_mod.current_session_id.set(SID)
    try:
        args = {"finding_ids": [1], "status": "fixed", "reason": "retest returns 403 now"}
        out = await manager.set_finding_status(**args)
        assert out["error"] == "operator_approval_required"
        assert _status(db_env, 1)[0] == "open"
        # Approval for another tool does not count either.
        human_approved_tool.set("request_delete_approval")
        assert (await manager.set_finding_status(**args))["error"] == "operator_approval_required"
        human_approved_tool.set("set_finding_status")
        out = await manager.set_finding_status(**args)
        assert out["success"] and _status(db_env, 1)[0] == "resolved"
        assert human_approved_tool.get() == ""  # one approval, one change
    finally:
        tools_mod.current_session_id.reset(sid)


# ------------------------------------------------------------- confirmation gate


@pytest.fixture
def gate_env(monkeypatch):
    policy = default_agent_config()
    controls = {"turbo": False, "rules": []}
    store = confirmation.ConfirmationStore()
    monkeypatch.setattr(confirmation, "_load_policy", lambda _org: policy)
    monkeypatch.setattr(confirmation, "_roe_requires_confirmation", lambda _org: False)
    monkeypatch.setattr(confirmation, "get_store", lambda: store)

    async def fake_controls(_session_id):
        return controls

    monkeypatch.setattr(interception_store, "session_controls", fake_controls)
    return policy, controls, store


ARGS = {"finding_ids": [1], "status": "fixed", "reason": "retest returns 403 now"}


@pytest.mark.asyncio
async def test_gate_always_asks_a_person(gate_env):
    policy, controls, _ = gate_env
    assert needs_person("set_finding_status")
    out = await confirmation.gate("set_finding_status", dict(ARGS), ORG, SID)
    assert out["decision"] == "confirm" and out["ai_review"] is False
    controls["turbo"] = True
    policy["tool_confirmation_policy"] = {"set_finding_status": "auto"}
    policy["agent_autonomous_auto_approve"] = True
    policy["interception_rules"] = [{"id": "allow-all", "action": "allow", "tool": "*"}]
    token = confirmation._autonomous_mode.set(True)
    try:
        out = await confirmation.gate("set_finding_status", dict(ARGS), ORG, SID)
    finally:
        confirmation._autonomous_mode.reset(token)
    assert out["decision"] == "confirm"
    policy["tool_confirmation_enabled"] = False
    assert (await confirmation.gate("set_finding_status", dict(ARGS), ORG, SID))["decision"] == "confirm"
    # An explicit deny policy still refuses it.
    policy["tool_confirmation_policy"] = {"set_finding_status": "deny"}
    policy["tool_confirmation_enabled"] = True
    assert (await confirmation.gate("set_finding_status", dict(ARGS), ORG, SID))["decision"] == "deny"


@pytest.mark.asyncio
async def test_an_approval_token_only_approves_its_own_call(gate_env):
    _, _, store = gate_env
    first = await confirmation.gate("set_finding_status", dict(ARGS), ORG, SID)
    store.decide(first["token"], True, "ana@example.test")
    # Different arguments, tool, session or org: a fresh request, not an approval.
    other = {**ARGS, "finding_ids": [2], "_confirm_token": first["token"]}
    assert (await confirmation.gate("set_finding_status", other, ORG, SID))["decision"] == "confirm"
    assert (await confirmation.gate("request_delete_approval",
                                    {"url": "https://a.test/x", "_confirm_token": first["token"]},
                                    ORG, SID))["decision"] == "confirm"
    assert (await confirmation.gate("set_finding_status", {**ARGS, "_confirm_token": first["token"]},
                                    ORG, "run-2"))["decision"] == "confirm"
    assert (await confirmation.gate("set_finding_status", {**ARGS, "_confirm_token": first["token"]},
                                    OTHER, SID))["decision"] == "confirm"
    # The exact call is approved once.
    same = await confirmation.gate("set_finding_status", {**ARGS, "_confirm_token": first["token"]}, ORG, SID)
    assert same == {"decision": "auto", "human_approved": True}
    again = await confirmation.gate("set_finding_status", {**ARGS, "_confirm_token": first["token"]}, ORG, SID)
    assert again["decision"] == "confirm"


@pytest.mark.asyncio
async def test_a_turbo_approval_cannot_stand_in_for_a_person(gate_env):
    _, controls, store = gate_env
    controls["turbo"] = True
    auto = await confirmation.gate("import_bbot_output", {"path": "out.json"}, ORG, SID)
    assert auto["decision"] == "auto" and auto.get("decided_by_kind") == "turbo"
    # The turbo token, replayed on a person-only call, does not approve it.
    out = await confirmation.gate("request_delete_approval",
                                  {"url": "https://a.test/x", "_confirm_token": auto["token"]}, ORG, SID)
    assert out["decision"] == "confirm"
    pc = store.get(auto["token"])
    assert not confirmation.token_matches(pc, "import_bbot_output", {"path": "out.json"}, ORG, SID,
                                          person_only=True)
    assert confirmation.token_matches(pc, "import_bbot_output", {"path": "out.json"}, ORG, SID)
