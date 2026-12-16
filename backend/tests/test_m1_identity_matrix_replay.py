"""m1: identity-matrix automatic replay and role-mismatch detection."""

from __future__ import annotations

import json

import httpx
import pytest

from app.core.config import settings
from app.services.agent import identity_matrix, identity_matrix_replay as imr
from app.services.agent.coverage_cells import migrate_coverage_cells
from app.services.agent.engagement_brain import EngagementBrain, engagement_brain_from_dict
from app.services.agent.runtime_mapper import merge_operations, normalize_request
from app.services.agent.tools import ASMToolsManager, current_organization_id, current_session_id

PROFILE = {"id": 123, "email": "alice.owner@example.test", "phone": "+15550001111",
           "title": "order 123"}


def _ops(*specs):
    out = []
    for method, url, identity in specs:
        out += normalize_request({"url": url, "method": method, "body": ""}, identity=identity)
    return merge_operations([], out)


def _matrix(brain, path=None):
    return [c for c in brain.coverage_cells if c.get("source") == identity_matrix.SOURCE
            and (path is None or c["path"] == path)]


@pytest.fixture(autouse=True)
def _flags(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_AUTO_REPLAY", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_ROLE_SKIP", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_REPLAY_MAX", 60, raising=False)
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_REPLAY_PER_WAVE", 8, raising=False)
    monkeypatch.setattr(settings, "AGENT_ALLOW_WRITES", False, raising=False)


@pytest.fixture
def manager():
    org = current_organization_id.set(4343)
    session = current_session_id.set("m1-identity-matrix-replay")
    instance = ASMToolsManager()
    instance._assessment_scope.update({"app.test"})
    yield instance
    current_session_id.reset(session)
    current_organization_id.reset(org)


def _transport(monkeypatch, handler):
    original = httpx.AsyncClient
    sent = []

    def wrapped(req):
        sent.append((req.method, str(req.url), req.headers.get("x-u", "")))
        return handler(req)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(
        **{**kw, "transport": httpx.MockTransport(wrapped)}))
    return sent


async def _setup(manager, ops, identities=("alice", "bob")):
    brain = EngagementBrain()
    brain.application_operations = ops
    manager._engagement_brain = brain.to_dict()
    for name in identities:
        await manager.register_test_identity(name, "https://app.test/", headers={"x-u": name[0]})


@pytest.mark.asyncio
async def test_replay_closes_clean_denies_and_files_a_candidate_for_leaked_private_fields(
        manager, monkeypatch):
    def handler(req):
        who = req.headers.get("x-u", "")
        if who in ("a", "b"):  # bob reads alice's order: the bug
            return httpx.Response(200, json=PROFILE)
        return httpx.Response(401, json={"error": "unauthorized"})

    sent = _transport(monkeypatch, handler)
    url = "https://app.test/api/orders/123"
    await _setup(manager, _ops(("GET", url, "alice")))
    # Nothing recorded yet: no replay happens, nothing is marked.
    summary = await imr.replay_open_cells(manager)
    assert summary["replayed"] == 0 and not sent
    await manager._http_exchange(method="GET", url=url, identity="alice")
    sent.clear()
    summary = await imr.replay_open_cells(manager)
    assert summary["replayed"] == 2
    brain = engagement_brain_from_dict(manager._engagement_brain)
    cells = {c["identity"]: c for c in _matrix(brain)}
    anon, bob = cells["anonymous"], cells["bob"]
    assert anon["status"] == "tested_clean"
    assert anon["matrix_replay"]["outcome"] == "denied"
    assert anon["matrix_replay"]["actor_evidence_id"] in anon["evidence_ids"]
    assert bob["status"] == "in_focus"
    assert bob["matrix_replay"]["outcome"] == "private_fields_exposed"
    assert set(bob["matrix_replay"]["leaked_fields"]) == {"email", "phone"}
    candidate = next(c for c in brain.candidates if c["id"] == bob["candidate_id"])
    assert candidate["status"] == "pending"  # never published here
    assert candidate["vulnerability_class"] == "authorization"
    assert candidate["coverage_cell_id"] == bob["id"]
    assert any(row["id"] == candidate["proof_escalation_id"] for row in brain.proof_escalations)
    assert not getattr(brain, "findings", None)
    # Each request went through the real request path as the right actor.
    assert ("GET", url, "b") in sent and ("GET", url, "") in sent
    # Replayed once: a second wave does nothing.
    assert (await imr.replay_open_cells(manager))["replayed"] == 0
    plan = identity_matrix.plan_for_cell(bob)
    assert plan["auto_replay"]["outcome"] == "private_fields_exposed"
    assert "Already replayed" in plan["steps"][0]


@pytest.mark.asyncio
async def test_writes_and_deletes_need_the_model_unless_writes_are_allowed(manager, monkeypatch):
    sent = _transport(monkeypatch, lambda req: httpx.Response(200, json={"ok": True}))
    post = "https://app.test/api/orders/77/notes"
    await _setup(manager, merge_operations([], normalize_request(
        {"url": post, "method": "POST", "body": "{}"}, identity="alice")))
    manager._scoped_policy_applied = False  # unscoped: write rules would allow it
    await manager._http_exchange(method="POST", url=post, identity="alice", body="{}",
                                 headers={"content-type": "application/json"})
    sent.clear()
    summary = await imr.replay_open_cells(manager)
    assert summary["outcomes"] == {"needs_model": 2} and not sent
    brain = engagement_brain_from_dict(manager._engagement_brain)
    for cell in _matrix(brain):
        assert cell["status"] == "untested"  # open, not skipped
        assert "AGENT_ALLOW_WRITES" in cell["matrix_replay"]["reason"]
    assert identity_matrix.summary(brain)["needs_model"] == 2
    assert imr.write_refusal(manager, "DELETE", post).startswith("DELETE is never")
    monkeypatch.setattr(settings, "AGENT_ALLOW_WRITES", True, raising=False)
    assert imr.write_refusal(manager, "POST", post) == ""
    assert imr.write_refusal(manager, "DELETE", post).startswith("DELETE is never")
    manager._scoped_policy_applied = True
    manager._scoped_allow_writes = False
    assert "not open" in imr.write_refusal(manager, "POST", post)


@pytest.mark.asyncio
async def test_allowed_write_replay_records_without_closing(manager, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_ALLOW_WRITES", True, raising=False)
    _transport(monkeypatch, lambda req: httpx.Response(201, json={"ok": True}))
    post = "https://app.test/api/orders/77/notes"
    await _setup(manager, merge_operations([], normalize_request(
        {"url": post, "method": "POST", "body": "{}"}, identity="alice")))
    await manager._http_exchange(method="POST", url=post, identity="alice", body="{}",
                                 headers={"content-type": "application/json"})
    summary = await imr.replay_open_cells(manager)
    assert summary["outcomes"] == {"write_accepted": 2}
    brain = engagement_brain_from_dict(manager._engagement_brain)
    assert all(c["status"] == "untested" for c in _matrix(brain))


@pytest.mark.asyncio
async def test_bounded_per_wave_and_per_run_and_flag_off(manager, monkeypatch):
    _transport(monkeypatch, lambda req: httpx.Response(403, text="Forbidden"))
    urls = [f"https://app.test/api/orders/{n}" for n in range(1, 6)]
    await _setup(manager, _ops(*[("GET", u, "alice") for u in urls]))
    for url in urls:
        await manager._http_exchange(method="GET", url=url, identity="alice")
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_AUTO_REPLAY", False, raising=False)
    assert (await imr.replay_open_cells(manager))["replayed"] == 0
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_AUTO_REPLAY", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_REPLAY_PER_WAVE", 3, raising=False)
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_REPLAY_MAX", 4, raising=False)
    assert (await imr.replay_open_cells(manager))["replayed"] == 3
    assert (await imr.replay_open_cells(manager))["replayed"] == 1
    assert (await imr.replay_open_cells(manager))["skipped"] == "run limit reached"


@pytest.mark.asyncio
async def test_scope_refusal_is_recorded_as_an_error_not_sent(manager, monkeypatch):
    sent = _transport(monkeypatch, lambda req: httpx.Response(200, json=PROFILE))
    url = "https://app.test/api/orders/9"
    await _setup(manager, _ops(("GET", url, "alice")))
    await manager._http_exchange(method="GET", url=url, identity="alice")
    from app.services.agent import assessment_scope

    def refuse(_manager, _url):
        raise ValueError("URL is outside the assessment scope")

    monkeypatch.setattr(assessment_scope, "assert_url_in_scope", refuse)
    sent.clear()
    await imr.replay_open_cells(manager)
    brain = engagement_brain_from_dict(manager._engagement_brain)
    assert all(c["matrix_replay"]["status"] == "error" and c["status"] == "untested"
               for c in _matrix(brain))
    assert not sent


def test_classifiers():
    assert imr.deny_signature(403, "nope")
    assert imr.deny_signature(302, "", "https://app.test/login?next=/x")
    assert imr.deny_signature(200, '{"error":"Access denied"}')
    assert imr.deny_signature(200, '{"name":"widget"}') == ""
    assert imr.deny_signature(401, "user 12 denied") == imr.deny_signature(401, "user 99 denied")
    base = json.dumps({"user": {"email": "a@b.test", "id": 1}, "title": "hello world"})
    assert imr.leaked_fields(base, "contact a@b.test", "") == ["email"]
    assert imr.leaked_fields(base, "contact a@b.test", "?q=a@b.test") == []  # echo


# --- role mismatch ---------------------------------------------------------

@pytest.mark.asyncio
async def test_all_actors_denied_on_admin_route_skips_with_role_reason_and_reopens(
        manager, monkeypatch):
    _transport(monkeypatch, lambda req: httpx.Response(403, json={"error": "admin only"}))
    url = "https://app.test/admin/users"
    # Seen only through an operator capture labelled "admin_capture".
    await _setup(manager, _ops(("GET", url, "admin_capture")))
    manager._http_exchange_identity = None
    brain = engagement_brain_from_dict(manager._engagement_brain)
    op = brain.application_operations[0]
    assert identity_matrix.required_role(brain, op) == "admin_capture"
    # Record the capture's baseline exchange under its label.
    from app.services.agent.evidence_store import evidence_store

    evidence_store(manager).record(
        "http_exchange", {"request": {"method": "GET", "url": url, "headers": {}},
                          "response": {"status": 200, "body": '{"users":[]}', "length": 12}},
        target=url, identity="admin_capture", operation_id=op["id"])
    summary = await imr.replay_open_cells(manager)
    assert summary["replayed"] == 3
    brain = engagement_brain_from_dict(manager._engagement_brain)
    cells = _matrix(brain)
    assert {c["identity"] for c in cells} == {"anonymous", "alice", "bob"}
    assert all(c["status"] == "skipped" and c["reason"] == "no_identity_with_role:admin_capture"
               for c in cells)
    line = identity_matrix.planner_line(brain)
    assert line.count("Role mismatch") == 1 and "admin_capture" in line
    # A second pass adds no second note.
    assert identity_matrix.apply_role_mismatch(brain) is False
    # An identity holding the role registers: the cells reopen.
    await manager.register_test_identity("root1", "https://app.test/", headers={"x-u": "r"},
                                         role="admin_capture")
    brain = engagement_brain_from_dict(manager._engagement_brain)
    reopened = [c for c in _matrix(brain) if c["identity"] in ("anonymous", "alice", "bob")]
    assert all(c["status"] == "untested" and not c.get("matrix_replay") for c in reopened)
    assert "Role mismatch" not in identity_matrix.planner_line(brain)


def test_admin_route_with_no_admin_identity_and_different_denies():
    brain = EngagementBrain()
    brain.application_operations = _ops(("GET", "https://app.test/admin/settings", "anonymous"))
    brain.identity_matrix = {"identities": [
        {"name": "alice", "host": "app.test", "role": "user", "status": "active"},
        {"name": "bob", "host": "app.test", "role": "user", "status": "active"}]}
    migrate_coverage_cells(brain)
    op = brain.application_operations[0]
    assert identity_matrix.required_role(brain, op) == "admin"
    cells = _matrix(brain)
    for index, cell in enumerate(cells):
        cell["matrix_replay"] = {"status": "replayed", "deny_signature": f"403:{index}"}
    assert identity_matrix.apply_role_mismatch(brain) is False  # denies differ
    for cell in cells:
        cell["matrix_replay"]["deny_signature"] = "403:same"
    assert identity_matrix.apply_role_mismatch(brain) is True
    assert all(c["reason"] == "no_identity_with_role:admin" for c in _matrix(brain))
    # An admin registers: reopened on the next migration.
    brain.identity_matrix["identities"].append(
        {"name": "carol", "host": "app.test", "role": "Administrator", "status": "active"})
    assert identity_matrix.required_role(brain, op) == ""
    migrate_coverage_cells(brain)
    assert all(c["status"] == "untested" for c in _matrix(brain))


def test_role_skip_flag_off():
    brain = EngagementBrain()
    brain.application_operations = _ops(("GET", "https://app.test/admin/settings", "anonymous"))
    brain.identity_matrix = {"identities": [
        {"name": "alice", "host": "app.test", "role": "user", "status": "active"}]}
    migrate_coverage_cells(brain)
    for cell in _matrix(brain):
        cell["matrix_replay"] = {"status": "replayed", "deny_signature": "403:same"}
    settings_value = settings.AGENT_IDENTITY_MATRIX_ROLE_SKIP
    try:
        settings.AGENT_IDENTITY_MATRIX_ROLE_SKIP = False
        assert identity_matrix.apply_role_mismatch(brain) is False
    finally:
        settings.AGENT_IDENTITY_MATRIX_ROLE_SKIP = settings_value
