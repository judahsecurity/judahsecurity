"""k1 (G3): identity x operation authorization cells, materialized automatically."""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest

from app.core.config import settings
from app.services.agent import coverage_cells as cc
from app.services.agent import discovery_gate, identity_matrix, stall_recovery
from app.services.agent.assessment_sessions import IdentityRegistry, identity_registry
from app.services.agent.coverage_cells import (
    claim_coverage_cell_leases,
    lead_packet_for_cell,
    migrate_coverage_cells,
    record_coverage_cell,
)
from app.services.agent.engagement_brain import (
    EngagementBrain,
    coverage_progress,
    engagement_brain_from_dict,
    format_engagement_brain_for_prompt,
)
from app.services.agent.operation_directive import OperationDirective
from app.services.agent.runtime_mapper import ingest_operations, merge_operations, normalize_request
from app.services.agent.tools import ASMToolsManager, current_organization_id, current_session_id


def _ops(*specs):
    out = []
    for method, url, identity, body in specs:
        out += normalize_request({"url": url, "method": method, "body": body or ""},
                                 identity=identity)
    return merge_operations([], out)


def _roster(*names, blocked=(), host="app.test", roles=None):
    rows = []
    for name in names:
        rows.append({"name": name, "host": host, "role": (roles or {}).get(name, ""),
                     "tenant": "", "status": "blocked" if name in blocked else "active",
                     "reason": "login failed" if name in blocked else ""})
    return {"identities": rows}


def _matrix(brain):
    return [c for c in brain.coverage_cells if c.get("source") == identity_matrix.SOURCE]


def _brain(*names, blocked=()):
    brain = EngagementBrain()
    brain.application_operations = _ops(
        ("GET", "https://app.test/api/orders/123", "alice", None),
        ("POST", "https://app.test/api/orders", "alice", {"item": "x"}),
        ("GET", "https://app.test/admin/settings", "alice", None),
        ("GET", "https://app.test/about", "alice", None),
        ("GET", "https://app.test/static/app.js", "alice", None),
    )
    brain.identity_matrix = _roster(*names, blocked=blocked)
    migrate_coverage_cells(brain)
    return brain


@pytest.fixture(autouse=True)
def _flag(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_MAX_CELLS", 400, raising=False)


# --- materialization -------------------------------------------------------

def test_cells_for_anonymous_and_every_registered_identity_on_relevant_operations():
    brain = _brain("alice", "bob", "carol")
    cells = _matrix(brain)
    by_path = {}
    for cell in cells:
        by_path.setdefault((cell["method"], cell["path"]), set()).add(cell["identity"])
    # alice is the sole observer (the owner): her own cell is the baseline.
    assert by_path == {
        ("GET", "/api/orders/123"): {"anonymous", "bob", "carol"},
        ("POST", "/api/orders"): {"anonymous", "bob", "carol"},
        ("GET", "/admin/settings"): {"anonymous", "bob", "carol"},
    }
    for cell in cells:
        assert cell["test_type"] == "authz"
        assert cell["specialist"] == "api_authz"  # v2: object/function-level authz
        assert cell["status"] == "untested"
        assert cell["matrix_baseline_identity"] == "alice"
        assert cell["hypothesis_id"].startswith("operation-")
    ranks = {(c["path"], c["identity"]): c["priority_rank"] for c in cells}
    assert ranks[("/api/orders/123", "bob")] == 0
    assert ranks[("/api/orders", "bob")] == 0
    assert ranks[("/admin/settings", "bob")] == 1


def test_no_roster_means_no_matrix_and_migration_is_idempotent():
    brain = _brain()
    assert _matrix(brain) == []
    brain = _brain("alice", "bob")
    before = [dict(c) for c in brain.coverage_cells]
    migrate_coverage_cells(brain)
    migrate_coverage_cells(brain)
    assert brain.coverage_cells == before


def test_discovered_only_routes_compare_identities_and_anonymous():
    brain = EngagementBrain()
    brain.application_operations = _ops(
        ("DELETE", "https://app.test/api/projects/9f1c2d3e4a5b6c7d", "anonymous", None))
    brain.identity_matrix = _roster("alice", "bob")
    migrate_coverage_cells(brain)
    pairs = {(c["identity"], c["matrix_baseline_identity"]) for c in _matrix(brain)}
    assert pairs == {("anonymous", "alice"), ("alice", "bob"), ("bob", "alice")}


def test_actors_come_only_from_the_runs_registered_identities():
    brain = EngagementBrain()
    # "mallory" appears on the operation (e.g. a stray capture label) and the
    # brain carries the generic "authenticated" label; neither is registered.
    brain.application_operations = _ops(
        ("GET", "https://app.test/api/users/42", "mallory", None))
    brain.identities = ["anonymous", "authenticated"]
    brain.identity_matrix = _roster("alice")
    migrate_coverage_cells(brain)
    actors = {c["identity"] for c in _matrix(brain)}
    assert actors == {"anonymous", "alice"}
    assert "mallory" not in actors and "authenticated" not in actors


def test_identity_registered_for_another_origin_gets_no_cells_here():
    brain = EngagementBrain()
    brain.application_operations = _ops(("GET", "https://app.test/api/orders/1", "alice", None))
    brain.identity_matrix = {"identities": [
        {"name": "alice", "host": "app.test", "status": "active"},
        {"name": "eve", "host": "other.test", "status": "active"}]}
    migrate_coverage_cells(brain)
    assert {c["identity"] for c in _matrix(brain)} == {"anonymous"}


def test_roster_from_registry_skips_pending_and_never_carries_secrets():
    registry = IdentityRegistry()
    registry.identities["alice"] = {"target": "https://app.test/", "cookies": [
        {"name": "sid", "value": "secret-cookie-value"}], "headers": {"x-key": "secret-hdr"},
        "role": "user", "tenant": "t1"}
    registry.add_pending("bob", {"target": "https://app.test/", "password": "pw-value"})
    rows = identity_matrix.roster_from_registry(registry)
    assert [r["name"] for r in rows] == ["alice"]
    blob = json.dumps(rows)
    assert "secret" not in blob and "pw-value" not in blob


def test_flag_off_creates_no_cells(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX", False, raising=False)
    brain = _brain("alice", "bob")
    assert _matrix(brain) == []
    assert identity_matrix.planner_line(brain) == ""


# --- cap and truncation ----------------------------------------------------

def test_matrix_cap_keeps_writes_and_object_routes_first_with_a_note(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_MAX_CELLS", 4, raising=False)
    brain = _brain("alice", "bob", "carol")
    cells = _matrix(brain)
    assert len(cells) == 4
    assert all(c["priority_rank"] == 0 for c in cells)
    trunc = brain.identity_matrix["truncation"]
    assert trunc["dropped"] == 5
    assert trunc["dropped_write_or_object"] == 2
    line = identity_matrix.planner_line(brain)
    assert "truncated" in line and "5" in line
    brain.next_steps = ["test the matrix"]
    assert "identity matrix truncated" in format_engagement_brain_for_prompt(brain.to_dict())
    # More room later: the note clears once nothing is dropped.
    monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_MAX_CELLS", 400, raising=False)
    migrate_coverage_cells(brain)
    assert len(_matrix(brain)) == 9
    assert "truncation" not in brain.identity_matrix


def test_ledger_cap_is_respected(monkeypatch):
    monkeypatch.setattr(cc, "MAX_COVERAGE_CELLS", 0)
    brain = _brain()
    base = len(brain.coverage_cells)
    monkeypatch.setattr(cc, "MAX_COVERAGE_CELLS", base + 2)
    brain.identity_matrix = _roster("alice", "bob")
    migrate_coverage_cells(brain)
    assert len(brain.coverage_cells) <= base + 2
    assert brain.identity_matrix["truncation"]["dropped"] > 0


# --- backfill --------------------------------------------------------------

@pytest.fixture
def manager():
    org = current_organization_id.set(4242)
    session = current_session_id.set("k1-identity-matrix-test")
    instance = ASMToolsManager()
    instance._assessment_scope.update({"app.test"})
    yield instance
    current_session_id.reset(session)
    current_organization_id.reset(org)


@pytest.mark.asyncio
async def test_identity_registered_mid_run_backfills_and_new_operations_get_all_identities(manager):
    brain = EngagementBrain()
    brain.application_operations = _ops(("GET", "https://app.test/api/orders/1", "alice", None))
    manager._engagement_brain = brain.to_dict()
    await manager.register_test_identity("alice", "https://app.test/", headers={"x-u": "a"})
    first = engagement_brain_from_dict(manager._engagement_brain)
    assert {c["identity"] for c in _matrix(first)} == {"anonymous"}

    await manager.register_test_identity("bob", "https://app.test/", headers={"x-u": "b"})
    second = engagement_brain_from_dict(manager._engagement_brain)
    assert {c["identity"] for c in _matrix(second)} == {"anonymous", "bob"}

    ingest_operations(second, [{"url": "https://app.test/api/invoices/7", "method": "PUT",
                                "body": "{}"}], identity="bob")
    migrate_coverage_cells(second)
    invoice = {c["identity"] for c in _matrix(second) if c["path"] == "/api/invoices/7"}
    assert invoice == {"anonymous", "alice"}


# --- completion gates ------------------------------------------------------

def test_open_matrix_cells_block_completion_until_tested_or_skipped_with_reason():
    brain = _brain("alice", "bob")
    for cell in list(brain.coverage_cells):
        if cell.get("source") != identity_matrix.SOURCE:
            cell["status"] = "tested_clean"
    progress = coverage_progress(brain)
    assert progress["ready_to_complete_coverage"] is False
    assert progress["identity_matrix"]["open_cells"] == len(_matrix(brain))
    for cell in _matrix(brain):
        assert identity_matrix.skip_reason_error(brain, cell["id"], "skipped", "")
        record_coverage_cell(brain, method=cell["method"], path=cell["path"],
                             status="skipped", reason="route requires a role no identity has",
                             coverage_cell_id_value=cell["id"])
    assert coverage_progress(brain)["ready_to_complete_coverage"] is True
    # A non-matrix cell keeps the old rules.
    other = next(c for c in brain.coverage_cells if c.get("source") != identity_matrix.SOURCE)
    assert identity_matrix.skip_reason_error(brain, other["id"], "skipped", "") == ""


@pytest.mark.asyncio
async def test_record_surface_coverage_refuses_a_reasonless_skip(manager):
    brain = _brain("alice", "bob")
    manager._engagement_brain = brain.to_dict()
    cell = _matrix(brain)[0]
    out = json.loads(await manager.record_surface_coverage(
        path=cell["path"], method=cell["method"], status="skipped",
        coverage_cell_id=cell["id"]))
    assert "reason" in out["error"]
    await manager.record_surface_coverage(
        path=cell["path"], method=cell["method"], status="skipped",
        reason="route requires the admin role; no registered identity has it",
        coverage_cell_id=cell["id"])
    saved = engagement_brain_from_dict(manager._engagement_brain)
    row = next(c for c in saved.coverage_cells if c["id"] == cell["id"])
    assert row["status"] == "skipped" and "admin role" in row["reason"]


def test_route_exhaustion_claim_refused_while_matrix_cells_are_open(monkeypatch):
    brain = _brain("alice", "bob")
    mgr = SimpleNamespace(_engagement_brain=brain.to_dict())
    monkeypatch.setattr(discovery_gate, "enabled", lambda: True)
    monkeypatch.setattr(discovery_gate, "missing_checks", lambda manager, text="": [])
    monkeypatch.setattr(discovery_gate, "claim_hosts", lambda manager, text: ["app.test"])
    claim = "Route space exhausted for https://app.test"
    assert discovery_gate.is_exhaustion_claim(claim)
    refusal = discovery_gate.refusal_for_claim(mgr, claim)
    assert "identity-matrix" in refusal
    for cell in _matrix(brain):
        cell["status"] = "tested_clean"
    mgr._engagement_brain = brain.to_dict()
    assert discovery_gate.refusal_for_claim(mgr, claim) == ""
    monkeypatch.setattr(discovery_gate, "claim_hosts", lambda manager, text: ["other.test"])
    brain = _brain("alice", "bob")
    mgr._engagement_brain = brain.to_dict()
    assert discovery_gate.refusal_for_claim(mgr, claim) == ""


# --- blocked identities ----------------------------------------------------

def test_blocked_identity_gets_one_note_not_open_cells_and_reopens_on_recovery():
    brain = _brain("alice", "bob", "carol")
    open_bob = [c for c in _matrix(brain) if c["identity"] == "bob"]
    assert open_bob and all(c["status"] == "untested" for c in open_bob)
    # bob's login fails; one of his cells already carries evidence.
    open_bob[0]["evidence_ids"] = ["ev-1"]
    brain.identity_matrix = _roster("alice", "bob", "carol", blocked=("bob",))
    migrate_coverage_cells(brain)
    bob = {c["id"]: c for c in _matrix(brain) if c["identity"] == "bob"}
    assert bob[open_bob[0]["id"]]["status"] == "untested"  # touched work stays open
    others = [c for cid, c in bob.items() if cid != open_bob[0]["id"]]
    assert others and all(c["status"] == "skipped" and c["reason"].startswith("identity_blocked")
                          for c in others)
    line = identity_matrix.planner_line(brain)
    assert line.count("Identity bob is blocked") == 1
    # New operations do not create cells for the blocked identity.
    ingest_operations(brain, [{"url": "https://app.test/api/files/3", "method": "DELETE"}],
                      identity="alice")
    migrate_coverage_cells(brain)
    assert not [c for c in _matrix(brain) if c["path"] == "/api/files/3" and c["identity"] == "bob"]
    # Login works again: the skipped cells reopen and the new route is backfilled.
    brain.identity_matrix = _roster("alice", "bob", "carol")
    migrate_coverage_cells(brain)
    bob = [c for c in _matrix(brain) if c["identity"] == "bob"]
    assert all(c["status"] == "untested" for c in bob)
    assert any(c["path"] == "/api/files/3" for c in bob)


@pytest.mark.asyncio
async def test_failed_identity_check_marks_the_identity_blocked(manager, monkeypatch):
    original = httpx.AsyncClient

    def handler(req):
        if req.headers.get("x-u") == "b":
            return httpx.Response(401, json={"error": "bad login"})
        return httpx.Response(200, json={"id": req.headers.get("x-u")})

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(
        **{**kw, "transport": httpx.MockTransport(handler)}))
    brain = EngagementBrain()
    brain.application_operations = _ops(("GET", "https://app.test/api/orders/1", "alice", None))
    manager._engagement_brain = brain.to_dict()
    await manager.register_test_identity("alice", "https://app.test/", headers={"x-u": "a"})
    await manager.register_test_identity("bob", "https://app.test/", headers={"x-u": "b"})
    out = json.loads(await manager.check_test_identity("bob", "https://app.test/me?x=1", "id", "b"))
    assert out["authenticated"] is False
    state = engagement_brain_from_dict(manager._engagement_brain)
    assert [r["status"] for r in state.identity_matrix["identities"]
            if r["name"] == "bob"] == ["blocked"]
    assert "x=1" not in json.dumps(state.identity_matrix)
    assert all(c["status"] == "skipped" for c in _matrix(state) if c["identity"] == "bob")
    ok = json.loads(await manager.check_test_identity("alice", "https://app.test/me", "id", "a"))
    assert ok["authenticated"] is True
    assert identity_registry(manager).identities["alice"].get("login_failed") is None


# --- dispatch --------------------------------------------------------------

def test_claim_prefers_write_and_object_matrix_cells_and_hands_over_a_plan():
    brain = _brain("alice", "bob")
    brain.coverage_cells.append(cc._new_cell(
        brain, method="GET", path="/api/other", identity="anonymous",
        test_type="authz", source="coverage"))
    leases = claim_coverage_cell_leases(brain, ["api_authz"])
    cell = next(c for c in brain.coverage_cells
                if c["id"] == leases["api_authz"].coverage_cell_id)
    assert cell["source"] == identity_matrix.SOURCE
    assert cell["priority_rank"] == 0
    packet = lead_packet_for_cell(cell)
    plan = packet["identity_matrix"]
    assert plan["actor"] == cell["identity"] and plan["baseline_identity"] == "alice"
    assert any("compare_requests" in step for step in plan["steps"])
    assert any("diff_identity" in step for step in plan["steps"])
    block = OperationDirective(specialist="api_authz", epithet="Authz", target="https://app.test",
                               goal="authz", lead_packet=packet,
                               coverage_cell_id=cell["id"]).to_prompt_block()
    assert "Identity matrix cell" in block and "compare_requests" in block
    # Non-matrix cells keep their packet shape.
    assert "identity_matrix" not in lead_packet_for_cell({"id": "x", "source": "coverage"})


def test_stall_recovery_dispatches_open_matrix_cells():
    brain = _brain("alice", "bob")
    top = stall_recovery.top_cells(brain)
    assert top and all(c["source"] == identity_matrix.SOURCE for c in top)
    assert top[0]["priority_rank"] == 0
    args = stall_recovery.recovery_args({"current_iteration": 1, "max_iterations": 20}, brain,
                                        waves_done=0, max_waves=2)
    assert args["specialists"] == ["api_authz"]
    assert "identity matrix: replay as" in args["mission"]
    assert "compare_requests" in args["mission"]


def test_brain_round_trip_keeps_the_roster():
    brain = _brain("alice", "bob")
    again = engagement_brain_from_dict(brain.to_dict())
    assert again.identity_matrix == brain.identity_matrix


def test_worker_pool_refill_claim_takes_only_matrix_cells():
    # The pool refill in fireteam_dispatch claims with this exact filter.
    brain = _brain("alice", "bob")
    for cell in _matrix(brain):
        cell["status"] = "tested_clean"
    brain.coverage_cells.append(cc._new_cell(
        brain, method="GET", path="/api/other/5", identity="anonymous",
        test_type="authz", source="coverage"))
    none = claim_coverage_cell_leases(
        brain, ["api_authz"], allowed_sources=frozenset({identity_matrix.SOURCE}))
    assert none == {}
    brain = _brain("alice", "bob")
    got = claim_coverage_cell_leases(
        brain, ["api_authz"], allowed_sources=frozenset({identity_matrix.SOURCE}))
    leased = next(c for c in brain.coverage_cells if c["id"] == got["api_authz"].coverage_cell_id)
    assert leased["source"] == identity_matrix.SOURCE and leased["status"] == "leased"
