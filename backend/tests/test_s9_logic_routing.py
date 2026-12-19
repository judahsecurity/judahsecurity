"""s9: business-logic, race and mass-assignment work reaches the lane that can close it.

Before s9, business_logic and race_condition coverage cells were routed to
``auth_logic`` while the dedicated ``business_logic`` profile had neither
``record_surface_coverage`` nor ``scoped_race_assigned``. Mass-assignment
work was split between ``business_logic`` (stubbed harvest) and ``api_authz``
(passive lead). The class-lab twins at the end run through the real
``fireteam_dispatch`` with a scripted specialist (a fixed tool plan instead of
a model) and are scored with ``product_class_benchmark.score_case``.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from app.services.agent import passive_signals
from app.services.agent.capability_map import build_capability_map_from_dict
from app.services.agent.coverage_cells import (
    _new_cell,
    _specialist_for,
    claim_coverage_cell_leases,
    migrate_coverage_cells,
    seed_lead_endpoint_cells,
    seed_parameter_coverage_cells,
)
from app.services.agent.engagement_brain import (
    EngagementBrain,
    engagement_brain_from_dict,
    seed_hypotheses_from_capability_map,
)
from app.services.agent.fireteam_service import _SPECIALISTS_BY_NAME as PROFILES
from app.services.agent.parameter_inventory import collect_parameter_inventory
from app.services.agent.vulnerability_catalog import (
    MASS_ASSIGNMENT_CHECK,
    business_logic_check,
    specialist_for_class,
)

BASE = "https://app.test"


def _sample(method, path, body=None):
    sample = {"method": method, "url": BASE + path, "headers": {"content-type": "application/json"}}
    if body is not None:
        sample["body"] = json.dumps(body)
    return sample


def _cells(*samples):
    brain = EngagementBrain(target=BASE)
    inventory = collect_parameter_inventory({"target": BASE, "scope": BASE,
                                             "api_samples": list(samples)})
    seed_parameter_coverage_cells(brain, inventory)
    return brain, {(c["method"], c["path"], c["test_type"]): c for c in brain.coverage_cells}


# ------------------------------------------------------------------ routing

def test_class_routing_table():
    assert specialist_for_class("business_logic") == "business_logic"
    assert specialist_for_class("race_condition") == "business_logic"
    # Session and token classes stay with auth_logic. v2: object/function-level
    # authz (and the identity matrix) moved to api_authz (test_v2_routing_fixes).
    assert specialist_for_class("csrf") == "auth_logic"
    # v4: OAuth/SAML go to the SSO lane (test_v4_routing_cleanup).
    for klass in ("oauth", "saml_sso"):
        assert specialist_for_class(klass) == "saml_sso"
    assert specialist_for_class("authz") == "api_authz"
    brain = EngagementBrain(target=BASE)
    assert _specialist_for("business_logic", "", brain, check=MASS_ASSIGNMENT_CHECK) == "api_authz"
    # Fell through to app_mapper (no scoped_jwt_probe, no record_surface_coverage).
    assert _specialist_for("jwt", "", brain) == "auth_logic"
    assert _specialist_for("websocket", "", brain) == "auth_logic"


def test_workflow_cells_go_to_business_logic_and_object_updates_to_api_authz():
    _brain, cells = _cells(
        _sample("POST", "/api/v1/lines", {"item": "p-100", "count": 1}),
        _sample("PATCH", "/api/v1/me", {"display_name": "Ann"}),
        _sample("PATCH", "/api/v1/basket/1", {"note": "x", "amount": 19.99}),
    )
    assert cells[("POST", "/api/v1/lines", "business_logic")]["specialist"] == "business_logic"
    assert cells[("POST", "/api/v1/lines", "race_condition")]["specialist"] == "business_logic"
    assert not cells[("POST", "/api/v1/lines", "business_logic")].get("check")
    patch = cells[("PATCH", "/api/v1/me", "business_logic")]
    assert patch["check"] == MASS_ASSIGNMENT_CHECK and patch["specialist"] == "api_authz"
    # An object update that also carries money is a workflow check: business_logic.
    money = cells[("PATCH", "/api/v1/basket/1", "business_logic")]
    assert money["specialist"] == "business_logic" and not money.get("check")


def test_business_logic_check_helper():
    rows = collect_parameter_inventory({"target": BASE, "scope": BASE, "api_samples": [
        _sample("PATCH", "/api/me", {"display_name": "Ann"})]})
    assert business_logic_check(rows[0], rows) == MASS_ASSIGNMENT_CHECK
    rows = collect_parameter_inventory({"target": BASE, "scope": BASE, "api_samples": [
        _sample("POST", "/api/me", {"display_name": "Ann"})]})
    assert business_logic_check(rows[0], rows) == ""


def test_check_survives_migration_and_lease():
    brain, _ = _cells(_sample("PATCH", "/api/v1/me", {"display_name": "Ann"}))
    migrate_coverage_cells(brain)
    restored = engagement_brain_from_dict(json.loads(json.dumps(brain.to_dict())))
    migrate_coverage_cells(restored)
    cell = next(c for c in restored.coverage_cells if c["test_type"] == "business_logic")
    assert cell["check"] == MASS_ASSIGNMENT_CHECK and cell["specialist"] == "api_authz"
    assert "business_logic" not in claim_coverage_cell_leases(restored, ["business_logic"])
    lease = claim_coverage_cell_leases(restored, ["api_authz"])["api_authz"]
    assert lease.coverage_cell_id == cell["id"]


def _lead(kind, klass, method="POST", path="/api/v1/x", severity="low"):
    return passive_signals.Lead(key=kind + path, id=f"L-{kind}", kind=kind, klass=klass,
                                severity=severity, origin=BASE, host="app.test",
                                method=method, path=path, detail="d", evidence_id="ex1")


def test_lead_cells_and_hypotheses():
    brain = EngagementBrain(target=BASE)
    leads = [_lead("ledger_response", "business_logic", path="/api/v1/done"),
             _lead("ledger_response_race", "race_condition", path="/api/v1/done"),
             _lead("write_echoes_object", "business_logic", "PATCH", "/api/v1/me", "medium"),
             _lead("state_transition_race", "race_condition", path="/api/v1/o", severity="medium")]
    seed_lead_endpoint_cells(brain, leads)
    by = {(c["path"], c["test_type"]): c for c in brain.coverage_cells}
    assert by[("/api/v1/done", "business_logic")]["specialist"] == "business_logic"
    assert by[("/api/v1/done", "race_condition")]["specialist"] == "business_logic"
    echo = by[("/api/v1/me", "business_logic")]
    assert echo["check"] == MASS_ASSIGNMENT_CHECK and echo["specialist"] == "api_authz"
    passive_signals.seed_hypotheses(brain, leads)
    hyps = {h.methodology_id: h.specialist for h in brain.hypotheses}
    assert hyps["passive_lead:write_echoes_object"] == "api_authz"
    assert hyps["passive_lead:state_transition_race"] == "business_logic"


def test_lead_on_a_non_default_port_merges_into_the_observed_cell():
    base = "http://127.0.0.1:8080"
    brain = EngagementBrain(target=base)
    inventory = collect_parameter_inventory({"target": base, "scope": base, "api_samples": [
        {"method": "POST", "url": base + "/api/v1/lines", "headers": {"content-type": "application/json"},
         "body": json.dumps({"item": "p-100", "count": 1})}]})
    seed_parameter_coverage_cells(brain, inventory)
    before = len(brain.coverage_cells)

    def lead(origin):
        return passive_signals.Lead(key=origin, id="L1", kind="ledger_response",
                                    klass="business_logic", severity="low", origin=origin,
                                    host="127.0.0.1", method="POST", path="/api/v1/lines")
    # Before s9 the lead's bare host ("127.0.0.1") never matched the cell's
    # "127.0.0.1:8080": a second, "unspecified" twin cell was opened.
    assert seed_lead_endpoint_cells(brain, [lead(base)]) == 0
    assert len(brain.coverage_cells) == before
    cell = next(c for c in brain.coverage_cells if c["test_type"] == "business_logic")
    assert cell["priority_rank"] == 0 and cell["identity"] == "anonymous"
    # Another port is another origin.
    assert seed_lead_endpoint_cells(brain, [lead("http://127.0.0.1:9090")]) == 1


@pytest.mark.asyncio
async def test_unspecified_identity_lead_cell_closes_with_live_evidence():
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.tools import ASMToolsManager

    brain = EngagementBrain(target=BASE)
    seed_lead_endpoint_cells(brain, [_lead("write_echoes_object", "business_logic", "POST",
                                           "/api/v1/things", "medium")])
    cell = next(c for c in brain.coverage_cells if c["test_type"] == "business_logic")
    assert cell["identity"] == "unspecified" and cell["specialist"] == "api_authz"
    lease = claim_coverage_cell_leases(brain, ["api_authz"])["api_authz"]
    manager = ASMToolsManager()
    manager._engagement_brain = brain.to_dict()
    evidence_id = evidence_store(manager).record(
        "http_exchange", {"request": {}, "response": {"status": 200}},
        target=BASE + "/api/v1/things", identity="alice", coverage_cell_id=cell["id"])
    out = json.loads(await manager.record_surface_coverage(
        path="/api/v1/things", method="POST", status="tested_clean", test_type="business_logic",
        evidence_id=evidence_id, coverage_cell_id=cell["id"], coverage_lease_id=lease.id))
    assert "error" not in out, out
    state = engagement_brain_from_dict(manager._engagement_brain)
    assert next(c for c in state.coverage_cells if c["id"] == cell["id"])["status"] == "tested_clean"
    # A named identity must still match the evidence.
    named = _new_cell(state, method="POST", path="/api/v1/other", identity="bob",
                      test_type="business_logic", source="surface_applicability")
    state.coverage_cells.append(named)
    manager._engagement_brain = state.to_dict()
    out = json.loads(await manager.record_surface_coverage(
        path="/api/v1/other", method="POST", status="tested_clean", test_type="business_logic",
        evidence_id=evidence_id, coverage_cell_id=named["id"]))
    assert "does not match" in out["error"]


def test_recon_inventory_and_harvest_routes():
    from app.services.agent.recon_inventory import route_for_class
    from app.services.agent.stubbed_harvest import _HYPOTHESIS_TEXT

    assert route_for_class("race_condition") == ("race_condition", "business_logic")
    assert route_for_class("business_logic") == ("business_logic", "business_logic")
    assert _HYPOTHESIS_TEXT["mass"][1] == "api_authz"


def test_stall_recovery_ranks_mass_assignment_with_authorization():
    from app.services.agent import stall_recovery

    assert stall_recovery.stage("business_logic") == 2
    assert stall_recovery.stage("business_logic", MASS_ASSIGNMENT_CHECK) == 1
    brain = EngagementBrain(target=BASE)
    brain.coverage_cells = [
        _new_cell(brain, method="POST", path="/a", test_type="race_condition",
                  source="surface_applicability"),
        _new_cell(brain, method="PATCH", path="/b", test_type="business_logic",
                  source="surface_applicability", check=MASS_ASSIGNMENT_CHECK),
    ]
    args = stall_recovery.recovery_args({"current_iteration": 1, "max_iterations": 20}, brain,
                                        waves_done=0, max_waves=2)
    assert args["specialists"] == ["api_authz", "business_logic"]


def test_ml_pipeline_escalation_goes_to_api_authz():
    from app.services.agent.signal_escalation import _strategy

    assert _strategy("X", [], {"lane": "ml_pipeline_rbac"})[1] == "api_authz"


# --------------------------------------------------------- lanes have tools

# The tool that closes or proves a cell of each class (operation_directive,
# tools.py's *_assigned guards). Every lane also needs record_surface_coverage.
CLASS_TOOLS = {
    "race_condition": "scoped_race_assigned", "csrf": "scoped_csrf_assigned",
    "cors": "scoped_cors_probe_assigned", "crlf": "scoped_response_probe_assigned",
    "open_redirect": "scoped_response_probe_assigned", "xxe": "scoped_xml_entity_assigned",
    "ssti": "scoped_injection_probe_assigned", "command_injection": "scoped_injection_probe_assigned",
    "path_traversal": "scoped_injection_probe_assigned", "nosql": "scoped_injection_probe_assigned",
    "dom_xss": "scoped_dom_xss_assigned", "stored_xss": "scoped_stored_xss_assigned",
    "js_dependency_review": "scan_assigned_js_dependency", "js_secret_review": "scan_assigned_js",
    "xss": "scoped_input_probe_assigned", "sqli": "scoped_input_probe_assigned",
    "dom_open_redirect": "scoped_client_probe_assigned",
    "client_template_injection": "scoped_client_probe_assigned",
    "client_prototype_pollution": "scoped_client_probe_assigned",
    "file_upload": "test_upload_execution", "jwt": "scoped_jwt_probe",
    "saml_sso": "test_saml_sso", "business_logic": "compare_requests",
    # v2: the lanes these classes now route to (test_v2_routing_fixes covers the
    # class-lab cases and second tools).
    "authz": "compare_requests", "graphql": "compare_requests", "websocket": "compare_requests",
}


def test_every_class_lane_holds_the_tools_to_close_its_cells():
    from app.services.agent.coverage_classes import BUILTIN_CLASSES

    brain = EngagementBrain(target=BASE)
    missing = {}
    for klass in BUILTIN_CLASSES:
        for check in ("", MASS_ASSIGNMENT_CHECK) if klass == "business_logic" else ("",):
            lane = _specialist_for(klass, "", brain, check=check)
            tools = set(PROFILES[lane].allowed_tools)
            need = {"record_surface_coverage", *([CLASS_TOOLS[klass]] if klass in CLASS_TOOLS
                                                 and not check else [])}
            if need - tools:
                missing[(klass, check, lane)] = sorted(need - tools)
    assert missing == {}


def test_hypothesis_routing_tables_point_at_lanes_that_can_close_cells():
    from app.services.agent.recon_inventory import _CLASS_ROUTES
    from app.services.agent.stubbed_harvest import _HYPOTHESIS_TEXT

    lanes = {spec for _cls, spec in _CLASS_ROUTES.values()}
    lanes |= {row[1] for row in _HYPOTHESIS_TEXT.values()}
    lanes |= {spec for klass, spec in passive_signals._CLASS_SPECIALIST.items()
              if klass != "surface_review"}  # web_recon's surface notes are not cells
    assert {lane for lane in lanes
            if "record_surface_coverage" not in PROFILES[lane].allowed_tools} == set()


def test_business_logic_profile_tools_and_no_write_bypass():
    tools = set(PROFILES["business_logic"].allowed_tools)
    assert {"record_surface_coverage", "scoped_race_assigned", "compare_requests",
            "replay_http_request", "mutate_captured_request", "get_api_operation_inventory",
            "submit_finding_candidate"} <= tools
    # Nothing here sets or skips the write policy; all of these go through
    # assessment_scope.assert_method_allowed.
    assert not tools & {"request_network_access", "sandbox_shell", "run_poc_python"}
    suffix = PROFILES["business_logic"].system_prompt_suffix
    assert "needs write permission" in suffix and "scoped_race_assigned" in suffix
    assert "check=mass_assignment" in PROFILES["api_authz"].system_prompt_suffix


def test_business_logic_specialist_gets_evidence_and_fact_tools(monkeypatch):
    from app.core.config import settings
    from app.services.agent.fireteam_service import SENDS_HTTP_TOOLS, _with_specialist_facts

    # The run adds search_evidence/read_evidence to any lane that sends HTTP.
    assert set(PROFILES["business_logic"].allowed_tools) & SENDS_HTTP_TOOLS
    monkeypatch.setattr(settings, "AGENT_SPECIALIST_FACTS", True, raising=False)
    tools = list(PROFILES["business_logic"].allowed_tools)
    _with_specialist_facts(tools)
    assert "record_fact" in tools


# ----------------------------------------------------- directive guidance

def _directive_for(cell, *, writes=""):
    from app.services.agent.operation_directive import directives_from_hypotheses

    brain = EngagementBrain(target=BASE)
    brain.coverage_cells = [cell]
    lease = claim_coverage_cell_leases(brain, [cell["specialist"]])
    directive = directives_from_hypotheses(
        brain=brain, profiles_by_name=PROFILES, specialists=[cell["specialist"]],
        default_target=BASE, coverage_leases=lease)[cell["specialist"]]
    if writes:
        directive.parameter_work["writes"] = writes
    return directive.to_prompt_block()


def test_endpoint_cells_get_their_class_guidance():
    brain = EngagementBrain(target=BASE)
    race = _new_cell(brain, method="POST", path="/api/v1/lines", test_type="race_condition",
                     source="surface_applicability", identity="anonymous")
    block = _directive_for(race)
    # Before s9 this text was only reachable for observed-input cells.
    assert "scoped_race_assigned" in block
    csrf = _new_cell(brain, method="POST", path="/p", test_type="csrf",
                     source="surface_applicability", identity="alice")
    assert "scoped_csrf_assigned" in _directive_for(csrf)
    logic = _new_cell(brain, method="POST", path="/api/v1/lines", test_type="business_logic",
                      source="surface_applicability", identity="anonymous")
    assert "Business-logic check" in _directive_for(logic)
    mass = _new_cell(brain, method="PATCH", path="/api/me", test_type="business_logic",
                     source="surface_applicability", identity="anonymous",
                     check=MASS_ASSIGNMENT_CHECK)
    block = _directive_for(mass)
    assert "Mass-assignment check" in block and "Business-logic check" not in block
    closed = _directive_for(logic, writes="closed")
    assert "are closed in this run" in closed and "needs write permission" in closed
    assert "are closed" not in _directive_for(logic, writes="open")


def test_annotate_write_permission_uses_the_transport_rule():
    from app.services.agent.operation_directive import OperationDirective, annotate_write_permission

    class Manager:
        _scoped_policy_applied = True
        _scoped_allow_writes = False
        _scoped_race_action_paths = {"/api/approved"}

    def directive(method, path):
        return OperationDirective(specialist="business_logic", epithet="", target=BASE, goal="",
                                  parameter_work={"location": "endpoint", "method": method,
                                                  "path": path})

    directives = {"a": directive("POST", "/api/v1/lines"), "b": directive("POST", "/api/approved"),
                  "c": directive("GET", "/api/v1/lines")}
    annotate_write_permission(directives, Manager())
    assert directives["a"].parameter_work["writes"] == "closed"
    assert directives["b"].parameter_work["writes"] == "open"
    assert "writes" not in directives["c"].parameter_work
    Manager._scoped_allow_writes = True
    annotate_write_permission(directives, Manager())
    assert directives["a"].parameter_work["writes"] == "open"


# ------------------------------------- s6 twins through dispatch and scoring

class _Twin:
    def __init__(self, bug_class, vulnerable):
        from harness.local_harness.benchmark.class_lab import handler_for

        handler = handler_for(bug_class, vulnerable, "")

        class Quiet(handler):
            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else b""
        headers = {"X-Lab-Identity": "A", "Content-Type": "application/json"}
        req = urllib.request.Request(self.base + path, data=data if method != "GET" else None,
                                     method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 - loopback lab
                status, text, rh = resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as err:
            status, text, rh = err.code, err.read().decode(), dict(err.headers)
        return status, text, rh, headers, data.decode()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


# What the twin's landing page does in a browser (the observation phase).
TWIN_STEPS = {
    "business_logic": [("GET", "/api/cart", None),
                       ("POST", "/api/cart/lines", {"item": "p-100", "count": 1}),
                       ("POST", "/api/cart/checkout", None)],
    "mass_assignment": [("GET", "/api/me", None), ("PATCH", "/api/me", {"display_name": "Ann"})],
}
# An observed cell of each class-lab case (its lane is the one under test).
TARGET_CELL = {"business_logic": ("POST", "/api/cart/lines", "business_logic"),
               "mass_assignment": ("PATCH", "/api/me", "business_logic")}
LAB = {"X-Lab-Identity": "A", "Content-Type": "application/json"}


def _observe(twin, bug_class):
    """Map the twin the way the crawler and passive leads would; no tests sent."""
    samples, book = [], passive_signals.LeadBook(1, f"s9-{bug_class}-{secrets.token_hex(3)}")
    for i, (method, path, body) in enumerate(TWIN_STEPS[bug_class]):
        status, text, rh, qh, sent = twin.call(method, path, body)
        url = twin.base + path
        samples.append({"method": method, "url": url, "headers": {"content-type": qh["Content-Type"]},
                        **({"body": sent} if sent else {})})
        book.ingest(f"ex{i}", {}, {"kind": "http_exchange", "payload": {
            "request": {"method": method, "url": url, "headers": qh, "body": sent},
            "response": {"status": status, "headers": rh, "body": text}}})
    cmap = build_capability_map_from_dict({"target": twin.base, "scope": twin.base,
                                           "api_samples": samples})
    brain = EngagementBrain(target=twin.base)
    seed_hypotheses_from_capability_map(brain, cmap.to_dict())
    seed_parameter_coverage_cells(brain, cmap.parameter_inventory)
    leads = list(book.leads.values())
    seed_lead_endpoint_cells(brain, leads)
    passive_signals.seed_hypotheses(brain, leads)
    return cmap, brain


def _evidence_ids(raw):
    """Evidence ids a tool result names (replay_http_request / compare_requests JSON)."""
    found = []

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "evidence_id" and isinstance(item, str) and item:
                    found.append(item)
                else:
                    walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
    try:
        walk(json.loads(raw))
    except (TypeError, ValueError):
        pass
    return list(dict.fromkeys(found))


class ScriptedSpecialist:
    """Stands in for the model: a fixed tool plan per leased cell.

    Every tool runs for real on the manager (scope, write rules, evidence
    store); a tool outside the directive's allowed_tools is refused, the way
    the specialist loop refuses it.
    """

    def __init__(self, manager, base):
        self.manager, self.base = manager, base
        self.calls: list[tuple[str, str, str]] = []  # (specialist, cell test_type, tool)
        self.refused: list[tuple[str, str]] = []

    async def tool(self, directive, cell, name, **args):
        from app.services.agent.fireteam_service import ToolInvocation

        self.calls.append((directive.specialist, cell.get("test_type", ""), name))
        if name not in directive.allowed_tools:
            self.refused.append((directive.specialist, name))
            return ToolInvocation(tool=name, args=args, success=False, summary="",
                                  error="tool not allowed for this specialist"), {}
        raw = await getattr(self.manager, name)(**args)
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
        except ValueError:
            parsed = {"output": raw}
        ok = isinstance(parsed, dict) and not parsed.get("error")
        return ToolInvocation(tool=name, args=args, success=ok, summary=str(raw)[:200],
                              evidence_ids=_evidence_ids(raw) if isinstance(raw, str) else [],
                              started_at=time.time()), parsed

    def _req(self, method, path, body=None):
        spec = {"method": method, "url": self.base + path, "headers": dict(LAB)}
        if body is not None:
            spec["json"] = body
        return spec

    async def run(self, directive):
        from app.services.agent.fireteam_service import SpecialistReport

        brain = engagement_brain_from_dict(self.manager._engagement_brain)
        cell = next((c for c in brain.coverage_cells if c["id"] == directive.coverage_cell_id), {})
        hid = directive.hypothesis_ids[0] if directive.lease_id and directive.hypothesis_ids else ""
        common = {"coverage_cell_id": cell.get("id", ""), "hypothesis_id": hid or None,
                  "use_auth_session": False}
        calls, verdict, results = [], "inconclusive", []
        kind = cell.get("test_type")
        if kind == "business_logic" and cell.get("check") == MASS_ASSIGNMENT_CHECK:
            canary = "s9-" + secrets.token_hex(4)
            inv, diff = await self.tool(directive, cell, "compare_requests",
                                        baseline=self._req("PATCH", "/api/me", {"display_name": "Ann"}),
                                        mutant=self._req("PATCH", "/api/me",
                                                         {"display_name": "Ann", "role": canary}),
                                        **common)
            calls.append(inv)
            inv2, back = await self.tool(directive, cell, "replay_http_request", method="GET",
                                         url=self.base + "/api/me", headers=dict(LAB), **common)
            calls.append(inv2)
            persisted = canary in json.dumps(back)
            if persisted:  # put the profile back
                await self.tool(directive, cell, "replay_http_request", method="PATCH",
                                url=self.base + "/api/me", headers=dict(LAB),
                                body={"role": "member"}, **common)
            verdict, status = ("proven", "in_focus") if persisted else ("killed", "tested_clean")
        elif kind == "business_logic":
            # Either cart cell (lines or checkout): add a negative line next to a
            # normal one, then check out and read what was charged.
            inv, diff = await self.tool(directive, cell, "compare_requests",
                                        baseline=self._req("POST", "/api/cart/lines",
                                                           {"item": "p-100", "count": 1}),
                                        mutant=self._req("POST", "/api/cart/lines",
                                                         {"item": "p-100", "count": -3}),
                                        **common)
            calls.append(inv)
            inv2, back = await self.tool(directive, cell, "replay_http_request", method="POST",
                                         url=self.base + "/api/cart/checkout", headers=dict(LAB),
                                         **common)
            calls.append(inv2)
            preview = str(((back.get("response") or {}).get("body_preview")) or "")
            charged = json.loads(preview).get("charged", 0) if preview.startswith("{") else 0
            verdict, status = ("proven", "in_focus") if charged < 0 else ("killed", "tested_clean")
        elif kind == "race_condition":
            inv, out = await self.tool(directive, cell, "scoped_race_assigned",
                                       coverage_cell_id=cell["id"],
                                       coverage_lease_id=directive.coverage_lease_id,
                                       field="count", readback_url=self.base + "/api/cart",
                                       cleanup_url_template=self.base + "/api/cart?n=__PROWL_NONCE__")
            calls.append(inv)
            status = ""
            await self.tool(directive, cell, "record_surface_coverage",
                            path=cell["path"], method=cell["method"], status="inconclusive",
                            reason=f"race probe not run: {out.get('error') or out.get('reason')}",
                            coverage_cell_id=cell["id"],
                            coverage_lease_id=directive.coverage_lease_id)
        else:
            status = ""
        evidence = [e for inv in calls if inv.success for e in inv.evidence_ids]
        if kind == "business_logic" and status and evidence:
            await self.tool(directive, cell, "record_surface_coverage",
                            path=cell["path"], method=cell["method"], status=status,
                            test_type="business_logic", evidence_id=evidence[-1],
                            reason="tamper accepted" if status == "in_focus" else "",
                            coverage_cell_id=cell["id"],
                            coverage_lease_id=directive.coverage_lease_id)
            if hid:
                results = [{"hypothesis_id": hid, "verdict": verdict, "evidence_ids": evidence,
                            "evidence": f"{kind} {status} on {cell['method']} {cell['path']}"}]
        return SpecialistReport(
            specialist=directive.specialist, role=directive.specialist, mission="",
            summary=f"{kind}: {verdict}", tool_calls=calls, verdict=verdict,
            hypothesis_ids=[hid] if hid else [], hypothesis_results=results,
            evidence=f"{kind} {verdict}", assigned_hypothesis_id=hid,
            lease_id=directive.lease_id, coverage_cell_id=directive.coverage_cell_id,
            coverage_lease_id=directive.coverage_lease_id, stop_reason="done")


def _ledger_rows(brain):
    """The run ledger's hypothesis rows: the status record_hypotheses stores
    (penetration_task_graph.ledger_status) mapped by latest_run's rule
    (action_ledger.hypothesis_coverage_state)."""
    from app.services.agent.action_ledger import hypothesis_coverage_state
    from app.services.agent.penetration_task_graph import ledger_status

    rows = []
    for node in ((brain.task_graph or {}).get("nodes") or {}).values():
        status = ledger_status(str(node.get("status") or "pending"),
                               bool(node.get("awaiting_verification")))
        rows.append({"id": node.get("id"), "title": node.get("title"),
                     "specialist": node.get("specialist"),
                     "state": hypothesis_coverage_state(status, node.get("evidence_ids")),
                     "attempts": node.get("attempts", 0),
                     "evidence_ids": node.get("evidence_ids") or []})
    return rows


def _score(case_id, base, brain, root: Path):
    from harness.local_harness.benchmark.class_lab_manifest import build_manifest
    from harness.local_harness.product_class_benchmark import score_case

    case = next(c for c in build_manifest(base)["cases"] if c["id"] == case_id)
    run_dir = root / case["run_dir"]
    run_dir.mkdir(parents=True)
    (run_dir / "product_assessment.json").write_text(json.dumps({
        "target": base, "scope": base, "complete": True,
        "ledger_metrics": {"receipt_complete": True}}))
    (run_dir / "agent_ledger.json").write_text(json.dumps(
        [{"status": "completed", "hypotheses": _ledger_rows(brain)}]))
    (run_dir / "findings.jsonl").write_text("")
    return case, score_case(case, root)


async def _dispatch_twin(monkeypatch, bug_class, vulnerable, *, writes_closed=False, waves=4):
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.fireteam_service import FireteamResult
    from app.services.agent.tools import ASMToolsManager

    twin = _Twin(bug_class, vulnerable)
    try:
        cmap, brain = _observe(twin, bug_class)
        manager = ASMToolsManager()
        register_scope(manager, twin.base)
        if writes_closed:
            manager._scoped_policy_applied = True
            manager._scoped_allow_writes = False
        manager._capability_map = cmap.to_dict()
        manager._engagement_brain = brain.to_dict()
        method, path, kind = TARGET_CELL[bug_class]
        target = next(c for c in brain.coverage_cells
                      if (c["method"], c["path"], c["test_type"]) == (method, path, kind))
        lane = target["specialist"]
        script = ScriptedSpecialist(manager, twin.base)
        seen = []

        async def fake_fireteam(*, mission, directives, **_kwargs):
            seen.extend(directives.values())
            reports = [await script.run(d) for d in directives.values()]
            return FireteamResult(mission=mission, specialists_run=list(directives),
                                  reports=reports)

        monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
        cell = target
        for _ in range(waves):
            await manager.fireteam_dispatch(mission=f"s9 {bug_class}", specialists=[lane],
                                            targets=[twin.base])
            state = engagement_brain_from_dict(manager._engagement_brain)
            leased = {d.coverage_cell_id for d in seen}
            worked = [c for c in state.coverage_cells
                      if c["id"] in leased and c["test_type"] == "business_logic"]
            done = [c for c in worked if c["status"] in {"in_focus", "tested_clean", "finding"}
                    or (writes_closed and c.get("needs_write_permission"))]
            if worked:
                cell = (done or worked)[0]
            if done:
                break
        return twin.base, lane, state, cell, script, seen
    finally:
        twin.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("bug_class,lane,case_lane", [
    ("business_logic", "business_logic", "business_logic"),
    ("mass_assignment", "api_authz", "api_authz"),
])
async def test_class_lab_twins_through_dispatch_and_scoring(monkeypatch, tmp_path, bug_class,
                                                            lane, case_lane):
    results = {}
    for vulnerable in (True, False):
        base, claimed_by, brain, cell, script, seen = await _dispatch_twin(
            monkeypatch, bug_class, vulnerable)
        # The cell is claimed by the lane the manifest expects.
        assert claimed_by == lane
        assert any(d.specialist == lane and d.coverage_cell_id == cell["id"] for d in seen)
        assert not [c for c in script.calls if c[0] != lane]
        # The lane had every tool its plan used.
        assert script.refused == []
        polarity = "positive" if vulnerable else "negative"
        case, scored = _score(f"{bug_class}-{polarity}", base, brain, tmp_path / polarity)
        assert case["specialist"] == case_lane
        results[polarity] = (cell, scored, script)

    cell, scored, script = results["positive"]
    assert cell["status"] == "in_focus" and cell["evidence_ids"]
    assert (lane, "business_logic", "compare_requests") in script.calls
    assert scored["test_attempted"] and scored["evidence_captured"]
    # The tamper signal is on the cell (in_focus, evidence); the hypothesis node
    # holds a proven claim that waits for independent verification. This plan
    # submits no tamper receipt, so nothing is published. v1: the ledger says
    # awaiting_verification, never not_attempted or tested_no_signal (the
    # receipt plan that reaches verified is in test_v1_logic_verifier.py).
    assert scored["miss_reason"] == "awaiting_verification"
    assert scored["metrics"]["verified_true_positives"] == 0

    cell, scored, _script = results["negative"]
    assert cell["status"] == "tested_clean" and cell["evidence_ids"]
    assert scored["negative_with_evidence"] and scored["miss_reason"] is None
    assert scored["status"] == "pass"


@pytest.mark.asyncio
async def test_closed_writes_are_recorded_not_skipped(monkeypatch):
    base, lane, brain, cell, script, seen = await _dispatch_twin(
        monkeypatch, "business_logic", True, writes_closed=True, waves=2)
    assert lane == "business_logic"
    directive = next(d for d in seen if d.coverage_cell_id == cell["id"])
    assert directive.parameter_work["writes"] == "closed"
    assert "are closed in this run" in directive.to_prompt_block()
    # The write was refused by the transport rule; the cell says why.
    assert cell["status"] == "inconclusive" and cell.get("needs_write_permission")
    assert cell["reason"].startswith("needs write permission: POST /api/cart/")
    assert not cell["evidence_ids"]
