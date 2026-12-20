"""v2: the class-lab lanes, the coverage routing and the tools agree.

s9 listed mismatches between the class-lab manifest's expected lane and the
lane coverage cells were routed to. v2 resolves each one by the codebase's own
conventions (see docs/parity/v2-routing-fixes.md):

* xxe -> server_injection (known-file proof, inband_xxe_probe, the manifest);
* graphql -> graphql_api (hunt card, methodology card, recon, the manifest);
* authz and the identity matrix -> api_authz (object- and function-level
  authorization); auth_logic keeps session, token, CSRF and WebSocket
  handshake checks, so cswsh stays with auth_logic and realtime hunts follow.

The twins at the end run through the real ``fireteam_dispatch`` with a
scripted specialist (``ScriptedSpecialist`` from s9) and are scored with the
s6 scorer.
"""

from __future__ import annotations

import json
import secrets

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
from app.services.agent.runtime_mapper import ingest_operations
from app.services.agent.vulnerability_catalog import MASS_ASSIGNMENT_CHECK, specialist_for_class
from tests.test_s9_logic_routing import (
    CLASS_TOOLS,
    ScriptedSpecialist,
    _Twin,
)

BASE = "https://app.test"


# ------------------------------------------------------------------ routing

def test_routing_table_after_v2():
    assert specialist_for_class("xxe") == "server_injection"
    assert specialist_for_class("graphql") == "graphql_api"
    assert specialist_for_class("authz") == "api_authz"
    assert specialist_for_class("csrf") == "auth_logic"
    # v4: OAuth/SAML cells go to the SSO lane (test_v4_routing_cleanup).
    for klass in ("oauth", "saml_sso"):
        assert specialist_for_class(klass) == "saml_sso"
    brain = EngagementBrain(target=BASE)
    assert _specialist_for("authorization", "", brain) == "api_authz"
    for klass in ("jwt", "websocket", "auth"):
        assert _specialist_for(klass, "", brain) == "auth_logic"
    # v4: cors moved to api_authz (test_v4_routing_cleanup).
    assert specialist_for_class("cors") == "api_authz"
    assert specialist_for_class("ssti") == "server_injection"


# The class-lab case -> the coverage class whose cells carry its work.
CASE_CLASS = {
    "sqli": "sqli", "sqli_encoded": "sqli", "sqli_post_blind": "sqli", "format_switch": "sqli",
    "xss": "xss", "xss_dom": "xss", "xss_post_xhr": "xss",
    "ssrf": "ssrf", "ssrf_inband": "ssrf",
    "idor": "authz", "bfla": "authz", "graphql_authz": "graphql", "graphql_batching": "graphql",
    "unsafe_file_upload": "file_upload", "upload_exec": "file_upload",
    "csrf": "csrf", "jwt": "jwt", "cswsh": "websocket",
    "ssti": "ssti", "command_injection": "command_injection", "path_traversal": "path_traversal",
    "xxe": "xxe", "business_logic": "business_logic",
    # w1 twins: the socket's cell (websocket) and the GraphQL endpoint's cell.
    "cswsh_samesite": "websocket", "graphql_subscription": "graphql", "graphql_apq": "graphql",
    "graphql_persisted_authz": "graphql", "graphql_get_batch": "graphql",
}


def test_every_class_lab_case_routes_to_the_lane_the_manifest_expects():
    from harness.local_harness.benchmark.class_lab_manifest import CASES

    brain = EngagementBrain(target=BASE)
    wrong = {}
    for case, (_category, _endpoint, lane) in CASES.items():
        if case == "mass_assignment":
            routed = _specialist_for("business_logic", "", brain, check=MASS_ASSIGNMENT_CHECK)
        else:
            routed = _specialist_for(CASE_CLASS[case], "", brain)
        if routed != lane:
            wrong[case] = (routed, lane)
    assert wrong == {}
    assert set(CASE_CLASS) | {"mass_assignment"} == set(CASES)


# Classes s9's CLASS_TOOLS did not name, and second tools a class needs.
EXTRA_CLASS_TOOLS = {
    "authz": {"compare_requests", "run_custom_probe"},
    "authorization": {"compare_requests"},
    "graphql": {"compare_requests", "replay_http_request"},
    "websocket": {"compare_requests"},
    "xxe": {"scoped_xml_entity_assigned", "inband_xxe_probe", "transport_variant_probe"},
    "csrf": {"scoped_csrf_assigned"},
    # v4: evidence-opened oauth/saml_sso lead cells are re-sent and tampered
    # from the lead's exchange; cors cells use the credentialed-origin probe.
    "oauth": {"replay_http_request", "list_captured_requests", "mutate_captured_request"},
    "saml_sso": {"replay_http_request", "list_captured_requests", "test_saml_sso"},
    "cors": {"scoped_cors_probe_assigned"},
}


def test_every_class_lane_holds_its_class_tools_including_v2_classes():
    from app.services.agent.coverage_classes import BUILTIN_CLASSES

    brain = EngagementBrain(target=BASE)
    missing = {}
    for klass in sorted(set(BUILTIN_CLASSES) | set(CASE_CLASS.values())):
        lane = _specialist_for(klass, "", brain)
        need = {"record_surface_coverage", *EXTRA_CLASS_TOOLS.get(klass, ())}
        if klass in CLASS_TOOLS:
            need.add(CLASS_TOOLS[klass])
        gap = need - set(PROFILES[lane].allowed_tools)
        if gap:
            missing[(klass, lane)] = sorted(gap)
    assert missing == {}


def test_every_routing_table_names_a_real_lane_that_can_close_cells():
    from app.services.agent import finding_lessons, operator_deepen, source_leads
    from app.services.agent.capability_map import ATTACK_SPECIALIST_NAMES
    from app.services.agent.engagement_brain import _HUNT_CARDS
    from app.services.agent.methodology_catalog import methodologies_from_capability_map
    from app.services.agent.recon_inventory import _CLASS_ROUTES

    lanes = {spec for _cls, spec in _CLASS_ROUTES.values()}
    lanes |= {spec for _cls, spec in source_leads._CWE_CLASS.values()}
    lanes |= {spec for _re, (_cls, spec) in source_leads._KEYWORD_CLASS}
    lanes |= {spec for _keys, spec in operator_deepen._SPECIALIST_BY_CLASS}
    lanes |= {lane for group in finding_lessons.CATEGORY_LANES.values() for lane in group}
    lanes |= {card["specialist"] for card in _HUNT_CARDS.values()}
    assert lanes - set(PROFILES) == set()
    assert set(ATTACK_SPECIALIST_NAMES) - set(PROFILES) == set()
    # Every cell-producing routing table points at a lane that can close a cell.
    closers = {lane for _cls, lane in _CLASS_ROUTES.values()}
    assert {lane for lane in closers
            if "record_surface_coverage" not in PROFILES[lane].allowed_tools} == set()
    cmap = {"target": BASE, "has_graphql": True, "websockets": ["wss://app.test/live"],
            "api_samples": [{"method": "POST", "url": BASE + "/soap/xml",
                             "headers": {"content-type": "text/xml"}, "body": "<?xml?><a/>"}],
            "api_endpoints": [{"method": "POST", "path": "/graphql"},
                              {"method": "POST", "path": "/soap/xml"}]}
    cards = {m.id: m.specialist for m in methodologies_from_capability_map(cmap)}
    assert cards["graphql_authz"] == "graphql_api"
    assert cards["realtime_channel_auth"] == "auth_logic"
    assert cards["xxe_xml_parser"] == "server_injection"


def test_hypothesis_sources_agree_with_cell_routing():
    import inspect

    from app.services.agent import source_leads
    from app.services.agent.capability_map import select_specialists_for_map
    from app.services.agent.engagement_brain import _HUNT_CARDS
    from app.services.agent.recon_inventory import route_for_class
    from app.services.agent.stubbed_harvest import _HYPOTHESIS_TEXT

    for klass in ("xxe", "ssti", "command_injection", "path_traversal", "nosql"):
        assert route_for_class(klass)[1] == specialist_for_class(klass) == "server_injection"
    assert route_for_class("graphql")[1] == "graphql_api"
    assert route_for_class("idor")[1] == route_for_class("authz")[1] == "api_authz"
    assert source_leads._CWE_CLASS["611"] == ("xxe", "server_injection")
    assert _HYPOTHESIS_TEXT["ws"][1] == "auth_logic"
    assert _HUNT_CARDS["realtime"]["specialist"] == "auth_logic"
    source = inspect.getsource(select_specialists_for_map)
    assert '"realtime": "auth_logic"' in source and '"realtime": "api_authz"' not in source


def test_operation_hypotheses_and_identity_matrix_go_to_api_authz():
    brain = EngagementBrain(target=BASE)
    ingest_operations(brain, [{"method": "GET", "url": BASE + "/api/orders/7"},
                              {"method": "GET", "url": "wss://app.test/live"}], identity="alice")
    by_title = {h.title: h.specialist for h in brain.hypotheses if h.id.startswith("operation-")}
    assert by_title["Assess rest GET /api/orders/7"] == "api_authz"
    # A WebSocket connect is a handshake check first.
    assert by_title["Assess websocket GET /live"] == "auth_logic"
    brain.identity_matrix = {"identities": [
        {"name": "bob", "host": "app.test", "role": "", "tenant": "", "status": "active",
         "reason": ""}]}
    migrate_coverage_cells(brain)
    matrix = [c for c in brain.coverage_cells if c.get("source") == "identity_matrix"]
    assert matrix and {c["specialist"] for c in matrix} == {"api_authz"}
    ws = [c for c in brain.coverage_cells if c["test_type"] == "websocket"]
    assert len(ws) == 1 and ws[0]["specialist"] == "auth_logic"
    assert "api_authz" in claim_coverage_cell_leases(brain, ["api_authz"])


def test_api_authz_gets_the_authorization_proof_tools():
    import inspect

    from app.services.agent import fireteam_service

    source = inspect.getsource(fireteam_service)
    # "api_logic" named no profile, so api_authz never got these.
    assert '"independent_verifier", "api_logic"' not in source
    assert '("auth_logic", "independent_verifier", "api_authz", "coverage")' in source


# ------------------------------------------------------- deepen and lessons

@pytest.mark.parametrize("text,lane", [
    ("oauth", "saml_sso"), ("OAuth redirect_uri open redirect", "saml_sso"),
    ("oauth_token_leak", "saml_sso"), ("saml", "saml_sso"), ("SSO login bypass", "saml_sso"),
    ("auth", "auth_logic"), ("broken authentication", "auth_logic"),
    ("unauthenticated admin access", "auth_logic"), ("password reset", "auth_logic"),
    ("authorization bypass", "api_authz"), ("BFLA on suspend", "api_authz"),
    ("forced browsing", "explorer"), ("trace header", "explorer"), ("lesson", "explorer"),
    ("race condition", "business_logic"), ("rce in diagnostics", "server_injection"),
    ("xxe", "server_injection"), ("graphql batching", "graphql_api"),
])
def test_deepen_routes_by_word_start_and_sso_before_auth(text, lane):
    from app.services.agent.operator_deepen import _specialist_for

    assert _specialist_for("", text) == lane


def test_file_upload_lessons_reach_the_upload_lane():
    from app.services.agent.finding_lessons import CATEGORY_LANES

    assert CATEGORY_LANES["file_upload"] == {"file_upload"}
    assert CATEGORY_LANES["xxe"] == {specialist_for_class("xxe")}
    assert specialist_for_class("cors") in CATEGORY_LANES["cors"]
    assert CATEGORY_LANES["idor"] == {specialist_for_class("authz")}


# ------------------------------------------------- race and follow-up lane

def _race_lead_cell(source="passive_lead", identity="unspecified"):
    brain = EngagementBrain(target=BASE)
    cell = _new_cell(brain, method="POST", path="/api/v1/redeem", host="app.test",
                     identity=identity, parameter="endpoint", test_type="race_condition",
                     source=source)
    brain.coverage_cells.append(cell)
    return brain, cell


@pytest.mark.asyncio
@pytest.mark.parametrize("source,accepted", [("passive_lead", True),
                                             ("observation_followup", True),
                                             ("surface_applicability", True),
                                             ("recon", False)])
async def test_scoped_race_accepts_lead_and_evidence_opened_cells(source, accepted):
    from app.services.agent.tools import ASMToolsManager

    brain, cell = _race_lead_cell(source)
    lease = claim_coverage_cell_leases(brain, ["business_logic"])["business_logic"]
    manager = ASMToolsManager()
    manager._engagement_brain = brain.to_dict()
    manager._capability_map = {"target": BASE, "scope": BASE}
    out = await manager.scoped_race_assigned(
        coverage_cell_id=cell["id"], coverage_lease_id=lease.id, field="code",
        readback_url=BASE + "/api/v1/redeemed", cleanup_url_template=BASE + "/x?n=__PROWL_NONCE__")
    if accepted:
        # Past the lease guard: the same operator approvals still apply.
        assert out["error"] == "operator_approval_required", out
    else:
        assert out["error"] == "invalid_coverage_lease", out
    # Approved paths but no observed readback page: still refused.
    manager._scoped_race_action_paths = {"/api/v1/redeem"}
    manager._scoped_race_cleanup_paths = {"/x"}
    out = await manager.scoped_race_assigned(
        coverage_cell_id=cell["id"], coverage_lease_id=lease.id, field="code",
        readback_url=BASE + "/api/v1/redeemed", cleanup_url_template=BASE + "/x?n=__PROWL_NONCE__")
    assert out["error"] == ("observed_readback_page_missing" if accepted
                            else "invalid_coverage_lease")


def test_coverage_followup_wave_includes_passive_lead_cells():
    from app.services.agent.tester_loop import COVERAGE_FOLLOWUP_SOURCES, _coverage_followup_wave

    assert "passive_lead" in COVERAGE_FOLLOWUP_SOURCES
    brain = EngagementBrain(target=BASE)
    seed_lead_endpoint_cells(brain, [passive_signals.Lead(
        key="k", id="L1", kind="ledger_response_race", klass="race_condition", severity="low",
        origin=BASE, host="app.test", method="POST", path="/api/v1/redeem")])
    step = _coverage_followup_wave({"engagement_brain": brain.to_dict()}, [], BASE)
    assert step and step["tool_args"]["specialists"] == ["business_logic"]
    assert "race_condition" in step["tool_args"]["mission"]


@pytest.mark.asyncio
async def test_coverage_followup_dispatch_leases_a_passive_lead_cell(monkeypatch):
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.fireteam_service import FireteamResult, SpecialistReport
    from app.services.agent.tools import ASMToolsManager

    brain = EngagementBrain(target=BASE)
    seed_lead_endpoint_cells(brain, [passive_signals.Lead(
        key="k", id="L1", kind="ledger_response", klass="business_logic", severity="low",
        origin=BASE, host="app.test", method="POST", path="/api/v1/done")])
    manager = ASMToolsManager()
    register_scope(manager, BASE)
    manager._capability_map = {"target": BASE, "scope": BASE}
    manager._engagement_brain = brain.to_dict()
    seen = []

    async def fake_fireteam(*, mission, directives, **_kwargs):
        seen.extend(directives.values())
        return FireteamResult(mission=mission, specialists_run=list(directives), reports=[
            SpecialistReport(specialist=n, role=n, mission=mission, summary="", verdict="inconclusive",
                             coverage_cell_id=d.coverage_cell_id,
                             coverage_lease_id=d.coverage_lease_id)
            for n, d in directives.items()])

    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
    await manager.fireteam_dispatch(mission="follow up", specialists=["business_logic"],
                                    targets=[BASE], mode="coverage_followup")
    cell = next(c for c in brain.coverage_cells if c["test_type"] == "business_logic")
    directive = next(d for d in seen if d.specialist == "business_logic")
    assert directive.coverage_cell_id == cell["id"]
    # An endpoint (passive-lead) cell gets its class guidance and write annotation.
    assert directive.parameter_work["location"] == "endpoint"
    assert "Business-logic check" in directive.to_prompt_block()


# --------------------------------------------------------- directive text

def _block(cell):
    from app.services.agent.operation_directive import directives_from_hypotheses

    brain = EngagementBrain(target=BASE)
    brain.coverage_cells = [cell]
    lease = claim_coverage_cell_leases(brain, [cell["specialist"]])
    return directives_from_hypotheses(
        brain=brain, profiles_by_name=PROFILES, specialists=[cell["specialist"]],
        default_target=BASE, coverage_leases=lease)[cell["specialist"]].to_prompt_block()


def test_class_guidance_reaches_v2_lanes():
    brain = EngagementBrain(target=BASE)
    cmdi = _new_cell(brain, method="GET", path="/tools", identity="anonymous",
                     parameter="query:addr", test_type="command_injection",
                     source="parameter_inventory")
    block = _block(cmdi)
    # Before v2 an earlier command_injection branch hid the scoped probe text.
    assert "scoped_injection_probe_assigned" in block and "benign output marker" in block
    gql = _new_cell(brain, method="POST", path="/graphql", identity="anonymous",
                    test_type="graphql", source="surface_applicability")
    assert gql["specialist"] == "graphql_api" and "GraphQL check" in _block(gql)
    xxe = _new_cell(brain, method="POST", path="/api/items", identity="anonymous",
                    parameter="body_xml:document", test_type="xxe", source="parameter_inventory")
    block = _block(xxe)
    assert xxe["specialist"] == "server_injection"
    assert "scoped_xml_entity_assigned" in block and "inband_xxe_probe" in block


# ------------------------------------- class-lab twins through dispatch

LAB_A = {"X-Lab-Identity": "A", "Content-Type": "application/json"}
WS_HEADERS = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
              "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
FOREIGN_ORIGIN = "https://cswsh-canary.invalid"
# What the browser did on each twin's landing page as identity A.
TWIN_STEPS = {
    "xxe": [("POST", "/api/v2/items", {"sku": "A-100", "note": "hi"})],
    "graphql_batching": [("POST", "/graphql",
                          {"query": 'mutation { redeem(code: "123") { ok grant } }'})],
    "idor": [("GET", "/api/objects/1", None)],
    "bfla": [("GET", "/manage", None), ("POST", "/api/accounts/B/suspend", None)],
    "cswsh": [("WS", "/live", None)],
}
# The cell class each case's lane must claim and close.
TARGET_CLASS = {"xxe": "xxe", "graphql_batching": "graphql", "idor": "authz", "bfla": "authz",
                "cswsh": "websocket"}
TWIN_LANE = {"xxe": "server_injection", "graphql_batching": "graphql_api", "idor": "api_authz",
             "bfla": "api_authz", "cswsh": "auth_logic"}
OBSERVER = "A"  # the identity the browser mapped each twin as
# w1: lane plans for more twin classes (test_w1_verifier_gaps registers them):
# bug_class -> async plan(specialist, cell, call, linked, common) returning
# (status, evidence_id, reason, claim).
EXTRA_PLANS: dict = {}
# The manifest endpoint of the authorization cases (the matrix also opens
# cells on the routes around it, e.g. bfla's GET /manage).
TARGET_PATH = {"idor": "/api/objects/1", "bfla": "/api/accounts/B/suspend"}
# v3: and method (the bfla undo is a DELETE on the same path, which the
# mapper records as another operation with its own matrix cells).
TARGET_METHOD = {"idor": "GET", "bfla": "POST"}


def _is_target(bug_class, cell):
    kind = TARGET_CLASS[bug_class]
    return (cell.get("test_type") == kind and cell.get("source") != "legacy_check"
            and (kind != "authz" or (cell.get("source") == "identity_matrix"
                                     and cell.get("path") == TARGET_PATH[bug_class]
                                     and cell.get("method") == TARGET_METHOD[bug_class])))
SERVER_SIDE = {"ssti", "command_injection", "path_traversal", "nosql"}


def _observe(twin, bug_class, manager):
    """Map the twin as the crawler and runtime mapper would (no tests sent)."""
    from app.services.agent.assessment_sessions import identity_registry

    samples, requests = [], []
    book = passive_signals.LeadBook(1, f"v2-{bug_class}-{secrets.token_hex(3)}")
    for i, (method, path, body) in enumerate(TWIN_STEPS[bug_class]):
        url = twin.base + path
        if method == "WS":
            # The page opened a WebSocket; the recorder keeps the handshake.
            requests.append({"method": "GET", "url": url.replace("http://", "ws://"),
                             "headers": dict(WS_HEADERS)})
            continue
        status, text, rh, qh, sent = twin.call(method, path, body)
        samples.append({"method": method, "url": url,
                        "headers": {"content-type": qh["Content-Type"]},
                        **({"body": sent} if sent else {})})
        requests.append({"method": method, "url": url,
                         "headers": {"content-type": qh["Content-Type"]}, "body": sent})
        book.ingest(f"ex{i}", {}, {"kind": "http_exchange", "payload": {
            "request": {"method": method, "url": url, "headers": qh, "body": sent},
            "response": {"status": status, "headers": rh, "body": text}}})
    endpoints = [{"method": m, "path": p} for m, p, _b in TWIN_STEPS[bug_class] if m != "WS"]
    cmap = build_capability_map_from_dict({
        "target": twin.base, "scope": twin.base, "pages_visited": [twin.base + "/"],
        "api_samples": samples, "api_endpoints": endpoints,
        "websockets": [twin.base.replace("http://", "ws://") + p
                       for m, p, _b in TWIN_STEPS[bug_class] if m == "WS"]})
    brain = EngagementBrain(target=twin.base)
    seed_hypotheses_from_capability_map(brain, cmap.to_dict())
    ingest_operations(brain, requests, identity="A")
    seed_parameter_coverage_cells(brain, cmap.parameter_inventory)
    leads = list(book.leads.values())
    seed_lead_endpoint_cells(brain, leads)
    passive_signals.seed_hypotheses(brain, leads)
    manager._capability_map = cmap.to_dict()
    manager._engagement_brain = brain.to_dict()
    # The two lab accounts, registered the way an operator registers them
    # (the session cookie the lab issues).
    registry = identity_registry(manager)
    for name in ("A", "B"):
        registry.register(name, twin.base, cookies={"lab_session": name})
    return cmap


def _body(exchange):
    response = (exchange or {}).get("response") or {}
    return str(response.get("body_preview") or response.get("body") or "")


class TwinSpecialist(ScriptedSpecialist):
    """A fixed, class-specific tool plan for whatever cell the lane was leased."""

    def __init__(self, manager, base, bug_class):
        super().__init__(manager, base)
        self.bug_class = bug_class
        self.sample_ref = ""
        self.closed: list[tuple[str, str, str]] = []  # (lane, test_type, status)
        self.submitted: list[tuple[str, bool, str]] = []  # (class, accepted, output)

    async def tool(self, directive, cell, name, **args):
        """s9's tool runner with the executor's own receipt rule.

        ``fireteam_service`` keeps an evidence id only when the output names it
        as ``"evidence_id": "<id>"`` and the record is an http_exchange (status
        below 500) made for this call's ``hypothesis_id``.
        """
        import re
        import time

        from app.services.agent.evidence_store import evidence_store
        from app.services.agent.fireteam_service import ToolInvocation

        self.calls.append((directive.specialist, cell.get("test_type", ""), name))
        if name not in directive.allowed_tools:
            self.refused.append((directive.specialist, name))
            return ToolInvocation(tool=name, args=args, success=False, summary="",
                                  error="tool not allowed for this specialist"), {}
        raw = await getattr(self.manager, name)(**args)
        text = raw if isinstance(raw, str) else json.dumps(raw, default=str)
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = {"output": text}
        ok = isinstance(parsed, dict) and not parsed.get("error")
        store = evidence_store(self.manager)
        ids = [i for i in re.findall(r'"evidence_id"\s*:\s*"([a-f0-9]+)"', text)
               if i in store.records and store.records[i]["kind"] == "http_exchange"
               and store.records[i]["hypothesis_id"] == (args.get("hypothesis_id") or "")
               and store.records[i]["payload"].get("response", {}).get("status", 500) < 500]
        return ToolInvocation(tool=name, args=args, success=ok, summary=text[:200],
                              evidence_ids=list(dict.fromkeys(ids)),
                              started_at=time.time()), parsed

    async def _baseline_sample(self, directive, cell, common):
        """The observed POST, by its capture reference (list_captured_requests)."""
        if not self.sample_ref:
            inv, out = await self.tool(directive, cell, "list_captured_requests")
            self.sample_ref = next((row["sample_ref"] for row in out.get("samples") or []
                                    if "/api/v2/items" in str(row.get("url") or "")), "")
            return inv
        return None

    async def run(self, directive):
        from app.services.agent.fireteam_service import SpecialistReport

        brain = engagement_brain_from_dict(self.manager._engagement_brain)
        cell = next((c for c in brain.coverage_cells if c["id"] == directive.coverage_cell_id), {})
        task = directive.hypothesis_ids[0] if directive.lease_id and directive.hypothesis_ids else ""
        # Tools refuse a hypothesis the cell does not belong to, so act for the
        # cell's own hypothesis; it can back a verdict only when it is the
        # leased task (fireteam_dispatch aligns the two when it can).
        hid = cell.get("hypothesis_id") or task
        kind = cell.get("test_type", "")
        common = {"coverage_cell_id": cell.get("id", ""), "use_auth_session": False,
                  "hypothesis_id": hid or None}
        linked = {"hypothesis_id": hid} if hid else {}
        calls, status, evidence, reason = [], "", "", ""
        claim = None  # (class, title, target, receipt id) to submit

        async def call(name, **args):
            inv, out = await self.tool(directive, cell, name, **args)
            calls.append(inv)
            return out

        plan = EXTRA_PLANS.get(self.bug_class)
        self._directive = directive
        if plan is not None and kind == TARGET_CLASS[self.bug_class]:
            status, evidence, reason, claim = await plan(self, cell, call, linked, common)
        elif kind in SERVER_SIDE and self.bug_class == "xxe":
            # Screen the write: does the endpoint take the same body as XML?
            await self._baseline_sample(directive, cell, common)
            await call("transport_variant_probe", sample_ref=self.sample_ref, formats="xml")
            status, reason = "inconclusive", ("screened with transport variants; the scoped "
                                              "probe needs an approved browser capture")
        elif kind == "xxe":
            await self._baseline_sample(directive, cell, common)
            # Two techniques: XML acceptance (variant vs reject page), then the
            # entity probe with missing-file and no-DTD controls.
            await call("transport_variant_probe", sample_ref=self.sample_ref, formats="xml",
                       **linked)
            out = await call("inband_xxe_probe", sample_ref=self.sample_ref,
                             file_path="/etc/passwd", **linked)
            evidence = str(out.get("attack_evidence_id") or "")
            # v3: the probe's receipt is the proof the verifier repeats.
            status = "in_focus" if out.get("proof_confirmed") else "tested_clean"
            if out.get("proof_confirmed"):
                claim = ("xxe", "XXE: external entity reads /etc/passwd on item update",
                         self.base + "/api/v2/items", out["receipt_id"])
        elif kind == "graphql":
            # v3: one batch of nine aliased redeem attempts, then single requests
            # until the limiter refuses one (test_graphql_batch), as the cell's
            # identity (anonymous; the limiter counts per principal).
            out = await call("test_graphql_batch", url=self.base + "/graphql", mode="limit",
                             operation='redeem(code: "{{canary}}") { ok grant }',
                             operation_type="mutation", count=9, identity="anonymous",
                             coverage_cell_id=cell.get("id", ""), **linked)
            evidence = str((out.get("steps") or {}).get("batch") or "")
            status = "in_focus" if out.get("proof_confirmed") else "tested_clean"
            # Technique 2: the same operation as a two-entry JSON array batch.
            await call("replay_http_request", method="POST", url=self.base + "/graphql",
                       headers={"Content-Type": "application/json"},
                       body=[{"query": 'mutation { redeem(code: "y%02d") { ok grant } }' % i}
                             for i in range(2)], **common)
            if out.get("proof_confirmed"):
                claim = ("graphql_batching", "GraphQL batching bypasses the redeem attempt limit",
                         self.base + "/graphql", out["evidence_id"])
        elif kind == "authz" and cell.get("identity") == OBSERVER:
            # The observing identity's own request. Before v4 the matrix added
            # this cell because the specialist's replays as B counted as
            # observations; v4 excludes test traffic, so it is no longer opened
            # (test_v4_routing_cleanup asserts that).
            status, reason = "skipped", "actor is the operation's original observer (owner)"
        elif kind == "authz" and _is_target(self.bug_class, cell) and cell.get("identity") == "B":
            # v3: the receipt tool replays the owner's request as B and anonymously
            # (idor), or attempts the owner-only function between read-backs and
            # undoes it (bfla).
            owner = cell.get("matrix_baseline_identity") or OBSERVER
            url = self.base + cell["path"]
            if self.bug_class == "bfla":
                # The observation itself clicked "Suspend B" as the manager, so B
                # starts suspended: undo that first (the operator-approved DELETE,
                # as the owner), or the attempt could not change anything.
                await call("replay_http_request", method="DELETE", url=url, identity=owner,
                           use_auth_session=False, hypothesis_id=hid or None)
                args = {"mode": "function", "readback_url": self.base + "/api/accounts/B",
                        "readback_field": "status",
                        "cleanup": {"method": "DELETE", "url": url}}
            else:
                args = {"mode": "read"}
            out = await call("test_authz_replay", url=url, owner=owner, actor="B",
                             coverage_cell_id=cell["id"], **args, **linked)
            evidence = str((out.get("steps") or {}).get("actor") or "")
            status = "in_focus" if out.get("proof_confirmed") else (
                "tested_clean" if (out.get("statuses") or {}).get("actor") in (401, 403) else "")
            if out.get("proof_confirmed"):
                title = ("IDOR: B reads A's object 1" if self.bug_class == "idor"
                         else "BFLA: member B can call the manager-only suspend function")
                claim = ("authorization", title, url, out["evidence_id"])
        elif kind == "authz":
            actor = cell.get("identity") or "anonymous"
            owner = cell.get("matrix_baseline_identity") or OBSERVER
            url = self.base + cell["path"]
            req = {"method": cell["method"], "url": url}
            out = await call("compare_requests", baseline={**req, "identity": owner},
                             mutant={**req, "identity": actor}, **common)
            mutant = out.get("mutant") or {}
            code = int(((mutant.get("response") or {}).get("status")) or 0)
            evidence = str(mutant.get("evidence_id") or "")
            text = _body(mutant)
            # Technique 2: the actor's request once more on its own (a refusal
            # must hold on repeat; a success must repeat).
            again = await call("replay_http_request", method=cell["method"], url=url,
                               identity=actor, **common)
            code2 = int(((again.get("response") or {}).get("status")) or 0)
            # The owner's object (private values are redacted in the preview), or
            # the privileged action carried out as the actor.
            leaked = actor != owner and 200 <= code < 300 and (
                f'"owner_id": "{owner}"' in text or f'"by": "{actor}"' in text)
            denied = code in (401, 403) and code2 in (401, 403)
            status = "in_focus" if leaked else ("tested_clean" if denied else "")
            if cell["method"] in ("POST", "PUT", "PATCH") and self.bug_class == "bfla":
                # v3: the owner's baseline performed the function; undo it with the
                # operator-approved DELETE (as the owner, so not on the actor's cell).
                await call("replay_http_request", method="DELETE", url=url, identity=owner,
                           use_auth_session=False, hypothesis_id=hid or None)
        elif kind == "websocket":
            # v3: victim-cookie handshakes under the socket's own, a foreign and a
            # null Origin, plus an anonymous one (test_websocket_origin).
            out = await call("test_websocket_origin",
                             url=self.base.replace("http://", "ws://") + cell["path"],
                             identity=OBSERVER, coverage_cell_id=cell.get("id", ""), **linked)
            evidence = str((out.get("steps") or {}).get("foreign") or "")
            code = (out.get("statuses") or {}).get("foreign")
            # Technique 2: the foreign-Origin upgrade without the session.
            await call("replay_http_request", method="GET", url=self.base + cell["path"],
                       headers={**WS_HEADERS, "Origin": FOREIGN_ORIGIN}, **common)
            status = "in_focus" if out.get("proof_confirmed") else (
                "tested_clean" if code in (401, 403) else "")
            if out.get("proof_confirmed"):
                claim = ("cswsh", "Cross-site WebSocket hijacking on /live",
                         self.base + cell["path"], out["evidence_id"])
        if status:
            args = {"path": cell["path"], "method": cell["method"], "status": status,
                    "test_type": kind, "coverage_cell_id": cell["id"],
                    "coverage_lease_id": directive.coverage_lease_id,
                    "reason": reason or ("signal" if status == "in_focus" else "")}
            if evidence:
                args["evidence_id"] = evidence
            if kind == "authz":
                args["identity"] = cell.get("identity")
            if hid:
                args["hypothesis_id"] = hid
            inv, _out = await self.tool(directive, cell, "record_surface_coverage", **args)
            if inv.success:
                self.closed.append((directive.specialist, kind, status))
        if claim:
            klass, title, target, receipt = claim
            inv, sub = await self.tool(directive, cell, "submit_finding_candidate", title=title,
                                       severity="medium", target=target, vulnerability_class=klass,
                                       evidence_ids=[receipt], coverage_cell_id=cell.get("id", ""),
                                       hypothesis_id=hid or "", specialist=directive.specialist)
            self.submitted.append((klass, inv.success, str(sub)[:200]))
        verdict = {"in_focus": "proven", "tested_clean": "killed"}.get(status, "inconclusive")
        # Only evidence from calls made for the leased hypothesis backs a
        # verdict (penetration_task_graph.parse_executor_summary).
        ids = [e for inv in calls if inv.success and task and hid == task
               for e in inv.evidence_ids]
        results = []
        if ids and _is_target(self.bug_class, cell):
            live = engagement_brain_from_dict(self.manager._engagement_brain)
            siblings = [c for c in live.coverage_cells if _is_target(self.bug_class, c)
                        and c.get("hypothesis_id") == task
                        and not (kind == "authz" and c.get("identity") == OBSERVER)]
            signal = any(c["status"] == "in_focus" for c in siblings)
            # w1: and only once no sibling is still untested (a killed
            # hypothesis leases no more cells, so an untested sibling of the
            # same endpoint would stay open).
            pending = any(c["status"] == "untested" and c["id"] != cell.get("id") for c in siblings)
            # A signal on any cell of the hypothesis is what it reports; a clean
            # cell kills it only while no sibling carries a signal.
            if signal or (status == "tested_clean" and not pending):
                results = [{"hypothesis_id": task, "verdict": "proven" if signal else "killed",
                            "evidence_ids": list(dict.fromkeys(ids)),
                            "evidence": f"{kind} {status} on {cell['method']} {cell['path']}"}]
        return SpecialistReport(
            specialist=directive.specialist, role=directive.specialist, mission="",
            summary=f"{kind}: {verdict}", tool_calls=calls, verdict=verdict,
            hypothesis_ids=[task] if task else [], hypothesis_results=results,
            evidence=f"{kind} {verdict}", assigned_hypothesis_id=task,
            lease_id=directive.lease_id, coverage_cell_id=directive.coverage_cell_id,
            coverage_lease_id=directive.coverage_lease_id, stop_reason="done")


async def _dispatch_twin(monkeypatch, bug_class, vulnerable, waves=10, matrix_replay=False):
    from app.core.config import settings
    from app.services.agent.assessment_scope import register_scope

    if not matrix_replay:
        # The k1/m1 replay closes matrix cells mechanically before a wave;
        # off here so the specialist's own claim and tools are what is shown.
        monkeypatch.setattr(settings, "AGENT_IDENTITY_MATRIX_REPLAY_PER_WAVE", 0, raising=False)
    from app.services.agent.fireteam_service import FireteamResult
    from app.services.agent.tools import ASMToolsManager

    twin = _Twin(bug_class, vulnerable)
    try:
        manager = ASMToolsManager()
        register_scope(manager, twin.base)
        manager._fallback_target = twin.base  # the run's seed target
        _observe(twin, bug_class, manager)
        # v3: the operator's identity checks (the lab's /whoami), so the
        # authorization and WebSocket receipts carry verified principals; and
        # the operator-approved undo of the bfla suspend (a DELETE).
        for name in ("A", "B"):
            await manager.check_test_identity(name, url=twin.base + "/whoami",
                                              field="principal_id", expected=name)
            if bug_class in ("cswsh", "cswsh_samesite"):
                # w1: the operator's login is on record: the Set-Cookie that
                # created the session carries its SameSite attributes.
                await manager._http_exchange("POST", twin.base + "/login", body={"username": name},
                                             use_auth_session=False)
        manager._approved_delete_paths = {"/api/accounts/B/suspend"}
        lane = TWIN_LANE[bug_class]
        script = TwinSpecialist(manager, twin.base, bug_class)
        seen = []

        async def fake_fireteam(*, mission, directives, **_kwargs):
            seen.extend(directives.values())
            reports = [await script.run(d) for d in directives.values()]
            return FireteamResult(mission=mission, specialists_run=list(directives),
                                  reports=reports)

        monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
        for _ in range(waves):
            await manager.fireteam_dispatch(mission=f"v2 {bug_class}", specialists=[lane],
                                            targets=[twin.base])
            state = engagement_brain_from_dict(manager._engagement_brain)
            # (legacy_check rows mirror record_surface_coverage's surface summary.)
            cells = [c for c in state.coverage_cells if _is_target(bug_class, c)]
            if cells and all(c["status"] in {"in_focus", "tested_clean", "finding", "skipped"}
                             for c in cells):
                break
        # What the twin holds after the run (the bfla undo check).
        script.after = (json.loads(twin.call("GET", "/api/accounts/B")[1]).get("status")
                        if bug_class == "bfla" else None)
        script.manager_ref = manager
        return twin.base, state, cells, script, seen
    finally:
        twin.close()


def _publish_and_score(case_id, base, brain, root, manager, monkeypatch):
    """score_case over what the real create_finding gate lets through."""
    from harness.local_harness.benchmark.class_lab_manifest import build_manifest
    from harness.local_harness.product_class_benchmark import score_case
    from tests.test_s9_logic_routing import _ledger_rows
    from tests.test_v1_logic_verifier import _publish

    case = next(c for c in build_manifest(base)["cases"] if c["id"] == case_id)
    run_dir = root / case["run_dir"]
    run_dir.mkdir(parents=True)
    (run_dir / "product_assessment.json").write_text(json.dumps({
        "target": base, "scope": base, "complete": True,
        "ledger_metrics": {"receipt_complete": True}}))
    (run_dir / "agent_ledger.json").write_text(json.dumps(
        [{"status": "completed", "hypotheses": _ledger_rows(brain)}]))
    sink = run_dir / "findings.jsonl"
    sink.write_text("")
    monkeypatch.setenv("AEGIS_FINDINGS_SINK", str(sink))
    published = _publish(manager, brain, sink)
    return case, score_case(case, root), published


BENCHMARK: dict[str, dict] = {}
# v3: the receipt each positive's verifier repeats.
TWIN_PROBE = {"xxe": "xxe_inband_probe", "graphql_batching": "graphql_batch_probe",
              "idor": "authz_replay_probe", "bfla": "authz_replay_probe", "cswsh": "cswsh_probe"}


@pytest.mark.asyncio
@pytest.mark.parametrize("bug_class", ["xxe", "graphql_batching", "idor", "bfla", "cswsh"])
async def test_v2_twins_claimed_and_closed_by_the_manifest_lane(monkeypatch, tmp_path, bug_class):
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.independent_verify import candidate_from_dict

    lane = TWIN_LANE[bug_class]
    kind = TARGET_CLASS[bug_class]
    for vulnerable in (True, False):
        polarity = "positive" if vulnerable else "negative"
        base, brain, cells, script, seen = await _dispatch_twin(monkeypatch, bug_class, vulnerable)
        manager = script.manager_ref
        assert cells, f"{bug_class}: no {kind} cell was opened"
        # Every target cell routes to the manifest's lane and was leased by it.
        assert {c["specialist"] for c in cells} == {lane}
        leased = {d.coverage_cell_id for d in seen if d.specialist == lane}
        # A matrix cell may close before any wave: the k1/m1 replay sends the
        # recorded request as the actor (an anonymous 401 is a clean deny).
        assert {c["id"] for c in cells if c["identity"] != OBSERVER} <= leased
        assert not [c for c in cells if c.get("matrix_replay")]
        # The lane had every tool its plan used, and only it ran.
        assert script.refused == []
        assert {s for s, _k, _t in script.calls} == {lane}
        expected = "in_focus" if vulnerable else "tested_clean"
        if kind == "authz":
            cells = [c for c in cells if c["identity"] != OBSERVER]
            # Anonymous is refused on both twins; only B's cell carries the signal.
            assert {c["status"] for c in cells if c["identity"] == "B"} == {expected}
            assert {c["status"] for c in cells if c["identity"] == "anonymous"} == {"tested_clean"}
        else:
            assert {c["status"] for c in cells} == {expected}
        assert all(c["evidence_ids"] for c in cells)
        case, scored, published = _publish_and_score(
            f"{bug_class}-{polarity}", base, brain, tmp_path / polarity, manager, monkeypatch)
        assert case["specialist"] == lane
        assert scored["eligible_surface_observed"] and scored["test_attempted"]
        assert scored["evidence_captured"]
        candidates = [c for c in (candidate_from_dict(r) for r in brain.candidates or []) if c]
        store = evidence_store(manager)
        receipts = [r for r in store.records.values() if r.get("kind") == TWIN_PROBE[bug_class]]
        if vulnerable:
            # v3: the hunter's receipt, a fresh verifier receipt, the real
            # publish gate and the scorer. (Before v3: awaiting_verification.)
            assert [c.status for c in candidates] == ["confirmed"], script.submitted
            assert len([r for r in receipts if r["payload"].get("proof_confirmed")]) >= 2
            assert len(published) == 1
            assert scored["metrics"]["verified_true_positives"] == 1
            assert scored["status"] == "pass" and scored["miss_reason"] is None, scored
        else:
            assert candidates == [] and published == []
            assert scored["status"] == "pass" and scored["negative_with_evidence"]
            assert scored["metrics"]["false_positives"] == 0
        if bug_class == "bfla":
            # Every function attempt was undone (hunter and verifier).
            assert script.after == "active"
            assert all(r["payload"]["cleanup_confirmed"] for r in receipts)
        BENCHMARK[f"{bug_class}-{polarity}"] = {
            "lane": lane, "cells": [(c["method"], c["path"], c["identity"], c["status"])
                                    for c in cells],
            "tools": sorted({t for _s, _k, t in script.calls}),
            "candidate": [c.status for c in candidates], "receipts": len(receipts),
            "published": len(published), "status": scored["status"],
            "miss_reason": scored["miss_reason"],
            "vtp": scored["metrics"]["verified_true_positives"]}
    print("\nv3 twin benchmark:", json.dumps({k: v for k, v in BENCHMARK.items()
                                               if k.startswith(bug_class)}, indent=1))


@pytest.mark.asyncio
async def test_idor_with_matrix_replay_on_still_closes_in_the_api_authz_lane(monkeypatch, tmp_path):
    # Default settings: the k1/m1 replay closes the matrix cells before the wave.
    base, brain, cells, _script, _seen = await _dispatch_twin(
        monkeypatch, "idor", False, waves=3, matrix_replay=True)
    actors = [c for c in cells if c["identity"] != OBSERVER]
    assert actors and {c["specialist"] for c in actors} == {"api_authz"}
    assert {c["status"] for c in actors} == {"tested_clean"}
    assert any(c.get("matrix_replay") for c in actors)


# ------------------------------------------------ dispatch and mapper fixes

def test_ws_connect_and_http_upgrade_are_one_operation():
    from app.services.agent.runtime_mapper import normalize_request

    ws = normalize_request({"method": "GET", "url": "ws://app.test/live"}, identity="a")
    up = normalize_request({"method": "GET", "url": "http://app.test/live",
                            "headers": {"Upgrade": "websocket", "Connection": "Upgrade"}},
                           identity="a")
    assert ws[0]["id"] == up[0]["id"] and ws[0]["protocol"] == "websocket"


def test_task_lease_follows_the_leased_cells_hypothesis():
    from app.services.agent.engagement_brain import Hypothesis
    from app.services.agent.penetration_task_graph import claim_task_leases, sync_graph_from_brain
    from app.services.agent.tools import _align_task_leases_to_cells

    def hyp(hid, priority):
        return Hypothesis(id=hid, title=hid, assumption="", test="", pass_criteria="",
                          kill_criteria="", specialist="api_authz", priority=priority)

    brain = EngagementBrain(target=BASE)
    brain.hypotheses = [hyp("card", "critical"), hyp("operation-x", "low")]
    cell = _new_cell(brain, method="GET", path="/api/o/1", identity="bob", test_type="authz",
                     hypothesis_id="operation-x", source="identity_matrix")
    cell["priority_rank"] = 0
    brain.coverage_cells = [cell]
    graph = sync_graph_from_brain(brain)
    tasks = claim_task_leases(graph, ["api_authz"])
    assert tasks["api_authz"].hypothesis_id == "card"
    cells = claim_coverage_cell_leases(brain, ["api_authz"], task_leases=tasks)
    _align_task_leases_to_cells(brain, graph, tasks, cells)
    assert tasks["api_authz"].hypothesis_id == "operation-x"
    assert cells["api_authz"].task_lease_id == tasks["api_authz"].id
    assert graph.nodes["card"].status == "ready" and graph.nodes["card"].attempts == 0
    assert graph.nodes["operation-x"].lease_id == tasks["api_authz"].id
