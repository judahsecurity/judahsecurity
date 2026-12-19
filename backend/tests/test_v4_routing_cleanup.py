"""v4: the routing mismatches v2 listed but did not change, and a lane-name sweep.

See docs/parity/v4-routing-cleanup.md. Each test names the v2 item it closes:

1. cors: leads, cells, hunt and the probe tool all in api_authz;
2. oauth/saml_sso: one lane (saml_sso) for cells, leads, recon, cards, deepen;
3. source leads: deserialization -> server_injection, open redirect -> the
   class's lane (client-side sinks -> spa_client);
4. methodology: param_injection is SQL only; server_side_injection opens the
   server_injection hypothesis for observed inputs;
5. the hunt engine can plan every attack lane cells go to;
6. the agent's own (tagged) replays are not observations;
7. the matrix plan names only tools the api_authz lane holds;
8. replay-closed matrix cells feed the operation hypothesis a negative.
"""

from __future__ import annotations

import ast
import inspect
import pathlib
import re

import pytest

from app.services.agent import passive_signals
from app.services.agent.coverage_cells import (
    _specialist_for,
    claim_coverage_cell_leases,
    seed_lead_endpoint_cells,
    seed_parameter_coverage_cells,
)
from app.services.agent.engagement_brain import (
    _HUNT_CARDS,
    EngagementBrain,
    Hypothesis,
    engagement_brain_from_dict,
)
from app.services.agent.fireteam_service import _SPECIALISTS_BY_NAME as PROFILES
from app.services.agent.vulnerability_catalog import specialist_for_class
from tests.test_s9_logic_routing import _ledger_rows, _score
from tests.test_v2_routing_fixes import OBSERVER, _dispatch_twin

BASE = "https://app.test"
AGENT_DIR = pathlib.Path(inspect.getfile(passive_signals)).parent


def _tools(lane):
    return set(PROFILES[lane].allowed_tools)


def _methodology_cards(cmap):
    from app.services.agent.methodology_catalog import methodologies_from_capability_map

    return {m.id: m for m in methodologies_from_capability_map(cmap)}


def _local_dict(func, name):
    """A dict literal assigned to ``name`` inside ``func`` (routing tables kept local)."""
    tree = ast.parse(inspect.getsource(func).lstrip())
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == name):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not found in {func.__name__}")


# ------------------------------------------------------------------ 1. cors

def test_cors_leads_cells_hunt_and_probe_tool_share_the_api_authz_lane():
    from app.services.agent.capability_map import select_specialists_for_map
    from app.services.agent.finding_lessons import CATEGORY_LANES
    from app.services.agent.recon_inventory import route_for_class

    lane = specialist_for_class("cors")
    assert lane == "api_authz"
    assert _specialist_for("cors", "", EngagementBrain(target=BASE)) == lane
    assert route_for_class("cors") == ("cors", lane)
    assert passive_signals._CLASS_SPECIALIST["cors"] == lane
    assert _HUNT_CARDS["cors_credentials"]["specialist"] == lane
    assert _local_dict(select_specialists_for_map, "hunt_to_specialist")["cors_credentials"] == lane
    cards = _methodology_cards({"target": BASE, "pages_visited": [BASE + "/auth/realms/x"],
                                "api_endpoints": [{"method": "GET", "path": "/socket.io/"}]})
    assert {cards[i].specialist for i in ("cors_acao_credentials",
                                           "keycloak_cors_web_origins")} == {lane}
    assert lane in CATEGORY_LANES["cors"] and "injection" not in CATEGORY_LANES["cors"]
    from app.services.agent.operator_deepen import _specialist_for as deepen_for

    assert deepen_for("cors_credentials", "Keycloak webOrigins") == lane
    # The probe tool lives with the cells, and only there among attack lanes.
    assert "scoped_cors_probe_assigned" in _tools(lane)
    assert "scoped_cors_probe_assigned" not in _tools("injection")


def test_a_passive_cors_lead_and_its_cell_open_work_for_the_same_lane():
    brain = EngagementBrain(target=BASE)
    lead = passive_signals.Lead(
        key="k-cors", id="l-cors", klass="cors", kind="cors_reflected_origin", severity="high",
        origin=BASE, method="GET", path="/api/account", host="app.test", evidence_id="ev1",
        detail="ACAO echoes the request Origin with credentials")
    passive_signals.seed_hypotheses(brain, [lead])
    hyp = next(h for h in brain.hypotheses if h.id == "passive-l-cors")
    seed_parameter_coverage_cells(brain, [{
        "method": "GET", "path": "/api/account", "host": "app.test", "name": "endpoint",
        "location": "query", "source": "browser_traffic", "identity": "anonymous",
        "testable": True}])
    cell = next(c for c in brain.coverage_cells if c["test_type"] == "cors")
    assert hyp.specialist == cell["specialist"] == "api_authz"
    assert "api_authz" in claim_coverage_cell_leases(
        brain, ["api_authz"], allowed_test_types=frozenset({"cors"}))


# ------------------------------------------------------------ 2. oauth/saml

def test_oauth_and_saml_go_to_the_saml_sso_lane_from_every_source():
    from app.services.agent.capability_map import select_specialists_for_map
    from app.services.agent.operator_deepen import _specialist_for as specialist_for
    from app.services.agent.recon_inventory import route_for_class

    brain = EngagementBrain(target=BASE)
    for klass in ("oauth", "saml_sso"):
        assert specialist_for_class(klass) == "saml_sso"
        assert _specialist_for(klass, "", brain) == "saml_sso"
        assert route_for_class(klass)[1] == "saml_sso"
        assert passive_signals._CLASS_SPECIALIST[klass] == "saml_sso"
    assert _HUNT_CARDS["saml_sso"]["specialist"] == "saml_sso"
    assert _local_dict(select_specialists_for_map, "hunt_to_specialist")["saml_sso"] == "saml_sso"
    assert specialist_for("OAuth redirect_uri", "") == "saml_sso"
    assert specialist_for("SAML signature wrapping", "") == "saml_sso"
    cards = _methodology_cards({"target": BASE, "pages_visited": [BASE + "/oauth/authorize"],
                                "has_login_form": True})
    assert cards["oauth_sso_misconfig"].specialist == "saml_sso"
    # jwt, csrf and websocket handshakes stay with auth_logic.
    for klass in ("jwt", "csrf", "websocket"):
        assert _specialist_for(klass, "", brain) == "auth_logic"


def test_saml_sso_lane_can_close_an_evidence_opened_oauth_cell():
    brain = EngagementBrain(target=BASE)
    lead = passive_signals.Lead(
        key="k-oauth", id="l-oauth", klass="oauth", kind="oauth_token_response",
        severity="high", origin=BASE, method="POST", path="/oauth/token", host="app.test",
        evidence_id="ev-tok", detail="token endpoint returned an access_token")
    passive_signals.seed_hypotheses(brain, [lead])
    seed_lead_endpoint_cells(brain, [lead])
    cell = next(c for c in brain.coverage_cells if c["test_type"] == "oauth")
    hyp = next(h for h in brain.hypotheses if h.id == "passive-l-oauth")
    assert cell["specialist"] == hyp.specialist == "saml_sso"
    lease = claim_coverage_cell_leases(brain, ["saml_sso"])["saml_sso"]
    assert lease.coverage_cell_id == cell["id"]
    # What the lane needs to re-send the lead's exchange, tamper with it and
    # close the cell.
    assert {"record_surface_coverage", "test_saml_sso", "replay_http_request",
            "list_captured_requests", "mutate_captured_request",
            "compare_requests"} <= _tools("saml_sso")
    assert "lead_evidence_id" in PROFILES["saml_sso"].system_prompt_suffix


# --------------------------------------------------------- 3. source leads

@pytest.mark.parametrize("lead, expected", [
    ({"cwe_ids": ["502"], "rule_id": "python.pickle.loads"}, ("deserialization", "server_injection")),
    ({"rule_id": "yaml.load-untrusted", "message": "yaml.load on request data"},
     ("deserialization", "server_injection")),
    ({"cwe_ids": ["601"], "rule_id": "python.flask.open-redirect", "path": "app/views.py"},
     ("open_redirect", "injection")),
    ({"rule_id": "express.res-redirect", "message": "unvalidated redirect", "path": "srv/app.js"},
     ("open_redirect", "injection")),
    ({"cwe_ids": ["601"], "rule_id": "javascript.browser.dom-open-redirect",
      "path": "web/src/Login.tsx", "snippet": "window.location.href = next"},
     ("dom_open_redirect", "spa_client")),
])
def test_source_leads_route_like_the_class(lead, expected):
    from app.services.agent.source_leads import lead_class

    klass, lane = lead_class(lead)
    assert (klass, lane) == expected
    if klass != "deserialization":
        # The class has cells: the lead goes where its cells go.
        assert specialist_for_class(klass) == lane


def test_deserialization_is_server_side_everywhere():
    from app.services.agent.finding_lessons import CATEGORY_LANES, _category
    from app.services.agent.operator_deepen import _specialist_for as specialist_for

    class Row:
        title = "Insecure deserialization leads to RCE"
        affected_component = ""

    assert _category(Row()) == "deserialization"
    assert CATEGORY_LANES["deserialization"] == {"server_injection"}
    assert specialist_for("deserialization in import", "") == "server_injection"
    assert "deserialization" in PROFILES["server_injection"].role


# --------------------------------------------------------- 4. methodology

def test_param_injection_is_sql_only_and_server_side_has_its_own_card():
    from app.services.agent.methodology_procedures import (
        load_procedure, topic_ids_for_methodologies)

    cmap = {"target": BASE, "param_rich_paths": ["/search?q=1"], "has_search": True}
    cards = _methodology_cards(cmap)
    sql = cards["param_injection"]
    assert sql.specialist == "sqli" and sql.cwe_ids == ["CWE-89"]
    assert not re.search(r"ssti|cmd|command|template", sql.title + sql.test, re.I)
    server = cards["server_side_injection"]
    assert server.specialist == server.hunt == "server_injection"
    assert {"CWE-1336", "CWE-78", "CWE-22", "CWE-943"} <= set(server.cwe_ids)
    assert load_procedure("server_side_injection") is not None
    topics = set(topic_ids_for_methodologies(["server_side_injection"]))
    assert {"web_ssti", "web_command_injection", "web_nosql", "web_path_traversal"} <= topics
    assert "web_ssti" not in topic_ids_for_methodologies(["param_injection"])
    assert _HUNT_CARDS["server_injection"]["specialist"] == "server_injection"
    assert "SSTI" not in _HUNT_CARDS["sqli"]["title"]


def test_server_side_card_opens_for_a_generic_named_input_and_owns_its_cells():
    from app.services.agent.engagement_brain import seed_hypotheses_from_capability_map

    # s7: no name hint at all; a body input still gets the server-side baseline.
    row = {"method": "POST", "path": "/api/v1/segments", "host": "app.test", "name": "addr",
           "location": "body_json", "source": "browser_traffic", "identity": "anonymous",
           "testable": True, "value_shape": "hostname"}
    cmap = {"target": BASE, "parameter_inventory": [row]}
    assert "server_side_injection" in _methodology_cards(cmap)
    brain = seed_hypotheses_from_capability_map(EngagementBrain(target=BASE), cmap)
    card = next(h for h in brain.hypotheses if h.methodology_id == "server_side_injection")
    assert card.specialist == "server_injection"
    seed_parameter_coverage_cells(brain, [row])
    server_cells = [c for c in brain.coverage_cells
                    if c["test_type"] in {"ssti", "command_injection", "path_traversal"}]
    assert server_cells and {c["specialist"] for c in server_cells} == {"server_injection"}
    assert {c["hypothesis_id"] for c in server_cells} == {card.id}


def test_card_lanes_match_the_cells_they_describe():
    cards = _methodology_cards({
        "target": BASE, "param_rich_paths": ["/download?file=a.pdf", "/go?next=/home"],
        "parameter_inventory": [{"method": "GET", "path": "/go", "name": "next",
                                 "location": "query", "value_shape": "url"}]})
    assert cards["file_path_traversal"].specialist == specialist_for_class("path_traversal")
    assert cards["open_redirect"].specialist == specialist_for_class("open_redirect")


def test_an_exact_input_hypothesis_keeps_its_cell_over_the_lane_card():
    brain = EngagementBrain(target=BASE)
    common = {"assumption": "a", "test": "t", "pass_criteria": "p", "kill_criteria": "k",
              "specialist": "server_injection"}
    brain.hypotheses += [
        Hypothesis(id="card", title="Server-side injection", **common),
        Hypothesis(id="xxe-h", title="XML external entities on POST /api/items",
                   parameter="body_xml:document", **common),
    ]
    seed_parameter_coverage_cells(brain, [
        {"method": "POST", "path": "/api/items", "host": "app.test", "name": "document",
         "location": "body_xml", "identity": "A", "source": "browser_traffic", "testable": True},
        {"method": "POST", "path": "/api/items", "host": "app.test", "name": "note",
         "location": "body_json", "identity": "A", "source": "browser_traffic", "testable": True},
    ])
    by_param = {(c["parameter"], c["test_type"]): c["hypothesis_id"] for c in brain.coverage_cells}
    assert by_param[("body_xml:document", "xxe")] == "xxe-h"
    assert by_param[("body_json:note", "ssti")] == "card"


# ------------------------------------------------------- 5. hunt engine

def test_hunt_engine_can_plan_every_attack_lane_cells_route_to():
    from app.core.config import settings
    from app.services.agent.coverage_classes import BUILTIN_CLASSES
    from app.services.agent.hunt_engine import HuntEngine

    hunt = [s.strip() for s in settings.AGENT_HUNT_SPECIALISTS.split(",") if s.strip()]
    assert set(hunt) <= set(PROFILES)
    brain = EngagementBrain(target=BASE)
    # Inventory and triage lanes (no attack proof) are not hunt workers.
    not_hunt = {"app_mapper", "js_secrets", "vuln_triage"}
    routed = {_specialist_for(k, "", brain) for k in BUILTIN_CLASSES} - not_hunt
    assert routed - set(hunt) == set()
    assert {"graphql_api", "file_upload", "saml_sso"} <= set(hunt)
    # The fallback default in run_hunt_engine names the same lanes.
    from app.services.agent.tools import ASMToolsManager

    src = re.sub(r'"\s*\n\s*"', "", inspect.getsource(ASMToolsManager.run_hunt_engine))
    assert "graphql_api,file_upload,saml_sso,agent_tools" in src

    async def _never(*_a):  # pragma: no cover - the engine is not run
        raise AssertionError

    # A listed lane is plannable; anything else is refused by name.
    engine = HuntEngine(plan=_never, run_worker=_never, overview=lambda _i: "",
                        objective="x", specialists=hunt, scope_label=BASE,
                        in_scope=lambda _u: True, max_intents=1)
    first = engine._accept({"title": "t", "specialist": "graphql_api", "target": BASE + "/graphql",
                            "objective": "batching"})
    assert first is not None
    typo = engine._accept({"title": "t2", "specialist": "api_logic",
                           "target": BASE + "/upload", "objective": "x"})
    assert typo is None


# ---------------------------------------------- 6. test traffic is not observation

def test_identity_free_requests_map_without_an_observer():
    from app.services.agent.runtime_mapper import merge_operations, normalize_request

    seen = normalize_request({"method": "GET", "url": BASE + "/api/o/1"}, identity="A")
    replay = normalize_request({"method": "GET", "url": BASE + "/api/o/1"}, identity=None)
    assert seen[0]["id"] == replay[0]["id"] and replay[0]["identities"] == []
    merged = merge_operations(seen, replay)
    assert merged[0]["identities"] == ["A"]


@pytest.mark.asyncio
async def test_specialist_replays_as_b_do_not_make_b_an_observer(monkeypatch):
    base, brain, cells, _script, _seen = await _dispatch_twin(monkeypatch, "idor", False)
    target = next(op for op in brain.application_operations if op["path"] == "/api/objects/1")
    # The specialist sent the request as B (compare_requests / replay with the
    # cell's id): the operation was still only observed by A.
    assert "B" not in target["identities"] and OBSERVER in target["identities"]
    assert not [c for c in cells if c["identity"] == OBSERVER]
    assert {c["identity"] for c in cells} == {"B", "anonymous"}
    # Nor does B get operation-review cells for A's operation. (Since v3 the
    # twin checks each identity against /whoami before the run; B's own
    # identity check is B's traffic, so a /whoami cell for B is expected.)
    assert not [c for c in brain.coverage_cells
                if c.get("source") == "application_operation" and c["identity"] == "B"
                and c.get("path") == target["path"]]


def test_http_exchange_marks_tagged_traffic_as_unobserved():
    from app.services.agent.tools import ASMToolsManager

    src = inspect.getsource(ASMToolsManager._http_exchange)
    assert "test_traffic = bool(hypothesis_id or coverage_cell_id or run)" in src
    assert "identity=None if test_traffic else label" in src


# ------------------------------------------------- 7. matrix plan tools

def test_matrix_plan_names_only_tools_the_api_authz_lane_holds():
    from app.services.agent import fireteam_service
    from app.services.agent.identity_matrix import plan_for_cell
    from app.services.agent.prompts import TOOL_PHASE_MAP as TOOL_PHASES

    cell = {"source": "identity_matrix", "id": "c1", "identity": "B", "matrix_actor": "B",
            "matrix_baseline_identity": "A", "method": "GET", "host": "app.test",
            "path": "/api/o/1", "matrix_replay": {"actor_evidence_id": "e2",
                                                  "baseline_evidence_id": "e1",
                                                  "outcome": "needs_interpretation"}}
    text = " ".join(plan_for_cell(cell)["steps"])
    named = {t for t in TOOL_PHASES if re.search(rf"\b{re.escape(t)}\b", text)}
    assert "diff_identity" in named
    lane = _specialist_for("authz", "", EngagementBrain(target=BASE))
    # The profile plus what _run_specialist adds to the authorization lanes.
    granted = _tools(lane) | {"generate_authorization_matrix", "run_authorization_proof",
                              "get_assessment_coverage", "map_application_traffic",
                              "list_proof_captures", "list_authorization_leads",
                              "prepare_captured_authorization_proof"}
    grant = re.search(r'profile\.name in \(([^)]*)\):\s*\n\s*allowed_tools\.extend\(\s*\n'
                      r'\s*t\s*\n\s*for t in \(\s*\n\s*"generate_authorization_matrix"',
                      inspect.getsource(fireteam_service))
    assert grant and f'"{lane}"' in grant.group(1)
    assert named - granted == set()


# ------------------------------------------- 8. replay verdict feedback

def _replayed_operation_brain(statuses):
    from app.services.agent.penetration_task_graph import sync_graph_from_brain
    from app.services.agent.runtime_mapper import ingest_operations

    brain = EngagementBrain(target=BASE)
    ingest_operations(brain, [{"method": "GET", "url": BASE + "/api/o/1"}], identity="A")
    hid = next(h.id for h in brain.hypotheses if h.id.startswith("operation-"))
    from app.services.agent.coverage_cells import _new_cell

    for actor, status, outcome in statuses:
        cell = _new_cell(brain, method="GET", path="/api/o/1", host="app.test",
                         identity=actor, parameter="endpoint", test_type="authz",
                         hypothesis_id=hid, source="identity_matrix", status=status)
        cell.update(matrix_actor=actor, matrix_baseline_identity="A")
        i = len([c for c in brain.coverage_cells if c.get("source") == "identity_matrix"])
        if outcome:
            cell["matrix_replay"] = {"status": "replayed", "outcome": outcome,
                                     "baseline_identity": "A", "baseline_status": 200,
                                     "actor_status": 403, "baseline_evidence_id": f"b{i}",
                                     "actor_evidence_id": f"a{i}"}
        brain.coverage_cells.append(cell)
    sync_graph_from_brain(brain)
    return brain, hid


class _Manager:
    def __init__(self, brain):
        self._engagement_brain = brain.to_dict()


@pytest.mark.parametrize("recheck", [False, True])
def test_clean_replays_feed_an_evidence_backed_negative(monkeypatch, recheck):
    from app.core.config import settings
    from app.services.agent.identity_matrix_replay import feed_operation_verdicts

    monkeypatch.setattr(settings, "AGENT_RECHECK_WEAK_NEGATIVES", recheck, raising=False)
    brain, hid = _replayed_operation_brain([("B", "tested_clean", "denied"),
                                            ("anonymous", "tested_clean", "denied")])
    manager = _Manager(brain)
    assert feed_operation_verdicts(manager) == [hid]
    after = engagement_brain_from_dict(manager._engagement_brain)
    node = after.task_graph["nodes"][hid]
    assert set(node["evidence_ids"]) == {"b0", "a0", "b1", "a1"}
    row = next(r for r in _ledger_rows(after) if r["id"] == hid)
    if recheck:
        # One technique: sent back once for a second one, like a specialist's.
        assert node["status"] in {"retry", "ready"} and node["rechecked"]
        assert "RE-CHECK" in next(h.test for h in after.hypotheses if h.id == hid)
    else:
        assert row["state"] == "negative_with_evidence"
    assert all(c.get("matrix_verdict_fed") for c in after.coverage_cells
               if c.get("source") == "identity_matrix")
    # The same receipts are never fed twice (a re-check is not undone).
    assert feed_operation_verdicts(manager) == []


@pytest.mark.parametrize("statuses", [
    [("B", "tested_clean", "denied"), ("anonymous", "untested", "")],      # one still open
    [("B", "in_focus", "private_fields_exposed"), ("anonymous", "tested_clean", "denied")],
    [("B", "tested_clean", ""), ("anonymous", "skipped", "")],             # no replay closed one
])
def test_no_negative_while_a_cell_is_open_signals_or_was_not_replayed(statuses):
    from app.services.agent.identity_matrix_replay import feed_operation_verdicts

    brain, hid = _replayed_operation_brain(statuses)
    manager = _Manager(brain)
    assert feed_operation_verdicts(manager) == []
    after = engagement_brain_from_dict(manager._engagement_brain)
    assert after.task_graph["nodes"][hid]["status"] not in {"killed", "proven"}


@pytest.mark.asyncio
async def test_replay_only_negative_scores_with_evidence(monkeypatch, tmp_path):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_RECHECK_WEAK_NEGATIVES", False, raising=False)
    base, brain, cells, _script, _seen = await _dispatch_twin(
        monkeypatch, "idor", False, waves=3, matrix_replay=True)
    replayed = [c for c in cells if (c.get("matrix_replay") or {}).get("outcome") == "denied"]
    assert replayed and all(c.get("matrix_verdict_fed") for c in replayed)
    hid = replayed[0]["hypothesis_id"]
    row = next(r for r in _ledger_rows(brain) if r["id"] == hid)
    assert row["state"] == "negative_with_evidence" and row["evidence_ids"]
    _case, scored = _score("idor-negative", base, brain, tmp_path)
    assert scored["status"] == "pass" and scored["negative_with_evidence"]


# --------------------------------------------------- lane-name sweep

# Values passed as ``specialist=`` that label who submitted a candidate, not a
# fireteam lane (deterministic passes and the commander).
_SOURCE_LABELS = {"client_first_pass", "exposure_check", "hygiene_check", "orchestrator"}


def _referenced_lanes():
    """Every lane name the routing tables, cards and grants refer to."""
    from app.core.config import settings
    from app.services.agent import (
        coverage_cells, finding_lessons, fireteam_service, hunt_engine, operator_deepen,
        signal_escalation, source_leads, vulnerability_catalog)
    from app.services.agent.capability_map import (
        ATTACK_SPECIALIST_NAMES, select_specialists_for_map)
    from app.services.agent.recon_inventory import _CLASS_ROUTES

    refs: dict[str, set[str]] = {}

    def add(where, names):
        for name in names:
            refs.setdefault(name, set()).add(where)

    add("recon_inventory", (lane for _c, lane in _CLASS_ROUTES.values()))
    add("source_leads", (lane for _c, lane in source_leads._CWE_CLASS.values()))
    add("source_leads", (lane for _r, (_c, lane) in source_leads._KEYWORD_CLASS))
    add("operator_deepen", (lane for _k, lane in operator_deepen._SPECIALIST_BY_CLASS))
    add("finding_lessons", (lane for group in finding_lessons.CATEGORY_LANES.values()
                            for lane in group))
    add("passive_signals", passive_signals._CLASS_SPECIALIST.values())
    add("passive_signals", passive_signals._KIND_SPECIALIST.values())
    add("_HUNT_CARDS", (card["specialist"] for card in _HUNT_CARDS.values()))
    add("capability_map", ATTACK_SPECIALIST_NAMES)
    add("capability_map", _local_dict(select_specialists_for_map, "hunt_to_specialist").values())
    add("capability_map", _local_dict(select_specialists_for_map, "thin_hunt_map").values())
    add("signal_escalation", _local_dict(signal_escalation._strategy, "lane_specialists").values())
    add("hunt_engine", hunt_engine.SPECIALIST_CLASS)
    add("AGENT_HUNT_SPECIALISTS", (s.strip() for s in settings.AGENT_HUNT_SPECIALISTS.split(",")
                                   if s.strip()))
    for module, func in ((vulnerability_catalog, "specialist_for_class"),
                         (coverage_cells, "_specialist_for")):
        tree = ast.parse(inspect.getsource(getattr(module, func)))
        add(func, (n.value.value for n in ast.walk(tree) if isinstance(n, ast.Return)
                   and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)))
    # Grants and checks by lane name in fireteam_service (v2 found "api_logic").
    tree = ast.parse(inspect.getsource(fireteam_service))
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and ast.unparse(node.left) == "profile.name":
            for comp in node.comparators:
                elts = comp.elts if isinstance(comp, (ast.Tuple, ast.List, ast.Set)) else [comp]
                add("fireteam_service grants", (e.value for e in elts
                                                if isinstance(e, ast.Constant)))
    # specialist= keywords and "specialist": values anywhere in the agent package
    # (methodology cards, hypotheses, candidates, threat cards).
    for path in sorted(AGENT_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        where = path.relative_to(AGENT_DIR).as_posix()
        for node in ast.walk(tree):
            values = []
            if isinstance(node, ast.keyword) and node.arg == "specialist":
                values.append(node.value)
            elif isinstance(node, ast.Dict):
                values += [v for k, v in zip(node.keys, node.values)
                           if isinstance(k, ast.Constant) and k.value == "specialist"]
            add(where, (v.value for v in values if isinstance(v, ast.Constant)
                        and isinstance(v.value, str) and v.value
                        and v.value not in _SOURCE_LABELS))
    return refs


def test_every_lane_any_routing_table_or_grant_names_exists():
    refs = _referenced_lanes()
    # The sweep really covers the tables (guards against a silently empty scan).
    assert {"api_authz", "saml_sso", "server_injection", "graphql_api"} <= set(refs)
    assert len(refs) >= 20
    unknown = {name: sorted(where) for name, where in refs.items() if name not in PROFILES}
    assert unknown == {}


def test_the_sweep_would_catch_a_typo(monkeypatch):
    monkeypatch.setitem(passive_signals._CLASS_SPECIALIST, "cors", "api_logic")
    assert "api_logic" in _referenced_lanes()
