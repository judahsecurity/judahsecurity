"""Client-side first pass: vulnerable library versions and browser probes on
client cells, early in the run, verified by a fresh recheck."""

import asyncio

from app.core.config import settings
from app.services.agent import client_first_pass as cfp
from app.services.agent import tester_loop
from app.services.agent.coverage_cells import _new_cell
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.independent_verify import candidate_from_dict, run_independent_verifiers
from app.services.agent.proof_policy import validate_proof
from app.services.agent.tools import ASMToolsManager

T = "https://shop.test"
ANGULAR = "/**\n * @license AngularJS v1.7.7\n * (c) 2010-2018 Google, Inc. http://angularjs.org\n */\n(function(){})"


def test_banners_and_advisories():
    hit = cfp.library_finding(ANGULAR)
    assert (hit["library"], hit["version"]) == ("angularjs", "1.7.7")
    assert [a["id"] for a in hit["advisories"]] == ["CVE-2019-10768", "CVE-2020-7676", "CVE-2022-25869"]
    assert cfp.library_finding("/*! jQuery v3.5.1 | (c) JS Foundation */") is None
    assert [a["id"] for a in cfp.library_finding("/*! jQuery v1.8.2 jquery.com */")["advisories"]] == \
        ["CVE-2012-6708", "CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11022"]
    assert cfp.library_finding("/*! jQuery UI - v1.12.1 - 2016 */")["library"] == "jquery-ui"
    assert [a["id"] for a in cfp.library_finding("/*! Bootstrap v4.2.1 */")["advisories"]] == ["CVE-2019-8331"]
    assert cfp.library_finding("/** @license lodash */ var VERSION = '4.17.15';")["advisories"][0]["id"] == \
        "CVE-2021-23337"
    assert cfp.library_finding("console.log('no banner')") is None


def _manager(script_body=ANGULAR):
    manager = ASMToolsManager()
    manager._engagement_brain = {}
    manager._capability_map = {"target": T + "/", "js_files": [T + "/resources/js/angular_1-7-7.js",
                                                               "https://cdn.other.example/x.js"]}
    calls = []

    async def exchange(method, url, **kwargs):
        calls.append(url)
        body = script_body if url.endswith(".js") else "<html></html>"
        eid = evidence_store(manager).record(
            "http_exchange", {"request": {"method": method, "url": url, "identity": "anonymous",
                                          "headers": {}},
                              "response": {"status": 200, "url": url, "headers": {}, "body": body}},
            target=url, success=True)
        return {"evidence_id": eid, "response": {"status": 200}, "_body_text": body}

    manager._http_exchange = exchange
    return manager, calls


def test_library_candidate_is_submitted_and_confirmed_by_a_fresh_fetch():
    manager, calls = _manager()
    result = asyncio.run(cfp.run_client_first_pass(manager, T + "/", manager._capability_map))
    assert [h["version"] for h in result["libraries"]] == ["1.7.7"]
    assert calls == [T + "/resources/js/angular_1-7-7.js"]  # in scope only
    brain = engagement_brain_from_dict(manager._engagement_brain)
    (cand,) = [candidate_from_dict(c) for c in brain.candidates]
    assert cand.vulnerability_class == "known_cve" and cand.test_type == "vulnerable_js_library"
    assert "AngularJS 1.7.7" in cand.title and "CVE-2019-10768" in cand.title
    # The pipeline verifies it right away.
    step = tester_loop._pending_candidate_verify_step({"engagement_brain": brain.to_dict()}, [])
    assert step and step["tool_args"]["candidate_id"] == cand.id
    (verdict,) = asyncio.run(run_independent_verifiers([cand], llm=None, tools_manager=manager))
    assert verdict["status"] == "confirmed"


def test_upgraded_library_is_not_confirmed():
    manager, _ = _manager()
    asyncio.run(cfp.run_client_first_pass(manager, T + "/", manager._capability_map))
    cand = candidate_from_dict(engagement_brain_from_dict(manager._engagement_brain).candidates[0])
    _manager_fixed, _ = _manager("/*! AngularJS v1.8.4 */")
    manager._http_exchange = _manager_fixed._http_exchange
    (verdict,) = asyncio.run(run_independent_verifiers([cand], llm=None, tools_manager=manager))
    assert verdict["status"] == "inconclusive"


def test_library_proof_rules():
    manager, _ = _manager()
    store = evidence_store(manager)
    eid = store.record("http_exchange", {"request": {"method": "GET", "url": T + "/a.js"},
                                         "response": {"status": 200, "body": ANGULAR}},
                       target=T + "/a.js", success=True)

    class Cand:
        vulnerability_class = "known_cve"
        title = "Vulnerable JavaScript dependency: AngularJS 1.7.7 (CVE-2019-10768)"
        description = ""
        evidence_ids = []

    proof = {"kind": "library_version", "artifact_id": eid, "contains": "AngularJS v1.7.7",
             "library": "angularjs"}
    assert validate_proof(store, Cand(), proof, [eid]) == (True, "")
    assert not validate_proof(store, Cand(), {**proof, "contains": "AngularJS v1.8.4"}, [eid])[0]
    assert not validate_proof(store, Cand(), {**proof, "library": "jquery"}, [eid])[0]
    assert not validate_proof(store, Cand(), proof, [])[0]


def test_client_cells_are_probed_and_hits_submitted():
    manager, _ = _manager("console.log(1)")
    brain = engagement_brain_from_dict({})
    cell = _new_cell(brain, method="GET", path="/blog", host="shop.test", parameter="query:search",
                     test_type="client_template_injection", source="js_inventory")
    brain.coverage_cells.append(cell)
    manager._engagement_brain = brain.to_dict()
    seen = []

    async def probe(cell_id, lease_id):
        seen.append(cell_id)
        live = engagement_brain_from_dict(manager._engagement_brain)
        assert next(c for c in live.coverage_cells if c["id"] == cell_id)["lease_id"] == lease_id
        eid = evidence_store(manager).record("scoped_browser_check_client", {"behavior_observed": True},
                                             target=T + "/blog")
        return {"success": True, "behavior_observed": True, "evidence_id": eid}

    manager.scoped_client_probe_assigned = probe
    result = asyncio.run(cfp.run_client_first_pass(manager, T + "/", manager._capability_map))
    assert seen == [cell["id"]] and result["client"][0]["observed"] is True
    live = engagement_brain_from_dict(manager._engagement_brain)
    (cand,) = live.candidates
    assert cand["vulnerability_class"] == "client_template_injection"
    assert cand["coverage_cell_id"] == cell["id"]
    done = next(c for c in live.coverage_cells if c["id"] == cell["id"])
    assert done["lease_id"] == "" and done["status"] != "leased"
    assert "1/1 client probes showed behaviour" in cfp.format_result(result)


def test_pipeline_runs_it_once_before_the_input_first_pass(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CLIENT_FIRST_PASS", True, raising=False)
    state = {"mode": "agent", "capability_map": {"js_files": [T + "/app.js"]}, "engagement_brain": {}}
    step = tester_loop._client_first_pass_step(state, [], T + "/")
    assert step["tool_name"] == "client_first_pass"
    ran = [{"tool_name": "client_first_pass"}]
    assert tester_loop._client_first_pass_step(state, ran, T + "/") is None
    # Client cells seeded later (inspect_js) bring it back, up to three runs.
    brain = engagement_brain_from_dict({})
    brain.coverage_cells.append(_new_cell(brain, method="GET", path="/blog", host="shop.test",
                                          parameter="fragment:", test_type="dom_open_redirect",
                                          source="js_inventory"))
    later = {**state, "engagement_brain": brain.to_dict()}
    assert tester_loop._client_first_pass_step(later, ran, T + "/")["tool_name"] == "client_first_pass"
    assert tester_loop._client_first_pass_step(later, ran * 3, T + "/") is None
    assert tester_loop._client_first_pass_step({**state, "mode": "pilot"}, [], T + "/") is None
    assert tester_loop._client_first_pass_step({**state, "capability_map": {}}, [], T + "/") is None
    done = {**state, "engagement_brain": {"recon_observations": [
        {"kind": "client_first_pass", "target": T}]}}
    assert tester_loop._client_first_pass_step(done, [], T + "/") is None


def test_libraries_are_checked_once_per_origin():
    manager, calls = _manager()
    asyncio.run(manager.client_first_pass(T + "/"))
    asyncio.run(manager.client_first_pass(T + "/"))
    assert calls == [T + "/resources/js/angular_1-7-7.js"]


def test_one_finding_per_library_version_however_many_scripts_serve_it():
    manager, calls = _manager()
    manager._capability_map["js_files"] = [f"{T}/resources/js/{name}.js"
                                           for name in ("angular_1-7-7", "app", "vendor", "a", "b")]
    result = asyncio.run(cfp.run_client_first_pass(manager, T + "/", manager._capability_map))
    assert len(calls) == 5 and len(result["libraries"]) == 1
    (cand,) = engagement_brain_from_dict(manager._engagement_brain).candidates
    assert "also served at: /resources/js/app.js" in cand["description"]
