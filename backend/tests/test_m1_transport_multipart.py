"""m1 (G4 remainder): multipart transport variants and the synthetic body_xml:document cell."""

import asyncio
import json

import pytest

from app.services.agent import transport_variant as tv
from app.services.agent.coverage_cells import claim_coverage_cell_leases
from app.services.agent.engagement_brain import EngagementBrain, engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.tools import ASMToolsManager

ORIGIN = "https://api.shop.test"


def _json_request():
    return {"method": "POST", "url": ORIGIN + "/api/profile",
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"name": "ann", "city": "Oslo", "tags": ["a", "b"]})}


def test_json_converts_to_multipart_and_back():
    variant = tv.variant_requests(_json_request(), ["multipart"])[0]
    ctype = variant["headers"]["Content-Type"]
    assert ctype.startswith("multipart/form-data; boundary=----prowl")
    boundary = ctype.split("boundary=", 1)[1]
    assert variant["body"].endswith("--" + boundary + "--\r\n")
    assert 'Content-Disposition: form-data; name="city"\r\n\r\nOslo\r\n' in variant["body"]
    assert tv.body_format(variant) == "multipart"
    assert tv.parse_body(variant) == {"name": "ann", "city": "Oslo", "tags": '["a","b"]'}
    back = {v["format"]: v for v in tv.variant_requests(variant, ["json", "form", "multipart"])}
    assert set(back) == {"json", "form"}  # never to its own format
    assert json.loads(back["json"]["body"])["city"] == "Oslo"
    assert back["form"]["body"].startswith("name=ann&city=Oslo")


def test_multipart_with_a_file_part_is_not_converted():
    body = ("--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n"
            "--xyz\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.png\"\r\n"
            "Content-Type: image/png\r\n\r\nPNG\r\n--xyz--\r\n")
    request = {"method": "POST", "url": ORIGIN + "/up",
               "headers": {"Content-Type": "multipart/form-data; boundary=xyz"}, "body": body}
    assert tv.parse_body(request) is None
    assert tv.variant_requests(request, ["json"]) == []
    simple = body.split("--xyz\r\nContent-Disposition: form-data; name=\"f\"")[0] + "--xyz--\r\n"
    assert tv.parse_body({**request, "body": simple}) == {"a": "1"}


def test_multipart_reject_page_uses_a_fresh_unmapped_part():
    garbage = tv.garbage_request(_json_request(), "multipart")
    assert "multipart/form-data; boundary=" in garbage["headers"]["Content-Type"]
    assert 'name="prowl_unmapped"' in garbage["body"]


def _manager(responder, sent):
    manager = ASMToolsManager()
    manager._engagement_brain = EngagementBrain(target=ORIGIN).to_dict()
    manager._fallback_target = ORIGIN

    async def exchange(method, url, headers=None, body=None, identity=None, **kwargs):
        sent.append({"method": method, "url": url, "headers": dict(headers or {}), "body": body})
        status, text = responder(method, url, dict(headers or {}), body)
        eid = evidence_store(manager).record("http_exchange", {
            "request": {"method": method, "url": url, "headers": dict(headers or {}), "body": body},
            "response": {"status": status, "body": text, "url": url, "headers": {}}},
            target=url, identity=identity or "anonymous")
        return {"evidence_id": eid, "response": {"status": status}, "_body_text": text}

    manager._http_exchange = exchange
    return manager


def _record(manager, request):
    return evidence_store(manager).record("http_exchange", {
        "request": request, "response": {"status": 200, "body": "saved", "url": request["url"]}},
        target=request["url"])


def _responder(method, url, headers, body):
    ctype = headers.get("Content-Type", "")
    if "prowl_unmapped" in (body or ""):
        return 400, "missing field name"
    if "multipart/form-data" in ctype and 'name="name"' in body:
        return 200, "saved"
    if "xml" in ctype and "<name>" in body:
        return 200, "saved"
    if "json" in ctype:
        return 200, "saved"
    return 415, "unsupported media type"


def test_probe_reports_multipart_and_seeds_an_xml_document_cell_the_lane_can_lease():
    sent = []
    manager = _manager(_responder, sent)
    eid = _record(manager, _json_request())
    out = json.loads(asyncio.run(manager.transport_variant_probe(eid, "xml,form,multipart")))
    rows = {r["format"]: r for r in out["variants"]}
    assert rows["multipart"]["accepted"] is True and rows["form"]["accepted"] is False
    assert "Multipart bodies are accepted" in out["next"]
    cell_info = out["xml_document_cell"]
    brain = engagement_brain_from_dict(manager._engagement_brain)
    cell = next(c for c in brain.coverage_cells if c["id"] == cell_info["coverage_cell_id"])
    # Exactly the shape scoped_xml_entity_assigned requires.
    assert (cell["test_type"], cell["parameter"], cell["method"]) == ("xxe", "body_xml:document", "POST")
    assert cell["source"] == "parameter_inventory"
    assert cell["observation_source"] == "browser_traffic"
    assert cell["synthetic_source"] == "transport_variant"
    private = manager._scoped_exchange(cell["capture_id"], "anonymous")
    from app.services.agent.scoped_assessment.xml_entity import plan_xml_entity_probe

    plan = plan_xml_entity_probe(private, allowed_origin=ORIGIN, expected_path="/api/profile")
    assert '<!ENTITY prowl "ann">' in plan["control_body"]
    # Idempotent: a second probe reuses the same cell.
    again = json.loads(asyncio.run(manager.transport_variant_probe(eid, "xml")))
    assert again["xml_document_cell"]["coverage_cell_id"] == cell["id"]


@pytest.mark.asyncio
async def test_synthetic_cell_runs_through_the_leased_xml_lane(monkeypatch):
    sent = []
    manager = _manager(_responder, sent)
    manager._capability_map = {"target": ORIGIN, "scope": ORIGIN}
    eid = _record(manager, _json_request())
    out = json.loads(await manager.transport_variant_probe(eid, "xml"))
    cell_id = out["xml_document_cell"]["coverage_cell_id"]
    brain = engagement_brain_from_dict(manager._engagement_brain)
    lease = claim_coverage_cell_leases(brain, ["server_injection"],
                                       allowed_test_types=frozenset({"xxe"}))["server_injection"]
    assert lease.coverage_cell_id == cell_id
    manager._engagement_brain = brain.to_dict()
    # Without approved replay of the path the lane refuses, as for any capture.
    refused = await manager.scoped_xml_entity_assigned(lease.coverage_cell_id, lease.id,
                                                       "parser_control")
    assert refused["error"] == "operator_approval_required"
    manager.set_scoped_assessment_policy({"body_replay_paths": ["/api/profile"]})
    sent.clear()
    done = await manager.scoped_xml_entity_assigned(lease.coverage_cell_id, lease.id,
                                                    "parser_control")
    assert done["success"] is True and done["proof_confirmed"] is False
    assert len(sent) == 1 and '<!ENTITY prowl "ann">' in sent[0]["body"]


def test_no_cell_without_a_scoped_origin_or_for_put():
    manager = _manager(_responder, [])
    manager._fallback_target = ""
    assert "no scoped capture" in tv.seed_xml_document_cell(
        manager, {"method": "POST", "url": ORIGIN + "/x", "body": "<a><b>1</b></a>",
                  "status": 200}, None)["skipped"]
    assert "POST" in tv.seed_xml_document_cell(
        manager, {"method": "PUT", "url": ORIGIN + "/x", "body": "<a/>"}, None)["skipped"]
