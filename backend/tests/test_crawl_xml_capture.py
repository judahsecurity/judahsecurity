"""A crawl-observed XML POST becomes a capture the scoped XXE tool can test."""

import pytest

from app.services.agent.coverage_cells import claim_coverage_cell_leases
from app.services.agent.engagement_brain import EngagementBrain, engagement_brain_from_dict
from app.services.agent.tools import ASMToolsManager


ORIGIN = "https://app.example.test"
TARGET = ORIGIN + "/catalog/product/stock"
BODY = '<?xml version="1.0" encoding="UTF-8"?><stockCheck><productId>1</productId><storeId>1</storeId></stockCheck>'


def _sample(**overrides):
    row = {
        "method": "POST", "url": TARGET, "resource_type": "fetch", "status": 200,
        "action_ref": "form-submit-3", "body": BODY,
        "headers": {"content-type": "application/xml", "authorization": "Bearer secret"},
        "response_headers": {"content-type": "text/plain"},
    }
    row.update(overrides)
    return row


def _manager():
    manager = ASMToolsManager()
    manager._fallback_target = ORIGIN
    manager._capability_map = {"target": ORIGIN, "scope": ORIGIN}
    manager._engagement_brain = EngagementBrain(target=ORIGIN).to_dict()
    return manager


def _xxe_cells(manager):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    return [cell for cell in brain.coverage_cells if cell.get("test_type") == "xxe"]


def test_crawl_xml_sample_becomes_browser_traffic_xxe_cell():
    manager = _manager()
    ids = manager._capture_crawl_xml_requests([_sample()])
    assert len(ids) == 1
    cells = _xxe_cells(manager)
    assert len(cells) == 1
    cell = cells[0]
    assert cell["observation_source"] == "browser_traffic"
    assert cell["parameter"] == "body_xml:document"
    assert cell["method"] == "POST" and cell["path"] == "/catalog/product/stock"
    assert cell["capture_id"] == ids[0]
    private = manager._scoped_exchange(ids[0], "anonymous")
    # The credential header from the crawl sample is not kept for replay.
    assert b"Bearer secret" not in private
    # Seeing the same request again adds no second capture.
    assert manager._capture_crawl_xml_requests([_sample()]) == []


@pytest.mark.parametrize("overrides", [
    {"method": "GET"},
    {"resource_type": "document"},
    {"headers": {"content-type": "application/json"}, "body": '{"a":1}'},
    {"body": ""},
    {"status": None},
    {"url": "https://other.example.test/catalog/product/stock"},
])
def test_non_xml_or_out_of_scope_samples_are_ignored(overrides):
    manager = _manager()
    assert manager._capture_crawl_xml_requests([_sample(**overrides)]) == []
    assert _xxe_cells(manager) == []


@pytest.mark.asyncio
async def test_crawl_capture_feeds_scoped_xml_entity_probe(monkeypatch):
    manager = _manager()
    manager._capture_crawl_xml_requests([_sample()])
    manager.set_scoped_assessment_policy({"body_replay_paths": ["/catalog/product/stock"]})
    brain = engagement_brain_from_dict(manager._engagement_brain)
    lease = claim_coverage_cell_leases(
        brain, ["injection"], allowed_test_types=frozenset({"xxe"}),
    )["injection"]
    manager._engagement_brain = brain.to_dict()

    async def fake_http_exchange(**kwargs):
        assert kwargs["url"] == TARGET
        assert '<!DOCTYPE stockCheck [<!ENTITY prowl "1">]>' in kwargs["body"]
        return {"evidence_id": "control", "response": {"status": 200}}

    monkeypatch.setattr(manager, "_http_exchange", fake_http_exchange)
    result = await manager.scoped_xml_entity_assigned(
        lease.coverage_cell_id, lease.id, "parser_control")
    assert result["success"] is True, result
