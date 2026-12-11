"""Tool-contract fixes from the third Gin & Juice run: duplicate capture
references and loosely typed mutate_list arguments."""

import asyncio
import json

from app.services.agent.request_mutate import sample_reference
from app.services.agent.tools import ASMToolsManager

T = "https://shop.test"


def test_a_reference_shared_by_identical_samples_resolves():
    manager = ASMToolsManager()
    sample = {"method": "GET", "url": T + "/catalog?category=Gin", "headers": {}}
    manager._capability_map = {"target": T + "/", "api_samples": [dict(sample), dict(sample)]}
    ref = sample_reference(sample, fallback_origin=T + "/")
    sent = []

    async def exchange(**kwargs):
        sent.append(kwargs)
        return {"evidence_id": "ev-1", "request": {}, "response": {"status": 200, "headers": {}, "length": 2, "elapsed_s": 0.1},
                "_body_text": "ok", "trace": {}}

    manager._http_exchange = exchange
    out = asyncio.run(manager.mutate_captured_request(sample_ref=ref, location="query",
                                                      field="category", value="Tea"))
    assert json.loads(out).get("source_sample_ref") == ref and len(sent) == 2, out
    missing = json.loads(asyncio.run(manager.mutate_captured_request(sample_ref="req-nope")))
    assert missing["ok"] is False and "list_captured_requests" in missing["error"]


def test_mutate_list_accepts_lists_and_text_counts():
    manager = ASMToolsManager()
    out = json.loads(asyncio.run(manager.mutate_list(kind="params", observed=["/catalog?category=x"],
                                                     count="12")))
    assert out.get("ok") is not False
    out = json.loads(asyncio.run(manager.mutate_list(kind="paths", observed="/a", count="many")))
    assert out.get("ok") is not False


def test_a_reference_survives_the_map_dropping_its_sample():
    manager = ASMToolsManager()
    old = {"method": "GET", "url": T + "/blog?search=a", "headers": {}}
    manager._capability_map = {"target": T + "/", "api_samples": [dict(old)]}
    listed = json.loads(asyncio.run(manager.list_captured_requests()))
    ref = sample_reference(old, fallback_origin=T + "/")
    assert ref in json.dumps(listed)
    manager._capability_map = {"target": T + "/", "api_samples": [
        {"method": "GET", "url": T + f"/new{i}", "headers": {}} for i in range(3)]}
    sent = []

    async def exchange(**kwargs):
        sent.append(kwargs["url"])
        return {"evidence_id": "ev", "request": {}, "trace": {}, "_body_text": "ok",
                "response": {"status": 200, "headers": {}, "length": 2, "elapsed_s": 0.1}}

    manager._http_exchange = exchange
    out = json.loads(asyncio.run(manager.mutate_captured_request(
        sample_ref=ref, location="query", field="search", value="b")))
    assert out.get("source_sample_ref") == ref and any("/blog" in u for u in sent)
