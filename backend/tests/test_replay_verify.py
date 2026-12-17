"""The reproduced tier: replaying the hunter's own request, the hunt back-fill,
and the scorecard bucket."""

import asyncio
from types import SimpleNamespace

from app.services.agent import replay_verify
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.independent_verify import (
    candidate_from_dict, lift_hunt_findings, submit_candidate,
)
from app.services.agent.tools import ASMToolsManager

T = "https://shop.test"


def _manager(responses):
    manager = ASMToolsManager()
    manager._engagement_brain = {}
    sent = []

    async def fake_exchange(**kwargs):
        sent.append(kwargs)
        body = responses.pop(0) if responses else ""
        store = evidence_store(manager)
        eid = store.record("http_exchange", {"request": {"method": kwargs["method"], "url": kwargs["url"]},
                                             "response": {"status": 200, "body": body}},
                           target=kwargs["url"])
        return {"evidence_id": eid, "response": {"status": 200}, "_body_text": body}

    manager._http_exchange = fake_exchange
    return manager, sent


def _hunter_exchange(manager, method, url, body, response_body, identity="anonymous"):
    return evidence_store(manager).record(
        "http_exchange",
        {"request": {"method": method, "url": url, "identity": identity, "body": body,
                     "headers": {"Content-Type": "application/xml", "Cookie": "s=1", "Host": "shop.test"}},
         "response": {"status": 200, "body": response_body}},
        target=url)


def _candidate(manager, evidence_ids, **extra):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    cand = submit_candidate(brain, title=extra.pop("title", "Reflected XSS in search"),
                            target=T + "/blog?search=x", evidence="seen", evidence_ids=evidence_ids,
                            **extra)
    for raw in brain.candidates:
        if raw["id"] == cand.id:
            raw["status"] = "inconclusive"
    manager._engagement_brain = brain.to_dict()
    return cand.id


def _live(manager, cid):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    return candidate_from_dict(next(r for r in brain.candidates if r["id"] == cid))


def test_marker_comes_back_so_the_candidate_is_reproduced():
    manager, sent = _manager(["<p>Results for prowlxss8f31ab</p>"])
    eid = _hunter_exchange(manager, "GET", T + "/blog?search=prowlxss8f31ab", "",
                           "<p>Results for prowlxss8f31ab</p>")
    cid = _candidate(manager, [eid])
    record = asyncio.run(replay_verify.reproduce_candidate(manager, cid))
    assert record["status"] == "reproduced" and record["markers"] == ["prowlxss8f31ab"]
    live = _live(manager, cid)
    # Status is untouched: publication still needs the verifier.
    assert live.status == "inconclusive" and live.review_status == "reproduced"
    assert record["replay_evidence_id"] in live.evidence_ids
    # Replayed as sent, minus session headers the identity provides.
    assert sent[0]["url"] == T + "/blog?search=prowlxss8f31ab" and "Cookie" not in sent[0]["headers"]
    # Done once.
    assert asyncio.run(replay_verify.reproduce_candidate(manager, cid))["status"] == "reproduced"
    assert len(sent) == 1


def test_marker_missing_on_replay_is_not_reproduced():
    manager, _ = _manager(["<p>no results</p>", "<p>no results</p>"])
    eid = _hunter_exchange(manager, "GET", T + "/blog?search=prowlxss8f31ab", "",
                           "<p>prowlxss8f31ab</p>")
    cid = _candidate(manager, [eid])
    record = asyncio.run(replay_verify.reproduce_candidate(manager, cid))
    assert record["status"] == "not_reproduced"
    assert _live(manager, cid).review_status != "reproduced"


def test_error_signatures_and_explicit_markers():
    manager, sent = _manager(['<html>XML parser error: DOCTYPE is not allowed</html>'])
    body = '<?xml version="1.0"?><!DOCTYPE s [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'
    eid = _hunter_exchange(manager, "POST", T + "/catalog/product/stock", body,
                           "XML parser error: DOCTYPE is not allowed")
    cid = _candidate(manager, [eid], title="XXE in stock checker")
    record = asyncio.run(replay_verify.reproduce_candidate(manager, cid))
    assert record["status"] == "reproduced" and "DOCTYPE is not allowed" in record["markers"][0]
    assert sent[0]["method"] == "POST" and sent[0]["body"] == body

    manager, _ = _manager(["Total: 49 items"])
    eid = _hunter_exchange(manager, "GET", T + "/catalog?category={{7*7}}", "", "Total: 49 items")
    cid = _candidate(manager, [eid], title="SSTI in category", proof_marker="Total: 49")
    assert asyncio.run(replay_verify.reproduce_candidate(manager, cid))["markers"] == ["Total: 49"]


def test_nothing_to_replay():
    manager, sent = _manager([])
    delete = _hunter_exchange(manager, "DELETE", T + "/api/Users/7", "", "prowlcanary8812 deleted")
    plain = _hunter_exchange(manager, "GET", T + "/about", "", "About us")
    cid = _candidate(manager, [delete, plain])
    assert asyncio.run(replay_verify.reproduce_candidate(manager, cid)) is None and not sent


def test_hunt_workers_findings_are_lifted_but_not_negatives():
    manager = ASMToolsManager()
    manager._engagement_brain = {}
    report = SimpleNamespace(
        specialist="xss", verdict="proven", summary="Reflected XSS confirmed",
        mission=f"Test {T}/blog?search=x", hypothesis_ids=[""], coverage_cell_id="",
        tool_calls=[SimpleNamespace(evidence_ids=["ev-1"])],
        key_findings=["search parameter reflects script tags unencoded and an alert fired",
                      "category parameter is not injectable"],
        hypothesis_results=[{"verdict": "proven", "evidence": "alert(document.domain) fired on /blog",
                             "target": T + "/blog"},
                            {"verdict": "killed", "evidence": "no sqli on category"}])
    created = lift_hunt_findings(manager, report)
    brain = engagement_brain_from_dict(manager._engagement_brain)
    # The same bug in other words merges into one candidate (root-cause dedupe).
    titles = {t for raw in brain.candidates for t in [raw["title"], *raw.get("duplicate_titles", [])]}
    assert "search parameter reflects script tags unencoded and an alert fired" in titles
    assert "alert(document.domain) fired on /blog" in titles
    assert not any("not injectable" in t or "no sqli" in t for t in titles)
    assert all("ev-1" in c.evidence_ids for c in created)
    nothing = SimpleNamespace(verdict="inconclusive", key_findings=["maybe"], hypothesis_results=[])
    assert lift_hunt_findings(manager, nothing) == []


def test_scorecard_has_a_reproduced_bucket(tmp_path):
    import json

    from local_harness.benchmark.ginandjuice_scorecard import (
        format_scorecard, load_ground_truth, load_run, score_run,
    )

    export = {"schema": "prowl-run-export/1", "run": {}, "coverage": {"cells": 3},
              "candidates": [{"id": "c1", "title": "XXE in stock checker", "vulnerability_class": "xxe",
                              "target": "https://ginandjuice.shop/catalog/product/stock",
                              "status": "inconclusive", "review_status": "reproduced",
                              "reproduction": {"status": "reproduced"}}]}
    path = tmp_path / "run.json"
    path.write_text(json.dumps(export))
    card = score_run(load_run(path), load_ground_truth())
    row = next(r for r in card["rows"] if r["id"] == "GJ-XXE-STOCK")
    assert row["bucket"] == "reproduced" and "replaying" in row["likely_cause"]
    assert card["core"]["reproduced"] == 1 and card["core_detected"] == 1
    assert "1 reproduced" in format_scorecard(card)
