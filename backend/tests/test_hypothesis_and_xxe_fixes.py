"""Fixes from the ginandjuice.shop run: wrong "negative" injection result,
hypotheses that could never be closed, and an XXE probe that never ran."""
import asyncio
import json

from app.services.agent.engagement_brain import (
    EngagementBrain,
    Hypothesis,
    contradicting_signals,
    promote_hypotheses_for_confirmed,
    vulnerability_classes,
)


def _hyp(id_, specialist, target="https://shop.example"):
    return Hypothesis(id=id_, title=id_, assumption="", test="", pass_criteria="",
                      kill_criteria="", specialist=specialist, target=target)


def _brain(*hyps):
    brain = EngagementBrain(target="https://shop.example")
    brain.hypotheses = list(hyps)
    return brain


def test_vulnerability_classes():
    assert vulnerability_classes("Boolean-based SQL injection in 'category'") == {"sqli"}
    assert vulnerability_classes("XSS proof on POST /login") == {"xss"}
    assert vulnerability_classes("Missing HSTS") == set()


def test_confirmed_sqli_contradicts_site_wide_injection_hypothesis():
    hyp = _hyp("T-interpreted-input", "injection")
    brain = _brain(hyp)
    brain.candidates = [{"id": "c1", "status": "confirmed", "test_type": "sqli",
                         "title": "SQLi in category", "target": "https://shop.example/catalog"}]
    assert contradicting_signals(brain, hyp)


def test_coverage_finding_contradicts_too():
    hyp = _hyp("T-interpreted-input", "injection")
    brain = _brain(hyp)
    brain.coverage_cells = [{"id": "cell1", "status": "finding", "test_type": "sqli",
                             "method": "GET", "path": "/catalog", "parameter": "category"}]
    assert contradicting_signals(brain, hyp)


def test_findings_elsewhere_do_not_contradict_a_path_scoped_hypothesis():
    login = _hyp("login-sqli", "sqli", target="https://shop.example/login")
    brain = _brain(login)
    brain.candidates = [{"id": "c1", "status": "confirmed", "test_type": "sqli",
                         "target": "https://shop.example/catalog"}]
    assert contradicting_signals(brain, login) == []
    brain.candidates.append({"id": "c2", "status": "confirmed", "test_type": "sqli",
                             "target": "https://shop.example/login"})
    assert contradicting_signals(brain, login)


def test_unconfirmed_and_other_class_candidates_do_not_contradict():
    hyp = _hyp("T-interpreted-input", "injection")
    brain = _brain(hyp)
    brain.candidates = [
        {"id": "c1", "status": "pending", "test_type": "sqli"},
        {"id": "c2", "status": "confirmed", "test_type": "missing_hsts", "title": "HSTS"},
    ]
    assert contradicting_signals(brain, hyp) == []


def test_confirmation_promotes_killed_site_wide_hypothesis():
    site = _hyp("T-interpreted-input", "injection")
    site.status = "killed"
    scoped = _hyp("login-sqli", "sqli", target="https://shop.example/login")
    other = _hyp("authz", "api_authz")
    brain = _brain(site, scoped, other)
    promoted = promote_hypotheses_for_confirmed(
        brain, {"id": "c1", "test_type": "sqli", "title": "SQLi", "target": "https://shop.example/catalog"},
    )
    assert promoted == ["T-interpreted-input"]
    assert site.status == "proven" and scoped.status == "open" and other.status == "open"


def _tools_with_brain(brain):
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager._engagement_brain = brain.to_dict()
    return manager


def test_update_hypothesis_refuses_contradicted_kill():
    from app.services.agent.evidence_store import evidence_store

    hyp = _hyp("T-interpreted-input", "injection")
    brain = _brain(hyp)
    brain.candidates = [{"id": "c1", "status": "confirmed", "test_type": "sqli",
                         "target": "https://shop.example/catalog"}]
    manager = _tools_with_brain(brain)
    eid = evidence_store(manager).record(
        "http_exchange", {"response": {"status": 200}}, hypothesis_id="T-interpreted-input",
    )
    out = json.loads(asyncio.run(manager.update_hypothesis(
        "T-interpreted-input", "killed", evidence="login inert", evidence_ids=[eid],
    )))
    assert out["error"] == "hypothesis_contradicted"


def test_evidence_is_tagged_with_the_active_hypothesis():
    from app.services.agent.evidence_store import current_hypothesis_id, evidence_store

    class Holder:
        pass

    holder = Holder()
    token = current_hypothesis_id.set("H1")
    try:
        eid = evidence_store(holder).record("http_exchange", {"response": {"status": 200}})
    finally:
        current_hypothesis_id.reset(token)
    assert evidence_store(holder).records[eid]["hypothesis_id"] == "H1"
    other = evidence_store(holder).record("http_exchange", {"response": {"status": 200}})
    assert evidence_store(holder).records[other]["hypothesis_id"] == ""


def test_plain_xml_body_gets_a_server_built_external_entity():
    from app.services.agent.oob_callback_workflow import _inject_callback

    body = '<?xml version="1.0"?><stockCheck><productId>1</productId><storeId>2</storeId></stockCheck>'
    url, headers, sent = _inject_callback(
        url="https://shop.example/catalog/product/stock", payload_url="http://abc.oast.example",
        location="raw", field="storeId", headers={}, body=body, payload_host="abc.oast.example",
    )
    assert '<!ENTITY prowl SYSTEM "http://abc.oast.example">' in sent
    assert "<storeId>&prowl;</storeId>" in sent and "<productId>1</productId>" in sent
    assert sent.startswith('<?xml version="1.0"?><!DOCTYPE stockCheck')
    assert headers["Content-Type"] == "application/xml"


def test_non_xml_raw_body_still_needs_the_placeholder():
    import pytest

    from app.services.agent.oob_callback_workflow import _inject_callback

    with pytest.raises(ValueError):
        _inject_callback(url="https://shop.example/x", payload_url="http://a.oast.example",
                         location="raw", field="", headers={}, body="plain text")
