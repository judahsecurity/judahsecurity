"""Hunter evidence quotes must appear verbatim in recorded evidence."""

import asyncio
import json

from app.services.agent import fact_provenance
from app.services.agent.engagement_brain import EngagementBrain
from app.services.agent.evidence_store import EvidenceStore
from app.services.agent.independent_verify import candidate_from_dict, verifier_mission
from app.services.agent.tools import ASMToolsManager

LEAK = '{"id": 1002, "email": "bob@victim.example", "total": "41.00"}'


def _manager():
    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager._engagement_brain = EngagementBrain().to_dict()
    manager._require_independent_verify = False
    manager._evidence_store = EvidenceStore()
    return manager


def _record(manager, body=LEAK):
    return manager._evidence_store.record("http_exchange", {
        "request": {"method": "GET", "url": "https://app.example.com/api/orders/1002"},
        "response": {"status": 200, "body": body},
    }, target="https://app.example.com/api/orders/1002")


def _submit(manager, **kwargs):
    args = dict(title="IDOR on order detail", target="https://app.example.com/api/orders/1002",
                description="Cross-user order read", severity="high",
                vulnerability_class="authorization")
    args.update(kwargs)
    return json.loads(asyncio.run(manager.submit_finding_candidate(**args)))


def test_extract_quotes_from_free_text():
    text = ('Response contained "bob@victim.example" and `"total": "41.00"`.\n'
            '> HTTP/1.1 200 OK with order body\nshort "x"')
    assert fact_provenance.extract_quotes(text) == [
        "bob@victim.example", '"total": "41.00"', "HTTP/1.1 200 OK with order body",
    ]


def test_verbatim_quote_is_recorded():
    manager = _manager()
    eid = _record(manager)
    result = _submit(manager, evidence_ids=[eid],
                     evidence_quotes=['"email": "bob@victim.example"'])
    assert result["candidate"]["provenance"] == "recorded"
    assert result["candidate"]["provenance_unmatched"] == []


def test_whitespace_differences_still_match():
    manager = _manager()
    eid = _record(manager, body='{\n  "email":   "bob@victim.example"\n}')
    result = _submit(manager, evidence_ids=[eid],
                     evidence_quotes=['"email": "bob@victim.example"'])
    assert result["candidate"]["provenance"] == "recorded"


def test_paraphrased_explicit_quote_is_rejected():
    manager = _manager()
    eid = _record(manager)
    result = _submit(manager, evidence_ids=[eid],
                     evidence_quotes=["the response leaked Bob's email address"])
    assert result["error"] == "evidence_quote_not_recorded"
    assert result["unmatched_quotes"] == ["the response leaked Bob's email address"]
    assert not manager._engagement_brain.get("candidates")


def test_explicit_quote_without_evidence_ids_is_rejected():
    result = _submit(_manager(), evidence_quotes=['"email": "bob@victim.example"'])
    assert result["error"] == "evidence_quote_not_recorded"
    assert "evidence_ids" in result["detail"]


def test_free_text_quotes_are_labelled_not_rejected():
    manager = _manager()
    eid = _record(manager)
    result = _submit(manager, evidence_ids=[eid],
                     evidence='Got "admin@corp.example" back and "bob@victim.example".')
    candidate = result["candidate"]
    assert candidate["provenance"] == "partial"
    assert candidate["provenance_unmatched"] == ["admin@corp.example"]

    other = _submit(_manager(), title="No quotes", evidence="looked vulnerable")
    assert other["candidate"]["provenance"] == "no_quotes"


def test_verifier_sees_unverified_quotes():
    manager = _manager()
    eid = _record(manager)
    result = _submit(manager, evidence_ids=[eid],
                     evidence='Saw "root:x:0:0:root:/root:/bin/bash" in the body')
    candidate = candidate_from_dict(result["candidate"])
    assert candidate.provenance == "unverified"
    brief = verifier_mission(candidate)
    assert "Quote provenance: UNVERIFIED" in brief
    assert "root:x:0:0" in brief
