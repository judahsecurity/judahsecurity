"""Chat transcripts keyed by a weak, client-generated session ID (capability_token).

Runs against a local stand-in for the reported widget: the config page ships the
API client id/secret in data-* attributes, the widget invents its session ID
with Math.random().toString(36).substring(2, 8), and the API returns a stored
transcript to anyone who sends that ID.
"""

from __future__ import annotations

import json

import pytest

from app.services.agent.assessment_scope import register_scope
from app.services.agent.engagement_brain import EngagementBrain
from app.services.agent.evidence_store import VerificationRun, evidence_store, verification_run
from app.services.agent.independent_verify import (
    FindingCandidate, _verify_scoped_capability_candidate,
)
from app.services.agent.js_intelligence import JSIntelligence
from app.services.agent.methodology_catalog import methodologies_from_capability_map
from app.services.agent.proof_policy import inferred_vulnerability_class, proof_kind_allowed
from app.services.agent.scoped_assessment import capability_probe
from app.services.agent.tools import ASMToolsManager
import chat_widget_server
from chat_widget_server import API_BASE, CLIENT_SECRET


def _fetcher():
    from urllib.error import HTTPError
    from urllib.request import ProxyHandler, build_opener

    opener = build_opener(ProxyHandler({}))

    async def fetch(url):
        try:
            response = opener.open(url, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            return {"_body_text": response.read().decode(),
                    "response": {"status": response.status,
                                 "headers": {"content-type": response.headers.get("Content-Type", "")}}}
    return fetch


@pytest.fixture
def widget(request):
    site, api, store, stop = chat_widget_server.start(getattr(request, "param", "vulnerable"))
    yield site, api, store
    stop()


def test_generator_detection_reads_length_radix_and_context():
    engine = JSIntelligence()
    result = engine.extract("w.js", 'sid=Math.random().toString(36).substring(2, 8);'
                                    'localStorage.setItem("ai_session_id", sid);')
    (gen,) = result["key_generators"]
    assert (gen["kind"], gen["radix"], gen["length"], gen["bits"]) == ("radix", 36, 6, 31.0)
    assert gen["key_like"] and gen["storage_keys"] == ["ai_session_id"]
    assert gen["id"] in engine.generators

    strong = engine.extract("s.js", 'const sessionId = crypto.randomUUID() || '
                                    'Math.random().toString(36).substring(2, 8);')
    assert strong["key_generators"] == []
    ranged = engine.extract("r.js", "const conversation=Math.floor(Math.random() * 1000000);")
    assert ranged["key_generators"][0]["bits"] == pytest.approx(19.9, abs=0.1)


@pytest.mark.asyncio
async def test_collect_follows_config_page_and_reads_data_attributes(widget):
    site, api, _ = widget
    engine = JSIntelligence()
    result = await engine.collect(site + "/", fetch=_fetcher())
    text = json.dumps(result)
    assert CLIENT_SECRET not in text, "secret values must never reach the model"
    attrs = next(s for s in result["sources"] if s["source"].endswith("#data-attributes"))
    names = {c["attribute"] for c in attrs["secret_candidates"]}
    assert {"data-api-client-id", "data-api-client-secret"} <= names
    assert api + API_BASE + "/conversation_message_queue" in attrs["endpoints"]
    generators = [g for s in result["sources"] for g in s.get("key_generators", [])]
    assert generators and generators[0]["bits"] == 31.0
    secret = next(c for c in attrs["secret_candidates"] if c["attribute"] == "data-api-client-secret")
    assert engine.public_value(secret["id"]) == CLIENT_SECRET


def test_old_secret_regexes_missed_hyphenated_attributes():
    """Regression for the gap: data-api-client-secret is now a candidate."""
    engine = JSIntelligence()
    found = engine.extract_attributes("cfg.html", [("data-api-client-secret", CLIENT_SECRET)])
    assert found["secret_candidates"][0]["provider"] == "html_data_attribute"


def _manager(site, api):
    manager = ASMToolsManager()
    manager._fallback_target = site + "/"
    register_scope(manager, "127.0.0.1")
    manager.set_scoped_assessment_policy({
        "body_replay_paths": [API_BASE + "/query"],
    })
    return manager


async def _discover(manager, site):
    """Go through the agent's own collect_js_intelligence tool, as a hunter would."""
    result = json.loads(await manager.collect_js_intelligence(site + "/"))
    assert result["capability_key_leads"], "weak generator must surface as a lead"
    attrs = next(s for s in result["sources"] if s["source"].endswith("#data-attributes"))
    ids = {c["attribute"]: c["id"] for c in attrs["secret_candidates"]}
    return ids, result["capability_key_leads"][0]["generator_id"]


def _spec(api, ids, generator_id):
    return {
        "write": {"url": api + API_BASE + "/query", "format": "form_base64_json",
                  "wrapper_field": "encoded_data", "key_field": "user_session_id",
                  "message_field": "query", "fields": {"language": "en", "region": "US"}},
        "read": {"url": api + API_BASE + "/conversation_message_queue",
                 "key_parameter": "user_session_id"},
        "public_headers": [{"name": "Client_id", "candidate_id": ids["data-api-client-id"]},
                           {"name": "Client_secret", "candidate_id": ids["data-api-client-secret"]}],
        "generator_id": generator_id,
    }


@pytest.mark.asyncio
async def test_vulnerable_widget_is_proven_and_independently_verified(widget):
    site, api, store = widget
    manager = _manager(site, api)
    ids, generator_id = await _discover(manager, site)
    hunter = json.loads(await manager.scoped_capability_replay(_spec(api, ids, generator_id),
                                                               settle_seconds=0))
    assert hunter["proof_confirmed"] is True, hunter["checks"]
    assert hunter["key_bits"] == 31.0 and hunter["key_length"] == 6
    assert CLIENT_SECRET not in json.dumps(hunter)
    assert hunter["checks"]["without_public_headers"]["status"] == 401
    assert len(store) == 1, "exactly one test record, no enumeration"

    candidate = FindingCandidate(
        id="candidate-1", title="Chat transcripts readable by guessable session ID",
        target=hunter["target"], vulnerability_class="capability_token",
        evidence_ids=[hunter["evidence_id"]],
    )
    brain = EngagementBrain(target=site + "/")
    brain.candidates = [candidate.to_dict()]
    manager._engagement_brain = brain.to_dict()
    run = VerificationRun("capability-run", "candidate-1", 1, "nonce")
    token = verification_run.set(run)
    try:
        verdict = await _verify_scoped_capability_candidate(manager, candidate, run)
    finally:
        verification_run.reset(token)
    assert verdict["status"] == "confirmed", verdict
    assert len(store) == 2, "the verifier writes its own record under its own key"
    fresh = [row for row in evidence_store(manager).records.values()
             if row.get("run_id") == run.id and row["kind"] == "scoped_capability_replay"]
    assert len(fresh) == 1 and fresh[0]["payload"]["key_sha256"] != hunter["key_sha256"]


@pytest.mark.asyncio
@pytest.mark.parametrize("widget", ["bound", "feed", "server_key"], indirect=True)
async def test_fixed_or_different_designs_do_not_confirm(widget):
    site, api, _ = widget
    manager = _manager(site, api)
    ids, generator_id = await _discover(manager, site)
    result = json.loads(await manager.scoped_capability_replay(_spec(api, ids, generator_id),
                                                               settle_seconds=0))
    assert result["proof_confirmed"] is False


@pytest.mark.asyncio
async def test_write_needs_operator_approval_and_known_api_origin(widget):
    site, api, _ = widget
    manager = ASMToolsManager()
    manager._fallback_target = site + "/"
    register_scope(manager, "127.0.0.1")
    manager.set_scoped_assessment_policy({})
    ids, generator_id = await _discover(manager, site)
    with pytest.raises(ValueError, match="not operator-approved"):
        await manager.scoped_capability_replay(_spec(api, ids, generator_id))
    manager._capability_api_origins = set()
    with pytest.raises(ValueError, match="JavaScript calls"):
        await manager.scoped_capability_replay(_spec(api, ids, generator_id))


def test_spec_rejects_cookie_headers_and_model_supplied_values():
    base = {"write": {"url": "https://a.test/q", "format": "json", "key_field": "sid",
                      "message_field": "q"},
            "read": {"url": "https://a.test/h", "key_parameter": "sid"},
            "generator_id": "a" * 24}
    with pytest.raises(ValueError):
        capability_probe.validate_spec({**base, "public_headers": [
            {"name": "Cookie", "candidate_id": "b" * 24}]})
    with pytest.raises(ValueError):
        capability_probe.validate_spec({**base, "public_headers": [
            {"name": "Client_secret", "value": "literal"}]})
    with pytest.raises(ValueError):
        capability_probe.validate_spec({**base, "read": {"url": "https://a.test/h?sid=x",
                                                         "key_parameter": "sid"}})


def test_strong_keys_never_confirm():
    row = {"operation": capability_probe.OPERATION, "proof_recipe": capability_probe.RECIPE,
           "generator": {"kind": "radix", "radix": 36, "length": 30, "prng": "Math.random"},
           "key_bits": 52.0}
    assert capability_probe.key_bits(row["generator"]) == 52.0  # Math.random cap
    row["generator"]["length"] = 6
    assert capability_probe.key_bits(row["generator"]) < capability_probe.WEAK_KEY_BITS


def test_claims_route_to_capability_class_and_isaiah_card():
    candidate = FindingCandidate(id="c", title="IDOR: chat transcripts via guessable session ID",
                                 target="https://api.test/h", vulnerability_class="capability_token")
    assert inferred_vulnerability_class(candidate) == "capability_token"
    assert proof_kind_allowed(candidate, "scoped_capability_replay") == (True, "")
    assert proof_kind_allowed(candidate, "owner_only")[0] is False
    cards = methodologies_from_capability_map({
        "target": "https://www.test",
        "js_endpoints": ["https://api.test/ai-conversation/v1/conversation_message_queue"]})
    card = next(m for m in cards if m.id == "chat_transcript_capability")
    assert card.specialist == "agent_tools"
