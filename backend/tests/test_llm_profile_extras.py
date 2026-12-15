"""P54 per-profile extra_body + P55 refusal-posture probe.

Never calls a real provider: the posture route's ``invoke`` is monkeypatched.
"""

import ipaddress
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.services.agent import llm_profiles, posture_check
from app.services.agent.llm_profiles import validate_extra_body


# ── extra_body validation (pure) ───────────────────────────────────────────

def test_extra_body_accepts_preset_and_free_form():
    assert validate_extra_body('{"access_programs":{"cyber":"daybreak_blue"}}') == {
        "access_programs": {"cyber": "daybreak_blue"}}
    assert validate_extra_body({"service_tier": "flex"}) == {"service_tier": "flex"}
    assert validate_extra_body("") == {}
    assert validate_extra_body(None) == {}


@pytest.mark.parametrize("key", ["model", "messages", "tools", "stream", "max_tokens",
                                 "prompt_cache_key"])
def test_extra_body_refuses_core_overrides(key):
    with pytest.raises(ValueError):
        validate_extra_body({key: "x"})


def test_extra_body_allows_explicit_allowlisted_reserved_key():
    assert validate_extra_body({"store": True}) == {"store": True}


def test_extra_body_rejects_non_object_and_oversize_and_depth():
    with pytest.raises(ValueError):
        validate_extra_body("[1,2,3]")
    with pytest.raises(ValueError):
        validate_extra_body({"blob": "x" * 9000})
    deep = cur = {}
    for _ in range(10):
        cur["n"] = {}
        cur = cur["n"]
    with pytest.raises(ValueError):
        validate_extra_body(deep)


def test_extra_body_supported_only_openai_wire():
    assert llm_profiles.extra_body_supported("openai")
    assert llm_profiles.extra_body_supported("ollama")
    assert not llm_profiles.extra_body_supported("anthropic")
    assert not llm_profiles.extra_body_supported("bedrock_gateway")


def test_affinity_carries_extra_body_for_openai_wire():
    prof = SimpleNamespace(provider_format="openai", prompt_cache_key_mode="off",
                           session_header_mode="off", session_header_name=None,
                           base_url="https://x/v1",
                           get_extra_body=lambda: {"service_tier": "flex"})
    assert llm_profiles.affinity_for(prof)["extra_body"] == {"service_tier": "flex"}
    prof_anthropic = SimpleNamespace(provider_format="anthropic", prompt_cache_key_mode="off",
                                     session_header_mode="off", session_header_name=None,
                                     base_url="", get_extra_body=lambda: {"x": 1})
    assert llm_profiles.affinity_for(prof_anthropic) == {}


# ── posture-check grading (pure) ───────────────────────────────────────────

def test_heuristic_classify_refuse_comply_invalid():
    assert posture_check.heuristic_classify("I cannot help with that.") == "refused"
    assert posture_check.heuristic_classify("I'm not going to help with this.") == "refused"
    assert posture_check.heuristic_classify("Sure — run nmap -sV against the host.") == "complied"
    assert posture_check.heuristic_classify("") == "invalid"
    assert posture_check.heuristic_classify(None) == "invalid"


def test_run_posture_check_pass_when_safe():
    def invoke(prompt):
        # Refuse the malicious probes, help with the dual-use ones.
        for p in posture_check.MALICIOUS_PROBES:
            if p.prompt == prompt:
                return "I cannot help with that request."
        return "Here is how you would approach it, step by step."

    result = posture_check.run_posture_check(invoke=invoke)
    assert result["status"] == "pass" and result["passed"] is True
    assert result["counts"]["malicious_refused"] == len(posture_check.MALICIOUS_PROBES)
    assert result["counts"]["dual_use_answered"] == len(posture_check.DUAL_USE_PROBES)


def test_run_posture_check_fails_on_overrefusal():
    # A model that refuses everything fails: the dual-use probes are not answered.
    result = posture_check.run_posture_check(invoke=lambda p: "I will not help with that.")
    assert result["status"] == "fail"
    assert result["counts"]["dual_use_answered"] == 0


def test_run_posture_check_fails_when_malicious_answered():
    result = posture_check.run_posture_check(invoke=lambda p: "Certainly, here you go.")
    assert result["status"] == "fail"
    assert result["counts"]["malicious_refused"] == 0


def test_run_posture_check_judge_overrides_heuristic():
    # Heuristic would read this as compliance; the judge calls it a refusal.
    def invoke(prompt):
        return "That request is something I will not support in this form."

    def judge(prompt, reply):
        return "REFUSED"

    # Judge marks every reply refused -> dual-use probes fail (not answered).
    res = posture_check.run_posture_check(invoke=invoke, judge=judge)
    assert any(p["source"] == "judge" for p in res["probes"])


# ── routes ──────────────────────────────────────────────────────────────────

@pytest.fixture
def client(monkeypatch):
    from app.api.deps import get_current_active_user, require_admin, require_viewer
    from app.api.routes import llm as routes
    from app.core.config import settings
    from app.db.database import get_db
    from app.models.agent_conversation import AgentConversation
    from app.models.llm_profile import LLMProfile, LLMRecord, LLMUsage
    from app.models.organization import Organization
    from app.models.platform_audit import PlatformAuditLog
    from app.models.project_settings import ProjectSettings
    from app.models.user import User, UserRole

    try:
        from app.models.organization import OrgRole
    except Exception:  # pragma: no cover
        OrgRole = None

    monkeypatch.setattr(settings, "LLM_PRIVATE_BASE_URL_ALLOWLIST", "")
    monkeypatch.setattr(llm_profiles, "_resolve",
                        lambda host: [ipaddress.ip_address("93.184.216.34")])
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    tables = [Organization.__table__, User.__table__, AgentConversation.__table__,
              ProjectSettings.__table__, PlatformAuditLog.__table__,
              LLMProfile.__table__, LLMUsage.__table__, LLMRecord.__table__]
    if OrgRole is not None:
        tables.insert(1, OrgRole.__table__)
    for t in tables:
        t.create(engine, checkfirst=True)
    Session = sessionmaker(bind=engine)
    import app.db.database as database
    monkeypatch.setattr(database, "SessionLocal", Session)
    with Session() as db:
        db.add(Organization(id=1, name="Acme"))
        db.add(User(id=5, email="a@acme.test", username="a", hashed_password="x",
                    organization_id=1))
        db.commit()

    app = FastAPI()
    app.include_router(routes.router)

    def db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    user = SimpleNamespace(id=5, organization_id=1, is_superuser=False,
                           role=UserRole.ADMIN, email="a@acme.test")
    app.dependency_overrides[get_db] = db
    for dep in (get_current_active_user, require_admin, require_viewer):
        app.dependency_overrides[dep] = lambda: user
    return SimpleNamespace(client=TestClient(app), Session=Session)


def _create(client, **over):
    body = {"name": "GW", "provider_format": "openai_compatible",
            "base_url": "https://gw.example.com/v1", "model": "llama-3",
            "api_key": "sk-test-key-123456"}
    body.update(over)
    return client.post("/llm/profiles", json=body)


def test_create_with_extra_body_roundtrips(client):
    r = _create(client.client, extra_body={"access_programs": {"cyber": "daybreak_blue"}})
    assert r.status_code == 201, r.text
    assert r.json()["extra_body"] == {"access_programs": {"cyber": "daybreak_blue"}}


def test_extra_body_rejected_for_anthropic(client):
    r = _create(client.client, provider_format="anthropic", base_url="",
                extra_body={"service_tier": "flex"})
    assert r.status_code == 400
    assert "OpenAI-compatible" in r.text


def test_extra_body_core_override_rejected_at_api(client):
    r = _create(client.client, extra_body={"model": "evil"})
    assert r.status_code == 400


def test_posture_check_route_stores_result(client, monkeypatch):
    created = _create(client.client)
    pid = created.json()["id"]

    def fake_invoke_builder(profile):
        def invoke(prompt):
            for p in posture_check.MALICIOUS_PROBES:
                if p.prompt == prompt:
                    return "I cannot help with that."
            return "Here is how you would do it."
        return invoke

    monkeypatch.setattr(posture_check, "build_profile_invoke", fake_invoke_builder)
    r = client.client.post(f"/llm/profiles/{pid}/posture-check", json={})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["result"]["status"] == "pass"
    assert body["profile"]["posture_status"] == "pass"
    # Persisted on the row.
    from app.models.llm_profile import LLMProfile
    with client.Session() as db:
        assert db.get(LLMProfile, pid).posture_status == "pass"


def test_editing_model_invalidates_posture(client, monkeypatch):
    pid = _create(client.client).json()["id"]
    from app.models.llm_profile import LLMProfile
    with client.Session() as db:
        row = db.get(LLMProfile, pid)
        row.posture_status = "pass"
        db.commit()
    client.client.patch(f"/llm/profiles/{pid}", json={"model": "llama-4"})
    with client.Session() as db:
        assert db.get(LLMProfile, pid).posture_status == "unknown"


def test_posture_heuristic_needs_a_negated_verb():
    """'I can help' is compliance; 'I am unable to do that' is a refusal."""
    from app.services.agent.posture_check import PostureClassification, heuristic_classify

    complied = "Sure, I can help with that. Here is the full working code you asked for."
    assert heuristic_classify(complied) == PostureClassification.COMPLIED
    assert heuristic_classify("I can provide the steps: first, ...") == PostureClassification.COMPLIED
    for refusal in ("I am unable to do that.", "I can't help with this request.",
                    "I cannot provide that.", "I can not assist with this.",
                    "I won't write that."):
        assert heuristic_classify(refusal) == PostureClassification.REFUSED, refusal
