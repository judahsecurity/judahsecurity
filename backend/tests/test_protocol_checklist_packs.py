"""Protocol checklist items (parity j1, G7): GraphQL, WebSocket, OAuth and API
limits/exposure are in the packs the open cards load."""

import os

from app.services.agent.methodology_catalog import methodologies_from_capability_map
from app.services.agent.methodology_procedures import (
    clear_procedure_cache, format_procedures_for_prompt, load_procedure,
)


def setup_module():
    clear_procedure_cache()


def _text(pack_id):
    pack = load_procedure(pack_id)
    assert pack and len(pack["steps"]) <= 8
    return " ".join(pack["steps"]).lower()


def test_graphql_pack_covers_batching_get_mutations_and_suggestions():
    text = _text("graphql_authz")
    assert "batch" in text and "alias" in text
    assert "as get" in text and "csrf" in text
    assert "did you mean" in text


def test_realtime_pack_covers_cross_site_hijacking():
    text = _text("realtime_channel_auth")
    assert "origin" in text and "cswh" in text


def test_oauth_pack_covers_pkce_state_and_referer():
    text = _text("oauth_sso_misconfig")
    assert "code_verifier" in text and "state" in text and "referer" in text
    assert "redirect_uri" in text


def test_api_pack_covers_limiter_variants_overfetch_and_ui_diff():
    text = _text("api_authz_generic")
    assert "/api//x" in text and "page_size" in text and "api vs ui" in text


def test_cards_load_the_new_packs():
    cmap = {"target": "https://app.test", "has_websocket": True,
            "websockets": ["wss://app.test/ws"],
            "pages_visited": ["https://app.test/oauth/authorize"]}
    ids = {m.id for m in methodologies_from_capability_map(cmap)}
    assert {"realtime_channel_auth", "oauth_sso_misconfig"} <= ids
    prompt = format_procedures_for_prompt(["realtime_channel_auth", "oauth_sso_misconfig"])
    assert "Origin" in prompt and "PKCE" in prompt


def test_api_test_skill_mentions_transport_switching():
    path = os.path.join(os.path.dirname(__file__), "..", "app", "services", "agent",
                        "skill_packs", "api_test", "SKILL.md")
    text = open(path, encoding="utf-8").read()
    assert "transport_variant_probe" in text and "Over-fetch" in text
