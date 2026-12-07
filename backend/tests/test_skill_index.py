"""Hunters get their own lane inline and other skills by name (load_skill)."""

import asyncio
import json

from app.services.agent import prompts
from app.services.agent.skill_usage import reset_skill_usage, skill_usage
from app.services.agent.specialist_skills import (
    SCENARIO_SKILLS,
    load_skill_text,
    skill_pack_for,
    skill_pack_layers,
)
from app.services.agent.tools import ASMToolsManager

ENGAGEMENT_STRINGS = ("emulate3d", "SaveSettings", "TaskAdmin", "GetSettings",
                      "/api/auth/account/?email")


def test_layers_keep_own_lane_inline_and_index_the_rest():
    inline, index = skill_pack_layers("api_authz")
    assert inline
    assert index.startswith("SKILL INDEX")
    assert "- unauth_settings_write:" in index
    assert "- unauth_account_lookup:" in index
    # Scenario rule text is not inlined; only its one-line description.
    assert load_skill_text("unauth_settings_write") not in inline
    assert len(inline) + len(index) < len(skill_pack_for("api_authz")) + len(index)


def test_reviewers_keep_everything_inline():
    inline, index = skill_pack_layers("independent_verifier")
    assert index == ""
    assert inline == skill_pack_for("independent_verifier")


def test_every_scenario_skill_has_rules():
    for name in SCENARIO_SKILLS:
        assert load_skill_text(name), name


def test_load_skill_tool_returns_text_and_counts_usage():
    reset_skill_usage()
    manager = ASMToolsManager.__new__(ASMToolsManager)
    text = asyncio.run(manager.load_skill("email_change_ato"))
    assert text == load_skill_text("email_change_ato")
    missing = json.loads(asyncio.run(manager.load_skill("nope")))
    assert missing["error"] == "unknown_skill"
    assert "email_change_ato" in missing["available"] and "idor" in missing["available"]
    usage = skill_usage()
    assert usage["loaded"] == {"email_change_ato": 1}
    assert usage["misses"] == {"nope": 1}


def test_load_skill_is_a_known_tool():
    assert "load_skill" in prompts.TOOL_PHASE_MAP


def test_core_prompt_has_no_engagement_specific_text():
    source = open(prompts.__file__).read()
    for needle in ENGAGEMENT_STRINGS:
        assert needle not in source, needle


def test_fireteam_adds_index_and_load_skill_tool():
    from pathlib import Path

    from app.services.agent import fireteam_service

    src = Path(fireteam_service.__file__).read_text()
    assert "skill_pack_layers(profile.name)" in src
    assert 'allowed_tools.append("load_skill")' in src
