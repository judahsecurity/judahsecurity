"""f6: Prowl's own wordlists (E46) and the patch_diff_review / sast_triage skill packs."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.services.agent import prompts
from app.services.agent.skill_md import list_skill_packs, load_skill_md

BACKEND = Path(__file__).resolve().parents[1]
WORDLISTS = BACKEND / "wordlists"
NEW_LISTS = ["api-paths.txt", "params-common.txt", "vhost-prefixes.txt", "dirs-extended.txt",
             "jwt-secrets-common.txt"]


@pytest.mark.parametrize("name", NEW_LISTS)
def test_wordlist_is_clean(name):
    lines = (WORDLISTS / name).read_text(encoding="utf-8").splitlines()
    entries = [line for line in lines if line and not line.startswith("#")]
    assert len(entries) >= 20
    assert len(entries) == len(set(entries)), "duplicate entries"
    assert all(line == line.strip() and "\t" not in line for line in entries)
    assert all(len(line) <= 200 for line in entries)


def _entries(name):
    return {line.strip() for line in (WORDLISTS / name).read_text().splitlines()
            if line.strip() and not line.startswith("#")}


def test_extended_dirs_do_not_repeat_the_common_list():
    assert not _entries("app-dirs-common.txt") & _entries("dirs-extended.txt")


def test_prompts_point_at_shipped_wordlists():
    from app.services.mcp import server

    for source in (Path(prompts.__file__).read_text(), Path(server.__file__).read_text()):
        assert "rockyou" not in source.lower()
        assert "/opt/wordlists/jwt-secrets-common.txt" in source


@pytest.mark.parametrize("name", ["patch_diff_review", "sast_triage"])
def test_skill_packs_load(name):
    assert name in list_skill_packs()
    pack = load_skill_md(name)
    assert pack and pack.get("name") == name
    assert len(pack.get("description") or "") > 30
    body = (BACKEND / "app/services/agent/skill_packs" / name / "SKILL.md").read_text()
    assert len(body) > 1500
