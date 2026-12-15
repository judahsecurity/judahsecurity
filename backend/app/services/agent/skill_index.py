"""Skill index block for system prompts (E46, f3).

A skill only helps if the agent knows it exists. Listing the skill in a tool
description is not enough: the model reads a tool's description when it is
already about to call the tool. This block puts the names and a one-line
description of the organization's enabled skills in the system prompt that
the commander and each specialist read every turn.

Only enabled org skills visible to the agent are listed (``org_skills``),
capped by count and characters. Bundled packs are injected by the specialist
skill-pack path already and are not repeated here.

Idea from ARTEX's skill index block (agent/deferred.go); independent
implementation.
"""

from __future__ import annotations

from typing import Any, Optional

MAX_SKILLS = 30
MAX_CHARS = 1800
DESCRIPTION_CHARS = 120


def _one_line(text: Any) -> str:
    line = next((ln.strip() for ln in str(text or "").splitlines() if ln.strip()), "")
    line = " ".join(line.split())
    if len(line) > DESCRIPTION_CHARS:
        line = line[:DESCRIPTION_CHARS - 1].rstrip() + "…"
    return line


def skill_index_block(organization_id: Optional[int], agent: str = "commander", *,
                      max_skills: int = MAX_SKILLS, max_chars: int = MAX_CHARS) -> str:
    """Names and one-line descriptions of the org skills ``agent`` may load.

    Blocking (cached DB read): call through ``asyncio.to_thread`` in async code.
    Empty when the org has no enabled skill visible to the agent.
    """
    if not organization_id:
        return ""
    try:
        from app.services.agent.org_skills import org_skills, visible_to

        rows = [s for s in org_skills(organization_id) if visible_to(s, agent)]
    except Exception:
        return ""
    if not rows:
        return ""
    head = ("### Skills available to you\n"
            "Before testing a class of weakness one of these covers, call "
            "load_skill(name) and follow it.")
    lines = [head]
    used = len(head)
    shown = 0
    for skill in sorted(rows, key=lambda s: str(s.get("name") or ""))[:max_skills]:
        name = str(skill.get("name") or "").strip()
        if not name:
            continue
        desc = _one_line(skill.get("description"))
        line = f"- {name}" + (f": {desc}" if desc else "")
        if used + len(line) + 1 > max_chars:
            break
        lines.append(line)
        used += len(line) + 1
        shown += 1
    hidden = len(rows) - shown
    if hidden > 0:
        lines.append(f"(+{hidden} more; load_skill lists them all)")
    return "\n".join(lines) if shown else ""


__all__ = ["skill_index_block"]
