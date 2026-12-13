"""
Agent skills registry + ``/skill`` chat prefix resolver.
"""

from __future__ import annotations

import asyncio
import re


from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.api.deps import require_analyst
from app.models.user import User
from app.services.agent import skills_service

router = APIRouter(prefix="/agent/skills", tags=["agent-skills"])


class ResolvePayload(BaseModel):
    message: str
    use_llm_fallback: bool = False


_EXPLICIT_SKILL = re.compile(r"^\s*/skill\s+([A-Za-z0-9_\-]{1,64})")


async def _record_chat_skill(user: User, message: str, result: dict) -> None:
    """An explicit ``/skill <name>`` is a load when it resolves, a gap when not."""
    match = _EXPLICIT_SKILL.match(message or "")
    org_id = getattr(user, "organization_id", None)
    if not match or not org_id:
        return
    from app.services.agent import skill_usage

    if result.get("matched"):
        name = (result.get("skill") or {}).get("id") or match.group(1)
        await asyncio.to_thread(skill_usage.record, org_id, name, kind="load",
                                category="chat_skill", agent="operator", source="registry")
    else:
        await asyncio.to_thread(skill_usage.record, org_id, match.group(1), kind="miss",
                                category="chat_skill", agent="operator")


@router.get("")
def list_skills(current_user: User = Depends(require_analyst)):
    return skills_service.list_skills()


@router.post("/resolve")
async def resolve_prefix(
    payload: ResolvePayload,
    current_user: User = Depends(require_analyst),
):
    """Parse a chat message for a ``/skill`` prefix. If no prefix is present and
    ``use_llm_fallback`` is set, ask the default LLM to classify the intent.
    """
    result = skills_service.resolve(payload.message)
    await _record_chat_skill(current_user, payload.message, result)
    if result.get("matched") or not payload.use_llm_fallback:
        return result

    # LLM fallback intent routing
    try:
        from langchain_anthropic import ChatAnthropic
        llm = ChatAnthropic(model="claude-sonnet-4-6", temperature=0)
    except Exception:
        try:
            from langchain_openai import ChatOpenAI
            llm = ChatOpenAI(model="gpt-4o-mini", temperature=0)
        except Exception:
            return result

    routed = await skills_service.route_by_intent(payload.message, llm)
    if not routed:
        return result
    skill = routed["skill"]
    return {
        "matched": True,
        "source": "intent",
        "confidence": routed["confidence"],
        "why": routed["why"],
        "skill": {
            "id": skill.id,
            "title": skill.title,
            "description": skill.description,
            "scan_type": skill.scan_type,
            "playbook_id": skill.playbook_id,
            "required_inputs": skill.required_inputs,
        },
        "args": {},
        "free_text": payload.message,
        "system_context": skills_service.build_skill_context(skill, {}, payload.message),
    }
