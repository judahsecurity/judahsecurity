"""User-created conversational assistants (phase f5).

Behind ``AGENT_CUSTOM_ASSISTANTS`` (default off). An analyst creates a chat
assistant with their own prompt and picks its tools and skills from lists an
admin allows (``agent`` settings keys ``assistant_allowed_tools`` and
``assistant_allowed_skills``). Conversations are stored per assistant and
user (``agent_assistant_chats``), separate from runs.

Tools are the read-only orchestrator-chat tools (run list, status, trace
search, LLM profile names) and ``load_skill`` for allowed org skills. An
assistant can start a run only when an admin granted it the E63
``start_run`` tool *and* the chatting user is an analyst; the run then goes
through the normal launch path (scope, RoE, approvals). Every call is
checked here and audited (``agent.assistant.tool``); the orchestrator-chat
tools keep their own role checks.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

READ_TOOLS = ("list_runs", "run_status", "search_run_traces", "list_llm_profiles", "load_skill")
START_RUN = "start_run"
DEFAULT_ALLOWED_TOOLS = ["list_runs", "run_status", "search_run_traces"]
MAX_PROMPT = 8000
MAX_NAME = 120
MAX_TOOL_STEPS = 5
MAX_ASSISTANTS_PER_USER = 20


class AssistantError(ValueError):
    pass


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_CUSTOM_ASSISTANTS", False))


def policy(db: Any, organization_id: int) -> Dict[str, List[str]]:
    from app.models.project_settings import ProjectSettings

    config = ProjectSettings.get_config(db, organization_id, "agent") or {}
    tools = config.get("assistant_allowed_tools")
    tools = DEFAULT_ALLOWED_TOOLS if tools is None else [t for t in tools if t in READ_TOOLS]
    skills = [str(s) for s in (config.get("assistant_allowed_skills") or [])]
    return {"tools": list(tools), "skills": skills}


def validate_policy(tools: Any, skills: Any, known_skills: List[str]) -> Dict[str, List[str]]:
    if not isinstance(tools, list) or not isinstance(skills, list):
        raise AssistantError("tools and skills must be lists")
    bad = [t for t in tools if t not in READ_TOOLS]
    if bad:
        raise AssistantError(f"not an assistant tool: {str(bad[0])[:60]} (start_run is granted per assistant)")
    unknown = [s for s in skills if s not in known_skills]
    if unknown:
        raise AssistantError(f"unknown skill: {str(unknown[0])[:80]}")
    return {"tools": list(dict.fromkeys(tools)), "skills": list(dict.fromkeys(skills))}


def validate_assistant(name: Any, description: Any, prompt: Any, tools: Any, skills: Any,
                       allowed: Dict[str, List[str]]) -> Dict[str, Any]:
    name = str(name or "").strip()
    if not name or len(name) > MAX_NAME:
        raise AssistantError(f"name is required (at most {MAX_NAME} characters)")
    prompt = str(prompt or "")
    if not prompt.strip() or len(prompt) > MAX_PROMPT or "\x00" in prompt:
        raise AssistantError(f"prompt is required (at most {MAX_PROMPT} characters)")
    from app.services.agent.agent_definitions import DefinitionError, _no_code_owned_text

    try:
        _no_code_owned_text(prompt, "prompt")
    except DefinitionError as exc:
        raise AssistantError(str(exc)) from None
    tools = list(dict.fromkeys(str(t) for t in (tools or [])))
    skills = list(dict.fromkeys(str(s) for s in (skills or [])))
    for tool in tools:
        if tool not in allowed["tools"]:
            raise AssistantError(f"tool not allowed by your organization: {tool[:60]}")
    for skill in skills:
        if skill not in allowed["skills"]:
            raise AssistantError(f"skill not allowed by your organization: {skill[:80]}")
    return {"name": name, "description": str(description or "").strip()[:500], "prompt": prompt,
            "tools": tools, "skills": skills}


def effective_tools(row: Any, allowed: Dict[str, List[str]]) -> List[str]:
    """The assistant's tools that the admin still allows, plus a granted start_run."""
    tools = [t for t in (row.tools or []) if t in allowed["tools"]]
    if row.start_run_granted:
        tools.append(START_RUN)
    return tools


def tool_docs(tools: List[str], skills: List[str]) -> str:
    from app.services.agent.orchestrator_chat import TOOLS

    by_name = {t["name"]: t for t in TOOLS}
    lines = []
    for name in tools:
        if name == "load_skill":
            lines.append(f"- load_skill: read one skill. args={{\"name\": one of {json.dumps(skills)}}}")
        elif name in by_name:
            t = by_name[name]
            lines.append(f"- {name}: {t['description']} args={json.dumps(t['schema']['properties'])}")
    return "\n".join(lines) or "(no tools)"


FRAME = """

## How to answer (platform-owned)
Answer with exactly one JSON object and nothing else:
  {{"tool": "<name>", "args": {{...}}}}   to call a tool, or
  {{"reply": "<text for the user>"}}       to answer.
Only these tools exist for you; anything else is refused:
{tools}
You cannot test targets, run shell commands, send HTTP or change settings.
"""


def system_prompt(row: Any, tools: List[str], skills: List[str]) -> str:
    from app.services.agent.content_shield import with_untrusted_rule

    return with_untrusted_rule(str(row.prompt or "").strip()
                               + FRAME.format(tools=tool_docs(tools, skills)))


async def call_tool(ctx: Any, row: Any, tools: List[str], skills: List[str], name: str,
                    args: Dict[str, Any]) -> Dict[str, Any]:
    from app.services import platform_audit
    from app.services.agent import orchestrator_chat

    name = str(name or "")
    args = args if isinstance(args, dict) else {}
    if name not in tools:
        platform_audit.record("agent.assistant.tool", user=ctx.user, organization_id=ctx.organization_id,
                              target=name[:64], outcome="denied", request=ctx.request,
                              detail={"assistant_id": row.id, "tool": name[:64]})
        return {"tool": name, "ok": False, "denied": True,
                "error": f"'{name[:40]}' is not available to this assistant"}
    if name == "load_skill":
        skill = str(args.get("name") or "")
        if skill not in skills:
            return {"tool": name, "ok": False, "error": "skill not available to this assistant"}
        from app.services.agent.org_skills import org_skills

        enabled_skills = await asyncio.to_thread(org_skills, ctx.organization_id)
        found = next((s for s in enabled_skills if s.get("name") == skill), None)
        platform_audit.record("agent.assistant.tool", user=ctx.user, organization_id=ctx.organization_id,
                              target=name, outcome="success" if found else "failure", request=ctx.request,
                              detail={"assistant_id": row.id, "skill": skill[:80]})
        if not found:
            return {"tool": name, "ok": False, "error": "skill not found or disabled"}
        return {"tool": name, "ok": True, "result": {"name": found.get("name"),
                                                     "body": str(found.get("body") or "")[:12000]}}
    if name == START_RUN and not orchestrator_chat.role_allows(ctx.user, orchestrator_chat.ROLE_ANALYST):
        platform_audit.record("agent.assistant.tool", user=ctx.user, organization_id=ctx.organization_id,
                              target=name, outcome="denied", request=ctx.request,
                              detail={"assistant_id": row.id})
        return {"tool": name, "ok": False, "denied": True, "error": "start_run needs the analyst role"}
    # Orchestrator-chat tools: role- and org-checked and audited there.
    return await orchestrator_chat.call_tool(ctx, name, args)


async def converse(ctx: Any, row: Any, allowed: Dict[str, List[str]],
                   history: List[Dict[str, Any]], message: str, *, llm: Any = None) -> List[Dict[str, Any]]:
    """One user turn with a custom assistant. Returns the new messages."""
    from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

    from app.services.agent import orchestrator_chat as oc

    tools = effective_tools(row, allowed)
    skills = [s for s in (row.skills or []) if s in allowed["skills"]]
    if llm is None:
        llm = await asyncio.to_thread(oc._resolve_llm, ctx.organization_id)
    new: List[Dict[str, Any]] = [{"role": "user", "content": message}]
    convo: List[Any] = [SystemMessage(content=system_prompt(row, tools, skills))]
    for m in (history + new)[-40:]:
        if m["role"] == "user":
            convo.append(HumanMessage(content=m["content"]))
        elif m["role"] == "assistant":
            convo.append(AIMessage(content=json.dumps({"reply": m["content"]})))
        elif m["role"] == "tool":
            convo.append(AIMessage(content=json.dumps({"tool": m.get("tool"), "args": m.get("args") or {}})))
            convo.append(HumanMessage(content=f"<tool_result name=\"{m.get('tool')}\">\n{m['content']}\n</tool_result>"))
    for _ in range(MAX_TOOL_STEPS):
        response = await asyncio.wait_for(llm.ainvoke(convo), timeout=90)
        action = oc.parse_action(oc._content(response))
        if "reply" in action:
            new.append({"role": "assistant", "content": action["reply"][:8000]})
            return new
        out = await call_tool(ctx, row, tools, skills, action["tool"], action["args"])
        body = json.dumps(out, default=str)[:oc.MAX_RESULT_CHARS]
        from app.services.agent.content_shield import shield_tool_output

        shown, _ = shield_tool_output("assistant_tool", body)
        new.append({"role": "tool", "tool": action["tool"], "args": oc._preview(action["args"]),
                    "ok": out.get("ok", False), "content": body})
        convo.append(AIMessage(content=json.dumps({"tool": action["tool"], "args": action["args"]})))
        convo.append(HumanMessage(content=f"<tool_result name=\"{action['tool']}\">\n{shown}\n</tool_result>"))
    new.append({"role": "assistant", "content": "I stopped after several tool calls. Tell me how to continue."})
    return new
