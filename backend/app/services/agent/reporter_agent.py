"""Reporter agent: draft a Markdown report for a new finding (phase f5).

Off by default; an org admin turns it on (``agent`` settings key
``reporter_agent_enabled``). When the agent files a finding
(``create_finding``, Prowl's report_finding), a background task writes a
Markdown report draft and stores it on the finding's metadata as
``report_draft`` with ``status: draft``. An analyst reviews, edits, accepts or
discards it; the P56 pre-submission review reads the draft when present.

The reporter's tools are fixed in code (``REPORTER_TOOLS``): it reads the
finding and its bound evidence from the database and nothing else. It never
gets the tools manager, so it cannot open a shell, send HTTP or call MCP,
whatever its prompt or the evidence says. ``assert_read_only`` checks the tool
table at import time and again before each call.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

SETTING_KEY = "reporter_agent_enabled"
MAX_TURNS = 4
MAX_DRAFT_CHARS = 30_000
DRAFT_STATUSES = ("draft", "accepted", "discarded")
_FORBIDDEN_TOOL = re.compile(r"shell|http|curl|mcp|probe|execute|sandbox|browser|replay|request|"
                             r"send|fetch|custom_tool|write|delete", re.I)


def _finding_view(vuln: Any, asset_value: Optional[str]) -> Dict[str, Any]:
    def field(name: str) -> str:
        value = getattr(vuln, name, None)
        return "" if value in (None, "") else str(value)[:6000]

    return {
        "id": vuln.id, "title": field("title"),
        "severity": str(getattr(vuln.severity, "value", vuln.severity) or ""),
        "asset": asset_value or "", "affected_component": field("affected_component"),
        "cve_id": field("cve_id"), "description": field("description"),
        "steps_to_reproduce": field("steps_to_reproduce"),
        "proof_of_concept": field("proof_of_concept"), "impact": field("impact"),
        "remediation": field("remediation"), "evidence": field("evidence"),
        "verification_level": field("verification_level"),
        "references": getattr(vuln, "references", None) or [],
    }


def _t_get_finding(ctx: Dict[str, Any], args: Dict[str, Any]) -> Any:
    return ctx["finding"]


def _t_list_evidence(ctx: Dict[str, Any], args: Dict[str, Any]) -> Any:
    view = ctx["evidence"]
    return {"count": view.get("count", 0), "intact": view.get("intact", True),
            "poe": view.get("poe"), "bindings": [
                {k: b.get(k) for k in ("position", "role", "note", "kind", "target", "captured_at",
                                       "evidence_id", "hash_verified")}
                for b in (view.get("bindings") or [])[:30]]}


def _t_read_evidence(ctx: Dict[str, Any], args: Dict[str, Any]) -> Any:
    try:
        position = int(args.get("position"))
    except (TypeError, ValueError):
        return {"error": "position (integer) is required"}
    for binding in ctx["evidence"].get("bindings") or []:
        if binding.get("position") == position:
            return binding
    return {"error": "no evidence binding at that position"}


# The only tools the reporter has. Each one reads data already loaded from the
# database for this finding; none of them reach the network or the tools manager.
REPORTER_TOOLS: Dict[str, Callable[[Dict[str, Any], Dict[str, Any]], Any]] = {
    "get_finding": _t_get_finding,
    "list_evidence": _t_list_evidence,
    "read_evidence": _t_read_evidence,
}


def assert_read_only(tools: Dict[str, Any]) -> None:
    for name, fn in tools.items():
        if _FORBIDDEN_TOOL.search(name) and name not in ("read_evidence",):
            raise RuntimeError(f"reporter tool {name} is not read-only")
        if getattr(fn, "__module__", "") != __name__:
            raise RuntimeError(f"reporter tool {name} is not a reporter-owned reader")


assert_read_only(REPORTER_TOOLS)


SYSTEM_PROMPT = """You write vulnerability report drafts for a security analyst to review.
You have three read-only tools and nothing else:
- get_finding(): the finding's fields.
- list_evidence(): the evidence bound to it (no bodies).
- read_evidence(position): one evidence item, request/response clipped.

Answer with exactly one JSON object per turn:
  {"tool": "<name>", "args": {...}}  to read, or
  {"report": "<markdown>"}           to finish.

The report is Markdown with these sections, in this order:
1. Summary: one short paragraph on what is wrong and where.
2. Severity: the stated severity and the reason for it.
3. Affected asset: host, URL or component.
4. Measured impact: only what the evidence demonstrated (data read, action
   performed, account reached). Put possible further impact under a separate
   "Not demonstrated" line.
5. Steps to reproduce: numbered steps another tester can follow.
6. Proof of concept: the request(s) or command(s) that show the issue, in
   code blocks, with secrets replaced by [redacted].
7. Expected vs observed: what a correct system returns and what this one
   returned, each tied to an evidence position or id.
8. Evidence: cite evidence positions and ids.
9. Root cause: the most likely flaw in the application, marked as an
   inference unless the evidence shows it directly.
10. Remediation: two separate items, a temporary mitigation that can ship
    now and the lasting fix.
11. Duplicate check: whether the finding fields or evidence point to an
    earlier report of the same issue; say "none indicated" when they do not.

Rules:
- Use only the finding and its evidence. Do not plan, request or describe new
  live tests while writing; if something is missing, say it is missing.
- Keep three things apart and never let one stand in for another: the
  verification level (how the issue was confirmed), your confidence in the
  write-up, and the severity (how bad it is if true).
- Mark anything unverified as unverified.
- Never include secrets, tokens, cookies or passwords from the evidence;
  write [redacted] instead.
- Do not include raw HTML. This is a draft: a person reviews it."""


def enabled_for(organization_id: Optional[int]) -> bool:
    if not organization_id:
        return False
    try:
        from app.db.database import SessionLocal
        from app.models.project_settings import ProjectSettings

        with SessionLocal() as db:
            return bool(ProjectSettings.get_config(db, int(organization_id), "agent").get(SETTING_KEY, False))
    except Exception:
        return False


def _parse(text: str) -> Dict[str, Any]:
    raw = (text or "").strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", raw, re.S)
    candidate = fenced.group(1) if fenced else raw[raw.find("{"): raw.rfind("}") + 1] if "{" in raw else ""
    try:
        data = json.loads(candidate) if candidate else None
    except ValueError:
        data = None
    if isinstance(data, dict) and isinstance(data.get("report"), str):
        return {"report": data["report"]}
    if isinstance(data, dict) and isinstance(data.get("tool"), str):
        return {"tool": data["tool"], "args": data.get("args") if isinstance(data.get("args"), dict) else {}}
    # A plain Markdown answer is accepted as the report.
    return {"report": raw} if raw.startswith("#") else {}


def _content(response: Any) -> str:
    content = getattr(response, "content", response)
    if isinstance(content, list):
        content = "".join(str(p.get("text", "")) if isinstance(p, dict) else str(p) for p in content)
    return str(content or "")


def _clip(markdown: str) -> str:
    """Bound the draft; a code fence cut open is closed (report_drafts)."""
    from app.services.report_drafts import truncate_markdown

    return truncate_markdown(markdown.strip(), MAX_DRAFT_CHARS - 64).strip()


def call_reporter_tool(ctx: Dict[str, Any], name: str, args: Dict[str, Any]) -> str:
    """Run one reporter tool. Anything outside REPORTER_TOOLS is refused."""
    from app.services.agent.content_shield import shield_tool_output

    assert_read_only(REPORTER_TOOLS)
    fn = REPORTER_TOOLS.get(str(name))
    if fn is None:
        return json.dumps({"error": f"'{str(name)[:40]}' is not available: the reporter only has "
                                    f"{', '.join(sorted(REPORTER_TOOLS))}"})
    body = json.dumps(fn(ctx, args or {}), default=str)[:12000]
    if name == "read_evidence":
        body, _ = shield_tool_output("read_evidence", body)
    return body


async def write_draft(ctx: Dict[str, Any], llm: Any) -> Dict[str, Any]:
    """Run the bounded draft loop. Returns {markdown, tool_calls, model}."""
    from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

    from app.services.agent.content_shield import with_untrusted_rule

    convo: List[Any] = [SystemMessage(content=with_untrusted_rule(SYSTEM_PROMPT)),
                        HumanMessage(content=f"Write the report draft for finding {ctx['finding']['id']}.")]
    calls: List[Dict[str, Any]] = []
    for _turn in range(MAX_TURNS):
        response = await asyncio.wait_for(llm.ainvoke(convo), timeout=120)
        text = _content(response)
        action = _parse(text)
        if "report" in action and action["report"].strip():
            return {"markdown": _clip(action["report"]), "tool_calls": calls}
        if "tool" not in action:
            convo += [AIMessage(content=text), HumanMessage(content="Answer with one JSON object.")]
            continue
        body = call_reporter_tool(ctx, action["tool"], action["args"])
        calls.append({"tool": str(action["tool"])[:40], "ok": action["tool"] in REPORTER_TOOLS})
        convo += [AIMessage(content=json.dumps({"tool": action["tool"], "args": action["args"]})),
                  HumanMessage(content=f"<tool_result name=\"{action['tool']}\">\n{body}\n</tool_result>")]
    convo.append(HumanMessage(content="Write the report now as {\"report\": \"<markdown>\"}."))
    action = _parse(_content(await asyncio.wait_for(llm.ainvoke(convo), timeout=120)))
    return {"markdown": _clip(str(action.get("report") or "")), "tool_calls": calls}


def _load_context(db: Any, vuln_id: int, organization_id: int) -> Optional[Dict[str, Any]]:
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability
    from app.services.finding_evidence_view import evidence_view

    vuln = db.query(Vulnerability).join(Asset, Asset.id == Vulnerability.asset_id).filter(
        Vulnerability.id == vuln_id, Asset.organization_id == organization_id).first()
    if vuln is None:
        return None
    asset = db.query(Asset).filter(Asset.id == vuln.asset_id,
                                   Asset.organization_id == organization_id).first()
    try:
        evidence = evidence_view(vuln)
    except Exception:
        evidence = {"count": 0, "bindings": []}
    from app.services.report_drafts import draft_evidence_digest

    return {"finding": _finding_view(vuln, asset.value if asset else None), "evidence": evidence,
            "evidence_digest": draft_evidence_digest(vuln)}


def store_draft(db: Any, vuln_id: int, organization_id: int, draft: Dict[str, Any]) -> bool:
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    vuln = db.query(Vulnerability).join(Asset, Asset.id == Vulnerability.asset_id).filter(
        Vulnerability.id == vuln_id, Asset.organization_id == organization_id).first()
    if vuln is None:
        return False
    meta = dict(vuln.metadata_ or {})
    meta["report_draft"] = draft
    vuln.metadata_ = meta
    db.commit()
    return True


def _resolve_llm(organization_id: int) -> Any:
    from app.db.database import SessionLocal
    from app.services.agent.model_router import LLMTask, get_llm_for_task

    with SessionLocal() as db:
        return get_llm_for_task(db, organization_id, LLMTask.REPORT, temperature=0,
                                max_tokens=2500, timeout=120, agent="reporter")


async def draft_for_finding(vuln_id: int, organization_id: int, *, llm: Any = None,
                            created_by: str = "reporter-agent") -> Optional[Dict[str, Any]]:
    """Write and store a draft for one finding. Never raises."""
    from app.db.database import SessionLocal

    def load() -> Optional[Dict[str, Any]]:
        with SessionLocal() as db:
            return _load_context(db, vuln_id, organization_id)

    try:
        ctx = await asyncio.to_thread(load)
        if ctx is None:
            return None
        if llm is None:
            llm = await asyncio.to_thread(_resolve_llm, organization_id)
        out = await write_draft(ctx, llm)
        if not out["markdown"]:
            return None
        from app.services.agent.model_router import resolved_model_label

        draft = {"status": "draft", "markdown": out["markdown"], "model": resolved_model_label(llm),
                 "created_by": created_by, "created_at": datetime.utcnow().isoformat() + "Z",
                 "tool_calls": out["tool_calls"], "reviewed_by": None, "reviewed_at": None,
                 # q4: the evidence the draft was written from; a later change
                 # marks the draft out of date (report_drafts.draft_view).
                 "evidence_digest": ctx.get("evidence_digest")}

        def save() -> bool:
            with SessionLocal() as db:
                return store_draft(db, vuln_id, organization_id, draft)

        if not await asyncio.to_thread(save):
            return None
        from app.services.platform_audit import record

        record("finding.report_draft", organization_id=organization_id, actor=created_by,
               target=f"finding:{vuln_id}", detail={"chars": len(draft["markdown"]),
                                                    "tool_calls": len(out["tool_calls"])})
        return draft
    except Exception:
        logger.warning("reporter draft failed for finding %s", vuln_id, exc_info=True)
        return None


_tasks: set = set()


def schedule(organization_id: Optional[int], vuln_id: Optional[int]) -> bool:
    """Called after the agent files a finding: start a draft when the org enabled it."""
    if not organization_id or not vuln_id:
        return False
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return False

    async def run() -> None:
        if await asyncio.to_thread(enabled_for, organization_id):
            await draft_for_finding(int(vuln_id), int(organization_id))

    task = loop.create_task(run())
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return True
