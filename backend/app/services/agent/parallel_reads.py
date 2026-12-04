"""Read-only lookups the planner may run alongside its main tool call.

A planner decision names one tool. With the ``parallel_tools`` planner flag it
may also list a few lookups in ``parallel_tool_calls``; they run concurrently
with the main tool and their results are appended to that step's output, so the
planner gets them in one step instead of spending a step on each.

Only tools in ``PARALLEL_SAFE_TOOLS`` qualify: tenant-scoped reads of the
platform database, the agent's memory, evidence already captured, and tool
docs. None of them contacts the target or a third party, needs approval, or
writes anything, which is why they can skip the approval, scope and budget
checks the main tool goes through. Anything else is refused, not run.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Iterable, List, Tuple

from app.services.agent.state import clip_text

logger = logging.getLogger(__name__)


def json_dumps_safe(value: Any) -> str:
    return json.dumps(value, default=str, sort_keys=True)

MAX_PARALLEL_CALLS = 3
CALL_TIMEOUT_SECONDS = 60.0
RESULT_MAX_CHARS = 4000

PARALLEL_SAFE_TOOLS = frozenset({
    "query_assets",
    "query_vulnerabilities",
    "query_ports",
    "query_technologies",
    "query_graph",
    "get_asset_details",
    "analyze_attack_surface",
    "rank_attack_surface",
    "search_cve",
    "search_memory",
    "search_knowledge_base",
    "query_prior_sessions",
    "load_prior_hunt",
    "read_evidence",
    "search_evidence",
    "describe_tools",
})


def split_calls(calls: Iterable[Any], main_tool: str | None) -> Tuple[List[dict], List[str]]:
    """(calls to run, reasons for the ones refused)."""
    accepted: List[dict] = []
    refused: List[str] = []
    seen = set()
    for call in calls or []:
        name = getattr(call, "tool_name", None) or (call.get("tool_name") if isinstance(call, dict) else None)
        args = getattr(call, "tool_args", None) if not isinstance(call, dict) else call.get("tool_args")
        args = args if isinstance(args, dict) else {}
        if not name:
            continue
        if name not in PARALLEL_SAFE_TOOLS:
            refused.append(f"{name}: not a read-only lookup; call it as the main tool instead")
            continue
        key = (name, json_dumps_safe(args))
        if key in seen or (name == main_tool and not args):
            continue
        if len(accepted) >= MAX_PARALLEL_CALLS:
            refused.append(f"{name}: at most {MAX_PARALLEL_CALLS} parallel lookups per step")
            continue
        seen.add(key)
        accepted.append({"tool_name": name, "tool_args": args})
    return accepted, refused


async def run_calls(tool_manager: Any, calls: List[dict],
                    timeout: float = CALL_TIMEOUT_SECONDS) -> List[dict]:
    """Run the lookups concurrently; a failure or timeout is reported, never raised."""

    async def one(call: dict) -> dict:
        try:
            result = await asyncio.wait_for(
                tool_manager.execute(call["tool_name"], dict(call["tool_args"])), timeout=timeout)
        except asyncio.TimeoutError:
            result = {"success": False, "error": f"timed out after {int(timeout)}s"}
        except Exception as exc:  # a lookup must never fail the main step
            logger.debug("parallel lookup %s failed", call["tool_name"], exc_info=True)
            result = {"success": False, "error": str(exc)}
        output = result.get("output") if result.get("success") else result.get("error")
        if not isinstance(output, str):
            output = json_dumps_safe(output)
        return {**call, "success": bool(result.get("success")), "output": output or ""}

    return list(await asyncio.gather(*(one(call) for call in calls)))


def format_results(results: List[dict], refused: List[str]) -> str:
    """Text appended to the main step's output."""
    parts = []
    for result in results:
        status = "ok" if result["success"] else "failed"
        parts.append(
            f"[parallel lookup] {result['tool_name']}"
            f"({clip_text(json_dumps_safe(result['tool_args']), 300)}) {status}:\n"
            + clip_text(result["output"], RESULT_MAX_CHARS)
        )
    if refused:
        parts.append("[parallel lookup] refused: " + "; ".join(refused))
    return ("\n\n" + "\n\n".join(parts)) if parts else ""


PROMPT_HINT = (
    "You may also list up to {n} read-only lookups to run alongside the main tool in "
    '"parallel_tool_calls": [{{"tool_name": ..., "tool_args": {{...}}}}]. Only these '
    "qualify: {tools}. Their results are appended to the main tool's output."
).format(n=MAX_PARALLEL_CALLS, tools=", ".join(sorted(PARALLEL_SAFE_TOOLS)))
