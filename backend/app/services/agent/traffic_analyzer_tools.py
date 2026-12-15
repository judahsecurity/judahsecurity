"""Agent tools over already-recorded traffic (g1). Mixed into ``ASMToolsManager``.

Every tool here reads this session's evidence store and traffic index
(organization- and session-scoped, see ``traffic_analyzers.py``), runs in a
worker thread, sends no traffic and returns bounded JSON. The output is
framed as untrusted data by ``content_shield`` like any other tool result
that carries target-derived text.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict

TRAFFIC_ANALYZER_TOOLS = (
    "traffic_surface",
    "ai_surface",
    "object_flow",
    "blind_diff",
)

TOOL_DOCS = """
- **traffic_surface**: Route inventory of one host from traffic this session already recorded (backend and sandbox): per method + route template the count, statuses, content types, query/body parameter names, credential header names, actors and a sample evidence id. Args: **host** (bare host, host:port or URL; subdomains included), limit (default 50, max 200). Names only, no values; sends no traffic.
- **ai_surface**: Find LLM chat, MCP server (JSON-RPC initialize / tools/list ...), RAG ingest/retrieval and agent-tool surfaces in recorded traffic of one host. Returns routes with categories and indicators (weak_path: generic paths that count only on a host with a strong signal), observed model and tool names, credential header names, test vectors per category and ready execute_llm_red_team / execute_garak calls. Args: **host**, limit (default 40, max 100). No prompts, bodies or secrets returned; sends no traffic.
- **object_flow**: Producer-consumer object ids across actors in recorded traffic of one host: ids a route returned in a 2xx (JSON id fields, Location) and another route later used (path, query, body), grouped by actor (identity label or credential-header fingerprint). Leads: cross_actor_2xx_overlap (another actor used it and got 2xx: likely BOLA, confirm ownership then diff_identity), cross_actor_untested, same_actor; state_changing consumers flagged. Args: **host**, limit (default 30, max 100). Id values never returned; sends no traffic.
- **blind_diff**: Boolean, timing and reflection oracles over exchanges already recorded (send the probes first, e.g. with replay or mutate tools, then compare by evidence id). Args: **baseline_ids**, **probe_ids** (lists of evidence ids, at most 10 each), false_ids (false-condition probes), canary (letters/digits first, then the meta characters to test, e.g. zq81k'"<>). Boolean anomaly needs >=2 alike baselines and false_ids on the other side; timing needs >=2 baselines and >=2 probes with a median delta >= 1.5 s and >= 3x the baseline median, every probe >= 1 s above the slowest baseline (recorded durations, after pacing); reflections report the context (response_header, html_text, html_attr_*, script, html_comment, json) and which meta characters came back unescaped. Sends no traffic.
"""

_NO_SESSION = json.dumps({"ok": False, "error": "no agent session in context"})
_MAX_OUTPUT = 30000


def _dump(value: Dict[str, Any]) -> str:
    text = json.dumps(value, default=str)
    if len(text) <= _MAX_OUTPUT:
        return text
    return json.dumps({"ok": value.get("ok", True), "truncated": True,
                       "preview": text[:_MAX_OUTPUT]})


class TrafficAnalyzerTools:
    """Read-only analyzers; ``self`` is the ASMToolsManager."""

    def _analyzer_store(self):
        from app.services.agent.tools import current_organization_id, current_session_id

        if not current_organization_id.get() or not current_session_id.get():
            return None
        from app.services.agent.evidence_store import evidence_store

        return evidence_store(self)

    async def traffic_surface(self, host: str = "", limit: int = 50, **_: Any) -> str:
        """Per-host route inventory (methods, templates, statuses, types, parameter names)."""
        from app.services.agent.traffic_surface import traffic_surface

        store = self._analyzer_store()
        if store is None:
            return _NO_SESSION
        result = await asyncio.to_thread(traffic_surface, store, host, limit=limit)
        return _dump(result)

    async def ai_surface(self, host: str = "", limit: int = 40, **_: Any) -> str:
        """Classify recorded exchanges into LLM chat, MCP, RAG and agent-tool surfaces."""
        from app.services.agent.ai_surface import ai_surface

        store = self._analyzer_store()
        if store is None:
            return _NO_SESSION
        result = await asyncio.to_thread(ai_surface, store, host, limit=limit)
        return _dump(result)

    async def object_flow(self, host: str = "", limit: int = 30, **_: Any) -> str:
        """Ids produced by one actor and consumed by another (BOLA/IDOR leads)."""
        from app.services.agent.object_flow import object_flow

        store = self._analyzer_store()
        if store is None:
            return _NO_SESSION
        result = await asyncio.to_thread(object_flow, store, host, limit=limit)
        return _dump(result)

    async def blind_diff(self, baseline_ids: Any = None, probe_ids: Any = None,
                         false_ids: Any = None, canary: str = "", **_: Any) -> str:
        """Boolean / timing / reflection oracles across recorded exchanges."""
        from app.services.agent.blind_diff import blind_diff

        store = self._analyzer_store()
        if store is None:
            return _NO_SESSION
        result = await asyncio.to_thread(blind_diff, store, baseline_ids, probe_ids,
                                         false_ids, canary)
        return _dump(result)


__all__ = ["TOOL_DOCS", "TRAFFIC_ANALYZER_TOOLS", "TrafficAnalyzerTools"]
