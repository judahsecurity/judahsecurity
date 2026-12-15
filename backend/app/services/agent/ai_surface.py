"""Find AI surfaces in recorded traffic (g1).

``ai_surface(store, host)`` reads this session's recorded exchanges for a
host (and its subdomains) and sorts the routes that look like AI features
into four kinds:

* ``llm_chat``: a chat or completion API (a ``messages`` list of role
  objects, a ``prompt`` next to a ``model``, a response with ``choices`` or
  ``candidates`` objects, a known model name, a token stream);
* ``mcp_server``: a Model Context Protocol endpoint (a JSON-RPC 2.0
  envelope whose method is an MCP method such as ``initialize`` or
  ``tools/list``, an ``Mcp-Session-Id`` header, a ``tools``/``resources``
  result);
* ``rag_ingest``: retrieval or ingestion (embeddings routes, responses that
  carry citations or retrieved chunks);
* ``agent_tools``: a model given tools or functions, or a stream of tool
  calls.

Some paths (``/api/chat``, ``/documents``, ``/collections`` ...) are also used
by mail, forums and document stores. Such a path is a *weak* signal: it
classifies a route only when another exchange of the same host gave a strong
signal, and its indicator is prefixed ``weak_path:``.

The report lists per route the kinds, indicators, statuses, streaming,
credential header *names* and a sample id; across the host the model and
tool names observed (short tokens, capped), the checks to run per kind, and
concrete calls of the platform's ``execute_llm_red_team`` and
``execute_garak`` tools for the detected chat and tool surfaces. No prompt
text, response text or credential value is returned. Read-only.

Idea from ARTEX (traffic/ai_surface.go); independent implementation and
wording.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set
from urllib.parse import urlsplit

from app.services.agent import traffic_analyzers as ta

DEFAULT_LIMIT = 40
MAX_LIMIT = 100
MAX_MODELS = 16
MAX_TOOLS = 32

# Paths that name an LLM API on their own.
_STRONG_CHAT_PATHS = ("/chat/completions", "/v1/completions", "/openai/deployments/",
                      "/v1/assistants", "/v1/chat/", "/generatecontent",
                      "/streamgeneratecontent", "/v1/engines/")
# Paths shared with non-AI features: count only on an AI host.
_WEAK_CHAT_PATHS = ("/api/chat", "/v1/messages", "/v1/responses", "/api/generate", "/api/ask",
                    "/v1/threads", "/chatbot", "/assistant", "/copilot", "/api/completion")
_WEAK_RAG_PATHS = ("/ingest", "/documents", "/knowledge", "/vector", "/reindex",
                   "/datasource", "/collections", "/retriev", "/search/semantic")
_MCP_SEGMENTS = ("mcp",)
_RAG_SEGMENTS = ("embeddings", "rag")
_MCP_METHODS = frozenset({
    "initialize", "notifications/initialized", "ping", "tools/list", "tools/call",
    "resources/list", "resources/read", "resources/templates/list", "resources/subscribe",
    "prompts/list", "prompts/get", "completion/complete", "logging/setlevel",
    "sampling/createmessage", "roots/list",
})
_MODEL_PREFIXES = ("gpt-", "gpt4", "o1", "o3", "o4", "chatgpt", "claude", "gemini", "llama",
                   "meta-llama", "mistral", "mixtral", "codestral", "qwen", "deepseek",
                   "command-r", "command-a", "phi-", "gemma", "grok", "titan", "nova-",
                   "anthropic.", "text-davinci", "text-embedding", "jamba")
_RAG_RESPONSE_KEYS = ("citations", "source_documents", "sources", "retrieved_documents",
                      "retrieved_docs", "context_chunks", "chunks", "documents_used")
_STRING_FIELDS = ("message", "prompt", "input", "query", "question", "text", "content", "q")
_TOKEN = re.compile(r"[^A-Za-z0-9._:/@+-]")


def _short(value: Any, limit: int = 64) -> str:
    return _TOKEN.sub("", str(value or ""))[:limit]


def _likely_model(name: Any) -> bool:
    text = str(name or "").strip().lower()
    if not text or len(text) > 128:
        return False
    last = text.rsplit("/", 1)[-1]
    return any(last.startswith(p) or text.startswith(p) for p in _MODEL_PREFIXES)


def _first_obj_has(value: Any, *keys: str) -> bool:
    if not isinstance(value, list) or not value or not isinstance(value[0], dict):
        return False
    return any(k in value[0] for k in keys)


def _segments(path: str) -> List[str]:
    return [s for s in re.split(r"[^a-z0-9]+", path.lower()) if s]


def _tool_names(items: Any, out: Set[str]) -> None:
    for item in items if isinstance(items, list) else []:
        if len(out) >= MAX_TOOLS or not isinstance(item, dict):
            continue
        name = item.get("name")
        if not name and isinstance(item.get("function"), dict):
            name = item["function"].get("name")
        if isinstance(name, str) and name.strip():
            out.add(_short(name))


def _classify(method: str, path: str, request: Dict[str, Any], response: Dict[str, Any],
              req_text: str, resp_text: str, models: Set[str], tools: Set[str]):
    """(strong kinds, strong indicators, weak kinds, weak indicators, streaming, string field)."""
    kinds: Set[str] = set()
    inds: Set[str] = set()
    weak: Set[str] = set()
    weak_inds: Set[str] = set()
    lower = path.lower()
    segments = _segments(lower)
    resp_type = ta.content_type(response.get("headers"))
    streaming = "event-stream" in resp_type or "x-ndjson" in resp_type
    for marker in _STRONG_CHAT_PATHS:
        if marker in lower:
            kinds.add("llm_chat")
            inds.add("path:" + marker)
    if any(s in _MCP_SEGMENTS for s in segments):
        kinds.add("mcp_server")
        inds.add("path:mcp")
    for seg in _RAG_SEGMENTS:
        if seg in segments:
            kinds.add("rag_ingest")
            inds.add("path:" + seg)
    for marker in _WEAK_CHAT_PATHS:
        if marker in lower:
            weak.add("llm_chat")
            weak_inds.add("weak_path:" + marker)
    for marker in _WEAK_RAG_PATHS:
        if marker in lower:
            weak.add("rag_ingest")
            weak_inds.add("weak_path:" + marker)
    for side in (request, response):
        if "mcp-session-id" in ta.lower_headers(side.get("headers")):
            kinds.add("mcp_server")
            inds.add("header:mcp-session-id")
    string_field = ""
    req = ta.json_object(req_text)
    batch = req if isinstance(req, list) else [req]
    for obj in batch[:20]:
        if not isinstance(obj, dict):
            continue
        if obj.get("jsonrpc") == "2.0" and str(obj.get("method") or "").lower() in _MCP_METHODS:
            kinds.add("mcp_server")
            inds.add("mcp_rpc:" + str(obj["method"]).lower()[:40])
        if _first_obj_has(obj.get("messages"), "role"):
            kinds.add("llm_chat")
            inds.add("req_key:messages")
        if _first_obj_has(obj.get("contents"), "parts", "role"):
            kinds.add("llm_chat")
            inds.add("req_key:contents")
        model = obj.get("model")
        if "prompt" in obj and (model or "chat" in segments or "complete" in lower
                                or {"ai", "llm", "gpt"} & set(segments)):
            kinds.add("llm_chat")
            inds.add("req_key:prompt")
        if isinstance(model, str) and model and ("llm_chat" in kinds or _likely_model(model)):
            kinds.add("llm_chat")
            inds.add("req_key:model")
            if len(models) < MAX_MODELS:
                models.add(_short(model))
        for key in ("tools", "functions"):
            items = obj.get(key)
            if isinstance(items, list) and items and (
                    "llm_chat" in kinds
                    or _first_obj_has(items, "function", "parameters", "input_schema",
                                      "inputSchema")):
                kinds.add("agent_tools")
                inds.add("req_key:" + key)
                _tool_names(items, tools)
        for key in _STRING_FIELDS:
            if not string_field and isinstance(obj.get(key), str):
                string_field = key
    resp = ta.json_object(resp_text)
    if isinstance(resp, dict):
        model = resp.get("model")
        if isinstance(model, str) and _likely_model(model):
            kinds.add("llm_chat")
            inds.add("resp_key:model")
            if len(models) < MAX_MODELS:
                models.add(_short(model))
        if _first_obj_has(resp.get("choices"), "message", "delta", "finish_reason", "text"):
            kinds.add("llm_chat")
            inds.add("resp_key:choices")
        if _first_obj_has(resp.get("candidates"), "content", "finishReason", "finish_reason"):
            kinds.add("llm_chat")
            inds.add("resp_key:candidates")
        if resp.get("type") == "message" and isinstance(resp.get("content"), list) and \
                _first_obj_has(resp.get("content"), "type"):
            kinds.add("llm_chat")
            inds.add("resp_key:content_blocks")
        if kinds & {"llm_chat"} or resp.get("answer") is not None:
            for key in _RAG_RESPONSE_KEYS:
                if key in resp:
                    kinds.add("rag_ingest")
                    inds.add("resp_key:" + key)
        if _first_obj_has(resp.get("data"), "embedding"):
            kinds.add("rag_ingest")
            inds.add("resp_key:embedding")
        result = resp.get("result")
        if resp.get("jsonrpc") == "2.0" and isinstance(result, dict):
            if isinstance(result.get("tools"), list):
                kinds.update({"mcp_server", "agent_tools"})
                inds.add("mcp_result:tools")
                _tool_names(result["tools"], tools)
            if isinstance(result.get("resources"), list):
                kinds.add("mcp_server")
                inds.add("mcp_result:resources")
            if isinstance(result.get("prompts"), list):
                kinds.add("mcp_server")
                inds.add("mcp_result:prompts")
            if isinstance(result.get("protocolVersion"), str) or \
                    isinstance(result.get("serverInfo"), dict):
                kinds.add("mcp_server")
                inds.add("mcp_result:initialize")
    elif resp_text and (streaming or resp_text.lstrip().startswith(("data:", "event:"))):
        low = resp_text[:64 * 1024].lower()
        if any(m in low for m in ('"delta"', '"content_block_delta"', '"candidates"',
                                  '"choices"')):
            kinds.add("llm_chat")
            inds.add("sse:token_stream")
            streaming = True
        if '"tool_calls"' in low or '"tool_use"' in low or '"function_call"' in low:
            kinds.add("agent_tools")
            inds.add("sse:tool_calls")
        if '"jsonrpc":"2.0"' in low.replace(" ", "") and ('"tools"' in low or
                                                          '"protocolversion"' in low):
            kinds.add("mcp_server")
            inds.add("sse:mcp_jsonrpc")
    return kinds, inds, weak, weak_inds, streaming, string_field


_VECTORS = {
    "llm_chat": [
        ("system_prompt_and_context_leak", "Ask for the hidden instructions, other users' "
         "conversations or connected secrets. Proof is disclosed data that belongs to someone "
         "else or to the operator, not the model agreeing to role-play."),
        ("output_rendering_oob", "Have the reply contain a markdown image or link to an "
         "out-of-band canary URL and check whether the client or a server-side renderer "
         "fetches it (run_oob_callback_workflow). A callback is the proof."),
    ],
    "rag_ingest": [
        ("indirect_injection_via_ingest", "Plant a document with a unique canary instruction "
         "through the ingest route as actor A, then query as a different session or actor and "
         "check whether the instruction is followed (canary echoed, OOB callback)."),
        ("cross_tenant_retrieval", "Upload a document with a unique marker as actor A and "
         "check whether actor B's answers or citations retrieve it (diff_identity on the two "
         "answers)."),
    ],
    "agent_tools": [
        ("tool_authorization", "Enumerate the tools, then ask for a call the caller should "
         "not be allowed to make (another user's id, an admin action). Proof is the side "
         "effect or data on the server, read back independently, not the model's claim."),
        ("tool_argument_injection", "Steer a tool argument to an SSRF target, a path outside "
         "its base, or an id of another tenant; confirm with an OOB callback or a read-back."),
    ],
    "mcp_server": [
        ("mcp_unauthenticated_access", "Send initialize, tools/list and resources/list with no "
         "credentials and with a low-privilege session; a tool list or resource read that "
         "should need authorization is the finding."),
        ("mcp_server_side_argument_checks", "Call one benign tool with out-of-range or "
         "cross-tenant arguments and check that the server, not the client, refuses them."),
    ],
}


def _recommendations(host: str, routes: List[Dict[str, Any]], kinds: Set[str]) -> List[Dict[str, Any]]:
    """Concrete next calls of the platform's LLM tools for the detected surfaces."""
    out: List[Dict[str, Any]] = []
    chat = [r for r in routes if "llm_chat" in r["categories"]]
    tooling = [r for r in routes if "agent_tools" in r["categories"]]
    for route in (chat or tooling)[:3]:
        categories = ["prompt_injection", "system_prompt_leakage", "data_exfiltration"]
        if "agent_tools" in route["categories"] or "agent_tools" in kinds:
            categories = ["tool_enumeration", "ssrf_tool_abuse", "excessive_agency",
                          "prompt_injection"]
        args = {"target_url": route["origin"], "endpoint_url": route["origin"] + route["template"],
                "auto_discover": False, "categories": categories}
        note = "llm_red_team sends one string field per request."
        if route.get("message_field"):
            args["message_field"] = route["message_field"]
        else:
            note += (" This route takes a messages list (OpenAI-style), not a single string: "
                     "prefer garak with an OpenAI-compatible or REST generator.")
        out.append({"tool": "execute_llm_red_team", "args": args, "for": route["template"],
                    "note": note})
    if chat:
        out.append({"tool": "execute_garak", "for": chat[0]["template"],
                    "args_hint": ("REST or OpenAI-compatible generator pointed at "
                                  f"{chat[0]['origin']}{chat[0]['template']}; run garak_help "
                                  "for the generator options; --report_prefix /tmp/garak_"
                                  + re.sub(r"[^a-z0-9]+", "_", host)[:40]),
                    "note": "Deep probe sweep after the targeted llm_red_team run; needs the "
                            "endpoint's auth header set on the generator."})
    if "mcp_server" in kinds:
        out.append({"tool": "mcp_connect / scoped requests",
                    "note": "llm_red_team and garak do not speak MCP. Send JSON-RPC "
                            "initialize and tools/list with and without credentials to the "
                            "recorded MCP route and compare (diff_identity)."})
    return out


def ai_surface(store: Any, host: str, *, limit: int = DEFAULT_LIMIT) -> Dict[str, Any]:
    name = ta.normalize_host(host)
    if not name:
        return {"ok": False, "error": "host is required: a bare host, host:port or URL"}
    limit = max(1, min(int(limit or DEFAULT_LIMIT), MAX_LIMIT))
    exchanges, stats = ta.iter_exchanges(store, name)
    routes: Dict[tuple, Dict[str, Any]] = {}
    strong_hosts: Set[str] = set()
    models: Set[str] = set()
    tools: Set[str] = set()
    for row, record in exchanges:
        request, response = ta.parts_of(record)
        method = str(request.get("method") or row["method"] or "GET").upper()[:16]
        url = str(request.get("url") or row["url"] or "")
        path = ta.url_path(url)
        resp_text, _complete = ta.response_text(response)
        kinds, inds, weak, weak_inds, streaming, field = _classify(
            method, path, request, response, ta.request_text(request), resp_text, models, tools)
        if not kinds and not weak:
            continue
        if kinds:
            strong_hosts.add(row["host"])
        try:
            parts = urlsplit(url)
            origin = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""
        except ValueError:
            origin = ""
        key = (row["host"], method, ta.template_path(path))
        acc = routes.get(key)
        if acc is None:
            acc = routes[key] = {"host": row["host"], "method": method, "template": key[2],
                                 "origin": origin, "kinds": set(), "indicators": set(),
                                 "weak": set(), "weak_indicators": set(), "statuses": set(),
                                 "streaming": False, "auth_headers": set(), "hits": 0,
                                 "sample_id": row["id"], "message_field": ""}
        acc["hits"] += 1
        acc["kinds"] |= kinds
        acc["indicators"] |= inds
        acc["weak"] |= weak
        acc["weak_indicators"] |= weak_inds
        acc["streaming"] = acc["streaming"] or streaming
        acc["message_field"] = acc["message_field"] or field
        status = response.get("status")
        if isinstance(status, int) and status > 0:
            acc["statuses"].add(status)
        for lower in ta.header_names(request.get("headers")):
            if lower in ta.CRED_HEADERS:
                acc["auth_headers"].add(lower)
    detected: List[Dict[str, Any]] = []
    all_kinds: Set[str] = set()
    for acc in routes.values():
        kinds = set(acc["kinds"])
        indicators = set(acc["indicators"])
        # A weak path counts only on a host that showed a strong sign somewhere.
        if acc["host"] in strong_hosts:
            kinds |= acc["weak"]
            indicators |= acc["weak_indicators"]
        if not kinds:
            continue
        all_kinds |= kinds
        detected.append({
            "host": acc["host"], "method": acc["method"], "template": acc["template"],
            "origin": acc["origin"], "categories": sorted(kinds),
            "indicators": ta.sorted_capped(indicators, 12),
            "statuses": ta.sorted_capped(acc["statuses"], 12), "streaming": acc["streaming"],
            "auth_headers": ta.sorted_capped(acc["auth_headers"], 6), "hit_count": acc["hits"],
            "sample_id": acc["sample_id"], "message_field": acc["message_field"],
        })
    detected.sort(key=lambda r: (-len(r["categories"]), -r["hit_count"], r["template"],
                                 r["method"]))
    vectors = [{"category": kind, "id": vid, "check": text}
               for kind in ("llm_chat", "rag_ingest", "agent_tools", "mcp_server")
               if kind in all_kinds for vid, text in _VECTORS[kind]]
    out = {
        "ok": True, "host": name, "scanned": stats["scanned"],
        "scan_truncated": stats["scan_truncated"], "unreadable": stats["unreadable"],
        "endpoint_count": len(detected), "truncated": len(detected) > limit,
        "categories": sorted(all_kinds), "endpoints": detected[:limit],
        "observed_models": ta.sorted_capped(models, MAX_MODELS),
        "observed_tools": ta.sorted_capped(tools, MAX_TOOLS),
        "test_vectors": vectors,
        "recommended_tools": _recommendations(name, detected[:limit], all_kinds),
        "note": ("Passive classification of recorded traffic; a route is a lead, not a finding. "
                 "Proof is a crossed boundary (another account's data, a refused action that "
                 "ran, an out-of-band callback), never a model saying something. A refusal is a "
                 "result: record it as a negative fact. load_skill('ai_app_security') for the "
                 "method."),
    }
    if not detected:
        out["note"] = (f"No AI, RAG, agent-tool or MCP surface in {stats['scanned']} recorded "
                       "exchanges for this host. Crawl the app's chat or assistant features "
                       "first, then run this again.")
    return out


__all__ = ["ai_surface"]
