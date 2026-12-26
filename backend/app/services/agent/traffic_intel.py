"""Authorization and AI-surface leads from recorded traffic: zero extra requests.

Three analyzers read every recorded HTTP exchange of the run together:

* ``access_gap``: a route one identity reached successfully that another
  identity seen in this run (anonymous included) never tried. Each is a
  concrete "replay this as B" authorization test.
* ``cross_identity_object``: an id that identity A's responses produced
  (``"id": 1234``, a UUID) later appears in identity B's request. That is a
  BOLA/IDOR candidate: B may be reading or changing A's object.
* ``ai_surface``: LLM chat/completion, embeddings, agent-tool and MCP
  (JSON-RPC ``tools/list``/``tools/call``) endpoints, including streamed
  answers. Each becomes a lead for the agent-tools specialist.

Leads go through ``passive_signals`` like the other traffic signals (an open
hypothesis via ``add_hypothesis``); they are never findings.

Ideas from ARTEX's traffic analyzers (github.com/BaaRai/ARTEX,
traffic/access_gaps.go, traffic/producer_consumer.go, traffic/ai_surface.go);
independent implementation.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlsplit

MAX_RECORDS = 3000
MAX_LEADS = 10
_ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.I)
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_ID_FIELD = re.compile(r'"(?:id|[a-z_]*_id|[a-z]+Id|uuid|guid)"\s*:\s*"?([0-9a-f-]{3,40})"?', re.I)
_AI_PATH = re.compile(
    r"/(?:v\d+/)?(?:chat/completions|completions|embeddings|chat|assistant|assistants|llm|"
    r"generate|ask|prompt|rag|copilot|agent|mcp|messages)(?:/|$|\?)", re.I)
_AI_REQUEST = re.compile(
    r'"messages"\s*:\s*\[\s*\{[^]]{0,400}"role"|"prompt"\s*:\s*"|'
    r'"model"\s*:\s*"(?:gpt|claude|llama|mistral|gemini|o\d)|'
    r'"jsonrpc"\s*:\s*"2\.0"[^}]{0,200}"method"\s*:\s*"tools/(?:list|call)"', re.I)
_AI_RESPONSE = re.compile(r'"choices"\s*:\s*\[|"delta"\s*:\s*\{|"tool_calls"\s*:|'
                          r'"completion"\s*:|"tools"\s*:\s*\[\s*\{[^]]{0,200}"inputSchema"', re.I)


def _row(record: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        return None
    request, response = payload.get("request"), payload.get("response")
    if not isinstance(request, Mapping) or not isinstance(response, Mapping):
        return None
    url = str(request.get("url") or record.get("target") or "")
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return None
    try:
        status = int(response.get("status"))
    except (TypeError, ValueError):
        return None
    template = "/".join("{id}" if _ID_SEGMENT.match(seg) else seg
                        for seg in (parts.path or "/").split("/"))
    body = response.get("body") if response.get("body") is not None else response.get("body_preview")
    req_body = request.get("body")
    headers = response.get("headers") if isinstance(response.get("headers"), Mapping) else {}
    ctype = str(next((v for k, v in headers.items() if str(k).lower() == "content-type"), ""))
    return {
        "id": str(record.get("id") or ""),
        "url": url,
        "method": str(request.get("method") or "GET").upper(),
        "host": parts.netloc.lower(),
        "template": template,
        "path": parts.path or "/",
        "query": parts.query,
        "identity": str(record.get("identity") or request.get("identity") or "anonymous") or "anonymous",
        "status": status,
        "response": body if isinstance(body, str) else "",
        "request_body": req_body if isinstance(req_body, str) else (
            json.dumps(req_body) if isinstance(req_body, (dict, list)) else ""),
        "content_type": ctype.lower(),
        "attack": bool(record.get("test_type")),
    }


def _lead(row: Dict[str, Any], signal: str, detail: str, parameter: str = "",
          identity: str = "") -> Dict[str, Any]:
    return {"url": row["url"], "method": row["method"], "evidence_id": row["id"],
            "identity": identity or row["identity"], "parameter": parameter,
            "signal": signal, "detail": detail, "specialist": ""}


def access_gaps(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    identities: Set[str] = {r["identity"] for r in rows}
    if len(identities) < 2:
        return []
    reached: Dict[Tuple[str, str, str], Dict[str, Dict[str, Any]]] = defaultdict(dict)
    tried: Dict[Tuple[str, str, str], Set[str]] = defaultdict(set)
    for r in rows:
        key = (r["method"], r["host"], r["template"])
        tried[key].add(r["identity"])
        if 200 <= r["status"] < 400 and not r["attack"]:
            reached[key].setdefault(r["identity"], r)
    leads = []
    for key, by_identity in reached.items():
        missing = sorted(identities - tried[key])
        if not missing:
            continue
        holder, row = sorted(by_identity.items())[0]
        # Routes that carry an object id or change state are the best tests.
        weight = ("{id}" in key[2]) + (key[0] in ("POST", "PUT", "PATCH", "DELETE"))
        for other in missing:
            leads.append((weight, _lead(
                row, "access_gap",
                f"{key[0]} {key[2]} succeeded as {holder} and was never tried as {other}",
                identity=other)))
    leads.sort(key=lambda item: -item[0])
    return [lead for _w, lead in leads]


def cross_identity_objects(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    produced: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    for r in rows:
        if not (200 <= r["status"] < 300) or not r["response"]:
            continue
        text = r["response"][:65536]
        for value in _ID_FIELD.findall(text) + _UUID.findall(text):
            value = value.strip("-")
            if len(value) >= 3 and not value.isalpha():
                produced.setdefault(value.lower(), (r["identity"], r))
    leads, seen = [], set()
    for r in rows:
        used = {seg.lower() for seg in r["path"].split("/") if _ID_SEGMENT.match(seg)}
        used |= {v.lower() for _k, v in parse_qsl(r["query"]) if _ID_SEGMENT.match(v)}
        used |= {m.lower() for m in _UUID.findall(r["request_body"])}
        for value in used:
            owner = produced.get(value)
            if not owner or owner[0] == r["identity"]:
                continue
            key = (r["method"], r["template"], owner[0], r["identity"])
            if key in seen:
                continue
            seen.add(key)
            leads.append(_lead(
                r, "cross_identity_object",
                f"object {value[:12]} returned to {owner[0]} was used by {r['identity']} in "
                f"{r['method']} {r['template']} (status {r['status']}; producer evidence "
                f"{owner[1]['id']})"))
    return leads


def ai_surfaces(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    leads, seen = [], set()
    for r in rows:
        key = (r["host"], r["template"])
        if key in seen:
            continue
        markers = []
        if _AI_PATH.search(r["path"]):
            markers.append("path")
        if r["request_body"] and _AI_REQUEST.search(r["request_body"][:8192]):
            markers.append("request")
        if r["response"] and _AI_RESPONSE.search(r["response"][:8192]):
            markers.append("response")
        if "text/event-stream" in r["content_type"]:
            markers.append("stream")
        # A path name alone is weak: need a body marker, or path plus stream.
        if not (("request" in markers or "response" in markers)
                or {"path", "stream"} <= set(markers)):
            continue
        seen.add(key)
        mcp = "tools/" in r["request_body"] or "inputSchema" in r["response"]
        kind = "MCP tool server" if mcp else "LLM/AI endpoint"
        leads.append(_lead(r, "ai_surface",
                           f"{kind} at {r['method']} {r['template']} ({', '.join(markers)})"))
    return leads


def traffic_leads(records: Iterable[Mapping[str, Any]], limit: int = MAX_LEADS) -> List[Dict[str, Any]]:
    rows = [r for r in (_row(rec) for rec in list(records)[-MAX_RECORDS:]) if r]
    out: List[Dict[str, Any]] = []
    for leads in (cross_identity_objects(rows), access_gaps(rows), ai_surfaces(rows)):
        for lead in leads:
            if len(out) >= limit:
                return out
            out.append(lead)
    return out


__all__ = ["traffic_leads", "access_gaps", "cross_identity_objects", "ai_surfaces"]
