"""Application graph: how a host's pages and endpoints connect, and what has
been tested on each, so the hunt planner sees paths instead of flat lists.

Nodes are endpoint shapes (``GET /api/orders/{id}``; id-like path segments
collapsed). Edges come from data the crawl and the agent already
capture:

* ``links_to``      page -> page            (discovered_links.source_path)
* ``submits``       page -> form action     (forms)
* ``calls``         page -> XHR/fetch       (crawl page_requests; api_samples by action)
* ``loads_script``  page -> script          (crawl page_requests)
* ``defines``       script -> endpoint      (js_endpoint_sources: named in the JS)
* ``flows_value``   response -> request     (value_flows: an id reused later)
* ``redirects_to``  request -> target       (live traffic, 3xx Location)
* ``renders``       write -> page that shows the written value (phase 2)

Live traffic also records the HTTP status each node returned per identity,
which marks login boundaries. Test status comes from the engagement brain:
coverage cells (what was tested, the outcome, dead ends) and candidates.

The graph is kept per asset in ``app_graph_nodes`` / ``app_graph_edges`` so a
later run starts from what earlier runs learned. ``graph_facts`` turns it
into hunt facts: id chains with untested consumers, untested hubs, endpoints
named only in JavaScript, URL/XML-taking endpoints, login boundaries and
earlier runs' dead ends. ``neighborhood`` describes one endpoint's
surroundings for a hunt worker. Value-free throughout: shapes, parameter
names and statuses, never values, tokens or bodies.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

logger = logging.getLogger(__name__)

MAX_NODES_PER_ASSET = 5000
MAX_EDGES_PER_ASSET = 20000
MAX_GRAPH_FACTS = 24
FACT_CACHE_SECONDS = 45.0
RELATIONS = ("links_to", "submits", "calls", "loads_script", "defines", "flows_value",
             "redirects_to", "renders")
AUTHZ_TESTS = frozenset({"idor", "bola", "authorization", "api_authz", "auth_logic",
                         "access_control", "privilege_escalation"})
SSRF_TESTS = frozenset({"ssrf", "open_redirect", "external_interaction", "xxe"})
URL_PARAM = re.compile(r"(^|[_\-.\[])(url|uri|link|href|src|dest|destination|redirect|"
                       r"return|returnurl|return_to|next|callback|webhook|feed|image|img|"
                       r"proxy|target|site|host|domain|path|file|document)($|[_\-.\]])",
                       re.IGNORECASE)
_STATIC = re.compile(r"\.(?:css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|webm)$",
                     re.IGNORECASE)


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{16,64}$", re.I)
_NUM = re.compile(r"^[0-9]{1,12}$")
_OPAQUE = re.compile(r"^[A-Za-z0-9_-]{12,64}$")


def _segment_shape(segment: str) -> str:
    """``{id}`` for an id-like path segment (number, UUID, long hex, opaque token)."""
    text = str(segment or "").strip()
    if not text or len(text) > 64:
        return segment
    if _UUID.match(text) or _NUM.match(text) or _HEX.match(text):
        return "{id}"
    if _OPAQUE.match(text) and re.search(r"[0-9]", text) and re.search(r"[A-Za-z]", text):
        return "{id}"
    return segment


# -- shapes and keys ---------------------------------------------------------------

def path_shape(url_or_path: str) -> str:
    """Path with id-like segments collapsed: ``/api/orders/21`` -> ``/api/orders/{id}``."""
    raw = str(url_or_path or "").strip()
    path = urlsplit(raw).path if ("://" in raw or raw.startswith("//")) else raw.split("?", 1)[0]
    path = path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return "/".join(_segment_shape(s) if s else s for s in path.split("/"))[:500] or "/"


def node_label(method: str, url_or_path: str) -> str:
    return f"{(method or 'GET').upper()} {path_shape(url_or_path)}"


def _split_label(label: str) -> Tuple[str, str]:
    method, _, shape = str(label or "").partition(" ")
    return (method or "GET").upper(), shape or "/"


def node_key(label: str) -> str:
    return hashlib.sha256(str(label).encode("utf-8", "replace")).hexdigest()


def edge_key(rel: str, src: str, dst: str, identity: str = "") -> str:
    raw = f"{rel}|{src}|{dst}|{identity}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def row_key(row: Dict[str, Any]) -> str:
    """An edge's identity. For value edges the field is part of it: two fields
    flowing (or shown) between the same endpoints are two edges."""
    extra = ""
    if row.get("rel") in ("flows_value", "renders"):
        extra = "|" + str((row.get("detail") or {}).get("field") or "")
    return edge_key(row["rel"], row["src"], row["dst"], str(row.get("identity") or "") + extra)


def _host(value: str) -> str:
    return (urlsplit(str(value or "")).hostname or "").lower()


def _on_host(url: str, host: str) -> bool:
    """Relative paths, or absolute URLs on the graph's own host."""
    text = str(url or "").strip()
    if not text or text.startswith(("javascript:", "mailto:", "data:", "#")):
        return False
    if "://" not in text and not text.startswith("//"):
        return True
    return not host or _host(text if "://" in text else "https:" + text) == host


# -- building from the capability map ---------------------------------------------

def _edge(rel: str, src: str, dst: str, *, identity: str = "", detail: Optional[dict] = None,
          evidence_ids: Iterable[str] = ()) -> Dict[str, Any]:
    return {"rel": rel, "src": src, "dst": dst, "identity": identity or "",
            "detail": dict(detail or {}), "evidence_ids": [e for e in evidence_ids if e][:5]}


def edges_from_map(cmap: Any) -> List[Dict[str, Any]]:
    """Every edge the capability map can support, de-duplicated."""
    cmap = cmap if isinstance(cmap, dict) else {}
    host = _host(cmap.get("target") or cmap.get("scope") or "")
    rows: List[Dict[str, Any]] = []

    for link in cmap.get("discovered_links") or []:
        if not isinstance(link, dict):
            continue
        source, url = str(link.get("source_path") or ""), str(link.get("url") or "")
        if source and _on_host(url, host) and not _STATIC.search(urlsplit(url).path or ""):
            rows.append(_edge("links_to", node_label("GET", source), node_label("GET", url),
                              detail={"query": sorted(link.get("query_keys") or [])[:12]}))

    for form in cmap.get("forms") or []:
        if not isinstance(form, dict) or form.get("loose"):
            continue
        page = str(form.get("page") or "")
        action = str(form.get("action") or page)
        if page and _on_host(action, host):
            rows.append(_edge("submits", node_label("GET", page),
                              node_label(str(form.get("method") or "GET"), action),
                              detail={"inputs": [str(i) for i in form.get("inputs") or [] if i][:12]}))

    for row in cmap.get("page_requests") or []:
        if isinstance(row, dict) and row.get("rel") in ("calls", "loads_script") and row.get("page"):
            rows.append(_edge(row["rel"], node_label("GET", row["page"]),
                              node_label(str(row.get("method") or "GET"), row.get("path") or "/"),
                              identity=str(row.get("identity") or "")))

    # Older maps: API samples carry the browser action that sent them.
    pages_by_action = {}
    for checkpoint in cmap.get("action_checkpoints") or []:
        if isinstance(checkpoint, dict) and checkpoint.get("ref"):
            page = (checkpoint.get("after_path") if checkpoint.get("kind") == "navigate"
                    else checkpoint.get("before_path")) or checkpoint.get("before_path")
            if page:
                pages_by_action[checkpoint["ref"]] = page
    for sample in cmap.get("api_samples") or []:
        if not isinstance(sample, dict):
            continue
        page = pages_by_action.get(str(sample.get("action_ref") or ""))
        if page and _on_host(str(sample.get("url") or ""), host):
            rows.append(_edge("calls", node_label("GET", page),
                              node_label(str(sample.get("method") or "GET"), sample.get("url") or "/"),
                              detail={"content_type": str((sample.get("headers") or {})
                                                          .get("content-type") or "")[:60]}))

    for row in cmap.get("js_endpoint_sources") or []:
        if not isinstance(row, dict):
            continue
        endpoint = str(row.get("endpoint") or "")
        if not endpoint or not _on_host(endpoint, host):
            continue
        for script in row.get("scripts") or []:
            if _on_host(str(script), host):
                # The method is unknown from a string in JS: "*" matches any.
                rows.append(_edge("defines", node_label("GET", script), f"* {path_shape(endpoint)}"))

    for flow in cmap.get("value_flows") or []:
        if not isinstance(flow, dict) or not flow.get("producer") or not flow.get("consumer"):
            continue
        p_method, p_path = _split_label(flow["producer"])
        c_method, c_path = _split_label(flow["consumer"])
        rows.append(_edge("flows_value", node_label(p_method, p_path), node_label(c_method, c_path),
                          detail={"field": str(flow.get("field") or "")[:120],
                                  "location": str(flow.get("location") or "")[:120],
                                  "value_type": str(flow.get("value_type") or "")}))

    unique: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        if row["src"] != row["dst"]:
            unique.setdefault(row_key(row), row)
    return list(unique.values())


def nodes_from_map(cmap: Any) -> Dict[str, Dict[str, Any]]:
    """label -> {kind, parameters} for every endpoint the map knows."""
    cmap = cmap if isinstance(cmap, dict) else {}
    host = _host(cmap.get("target") or cmap.get("scope") or "")
    nodes: Dict[str, Dict[str, Any]] = {}

    def add(label: str, kind: str, params: Iterable[str] = ()) -> None:
        node = nodes.setdefault(label, {"kind": kind, "parameters": []})
        if node["kind"] == "page" and kind in ("api", "form"):
            node["kind"] = kind
        for name in params:
            name = str(name or "")[:80]
            if name and name not in node["parameters"] and len(node["parameters"]) < 40:
                node["parameters"].append(name)

    for page in cmap.get("pages_visited") or []:
        if _on_host(str(page), host):
            add(node_label("GET", page), "page",
                [k for k, _ in parse_qsl(urlsplit(str(page)).query, keep_blank_values=True)])
    for link in cmap.get("discovered_links") or []:
        if isinstance(link, dict) and _on_host(str(link.get("url") or ""), host):
            add(node_label("GET", link.get("url") or "/"), "page", link.get("query_keys") or [])
    for sample in cmap.get("api_samples") or []:
        if isinstance(sample, dict) and _on_host(str(sample.get("url") or ""), host):
            url = str(sample.get("url") or "")
            add(node_label(str(sample.get("method") or "GET"), url), "api",
                [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)])
    for row in cmap.get("api_endpoints") or []:
        if isinstance(row, dict):
            path = str(row.get("path") or "")
            add(node_label(str(row.get("method") or "GET"), path), "api",
                [k for k, _ in parse_qsl(urlsplit(path).query, keep_blank_values=True)]
                + list(row.get("query_keys") or []))
    for form in cmap.get("forms") or []:
        if isinstance(form, dict) and not form.get("loose"):
            action = str(form.get("action") or form.get("page") or "")
            if action and _on_host(action, host):
                add(node_label(str(form.get("method") or "GET"), action), "form", form.get("inputs") or [])
    for script in cmap.get("js_files") or []:
        if _on_host(str(script), host):
            add(node_label("GET", script), "script")
    for row in cmap.get("parameter_inventory") or []:
        if isinstance(row, dict) and row.get("path"):
            label = node_label(str(row.get("method") or "GET"), row["path"])
            if label in nodes:
                add(label, nodes[label]["kind"], [row.get("name") or row.get("parameter") or ""])
    for edge in edges_from_map(cmap):
        for label in (edge["src"], edge["dst"]):
            if not label.startswith("* "):
                add(label, "script" if label.endswith(".js") else "page")
    return nodes


def test_state_from_brain(brain: Any, *, session_id: str = "") -> Dict[str, Dict[str, Any]]:
    """label -> {"tests": {test_type:parameter -> outcome}, "candidates": [...]}."""
    brain = brain if isinstance(brain, dict) else {}
    state: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"tests": {}, "candidates": []})
    stamp = datetime.utcnow().isoformat() + "Z"
    for cell in brain.get("coverage_cells") or []:
        if not isinstance(cell, dict):
            continue
        outcome = str(cell.get("first_pass_outcome") or cell.get("status") or "")
        if outcome in ("", "untested", "pending"):
            continue
        label = node_label(str(cell.get("method") or "GET"), str(cell.get("path") or "/"))
        key = f"{cell.get('test_type') or 'test'}:{cell.get('parameter') or 'endpoint'}"[:160]
        state[label]["tests"][key] = {"outcome": outcome[:40], "session": session_id, "at": stamp,
                                      "identity": str(cell.get("identity") or "")[:40]}
    cells = {str(c.get("id")): c for c in brain.get("coverage_cells") or [] if isinstance(c, dict)}
    for cand in brain.get("candidates") or []:
        if not isinstance(cand, dict):
            continue
        cell = cells.get(str(cand.get("coverage_cell_id") or ""))
        method = str((cell or {}).get("method") or "GET")
        label = node_label(method, str(cand.get("target") or (cell or {}).get("path") or "/"))
        state[label]["candidates"].append({
            "id": str(cand.get("id") or "")[:64], "status": str(cand.get("status") or "")[:20],
            "class": str(cand.get("vulnerability_class") or cand.get("test_type") or "")[:40],
            "parameter": str(cand.get("parameter") or "")[:80], "session": session_id})
    return dict(state)


# -- live traffic --------------------------------------------------------------------

MAX_WRITTEN_VALUES = 300
MAX_SCAN_BYTES = 512 * 1024
_BORING = frozenset({"true", "false", "null", "undefined", "application/json", "submit",
                     "password", "username", "en-us", "utf-8", "text/html"})


def written_values(body: Any, content_type: str = "") -> List[Tuple[str, str]]:
    """(field, value) pairs distinctive enough to recognise if the app shows them later."""
    import json as _json

    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    pairs: List[Tuple[str, str]] = []

    def take(field: str, value: Any) -> None:
        text = str(value) if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""
        text = text.strip()
        if (8 <= len(text) <= 200 and re.search(r"[A-Za-z]", text) and len(set(text)) > 3
                and text.lower() not in _BORING and len(pairs) < 40):
            pairs.append((str(field)[:80], text))

    def walk(data: Any, path: str = "") -> None:
        if isinstance(data, dict):
            for key, value in list(data.items())[:100]:
                walk(value, f"{path}.{key}" if path else str(key))
        elif isinstance(data, list):
            for item in data[:50]:
                walk(item, path + "[]")
        else:
            take(path or "body", data)

    if isinstance(body, dict):
        walk(body)
        return pairs
    text = str(body or "")[:64 * 1024]
    if not text:
        return pairs
    if text.lstrip()[:1] in "{[":
        try:
            walk(_json.loads(text))
            return pairs
        except ValueError:
            pass
    if "=" in text and "<" not in text[:20]:
        for key, value in parse_qsl(text, keep_blank_values=True)[:100]:
            take(key, value)
        return pairs
    for match in re.finditer(r"<([A-Za-z][\w.-]*)[^>]*>([^<]{8,200})</\1>", text):
        take(match.group(1), match.group(2))
    return pairs


class LiveGraph:
    """What live traffic adds during a run: statuses per identity, redirects,
    and where values the agent wrote are shown later (renders)."""

    def __init__(self) -> None:
        self.statuses: Dict[str, Dict[str, int]] = defaultdict(dict)
        self.edges: Dict[str, Dict[str, Any]] = {}
        # value -> (write label, field, identity). In memory only: these are
        # the agent's own test inputs; nothing here is persisted or reported.
        self._written: Dict[str, Tuple[str, str, str]] = {}

    def remember_write(self, method: str, url: str, status: int, body: Any, *,
                       identity: str = "", content_type: str = "") -> int:
        if str(method or "").upper() not in ("POST", "PUT", "PATCH") or not (200 <= int(status or 0) < 400):
            return 0
        label = node_label(method, url)
        added = 0
        for field, value in written_values(body, content_type):
            if value not in self._written:
                if len(self._written) >= MAX_WRITTEN_VALUES:
                    self._written.pop(next(iter(self._written)))
                self._written[value] = (label, field, identity or "unknown")
                added += 1
        return added

    def find_renders(self, method: str, url: str, status: int, body: Any, *,
                     identity: str = "") -> List[Dict[str, Any]]:
        """Edges write -> this response, for each remembered value it contains."""
        if not self._written or not (200 <= int(status or 0) < 300):
            return []
        if isinstance(body, (bytes, bytearray)):
            body = body.decode("utf-8", "replace")
        text = str(body or "")[:MAX_SCAN_BYTES]
        if not text:
            return []
        label = node_label(method, url)
        found = []
        for value, (write_label, field, write_identity) in list(self._written.items()):
            if write_label == label or value not in text:
                continue
            row = _edge("renders", write_label, label, identity=identity or "unknown",
                        detail={"field": field, "written_as": write_identity,
                                "shown_to": identity or "unknown"})
            key = row_key(row)
            if key not in self.edges and len(self.edges) < 2000:
                self.edges[key] = row
                found.append(row)
        return found

    def observe(self, method: str, url: str, status: int, *, identity: str = "",
                location: str = "", host: str = "") -> None:
        try:
            status = int(status or 0)
        except (TypeError, ValueError):
            return
        path = urlsplit(str(url or "")).path or "/"
        if not status or _STATIC.search(path):
            return
        label = node_label(method, url)
        if len(self.statuses) < MAX_NODES_PER_ASSET or label in self.statuses:
            self.statuses[label][identity or "unknown"] = status
        if 300 <= status < 400 and location and _on_host(location, host) and len(self.edges) < 2000:
            row = _edge("redirects_to", label, node_label("GET", location), identity=identity,
                        detail={"status": status})
            self.edges.setdefault(row_key(row), row)

    def snapshot(self) -> Dict[str, Any]:
        return {"statuses": {k: dict(v) for k, v in self.statuses.items()},
                "edges": list(self.edges.values())}


def live_graph(manager: Any) -> Optional[LiveGraph]:
    if manager is None:
        return None
    graph = getattr(manager, "_app_graph_live", None)
    if not isinstance(graph, LiveGraph):
        graph = LiveGraph()
        try:
            manager._app_graph_live = graph
        except Exception:
            return None
    return graph


def observe_exchange(manager: Any, method: str, url: str, status: Any, *,
                     request_body: Any = None, response_body: Any = None,
                     identity: str = "", content_type: str = "",
                     location: str = "") -> List[Dict[str, Any]]:
    """For transports that see bodies (agent HTTP exchanges, the probe sandbox):
    record the status per identity and redirects, remember what the agent wrote
    and spot where it is shown. Never raises."""
    if not graph_enabled():
        return []
    try:
        from app.services.agent.assessment_scope import assert_url_in_scope

        try:
            assert_url_in_scope(manager, str(url or ""))
        except ValueError:
            return []
        graph = live_graph(manager)
        if graph is None:
            return []
        graph.observe(method, url, status, identity=identity, location=location, host=_host(url))
        found = graph.find_renders(method, url, int(status or 0), response_body, identity=identity)
        graph.remember_write(method, url, int(status or 0), request_body, identity=identity,
                             content_type=content_type)
        return found
    except Exception:
        logger.debug("app graph exchange observation failed", exc_info=True)
        return []


def graph_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_APP_GRAPH", True))


# -- one in-memory view ---------------------------------------------------------------

def build_graph(cmap: Any, brain: Any = None, live: Optional[Dict[str, Any]] = None,
                prior_nodes: Optional[Dict[str, Dict[str, Any]]] = None,
                prior_edges: Iterable[Dict[str, Any]] = (), *, session_id: str = "") -> Dict[str, Any]:
    """{"nodes": label -> node, "edges": [...]} from the map, brain, live traffic and DB."""
    nodes: Dict[str, Dict[str, Any]] = {}
    for label, node in (prior_nodes or {}).items():
        nodes[label] = {"kind": node.get("kind") or "page",
                        "parameters": list(node.get("parameters") or []),
                        "statuses": dict(node.get("statuses") or {}),
                        "tests": dict(node.get("tests") or {}),
                        "candidates": list(node.get("candidates") or []), "prior": True}
    for label, node in nodes_from_map(cmap).items():
        current = nodes.setdefault(label, {"kind": node["kind"], "parameters": [], "statuses": {},
                                           "tests": {}, "candidates": []})
        current["prior"] = False
        if current["kind"] == "page" and node["kind"] != "page":
            current["kind"] = node["kind"]
        for name in node["parameters"]:
            if name not in current["parameters"]:
                current["parameters"].append(name)
    for label, state in test_state_from_brain(brain, session_id=session_id).items():
        current = nodes.setdefault(label, {"kind": "api", "parameters": [], "statuses": {},
                                           "tests": {}, "candidates": []})
        current["prior"] = False
        current["tests"].update(state["tests"])
        seen = {c.get("id") for c in current["candidates"]}
        current["candidates"] += [c for c in state["candidates"] if c.get("id") not in seen]
    live = live or {}
    for label, statuses in (live.get("statuses") or {}).items():
        current = nodes.setdefault(label, {"kind": "api", "parameters": [], "statuses": {},
                                           "tests": {}, "candidates": []})
        current["prior"] = False
        current["statuses"].update(statuses)
    edges: Dict[str, Dict[str, Any]] = {}
    for row in list(prior_edges) + edges_from_map(cmap) + list(live.get("edges") or []):
        if isinstance(row, dict) and row.get("rel") and row.get("src") and row.get("dst"):
            edges.setdefault(row_key(row),
                             row)
    # Every endpoint an edge names is a node (stored-input writes, redirect
    # targets, ...), except "* /x": a path named in JS with no known method.
    for row in edges.values():
        for label, role in ((row["src"], "src"), (row["dst"], "dst")):
            if label.startswith("* ") or label in nodes:
                continue
            method = _split_label(label)[0]
            kind = ("script" if label.endswith(".js") else
                    "form" if method != "GET" else "page")
            nodes[label] = {"kind": kind, "parameters": [], "statuses": {}, "tests": {},
                            "candidates": [], "prior": False}
    return {"nodes": nodes, "edges": list(edges.values())}


def _matches(label: str, other: str) -> bool:
    """``* /x`` (method unknown, from JS) matches any method on /x."""
    if label == other:
        return True
    a_method, a_path = _split_label(label)
    b_method, b_path = _split_label(other)
    return a_path == b_path and "*" in (a_method, b_method)


def _tested(node: Dict[str, Any], kinds: frozenset) -> bool:
    return any(key.split(":", 1)[0] in kinds for key in (node.get("tests") or {}))


# -- facts for the hunt planner -------------------------------------------------------

def facts_from_graph(graph: Dict[str, Any], *, session_id: str = "") -> List[Dict[str, Any]]:
    nodes: Dict[str, Dict[str, Any]] = graph.get("nodes") or {}
    edges: List[Dict[str, Any]] = graph.get("edges") or []
    facts: List[Dict[str, Any]] = []

    def fact(key: str, summary: str, target: str = "", parameter: str = "") -> None:
        facts.append({"key": "graph:" + key[:180], "summary": summary[:300], "source": "app_graph",
                      "confidence": "observed", "target": target, "parameter": parameter[:120]})

    # 1. Id chains: a value one response returns, used by later requests.
    chains: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        if edge.get("rel") == "flows_value":
            chains[(edge["src"], (edge.get("detail") or {}).get("field", ""))].append(edge)
    for (producer, field), rows in list(chains.items())[:8]:
        untested = [row["dst"] for row in rows
                    if not _tested(nodes.get(row["dst"], {}), AUTHZ_TESTS)]
        consumers = ", ".join(f"{row['dst']} ({(row.get('detail') or {}).get('location', '')})"
                              for row in rows[:4])
        fact(f"chain:{producer}:{field}",
             f"Id chain: {producer} returns {field or 'an id'}, which the app sends to {consumers}. "
             + (f"No cross-user/authorization test recorded on {', '.join(untested[:3])}: "
                "try another user's id there (IDOR/BOLA)." if untested
                else "Authorization tests are recorded on every consumer."),
             target=_split_label(rows[0]["dst"])[1], parameter=field)

    # 2. Untested hubs: endpoints many pages lead to, with nothing tested yet.
    inbound: Dict[str, set] = defaultdict(set)
    for edge in edges:
        if edge.get("rel") in ("calls", "submits", "links_to", "redirects_to"):
            inbound[edge["dst"]].add(edge["src"])
    def is_hub(label: str, srcs: set) -> bool:
        node = nodes.get(label) or {}
        functional = node.get("kind") in ("api", "form") or _split_label(label)[0] != "GET"
        return len(srcs) >= 2 and functional and not node.get("tests")

    hubs = sorted(((label, srcs) for label, srcs in inbound.items() if is_hub(label, srcs)),
                  key=lambda item: -len(item[1]))
    for label, srcs in hubs[:5]:
        fact(f"hub:{label}", f"{label} is reached from {len(srcs)} pages "
             f"({', '.join(sorted(srcs)[:3])}) and has no tests recorded yet",
             target=_split_label(label)[1])

    # 3. Named in JavaScript, never seen in traffic: hidden or unused API.
    seen_labels = set(nodes) | {e["dst"] for e in edges if e.get("rel") in ("calls", "submits")}
    hidden = []
    for edge in edges:
        if edge.get("rel") != "defines":
            continue
        if not any(_matches(edge["dst"], label) for label in seen_labels if label != edge["dst"]):
            hidden.append(edge)
    for edge in hidden[:5]:
        path = _split_label(edge["dst"])[1]
        fact(f"hidden:{path}", f"{path} is named in {_split_label(edge['src'])[1]} but never seen "
             "in traffic: a hidden or unused endpoint worth requesting directly "
             "(try GET and POST, with and without a login)", target=path)

    # 4. Endpoints taking URL-like parameters or XML bodies, not yet tested for SSRF/XXE.
    for label, node in list(nodes.items()):
        if len([f for f in facts if f["key"].startswith("graph:reach:")]) >= 5:
            break
        url_params = [p for p in node.get("parameters") or [] if URL_PARAM.search(str(p))]
        xml = any((e.get("detail") or {}).get("content_type", "").endswith("xml")
                  for e in edges if e.get("dst") == label)
        if (url_params or xml) and not _tested(node, SSRF_TESTS):
            what = (f"takes URL-like parameter(s) {', '.join(url_params[:3])}" if url_params
                    else "accepts an XML body")
            fact(f"reach:{label}", f"{label} {what} and has no SSRF/redirect/XXE test recorded: "
                 "check whether the server fetches or follows it (an out-of-band callback is the proof)",
                 target=_split_label(label)[1], parameter=",".join(url_params[:3]))

    # 5. Login boundaries: different statuses for different identities.
    for label, node in nodes.items():
        # Traffic of unknown identity (sandbox scripts, scanners) proves no boundary.
        statuses = {i: s for i, s in (node.get("statuses") or {}).items() if i != "unknown"}
        ok = sorted(i for i, s in statuses.items() if 200 <= int(s or 0) < 300)
        denied = sorted(i for i, s in statuses.items() if int(s or 0) in (401, 403))
        if ok and denied and len([f for f in facts if f["key"].startswith("graph:authz:")]) < 5:
            fact(f"authz:{label}", f"{label} returns 2xx for {', '.join(ok)} but 401/403 for "
                 f"{', '.join(denied)}: a login boundary; check that it holds for other users' "
                 "objects and with tampered roles", target=_split_label(label)[1])
        elif denied and not ok and len([f for f in facts if f["key"].startswith("graph:authz:")]) < 5:
            fact(f"authz:{label}", f"{label} answered 401/403 for {', '.join(denied)}: a protected "
                 "endpoint; check method switching, path variants and header overrides "
                 "(X-Original-URL) against it", target=_split_label(label)[1])

    # 6. Stored input: values written at one endpoint shown by another (one
    # fact per write/page pair, listing every field).
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for edge in edges:
        if edge.get("rel") != "renders":
            continue
        detail = edge.get("detail") or {}
        row = grouped.setdefault((edge["src"], edge["dst"]), {
            "src": edge["src"], "dst": edge["dst"],
            "detail": {"field": "", "written_as": detail.get("written_as"),
                       "shown_to": detail.get("shown_to")}})
        fields = [f for f in row["detail"]["field"].split(", ") if f]
        if detail.get("field") and detail["field"] not in fields:
            fields.append(str(detail["field"]))
        row["detail"]["field"] = ", ".join(fields)
        if (detail.get("written_as") and detail.get("shown_to")
                and detail["written_as"] != detail["shown_to"]):
            row["detail"].update(written_as=detail["written_as"], shown_to=detail["shown_to"])
    for edge in list(grouped.values())[:6]:
        detail = edge.get("detail") or {}
        cross = (detail.get("written_as") and detail.get("shown_to")
                 and detail["written_as"] != detail["shown_to"] and "unknown" not in
                 (detail["written_as"], detail["shown_to"]))
        tested = _tested(nodes.get(edge["src"], {}), frozenset({"stored_xss", "xss", "ssti",
                                                                "html_injection"}))
        fact(f"renders:{edge['src']}:{edge['dst']}",
             f"Stored input: {detail.get('field') or 'a field'} written via {edge['src']} "
             f"(as {detail.get('written_as') or '?'}) is shown by {edge['dst']} "
             f"(to {detail.get('shown_to') or '?'})"
             + ("; another identity sees it, so stored XSS there reaches other users" if cross else "")
             + ("" if tested else ". No stored XSS/injection test recorded: write a harmless "
                "canary there and check how this page renders it"),
             target=_split_label(edge["src"])[1], parameter=str(detail.get("field") or ""))

    # 7. Exercised as one signed-in identity only.
    identities = sorted({i for n in nodes.values() for i in (n.get("statuses") or {})
                         if i not in ("unknown", "")})
    if len(identities) >= 1:
        single = []
        for label, node in nodes.items():
            seen = [i for i in (node.get("statuses") or {}) if i not in ("unknown", "")]
            if (len(seen) == 1 and seen[0] != "anonymous" and node.get("kind") in ("api", "form")
                    and 200 <= int((node.get("statuses") or {}).get(seen[0]) or 0) < 300):
                single.append((label, seen[0]))
        for label, identity in single[:5]:
            others = [i for i in identities if i != identity] or ["anonymous"]
            fact(f"single:{label}", f"{label} was only requested as {identity}: request it as "
                 f"{' and as '.join(others[:2])} (and with {identity}'s ids as another user)",
                 target=_split_label(label)[1])

    # 8. Earlier runs: what was already tested on this host (dead ends included).
    earlier = []
    for label, node in nodes.items():
        for key, test in (node.get("tests") or {}).items():
            if isinstance(test, dict) and test.get("session") and test.get("session") != session_id:
                earlier.append((label, key, test))
    for label, key, test in sorted(earlier, key=lambda row: str(row[2].get("at")), reverse=True)[:6]:
        test_type, _, parameter = key.partition(":")
        fact(f"earlier:{label}:{key}", f"Earlier run on this host: {test_type} on {label} "
             f"{parameter} -> {test.get('outcome')} ({str(test.get('at') or '')[:10]}). Retest only "
             "with a different technique or identity", target=_split_label(label)[1],
             parameter=parameter)
    # Most actionable first when the list is capped.
    order = ("graph:renders:", "graph:chain:", "graph:authz:", "graph:single:", "graph:reach:",
             "graph:hidden:", "graph:hub:", "graph:earlier:")
    facts.sort(key=lambda f: next((i for i, p in enumerate(order) if f["key"].startswith(p)),
                                  len(order)))
    return facts[:MAX_GRAPH_FACTS]


def neighborhood(graph: Dict[str, Any], target: str, *, limit: int = 8) -> str:
    """One endpoint's surroundings, for a hunt worker's mission."""
    shape = path_shape(target)
    nodes: Dict[str, Dict[str, Any]] = graph.get("nodes") or {}
    labels = [label for label in nodes if _split_label(label)[1] == shape]
    if not labels:
        return ""
    edges = graph.get("edges") or []
    lines = []
    for label in labels[:3]:
        node = nodes[label]
        incoming = [f"{e['rel']} from {e['src']}" for e in edges if _matches(e["dst"], label)][:limit]
        outgoing = [f"{e['rel']} {e['dst']}" for e in edges if _matches(e["src"], label)][:limit]
        tests = [f"{k} -> {v.get('outcome')}" for k, v in (node.get("tests") or {}).items()
                 if isinstance(v, dict)][:limit]
        parts = [f"{label} ({node.get('kind')})"]
        if node.get("parameters"):
            parts.append("parameters: " + ", ".join(node["parameters"][:12]))
        if node.get("statuses"):
            parts.append("statuses: " + ", ".join(f"{i}={s}" for i, s in node["statuses"].items()))
        if incoming:
            parts.append("reached by: " + "; ".join(incoming))
        if outgoing:
            parts.append("leads to: " + "; ".join(outgoing))
        if tests:
            parts.append("already tested: " + "; ".join(tests))
        if node.get("candidates"):
            parts.append("candidates: " + "; ".join(
                f"{c.get('class')} {c.get('status')}" for c in node["candidates"][:4]))
        lines.append(" | ".join(parts))
    return "Application graph around this target:\n- " + "\n- ".join(lines)


# -- persistence -------------------------------------------------------------------------

def load_asset_graph(db: Any, organization_id: int, asset_id: int) -> Tuple[Dict[str, Dict[str, Any]],
                                                                          List[Dict[str, Any]]]:
    from app.models.app_graph import AppGraphEdge, AppGraphNode

    nodes = {}
    for row in db.query(AppGraphNode).filter(AppGraphNode.organization_id == organization_id,
                                             AppGraphNode.asset_id == asset_id).limit(MAX_NODES_PER_ASSET):
        nodes[f"{row.method} {row.shape}"] = {
            "kind": row.kind, "parameters": list(row.parameters or []),
            "statuses": dict(row.statuses or {}), "tests": dict(row.tests or {}),
            "candidates": list(row.candidates or [])}
    edges = [{"rel": row.rel, "src": row.src, "dst": row.dst, "identity": row.identity or "",
              "detail": dict(row.detail or {}), "evidence_ids": list(row.evidence_ids or [])}
             for row in db.query(AppGraphEdge).filter(
                 AppGraphEdge.organization_id == organization_id,
                 AppGraphEdge.asset_id == asset_id).limit(MAX_EDGES_PER_ASSET)]
    return nodes, edges


def save_graph(db: Any, organization_id: int, asset_id: int, graph: Dict[str, Any]) -> Dict[str, int]:
    """Upsert nodes and edges for an asset (caller commits)."""
    from app.models.app_graph import AppGraphEdge, AppGraphNode

    now = datetime.utcnow()
    existing_nodes = {row.node_key: row for row in db.query(AppGraphNode).filter(
        AppGraphNode.organization_id == organization_id, AppGraphNode.asset_id == asset_id)}
    added_nodes = 0
    for label, node in (graph.get("nodes") or {}).items():
        if node.get("prior"):
            continue  # loaded from the DB and not seen again this run
        key = node_key(label)
        method, shape = _split_label(label)
        row = existing_nodes.get(key)
        if row is None:
            if len(existing_nodes) + added_nodes >= MAX_NODES_PER_ASSET:
                continue
            row = AppGraphNode(organization_id=organization_id, asset_id=asset_id, node_key=key,
                               method=method[:16], shape=shape[:512], first_seen=now)
            db.add(row)
            added_nodes += 1
        row.kind = (node.get("kind") or "page")[:16]
        row.parameters = list(dict.fromkeys(list(row.parameters or []) + list(node.get("parameters") or [])))[:60]
        row.statuses = {**dict(row.statuses or {}), **dict(node.get("statuses") or {})}
        row.tests = {**dict(row.tests or {}), **dict(node.get("tests") or {})}
        cands = {c.get("id"): c for c in list(row.candidates or []) + list(node.get("candidates") or [])
                 if isinstance(c, dict)}
        row.candidates = list(cands.values())[-40:]
        row.last_seen = now
    existing_edges = {row.edge_key: row for row in db.query(AppGraphEdge).filter(
        AppGraphEdge.organization_id == organization_id, AppGraphEdge.asset_id == asset_id)}
    added_edges = 0
    for edge in graph.get("edges") or []:
        key = row_key(edge)
        row = existing_edges.get(key)
        if row is None:
            if len(existing_edges) + added_edges >= MAX_EDGES_PER_ASSET:
                continue
            row = AppGraphEdge(organization_id=organization_id, asset_id=asset_id, edge_key=key,
                               rel=edge["rel"][:24], src=edge["src"][:560], dst=edge["dst"][:560],
                               src_key=node_key(edge["src"]), dst_key=node_key(edge["dst"]),
                               identity=str(edge.get("identity") or "")[:64],
                               detail=dict(edge.get("detail") or {}),
                               evidence_ids=list(edge.get("evidence_ids") or [])[:5],
                               seen=1, first_seen=now, last_seen=now)
            db.add(row)
            existing_edges[key] = row
            added_edges += 1
        elif row.last_seen is None or (now - row.last_seen).total_seconds() > 60:
            row.seen = int(row.seen or 1) + 1
            row.last_seen = now
    return {"nodes_added": added_nodes, "edges_added": added_edges}


def sync_asset_graph(db: Any, organization_id: int, asset: Any, cmap: Any, *, brain: Any = None,
                     live: Optional[Dict[str, Any]] = None, session_id: str = "") -> Dict[str, int]:
    """Fold this run's map, test status and live traffic into the asset's graph."""
    if not graph_enabled() or asset is None:
        return {}
    graph = build_graph(cmap, brain, live, session_id=session_id)
    return save_graph(db, int(organization_id), int(asset.id), graph)


# -- findings on nodes ---------------------------------------------------------------------

_FINDING_PATH = re.compile(r"(?:\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?"
                           r"(?:https?://[^\s/\"'<>]+)?(/[^\s?#\"'<>]*)", re.IGNORECASE)
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _finding_row(vuln: Any) -> Dict[str, Any]:
    meta = vuln.metadata_ if isinstance(getattr(vuln, "metadata_", None), dict) else {}
    detection = meta.get("agent_detection") if isinstance(meta.get("agent_detection"), dict) else {}
    severity = getattr(vuln.severity, "value", vuln.severity)
    status = getattr(vuln.status, "value", vuln.status)
    return {"id": int(vuln.id), "title": str(vuln.title or "")[:200],
            "severity": str(severity or "info").lower(), "status": str(status or "open"),
            "session_id": str(detection.get("session_id") or ""),
            "verification_level": str(vuln.verification_level or "")}


def match_finding(labels: Iterable[str], candidate_labels: Dict[str, str],
                  candidate_id: str, component: str) -> List[str]:
    """Graph labels a finding belongs to: the node holding its verified candidate,
    else the endpoint named in its affected component (method when given)."""
    if candidate_id and candidate_id in candidate_labels:
        return [candidate_labels[candidate_id]]
    by_shape: Dict[str, List[str]] = defaultdict(list)
    for label in labels:
        by_shape[_split_label(label)[1]].append(label)
    for match in _FINDING_PATH.finditer(str(component or "")[:1000]):
        method, path = (match.group(1) or "").upper(), match.group(2)
        if not path or path == "/" and not method:
            continue
        hits = by_shape.get(path_shape(path)) or []
        if method:
            exact = [label for label in hits if _split_label(label)[0] == method]
            hits = exact or hits
        if hits:
            return hits[:3]
    return []


def findings_by_node(db: Any, asset_id: int, nodes: Dict[str, Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Saved findings on this asset (the caller has checked org access), keyed by
    the graph node they were found on. False positives are left out; resolved
    ones stay, marked by status."""
    from app.models.vulnerability import Vulnerability, VulnerabilityStatus

    candidate_labels = {str(c.get("id")): label for label, node in nodes.items()
                        for c in node.get("candidates") or [] if isinstance(c, dict) and c.get("id")}
    rows = (db.query(Vulnerability)
            .filter(Vulnerability.asset_id == asset_id,
                    Vulnerability.status != VulnerabilityStatus.FALSE_POSITIVE)
            .order_by(Vulnerability.id.desc()).limit(500).all())
    out: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for vuln in rows:
        meta = vuln.metadata_ if isinstance(vuln.metadata_, dict) else {}
        trace = meta.get("trace") if isinstance(meta.get("trace"), dict) else {}
        for label in match_finding(nodes.keys(), candidate_labels,
                                   str(trace.get("candidate_id") or ""),
                                   str(vuln.affected_component or "")):
            out[label].append(_finding_row(vuln))
    for label in out:
        out[label].sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"])
                                       if f["severity"] in SEVERITY_ORDER else 9, -f["id"]))
    return dict(out)


# -- the agent's view ----------------------------------------------------------------------

def current_graph(manager: Any, *, use_db: bool = True) -> Dict[str, Any]:
    """This run's graph plus what earlier runs stored for the host (cached briefly)."""
    from app.services.agent.tools import current_organization_id, current_session_id

    session_id = str(current_session_id.get() or "")
    cmap = getattr(manager, "_capability_map", None) or {}
    brain = getattr(manager, "_engagement_brain", None) or {}
    live = getattr(manager, "_app_graph_live", None)
    live_snapshot = live.snapshot() if isinstance(live, LiveGraph) else None
    prior_nodes: Dict[str, Dict[str, Any]] = {}
    prior_edges: List[Dict[str, Any]] = []
    org_id = current_organization_id.get()
    host = _host((cmap.get("target") or cmap.get("scope") or getattr(manager, "_fallback_target", ""))
                 if isinstance(cmap, dict) else "")
    if use_db and org_id and host:
        cache = getattr(manager, "_app_graph_prior", None)
        if isinstance(cache, dict) and cache.get("host") == host and \
                time.monotonic() - float(cache.get("at") or 0) < FACT_CACHE_SECONDS:
            prior_nodes, prior_edges = cache["nodes"], cache["edges"]
        else:
            try:
                from app.db.database import SessionLocal
                from app.services.sitemap_service import find_asset_for_host

                with SessionLocal() as db:
                    asset = find_asset_for_host(db, int(org_id), host)
                    if asset is not None:
                        prior_nodes, prior_edges = load_asset_graph(db, int(org_id), int(asset.id))
            except Exception:
                logger.debug("app graph load failed", exc_info=True)
            try:
                manager._app_graph_prior = {"host": host, "at": time.monotonic(),
                                            "nodes": prior_nodes, "edges": prior_edges}
            except Exception:
                pass
    return build_graph(cmap, brain, live_snapshot, prior_nodes, prior_edges, session_id=session_id)


def graph_facts(manager: Any) -> List[Dict[str, Any]]:
    """Hunt facts from the application graph. Never raises."""
    if not graph_enabled():
        return []
    try:
        from app.services.agent.tools import current_session_id

        return facts_from_graph(current_graph(manager),
                                session_id=str(current_session_id.get() or ""))
    except Exception:
        logger.debug("app graph facts failed", exc_info=True)
        return []


def graph_neighborhood(manager: Any, target: str) -> str:
    if not graph_enabled():
        return ""
    try:
        return neighborhood(current_graph(manager), target)
    except Exception:
        logger.debug("app graph neighborhood failed", exc_info=True)
        return ""


def graph_summary(graph: Dict[str, Any]) -> Dict[str, Any]:
    """Counts and facts for run.json."""
    edges = graph.get("edges") or []
    by_rel: Dict[str, int] = defaultdict(int)
    for edge in edges:
        by_rel[edge.get("rel", "")] += 1
    nodes = graph.get("nodes") or {}
    return {"nodes": len(nodes), "edges": len(edges), "edges_by_relation": dict(by_rel),
            "nodes_with_tests": sum(1 for n in nodes.values() if n.get("tests")),
            "facts": [f["summary"] for f in facts_from_graph(graph)]}


SYNC_EVERY_SECONDS = 120.0


def sync_for_run(manager: Any, organization_id: Any, session_id: str, cmap: Any, brain: Any,
                 *, force: bool = False) -> Dict[str, int]:
    """Save this run's graph (test results arrive after the crawl). Throttled
    per manager unless forced; own DB session; never raises."""
    if not graph_enabled() or not organization_id or not isinstance(cmap, dict) or not cmap:
        return {}
    now = time.monotonic()
    last = float(getattr(manager, "_app_graph_synced_at", 0.0) or 0.0)
    if not force and now - last < SYNC_EVERY_SECONDS:
        return {}
    try:
        manager._app_graph_synced_at = now
    except Exception:
        pass
    host = _host(cmap.get("target") or cmap.get("scope") or "")
    if not host:
        return {}
    live = getattr(manager, "_app_graph_live", None)
    try:
        from app.db.database import SessionLocal
        from app.services.sitemap_service import find_asset_for_host

        with SessionLocal() as db:
            asset = find_asset_for_host(db, int(organization_id), host)
            if asset is None:
                return {}
            result = sync_asset_graph(db, int(organization_id), asset, cmap, brain=brain,
                                      live=live.snapshot() if isinstance(live, LiveGraph) else None,
                                      session_id=session_id)
            db.commit()
        try:
            manager._app_graph_prior = None  # reload on the next read
        except Exception:
            pass
        return result
    except Exception:
        logger.warning("app graph sync failed", exc_info=True)
        return {}
