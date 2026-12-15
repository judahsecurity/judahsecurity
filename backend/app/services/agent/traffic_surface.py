"""Route inventory of one host from recorded traffic (g1, T18).

``traffic_surface(store, host)`` groups this session's recorded exchanges for
a host (and its subdomains) by method and route template, and reports per
route: how often it was seen, status codes, response content types, query
and body parameter names, credential header names, the actors that called
it and a sample exchange id. Per host it also lists the host's methods,
statuses and content types.

It sends no traffic and returns no values: parameter names, header names and
codes only. ``coverage_from_traffic.py`` answers a different question (which
coverage cells the recorded traffic already settles); this is the inventory.

Idea from ARTEX (traffic/surface.go); independent implementation.
"""

from __future__ import annotations

from typing import Any, Dict

from app.services.agent import traffic_analyzers as ta

DEFAULT_LIMIT = 50
MAX_LIMIT = 200
MAX_PARAMS = 32


def traffic_surface(store: Any, host: str, *, limit: int = DEFAULT_LIMIT) -> Dict[str, Any]:
    name = ta.normalize_host(host)
    if not name:
        return {"ok": False, "error": "host is required: a bare host, host:port or URL"}
    limit = max(1, min(int(limit or DEFAULT_LIMIT), MAX_LIMIT))
    exchanges, stats = ta.iter_exchanges(store, name)
    routes: Dict[tuple, Dict[str, Any]] = {}
    hosts: Dict[str, Dict[str, set]] = {}
    for row, record in exchanges:
        request, response = ta.parts_of(record)
        method = str(request.get("method") or row["method"] or "GET").upper()[:16]
        url = str(request.get("url") or row["url"] or "")
        template = ta.template_path(ta.url_path(url))
        key = (row["host"], method, template)
        acc = routes.get(key)
        if acc is None:
            acc = routes[key] = {"host": row["host"], "method": method, "template": template,
                                 "count": 0, "statuses": set(), "content_types": set(),
                                 "query_params": set(), "body_params": set(),
                                 "auth_headers": set(), "actors": set(), "sources": set(),
                                 "sample_id": row["id"]}
        acc["count"] += 1
        status = response.get("status") if isinstance(response.get("status"), int) else row["status"]
        if isinstance(status, int) and status > 0:
            acc["statuses"].add(status)
        ctype = ta.content_type(response.get("headers"))
        if ctype:
            acc["content_types"].add(ctype)
        for param in ta.query_names(url):
            if len(acc["query_params"]) < MAX_PARAMS:
                acc["query_params"].add(param[:128])
        for param in ta.body_names(request, ta.request_text(request, 64 * 1024)):
            if len(acc["body_params"]) < MAX_PARAMS:
                acc["body_params"].add(param)
        req_headers = ta.header_names(request.get("headers"))
        for lower, original in req_headers.items():
            if lower in ta.CRED_HEADERS:
                acc["auth_headers"].add(lower)
        acc["actors"].add(ta.record_actor(record))
        source = str(row.get("test_type") or row.get("source") or "")
        if source:
            acc["sources"].add(source[:40])
        per_host = hosts.setdefault(row["host"], {"methods": set(), "statuses": set(),
                                                  "content_types": set()})
        per_host["methods"].add(method)
        if isinstance(status, int) and status > 0:
            per_host["statuses"].add(status)
        if ctype:
            per_host["content_types"].add(ctype)
    ordered = sorted(routes.values(), key=lambda r: (-r["count"], r["host"], r["template"],
                                                     r["method"]))
    out_routes = []
    for acc in ordered[:limit]:
        out_routes.append({
            "host": acc["host"], "method": acc["method"], "template": acc["template"],
            "count": acc["count"], "statuses": ta.sorted_capped(acc["statuses"], 16),
            "content_types": ta.sorted_capped(acc["content_types"], 8),
            "query_params": ta.sorted_capped(acc["query_params"], MAX_PARAMS),
            "body_params": ta.sorted_capped(acc["body_params"], MAX_PARAMS),
            "auth_headers": ta.sorted_capped(acc["auth_headers"], 8),
            "actors": ta.sorted_capped(acc["actors"], 8),
            "sources": ta.sorted_capped(acc["sources"], 6),
            "sample_id": acc["sample_id"],
        })
    return {
        "ok": True, "host": name, "scanned": stats["scanned"],
        "scan_truncated": stats["scan_truncated"], "unreadable": stats["unreadable"],
        "route_count": len(routes), "routes_truncated": len(routes) > limit,
        "hosts": {h: {"methods": ta.sorted_capped(v["methods"], 16),
                      "statuses": ta.sorted_capped(v["statuses"], 32),
                      "content_types": ta.sorted_capped(v["content_types"], 16)}
                  for h, v in sorted(hosts.items())[:20]},
        "routes": out_routes,
        "note": ("Names, codes and types from recorded traffic only; no values. Read a "
                 "sample with read_evidence(sample_id)."),
    }


__all__ = ["traffic_surface"]
