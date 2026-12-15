"""Producer-consumer object flow across actors, from recorded traffic (g1).

``object_flow(store, host)`` reads this session's recorded exchanges for a
host in time order and looks for object ids that one route *produced* (a
2xx response: JSON id fields or a ``Location`` header) and another route
*consumed* (path segment, query or body parameter). Exchanges are grouped by
actor (``traffic_analyzers.record_actor``: the identity label, or a keyed
fingerprint of the credential headers), so each lead says who produced the
id and who used it.

Leads, best first:

* ``cross_actor_2xx_overlap``: an actor other than the producer used the id
  and got a 2xx. The likeliest broken object-level authorization: confirm
  ownership, then ``diff_identity`` the producer's and the other actor's
  exchanges.
* ``cross_actor_untested``: only the producer used the id successfully and
  other actors were seen in the run but never tried it.
* ``same_actor``: one actor only; a second identity is needed.

A response that only echoes an id its own request carried does not count as
producing it.

A consumer route that changes state (not GET/HEAD/OPTIONS) is flagged
``state_changing``: replay it only on an object created for the test.

Values are compared as keyed hashes in memory and never returned: a lead
names the routes, the producer field, the consumer location, the id type,
the actors and sample evidence ids. Id classification and JSON walking are
``value_flow.py``'s; secret-looking keys (token, password, session, key ...)
are never followed. Read-only, capped (2000 exchanges, 4000 ids, 24 ids per
response).

Idea from ARTEX (traffic/producer_consumer.go); independent implementation.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Any, Dict, List, Set, Tuple
from urllib.parse import parse_qsl, urlsplit

from app.services.agent import traffic_analyzers as ta
from app.services.agent.value_flow import _ID_KEY, _ID_NAME, _NOISE_NAMES, _walk_json, value_type

DEFAULT_LIMIT = 30
MAX_LIMIT = 100
MAX_TRACKED = 4000
MAX_PER_RESPONSE = 24
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_SECRET_KEY = re.compile(r"pass|secret|token|jwt|cookie|session|api_?key|apikey|csrf|xsrf|nonce|"
                         r"signature|hash|otp|credential|authoriz", re.I)
_RANK = {"cross_actor_2xx_overlap": 0, "cross_actor_untested": 1, "same_actor": 2}


def _secret_key(name: str) -> bool:
    return bool(_SECRET_KEY.search(str(name or "")))


def _id_value(value: Any, *, named_id: bool) -> str:
    """The id type of a candidate value, or "" (short numbers only under an id name)."""
    kind = value_type(value)
    if not kind:
        return ""
    text = str(value).strip()
    if kind == "numeric_id":
        if not named_id or text in ("0", "1") or len(text) > 18:
            return ""
    if "." in text or " " in text:
        return ""
    return kind


def state_changing(route: str) -> bool:
    return route.split(" ", 1)[0].upper() not in _SAFE_METHODS


def object_flow(store: Any, host: str, *, limit: int = DEFAULT_LIMIT) -> Dict[str, Any]:
    name = ta.normalize_host(host)
    if not name:
        return {"ok": False, "error": "host is required: a bare host, host:port or URL"}
    limit = max(1, min(int(limit or DEFAULT_LIMIT), MAX_LIMIT))
    key = secrets.token_bytes(16)

    def digest(value: Any) -> str:
        return hmac.new(key, str(value).strip().lower().encode(), hashlib.sha256).hexdigest()[:24]

    exchanges, stats = ta.iter_exchanges(store, name, oldest_first=True)
    rows: List[Dict[str, Any]] = []
    actors: Set[str] = set()
    for row, record in exchanges:
        request, response = ta.parts_of(record)
        method = str(request.get("method") or row["method"] or "GET").upper()[:16]
        url = str(request.get("url") or row["url"] or "")
        status = response.get("status") if isinstance(response.get("status"), int) else row["status"]
        actor = ta.record_actor(record)
        actors.add(actor)
        rows.append({"id": row["id"], "route": f"{method} {ta.template_path(ta.url_path(url))}",
                     "url": url, "status": status if isinstance(status, int) else 0,
                     "actor": actor, "request": request, "response": response})

    # 1. producers: ids in 2xx responses (JSON id fields, Location header)
    produced: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        if not 200 <= r["status"] < 300 or len(produced) >= MAX_TRACKED:
            continue
        found = 0
        # An id the request itself carried is echoed, not produced.
        sent = (r["url"] + "\n" + ta.request_text(r["request"], 64 * 1024)).lower()

        def add(value: Any, kind: str, field: str) -> None:
            nonlocal found
            if found >= MAX_PER_RESPONSE or len(produced) >= MAX_TRACKED:
                return
            if str(value).strip().lower() in sent:
                return
            entries = produced.setdefault(digest(value), [])
            if any(e["route"] == r["route"] and e["actor"] == r["actor"] for e in entries):
                return
            entries.append({"route": r["route"], "actor": r["actor"], "field": field[:120],
                            "kind": kind, "sample": r["id"]})
            found += 1

        location = ta.lower_headers(r["response"].get("headers")).get("location", "")
        if location:
            try:
                for segment in (urlsplit(location).path or "").split("/"):
                    kind = _id_value(segment, named_id=True) if segment else ""
                    if kind:
                        add(segment, kind, "header.Location")
            except ValueError:
                pass
        text, _complete = ta.response_text(r["response"])
        data = ta.json_object(text)
        if data is not None:
            for field, leaf_key, value in _walk_json(data):
                if _secret_key(field):
                    continue
                kind = _id_value(value, named_id=bool(_ID_KEY.search(leaf_key)))
                if kind and (_ID_KEY.search(leaf_key) or kind in ("uuid", "hex_id")):
                    add(value, kind, field)

    # 2. consumers: tracked ids sent in a later (or other) request
    consumed: List[Tuple[str, Dict[str, Any], str]] = []

    def consider(r: Dict[str, Any], location: str, value: Any, named: bool) -> None:
        if not _id_value(value, named_id=named):
            return
        hashed = digest(value)
        if hashed in produced:
            consumed.append((hashed, r, location))

    for r in rows:
        try:
            parts = urlsplit(r["url"])
        except ValueError:
            continue
        for segment in (parts.path or "").split("/"):
            if segment:
                consider(r, "path", segment, True)
        for qname, value in parse_qsl(parts.query, keep_blank_values=False)[:50]:
            if _secret_key(qname) or _NOISE_NAMES.match(qname):
                continue
            consider(r, "query:" + qname[:64], value, bool(_ID_NAME.search(qname)))
        body = ta.request_text(r["request"], 64 * 1024)
        if not body:
            continue
        data = ta.json_object(body)
        if data is not None:
            for field, leaf_key, value in _walk_json(data):
                if _secret_key(field):
                    continue
                consider(r, "body:" + field[:64], value, bool(_ID_NAME.search(leaf_key)))
        elif "=" in body:
            for fname, value in parse_qsl(body, keep_blank_values=False)[:50]:
                if _secret_key(fname) or _NOISE_NAMES.match(fname):
                    continue
                consider(r, "body:" + fname[:64], value, bool(_ID_NAME.search(fname)))

    # 3. aggregate per (producer route, field, consumer route, location, producer actor)
    leads: Dict[tuple, Dict[str, Any]] = {}
    for hashed, r, location in consumed:
        for p in produced[hashed]:
            if p["sample"] == r["id"]:
                continue
            k = (p["route"], p["field"], r["route"], location, p["actor"])
            lead = leads.get(k)
            if lead is None:
                lead = leads[k] = {"producer": p, "consumer_route": r["route"],
                                   "location": location, "consumer_actors": set(),
                                   "statuses": set(), "consumer_sample": r["id"],
                                   "cross_sample": "", "cross_2xx": False, "same_2xx": False}
            lead["consumer_actors"].add(r["actor"])
            if r["status"]:
                lead["statuses"].add(r["status"])
            if 200 <= r["status"] < 300:
                if r["actor"] != p["actor"]:
                    lead["cross_2xx"] = True
                    lead["cross_sample"] = lead["cross_sample"] or r["id"]
                else:
                    lead["same_2xx"] = True
    out: List[Dict[str, Any]] = []
    for lead in leads.values():
        p = lead["producer"]
        untested = sorted(a for a in actors if a != p["actor"] and a not in lead["consumer_actors"])
        mutates = state_changing(lead["consumer_route"])
        if lead["cross_2xx"]:
            kind = "cross_actor_2xx_overlap"
            step = ("Confirm the object belongs to the producer actor, then diff_identity "
                    "producer_sample_id against consumer_sample_id.")
        elif untested and lead["same_2xx"]:
            kind = "cross_actor_untested"
            step = ("Replay consumer_sample_id with the id from producer_sample_id as one of "
                    "untested_actors, then diff_identity the two responses.")
        else:
            kind = "same_actor"
            step = ("Only one actor used this id. Register or log in a second test identity "
                    "and replay consumer_sample_id as that identity.")
        if mutates:
            step += " The consumer changes state: replay it only on an object created for this test."
        out.append({
            "kind": kind, "producer_route": p["route"], "producer_field": p["field"],
            "id_type": p["kind"], "consumer_route": lead["consumer_route"],
            "consumer_location": lead["location"], "producer_actor": p["actor"],
            "consumer_actors": sorted(lead["consumer_actors"])[:10],
            "untested_actors": untested[:10], "statuses": sorted(lead["statuses"])[:10],
            "state_changing": mutates, "producer_sample_id": p["sample"],
            "consumer_sample_id": lead["cross_sample"] or lead["consumer_sample"],
            "next_step": step,
        })
    out.sort(key=lambda c: (_RANK[c["kind"]], not c["state_changing"], c["consumer_route"],
                            c["producer_route"], c["producer_field"], c["producer_actor"]))
    counts: Dict[str, int] = {}
    for lead in out:
        counts[lead["kind"]] = counts.get(lead["kind"], 0) + 1
    return {
        "ok": True, "host": name, "scanned": stats["scanned"],
        "scan_truncated": stats["scan_truncated"], "unreadable": stats["unreadable"],
        "observed_actors": sorted(actors)[:20], "tracked_ids": len(produced),
        "lead_count": len(out), "counts": counts, "truncated": len(out) > limit,
        "leads": out[:limit],
        "note": ("Leads, not findings: nothing here knows who owns an object. An actor is a "
                 "distinct identity label or set of credential headers; two actors can be one "
                 "user. Id values are never returned."),
    }


__all__ = ["object_flow", "state_changing"]
