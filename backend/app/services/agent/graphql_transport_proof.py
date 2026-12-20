"""GraphQL subscriptions and persisted queries (parity w1).

``test_graphql_transport`` sends one bounded, read-only sequence and records a
``graphql_transport_probe`` receipt. Three modes:

* ``subscription`` (authorization, proof kind ``graphql_subscription_authz``):
  a ``subscription`` document naming the owner's object is subscribed over
  WebSocket (``graphql-transport-ws`` or the older ``graphql-ws`` protocol) as
  the owner (control: the owner's own events arrive), as the actor and
  anonymously. Proven when the actor receives the owner's private data at the
  same place in the event (the owner's principal id or a value of 8+
  characters, as ``authz_replay_proof``), and the anonymous subscription gets
  none. Only ``connection_init``, one ``subscribe``/``start`` and nothing else
  is sent; mutations are refused; frames are read for a bounded window.
* ``apq`` (graphql_persisted_query, ``graphql_apq_bypass``): Automatic
  Persisted Queries registration used to run a query the server refuses ad
  hoc. A fresh, never-seen read-only document is sent ad hoc (must be refused
  by a persisted-only rule), an unknown hash is asked for (control: the APQ
  protocol answers "not found"), then the document is registered with its
  sha256 hash and finally run by hash alone. Proven when the ad hoc form is
  refused as not persisted while registration and the hash-only call run it.
* ``persisted_authz`` (authorization, ``graphql_persisted_authz``): one
  read-only operation in its persisted form (an APQ hash bound to the ad hoc
  document, or an allowlisted ``id`` / ``documentId``) and its ad hoc form,
  alternated twice as one identity. Proven when one form returns the field at
  ``data_path`` both times and the other form returns nothing there both
  times: per-operation authorization differs between the forms.

``receipt_check`` re-derives each verdict from the stored exchanges only. The
scripted verifier repeats the sequence with fresh values (subscription id,
APQ alias and hash) and confirms only through the hunter + verifier pair.
Read-only throughout (queries and subscriptions), so there is nothing to
clean up; severity is capped at high.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.services.agent import class_proof_common as common

logger = logging.getLogger(__name__)

TOOL_NAME = "test_graphql_transport"
PROBE_KIND = "graphql_transport_probe"
TEST_TYPE = "graphql"
MODE_SUBSCRIPTION = "subscription"
MODE_APQ = "apq"
MODE_PERSISTED_AUTHZ = "persisted_authz"
# mode -> (vulnerability class, proof kind)
MODES = {
    MODE_SUBSCRIPTION: ("authorization", "graphql_subscription_authz"),
    MODE_APQ: ("graphql_persisted_query", "graphql_apq_bypass"),
    MODE_PERSISTED_AUTHZ: ("authorization", "graphql_persisted_authz"),
}
PROOF_KINDS = {kind: mode for mode, (_cls, kind) in MODES.items()}
PROOF_BASIS = "graphql_transport_differential"
PROTOCOLS = ("graphql-transport-ws", "graphql-ws")
ID_FIELDS = ("apq", "id", "documentId")
SUBSCRIPTION_STEPS = ("owner", "actor", "anonymous")
APQ_STEPS = ("adhoc", "unknown_hash", "register", "by_hash")
AUTHZ_STEPS = ("adhoc_1", "persisted_1", "adhoc_2", "persisted_2")
PERSISTED_ONLY = re.compile(
    r"persisted[ _-]?quer(?:y|ies)[ _-]?(?:only|required|not[ _-]?(?:allowed|supported))|"
    r"only (?:allow-?listed|safe-?listed|white-?listed|persisted|registered|trusted) "
    r"(?:persisted )?(?:quer(?:y|ies)|operations?|documents?)|"
    r"(?:query|operation|document) (?:is )?not (?:in the )?(?:allow-?list|safe-?list|white-?list)|"
    r"PERSISTED_QUERY_(?:REQUIRED|ONLY)|unknown operation|arbitrary quer(?:y|ies) (?:are )?not allowed",
    re.I)
NOT_FOUND = re.compile(r"PersistedQueryNotFound|PERSISTED_QUERY_NOT_FOUND|persisted query not found",
                       re.I)
_OP = re.compile(r"^\s*(query|subscription|mutation)\b\s*([A-Za-z_]\w*)?", re.I)
_SKIP_HEADERS = frozenset({"host", "content-length", "cookie", "authorization", "connection",
                           "accept-encoding", "transfer-encoding", "proxy-authorization",
                           "x-api-key", "x-auth-token", "x-aegis-verify", "content-type"})


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_GRAPHQL_TRANSPORT_PROOF", False))


def sha256(document: str) -> str:
    return hashlib.sha256(common.text(document).encode()).hexdigest()


def operation_type(document: str) -> str:
    text = common.text(document).lstrip()
    if text.startswith("{"):
        return "query"
    match = _OP.match(text)
    return match.group(1).lower() if match else ""


def _read_only(document: str, wanted: Tuple[str, ...]) -> bool:
    text = common.text(document)
    if not text.strip() or len(text) > 4000 or text.count("{") != text.count("}"):
        return False
    # One operation, of the wanted type; no mutation anywhere in the document.
    ops = re.findall(r"(?:^|[}\s])(query|mutation|subscription)\b", text, re.I)
    return operation_type(text) in wanted and not any(o.lower() == "mutation" for o in ops) \
        and len(ops) <= 1


# -- parameters ---------------------------------------------------------------------------

def _url(value: Any, schemes: Tuple[str, ...]) -> str:
    url = common.text(value).strip()
    parts = urlsplit(url)
    return url if parts.scheme in schemes and parts.netloc else ""


def _variables(raw: Any) -> Optional[Dict[str, Any]]:
    if raw in (None, ""):
        return {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    if not isinstance(raw, dict) or len(json.dumps(raw)) > 2000:
        return None
    return raw


def normalize_params(raw: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    mode = common.text(raw.get("mode")).strip().lower()
    mode = {"subscribe": MODE_SUBSCRIPTION, "subscriptions": MODE_SUBSCRIPTION,
            "persisted": MODE_APQ, "apq_bypass": MODE_APQ, "allowlist": MODE_APQ,
            "persisted_authorization": MODE_PERSISTED_AUTHZ}.get(mode, mode)
    if mode not in MODES:
        return None, "mode must be 'subscription', 'apq' or 'persisted_authz'"
    headers = {}
    for key, value in list((raw.get("headers") or {}).items())[:12] if isinstance(
            raw.get("headers"), dict) else []:
        name = common.text(key).strip()
        if name and name.lower() not in _SKIP_HEADERS and len(name) <= 64:
            headers[name] = common.text(value)[:300]
    variables = _variables(raw.get("variables"))
    if variables is None:
        return None, "variables must be a small JSON object"
    params: Dict[str, Any] = {"mode": mode, "headers": headers, "variables": variables}
    if mode == MODE_SUBSCRIPTION:
        url = _url(raw.get("url"), ("ws", "wss", "http", "https"))
        if not url:
            return None, "url must be the GraphQL WebSocket endpoint (ws(s):// or http(s)://)"
        protocol = common.text(raw.get("protocol")).strip() or PROTOCOLS[0]
        if protocol not in PROTOCOLS:
            return None, "protocol must be graphql-transport-ws or graphql-ws"
        query = common.text(raw.get("query") or raw.get("subscription")).strip()
        if not _read_only(query, ("subscription",)):
            return None, "query must be one subscription document (no mutation)"
        owner = common.text(raw.get("owner")).strip()
        actor = common.text(raw.get("actor")).strip()
        if not owner or not actor or owner == actor or {owner, actor} & {"anonymous", "legacy"}:
            return None, "owner and actor must be two distinct registered identities"
        params.update(url=url, protocol=protocol, query=query, owner=owner, actor=actor)
        return params, ""
    url = _url(raw.get("url"), ("http", "https"))
    if not url:
        return None, "url must be the absolute http(s) GraphQL endpoint"
    identity = common.text(raw.get("identity")).strip() or "anonymous"
    if identity == "legacy":
        return None, "identity must be a registered test identity or anonymous"
    params.update(url=url, identity=identity)
    if mode == MODE_APQ:
        selection = common.text(raw.get("selection") or raw.get("query")).strip()
        if selection.lower().startswith(("query", "{")):
            inner = re.match(r"^\s*(?:query\b[^{]*)?\{(.*)\}\s*$", selection, re.S)
            selection = inner.group(1).strip() if inner else ""
        if (not selection or len(selection) > 600 or selection.count("{") != selection.count("}")
                or not re.match(r"^[A-Za-z_]\w*", selection)
                or re.search(r"\b(?:mutation|subscription)\b", selection, re.I)):
            return None, "selection must be one read-only field selection, e.g. 'me { id }'"
        params.update(selection=selection)
        return params, ""
    query = common.text(raw.get("query")).strip()
    if not _read_only(query, ("query",)):
        return None, "query must be one read-only query document"
    id_field = common.text(raw.get("persisted_id_field") or "apq").strip()
    if id_field not in ID_FIELDS:
        return None, "persisted_id_field must be apq, id or documentId"
    persisted_id = common.text(raw.get("persisted_id")).strip()
    if id_field == "apq":
        persisted_id = persisted_id.lower() or sha256(query)
        if persisted_id != sha256(query):
            return None, "an APQ persisted_id must be the sha256 of the query (it is checked)"
    elif not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", persisted_id or "-"):
        return None, "persisted_id must be the observed persisted operation id"
    data_path = common.text(raw.get("data_path")).strip()
    if not re.fullmatch(r"[A-Za-z_]\w{0,63}(?:\.[A-Za-z_0-9]\w{0,63}){0,6}", data_path):
        return None, "data_path must be the dotted path inside data (e.g. report.secret)"
    params.update(query=query, id_field=id_field, persisted_id=persisted_id, data_path=data_path)
    return params, ""


# -- documents and frames ------------------------------------------------------------------

def subscribe_messages(params: Dict[str, Any], sub_id: str) -> List[str]:
    init = json.dumps({"type": "connection_init", "payload": {}})
    body = {"query": params["query"], "variables": params.get("variables") or {}}
    kind = "subscribe" if params["protocol"] == "graphql-transport-ws" else "start"
    return [init, json.dumps({"id": sub_id, "type": kind, "payload": body})]


def _frames(item: Optional[Dict[str, Any]], direction: str) -> List[Dict[str, Any]]:
    ws = ((item or {}).get("payload") or {}).get("websocket") or {}
    return [f for f in ws.get("frames") or [] if isinstance(f, dict) and f.get("direction") == direction]


def _messages(item: Optional[Dict[str, Any]], direction: str) -> List[Tuple[str, Any]]:
    out = []
    for frame in _frames(item, direction):
        raw = common.text(frame.get("payload"))
        data = common.json_value(raw)
        if isinstance(data, dict):
            out.append((raw, data))
    return out


def event_data(item: Optional[Dict[str, Any]]) -> List[Tuple[str, Any]]:
    """(raw frame, data) of each subscription event the server sent."""
    return [(raw, (msg.get("payload") or {}).get("data"))
            for raw, msg in _messages(item, "received")
            if msg.get("type") in ("next", "data") and isinstance(msg.get("payload"), dict)
            and (msg.get("payload") or {}).get("data") is not None]


def apq_body(document: Optional[str], digest: str = "", *, id_field: str = "apq",
             persisted_id: str = "", variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    if document is not None:
        body["query"] = document
    if variables:
        body["variables"] = variables
    if id_field == "apq" and digest:
        body["extensions"] = {"persistedQuery": {"version": 1, "sha256Hash": digest}}
    elif id_field in ("id", "documentId") and persisted_id:
        body[id_field] = persisted_id
    return body


def _get(data: Any, path: str) -> Any:
    value = data
    for part in path.split("."):
        if isinstance(value, dict) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def _request_json(item: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    data = common.json_value(common.exchange(item)[0].get("body"))
    return data if isinstance(data, dict) else {}


def _response_json(item: Optional[Dict[str, Any]]) -> Any:
    return common.json_value(common.body(common.exchange(item)[1]))


# -- receipt check (pure, from the stored exchanges) --------------------------------------

def receipt_ids(payload: Any) -> List[str]:
    steps = (payload or {}).get("steps") if isinstance((payload or {}).get("steps"), dict) else {}
    return [str(v) for v in steps.values() if v]


def _rows(store: Any, payload: Dict[str, Any], names: Tuple[str, ...]):
    steps = payload.get("steps") if isinstance(payload.get("steps"), dict) else {}
    rows = {name: common.row(store, steps.get(name)) for name in names}
    missing = [n for n, r in rows.items() if r is None]
    if missing:
        return None, "Recorded exchanges are missing: " + ", ".join(missing)
    if len({r["id"] for r in rows.values()}) != len(rows) or not common.ordered(
            [rows[n] for n in names]):
        return None, "Each step needs its own recorded exchange, in sequence"
    return rows, ""


def _check_subscription(store: Any, payload: Dict[str, Any]) -> Tuple[bool, str]:
    from app.services.agent.authz_replay_proof import private_leaks
    from app.services.agent.cswsh_proof import _upgraded, http_url

    rows, why = _rows(store, payload, SUBSCRIPTION_STEPS)
    if rows is None:
        return False, why
    owner, actor = common.text(payload.get("owner")), common.text(payload.get("actor"))
    if not owner or not actor or owner == actor or {owner, actor} & {"anonymous", "legacy"}:
        return False, "Two distinct registered identities are required"
    query = common.text(payload.get("query"))
    if not _read_only(query, ("subscription",)):
        return False, "The receipt must carry one subscription document"
    protocol = common.text(payload.get("protocol"))
    variables = payload.get("variables") or {}
    for name, item in rows.items():
        req, _resp = common.exchange(item)
        if (common.text(req.get("method")).upper() != "GET"
                or not common.same_target(common.text(req.get("url")), http_url(payload.get("url")))
                or common.header(req.get("headers"), "upgrade").lower() != "websocket"
                or common.header(req.get("headers"), "sec-websocket-protocol") != protocol):
            return False, f"The {name} step is not a {protocol} upgrade of the receipt's endpoint"
        sent = [m for _raw, m in _messages(item, "sent")]
        subscribes = [m for m in sent if m.get("type") in ("subscribe", "start")]
        if (len(subscribes) != 1 or any(m.get("type") not in ("connection_init", "subscribe", "start")
                                        for m in sent)):
            return False, f"The {name} step must send connection_init and one subscribe only"
        body = subscribes[0].get("payload") or {}
        if common.text(body.get("query")) != query or (body.get("variables") or {}) != variables:
            return False, f"The {name} step must subscribe with the receipt's document"
    if rows["owner"].get("identity") != owner or rows["actor"].get("identity") != actor:
        return False, "The owner and actor steps were not sent as those identities"
    anon_req, anon_resp = common.exchange(rows["anonymous"])
    if rows["anonymous"].get("identity") != "anonymous" or common.credential_headers(anon_req):
        return False, "The anonymous control must carry no credentials"
    owner_ok, owner_principal = common.verified_identity(common.exchange(rows["owner"])[0])
    actor_ok, actor_principal = common.verified_identity(common.exchange(rows["actor"])[0])
    if not owner_ok or not actor_ok or not owner_principal or not actor_principal:
        return False, "Verify both identities (check_test_identity) before subscribing"
    if owner_principal == actor_principal:
        return False, "Owner and actor sessions are the same principal"
    if not _upgraded(rows["owner"]) or not event_data(rows["owner"]):
        return False, "The owner's own subscription delivered no event (no control)"
    if not _upgraded(rows["actor"]):
        return False, "The actor's subscription was not upgraded"
    if event_data(rows["anonymous"]):
        return False, "The anonymous subscription also received events: not session-bound"
    owner_events = event_data(rows["owner"])
    actor_events = event_data(rows["actor"])
    if not actor_events:
        return False, "The actor's subscription received no event"
    exclude = ["\n".join(common.norm(f.get("payload")) for f in _frames(rows["actor"], "sent")),
               "\n".join(common.norm(f.get("payload")) for f in _frames(rows["anonymous"], "received"))
               + "\n" + common.response_text(anon_resp)]
    leaks = private_leaks(json.dumps(owner_events[0][1]), json.dumps(actor_events[0][1]),
                          owner_principal=owner_principal, actor_principal=actor_principal,
                          exclude_text=exclude)
    if not leaks:
        return False, "The actor's events carry none of the owner's private data"
    actor_text = "\n".join(common.norm(raw) for raw, _d in actor_events)
    owner_text = "\n".join(common.norm(raw) for raw, _d in owner_events)
    quotes = [common.norm(q) for q in payload.get("quotes") or [] if isinstance(q, str)]
    if not quotes or len(quotes) > 3:
        return False, "Quote the owner's data from the actor's events"
    literals = {json.dumps(v) for _p, v in leaks}
    for quote in quotes:
        if len(quote) < 8 or quote not in actor_text or quote not in owner_text:
            return False, "A quote is not in both the owner's and the actor's events"
        if any(quote in text for text in exclude):
            return False, "A quote is in a sent frame or the anonymous step"
    if not any(any(lit in q for lit in literals) for q in quotes):
        return False, "No quote carries a leaked private value"
    return True, ""


def _one_identity(rows: Dict[str, Any], payload: Dict[str, Any]) -> str:
    identity = common.text(payload.get("identity"))
    if {common.text(r.get("identity")) for r in rows.values()} != {identity} or identity == "legacy":
        return "One explicit identity must send the whole sequence"
    for item in rows.values():
        req, _ = common.exchange(item)
        if common.text(req.get("method")).upper() != "POST" or not common.same_target(
                common.text(req.get("url")), common.text(payload.get("url"))):
            return "Every request must be a POST to the receipt's endpoint"
    return ""


def _check_apq(store: Any, payload: Dict[str, Any]) -> Tuple[bool, str]:
    rows, why = _rows(store, payload, APQ_STEPS)
    if rows is None:
        return False, why
    why = _one_identity(rows, payload)
    if why:
        return False, why
    document = common.text(payload.get("document"))
    alias = common.text(payload.get("alias"))
    digest = sha256(document)
    if not _read_only(document, ("query",)) or not re.search(
            r"\b" + re.escape(alias) + r"\s*:", document) or not re.fullmatch(r"pq[0-9a-f]{6,}", alias):
        return False, "The receipt's document must be a read-only query under its fresh alias"
    bodies = {name: _request_json(rows[name]) for name in APQ_STEPS}
    if bodies["adhoc"].get("query") != document or "extensions" in bodies["adhoc"]:
        return False, "The ad hoc step must send the document alone"
    unknown = (((bodies["unknown_hash"].get("extensions") or {}).get("persistedQuery") or {})
               .get("sha256Hash"))
    if "query" in bodies["unknown_hash"] or not unknown or unknown == digest:
        return False, "The unknown-hash control must send another hash and no document"
    registered = (((bodies["register"].get("extensions") or {}).get("persistedQuery") or {})
                  .get("sha256Hash"))
    if bodies["register"].get("query") != document or registered != digest:
        return False, "The registration must send the document with its own sha256 hash"
    by_hash = (((bodies["by_hash"].get("extensions") or {}).get("persistedQuery") or {})
               .get("sha256Hash"))
    if "query" in bodies["by_hash"] or by_hash != digest:
        return False, "The hash-only step must send the document's hash alone"
    adhoc_text = common.response_text(common.exchange(rows["adhoc"])[1])
    if _get(_response_json(rows["adhoc"]), f"data.{alias}") is not None:
        return False, "The ad hoc document ran: no persisted-only rule to bypass"
    refusal = PERSISTED_ONLY.search(adhoc_text)
    if not refusal:
        return False, "The ad hoc refusal does not say only persisted queries are allowed"
    if not NOT_FOUND.search(common.response_text(common.exchange(rows["unknown_hash"])[1])):
        return False, "The unknown hash was not answered as an unknown persisted query"
    for name in ("register", "by_hash"):
        resp = common.exchange(rows[name])[1]
        if not common.ok(resp) or _get(_response_json(rows[name]), f"data.{alias}") is None:
            return False, f"The {name} step did not run the document"
        if PERSISTED_ONLY.search(common.response_text(resp)):
            return False, f"The {name} step was refused as not persisted"
    quotes = [common.norm(q) for q in payload.get("quotes") or [] if isinstance(q, str)]
    if not quotes or len(quotes) > 3:
        return False, "Quote the persisted-only refusal and the registered document's result"
    requests_text = "\n".join(common.request_text(common.exchange(r)[0]) for r in rows.values())
    register_text = common.response_text(common.exchange(rows["register"])[1])
    hash_text = common.response_text(common.exchange(rows["by_hash"])[1])
    refusal_quotes = [q for q in quotes if PERSISTED_ONLY.search(q)]
    result_quotes = [q for q in quotes if q not in refusal_quotes]
    if not refusal_quotes or not result_quotes:
        return False, "Quote both the persisted-only refusal and a result of the registered document"
    for quote in refusal_quotes:
        if quote not in adhoc_text or quote in register_text:
            return False, "The refusal quote is not from the ad hoc response alone"
    for quote in result_quotes:
        if (len(quote) < 8 or f'"{alias}"' not in quote or quote in requests_text
                or not (quote in register_text or quote in hash_text)):
            return False, "A result quote must name the fresh alias in a registered run's response"
    return True, ""


def _check_persisted_authz(store: Any, payload: Dict[str, Any]) -> Tuple[bool, str]:
    rows, why = _rows(store, payload, AUTHZ_STEPS)
    if rows is None:
        return False, why
    why = _one_identity(rows, payload)
    if why:
        return False, why
    query = common.text(payload.get("query"))
    id_field = common.text(payload.get("id_field"))
    persisted_id = common.text(payload.get("persisted_id"))
    path = common.text(payload.get("data_path"))
    variables = payload.get("variables") or {}
    if not _read_only(query, ("query",)) or id_field not in ID_FIELDS or not path:
        return False, "The receipt must carry a read-only query, its persisted form and data_path"
    if id_field == "apq" and persisted_id != sha256(query):
        return False, "The APQ hash is not the sha256 of the ad hoc document"
    for name in AUTHZ_STEPS:
        body = _request_json(rows[name])
        if (body.get("variables") or {}) != variables:
            return False, "Every step must send the receipt's variables"
        if name.startswith("adhoc"):
            if body.get("query") != query or "extensions" in body or "id" in body or "documentId" in body:
                return False, "The ad hoc steps must send the document alone"
        else:
            if "query" in body:
                return False, "The persisted steps must not send the document"
            sent = ((((body.get("extensions") or {}).get("persistedQuery") or {}).get("sha256Hash"))
                    if id_field == "apq" else body.get(id_field))
            if sent != persisted_id:
                return False, "The persisted steps must send the receipt's persisted id"
    values = {name: _get(_response_json(rows[name]), f"data.{path}") for name in AUTHZ_STEPS}

    def readable(value: Any) -> bool:
        return (isinstance(value, (str, int, float)) and not isinstance(value, bool)
                and common.text(value) not in ("", common.REDACTED))

    leaky = ""
    for form, other in (("persisted", "adhoc"), ("adhoc", "persisted")):
        a, b = values[f"{form}_1"], values[f"{form}_2"]
        if (readable(a) and a == b and values[f"{other}_1"] is None
                and values[f"{other}_2"] is None):
            leaky = form
    if not leaky:
        return False, ("The two forms agree (or are inconsistent between runs): no per-form "
                       "authorization difference")
    other = "adhoc" if leaky == "persisted" else "persisted"
    for n in (f"{other}_1", f"{other}_2"):
        if not common.ok(common.exchange(rows[n])[1]) and common.status(common.exchange(rows[n])[1]) \
                not in (400, 401, 403):
            return False, "The refusing form's answer is not a refusal"
    value = values[f"{leaky}_1"]
    quotes = [common.norm(q) for q in payload.get("quotes") or [] if isinstance(q, str)]
    if not quotes or len(quotes) > 3:
        return False, "Quote the field's value from the leaking form's response"
    leaky_text = "\n".join(common.response_text(common.exchange(rows[f"{leaky}_{i}"])[1])
                           for i in (1, 2))
    other_text = "\n".join(common.response_text(common.exchange(rows[f"{other}_{i}"])[1])
                           for i in (1, 2))
    requests_text = "\n".join(common.request_text(common.exchange(r)[0]) for r in rows.values())
    leaf = path.split(".")[-1]
    literal = json.dumps(value)
    for quote in quotes:
        if len(quote) < 8 or quote not in leaky_text or quote in other_text or quote in requests_text:
            return False, "A quote is not from the leaking form's responses alone"
    if not any(f'"{leaf}"' in q and literal in q for q in quotes):
        return False, "No quote carries the field's value"
    return True, ""


def receipt_check(store: Any, payload: Any) -> Tuple[bool, str]:
    if not isinstance(payload, dict) or payload.get("mode") not in MODES:
        return False, "Missing or unknown GraphQL transport receipt"
    check = {MODE_SUBSCRIPTION: _check_subscription, MODE_APQ: _check_apq,
             MODE_PERSISTED_AUTHZ: _check_persisted_authz}[payload["mode"]]
    return check(store, payload)


def leaky_form(store: Any, payload: Dict[str, Any]) -> str:
    """'persisted' or 'adhoc' for a persisted_authz receipt that holds."""
    rows, _why = _rows(store, payload, AUTHZ_STEPS)
    if rows is None:
        return ""
    value = _get(_response_json(rows["persisted_1"]), f"data.{payload.get('data_path')}")
    return "persisted" if value is not None else "adhoc"


def _finalize(store: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
    good, why = receipt_check(store, payload)
    payload["proof_confirmed"] = good
    payload["reason"] = why
    if good and payload.get("mode") == MODE_PERSISTED_AUTHZ:
        payload["leaky_form"] = leaky_form(store, payload)
    return payload


SAME_KEYS = ("url", "mode", "protocol", "query", "variables", "owner", "actor", "selection",
             "id_field", "persisted_id", "data_path")


def proof_valid(store: Any, candidate: Any, proof: Dict[str, Any],
                evidence_ids: List[str]) -> Tuple[bool, str]:
    from app.services.agent.generic_replay_proof import candidate_class

    mode = PROOF_KINDS.get(common.text(proof.get("kind")))
    if mode is None:
        return False, "Unsupported GraphQL transport proof kind"
    if candidate_class(candidate) != MODES[mode][0]:
        return False, f"{proof.get('kind')} proves only a {MODES[mode][0]} claim"
    good, why, first, second = common.pair(
        store, candidate, proof, evidence_ids, PROBE_KIND, receipt_check, receipt_ids, SAME_KEYS,
        same_identity=True)
    if not good:
        return False, why
    if first.get("mode") != mode:
        return False, f"Both receipts must be {mode} runs"
    if first.get("salt") == second.get("salt"):
        return False, "The verifier must use fresh values"
    return True, ""


# -- the sequence --------------------------------------------------------------------------

async def run_sequence(manager: Any, params: Dict[str, Any], *,
                       hypothesis_id: str = "", coverage_cell_id: str = "") -> Dict[str, Any]:
    from app.services.agent.assessment_scope import assert_url_in_scope
    from app.services.agent.evidence_store import evidence_store

    mode = params["mode"]
    salt = secrets.token_hex(4)
    payload: Dict[str, Any] = {"mode": mode, "vulnerability_class": MODES[mode][0],
                               "url": params["url"], "salt": salt, "steps": {}, "statuses": {},
                               "variables": params.get("variables") or {}}
    store = evidence_store(manager)
    quotes: List[str] = []
    if mode == MODE_SUBSCRIPTION:
        from app.services.agent.cswsh_proof import handshake, http_url

        target = http_url(params["url"])
        assert_url_in_scope(manager, target)
        failed = await common.verify_identities(manager, [params["owner"], params["actor"]], target)
        if failed:
            raise ValueError(failed)
        payload.update(protocol=params["protocol"], query=params["query"], owner=params["owner"],
                       actor=params["actor"])
        messages = subscribe_messages(params, f"s{salt}")
        own_origin = common.http_origin(params["url"])
        for step, identity in (("owner", params["owner"]), ("actor", params["actor"]),
                               ("anonymous", None)):
            out = await handshake(manager, params["url"], identity=identity, origin=own_origin,
                                  messages=messages, subprotocol=params["protocol"],
                                  with_headers=True, tool=TOOL_NAME,
                                  origin_tag="graphql_subscription", test_type=TEST_TYPE,
                                  hypothesis_id=hypothesis_id, coverage_cell_id=coverage_cell_id)
            payload["steps"][step] = out["evidence_id"]
            payload["statuses"][step] = out["status"]
        from app.services.agent.authz_replay_proof import _principal, private_leaks

        rows = {n: common.row(store, payload["steps"][n]) for n in SUBSCRIPTION_STEPS}
        owner_events, actor_events = event_data(rows["owner"]), event_data(rows["actor"])
        if owner_events and actor_events:
            exclude = ["\n".join(common.text(f.get("payload")) for f in _frames(rows["actor"], "sent")),
                       "\n".join(common.text(f.get("payload"))
                                 for f in _frames(rows["anonymous"], "received"))]
            raw = actor_events[0][0]
            for path, value in private_leaks(
                    json.dumps(owner_events[0][1]), json.dumps(actor_events[0][1]),
                    owner_principal=_principal(manager, params["owner"], target),
                    actor_principal=_principal(manager, params["actor"], target),
                    exclude_text=exclude)[:2]:
                quote = common.json_member_quote(raw, path.split(".")[-1], value)
                if quote:
                    quotes.append(quote)
        payload["events"] = {n: len(event_data(r)) for n, r in rows.items()}
        payload["quotes"] = quotes
        return payload
    assert_url_in_scope(manager, params["url"])
    identity = params["identity"]
    named = identity not in ("", "anonymous")
    payload["identity"] = identity

    async def send(step: str, body: Dict[str, Any]) -> str:
        headers = {**params.get("headers", {}), "Content-Type": "application/json"}
        result = await manager._http_exchange(
            method="POST", url=params["url"], headers=headers, body=json.dumps(body),
            identity=identity if named else None, use_auth_session=False, follow_redirects=False,
            map_traffic=False, hypothesis_id=hypothesis_id)
        payload["steps"][step] = str(result.get("evidence_id") or "")
        payload["statuses"][step] = int((result.get("response") or {}).get("status") or 0)
        return common.body(common.exchange(common.row(store, payload["steps"][step]))[1])

    if mode == MODE_APQ:
        alias = f"pq{salt}"
        document = f"query {{ {alias}: {params['selection']} }}"
        payload.update(alias=alias, document=document, selection=params["selection"])
        digest = sha256(document)
        adhoc = await send("adhoc", apq_body(document))
        await send("unknown_hash", apq_body(None, sha256(document + "#unknown-" + salt)))
        registered = await send("register", apq_body(document, digest))
        await send("by_hash", apq_body(None, digest))
        refusal = PERSISTED_ONLY.search(adhoc or "")
        if refusal:
            quotes.append(common.norm(refusal.group(0)))
        match = re.search(r'"' + re.escape(alias) + r'"\s*:\s*[^,}\]]{0,60}', registered or "")
        if match:
            quotes.append(common.norm(match.group(0))[:200])
        payload["quotes"] = quotes
        return payload
    # persisted_authz
    payload.update(query=params["query"], id_field=params["id_field"],
                   persisted_id=params["persisted_id"], data_path=params["data_path"])
    adhoc = apq_body(params["query"], variables=params.get("variables"))
    persisted = apq_body(None, params["persisted_id"] if params["id_field"] == "apq" else "",
                         id_field=params["id_field"], persisted_id=params["persisted_id"],
                         variables=params.get("variables"))
    texts = {}
    for step in AUTHZ_STEPS:
        texts[step] = await send(step, adhoc if step.startswith("adhoc") else persisted)
    leaf = params["data_path"].split(".")[-1]
    for form in ("persisted", "adhoc"):
        value = _get(common.json_value(texts[f"{form}_1"]), f"data.{params['data_path']}")
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            quote = common.json_member_quote(texts[f"{form}_1"], leaf, value)
            if quote:
                quotes.append(quote)
                break
    payload["quotes"] = quotes
    return payload


def _remember(manager: Any, artifact_id: str, params: Dict[str, Any]) -> None:
    import copy

    saved = dict(getattr(manager, "_graphql_transport_params", None) or {})
    saved[artifact_id] = copy.deepcopy(params)
    manager._graphql_transport_params = dict(list(saved.items())[-20:])


def _identity_of(params: Dict[str, Any]) -> str:
    return params["actor"] if params["mode"] == MODE_SUBSCRIPTION else params["identity"]


async def run_tool(manager: Any, **kwargs: Any) -> Dict[str, Any]:
    from app.services.agent.evidence_store import evidence_store

    if not enabled():
        return {"success": False, "error": "graphql_transport_disabled",
                "output": "GraphQL transport proof is off for this deployment "
                          "(AGENT_GRAPHQL_TRANSPORT_PROOF)."}
    params, why = normalize_params(kwargs)
    if params is None:
        return {"success": False, "error": "invalid_arguments", "output": why}
    hypothesis_id = common.text(kwargs.get("hypothesis_id"))
    try:
        if params["mode"] != MODE_SUBSCRIPTION and params["identity"] != "anonymous":
            failed = await common.verify_identities(manager, [params["identity"]], params["url"])
            if failed:
                return {"success": False, "error": "identity_unverified", "output": failed}
        payload = await run_sequence(manager, params, hypothesis_id=hypothesis_id,
                                     coverage_cell_id=common.text(kwargs.get("coverage_cell_id")))
    except (ValueError, OSError) as exc:
        return {"success": False, "error": "graphql_transport_refused", "output": str(exc)[:300]}
    store = evidence_store(manager)
    _finalize(store, payload)
    from app.services.agent.cswsh_proof import http_url

    target = http_url(params["url"])
    artifact_id = store.record(PROBE_KIND, payload, target=target, identity=_identity_of(params),
                               hypothesis_id=hypothesis_id,
                               coverage_cell_id=common.text(kwargs.get("coverage_cell_id")),
                               test_type=TEST_TYPE, success=bool(payload["proof_confirmed"]))
    _remember(manager, artifact_id, params)
    cls = MODES[params["mode"]][0]
    lines = [f"GraphQL transport ({params['mode']}) -> evidence {artifact_id}",
             f"statuses: {json.dumps(payload['statuses'])[:300]}",
             f"proof_confirmed: {payload['proof_confirmed']}"
             + (f" ({payload['reason']})" if payload["reason"] else "")]
    if payload.get("leaky_form"):
        lines.append(f"the {payload['leaky_form']} form returns {params['data_path']}; the other "
                     "form refuses it")
    if payload["proof_confirmed"]:
        lines.append(f"Submit with submit_finding_candidate(vulnerability_class='{cls}', "
                     f"target='{target}', evidence_ids=['{artifact_id}']). The verifier repeats "
                     "it with fresh values.")
    return {"success": True, "evidence_id": artifact_id, "proof_confirmed": payload["proof_confirmed"],
            "reason": payload["reason"], "steps": payload["steps"], "statuses": payload["statuses"],
            "exchanges": [{"step": s, "evidence_id": e} for s, e in payload["steps"].items() if e],
            "quotes": payload.get("quotes") or [], "output": "\n".join(lines)}


async def verify_candidate(tools_manager: Any, cand: Any, run: Any) -> Optional[Dict[str, Any]]:
    """Repeat the hunter's sequence with fresh values; None if no receipt."""
    import copy

    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.generic_replay_proof import candidate_class

    if not enabled():
        return None
    store = evidence_store(tools_manager)
    found = common.hunter_receipt(store, cand, PROBE_KIND)
    if found is None:
        return None
    hunter_id, receipt = found
    payload = receipt.get("payload") or {}
    mode = payload.get("mode")
    if mode not in MODES or candidate_class(cand) != MODES[mode][0]:
        return common.inconclusive(
            tools_manager, cand, f"The GraphQL transport receipt is a {mode} run; submit it as "
            f"vulnerability_class='{MODES.get(mode, ('?',))[0]}'", calls=0)
    params = copy.deepcopy((getattr(tools_manager, "_graphql_transport_params", None) or {})
                           .get(hunter_id))
    if not params:
        return common.inconclusive(tools_manager, cand,
                                   "The hunter's parameters are not available in this session",
                                   calls=0)
    try:
        if mode != MODE_SUBSCRIPTION and params["identity"] != "anonymous":
            failed = await common.verify_identities(tools_manager, [params["identity"]], params["url"])
            if failed:
                return common.inconclusive(tools_manager, cand, failed, calls=0)
        fresh = await run_sequence(tools_manager, params)
    except Exception as exc:
        return common.inconclusive(tools_manager, cand,
                                   f"GraphQL transport verifier failed: {str(exc)[:200]}")
    _finalize(store, fresh)
    from app.services.agent.cswsh_proof import http_url

    artifact_id = store.record(PROBE_KIND, fresh, target=http_url(params["url"]),
                               identity=_identity_of(params), test_type=TEST_TYPE,
                               success=bool(fresh["proof_confirmed"]))
    if not fresh["proof_confirmed"]:
        return common.inconclusive(tools_manager, cand,
                                   f"The fresh run did not reproduce: {fresh['reason']}")
    quote = (fresh.get("quotes") or [""])[0]
    if mode == MODE_SUBSCRIPTION:
        evidence = (f"Fresh GraphQL subscription ({PROOF_BASIS}, {params['protocol']}): "
                    f"{params['actor']} subscribed to {params['owner']}'s events and received "
                    f"{'; '.join(fresh.get('quotes') or [])[:200]}; {params['owner']}'s own "
                    "subscription delivered the same data and the anonymous one none.")
    elif mode == MODE_APQ:
        evidence = (f"Fresh APQ run ({PROOF_BASIS}): a new document was refused ad hoc "
                    f"({quote!r}) but ran once registered with its sha256 hash and again by hash "
                    "alone: any query can be persisted, so the allowlist does not hold.")
    else:
        evidence = (f"Fresh persisted/ad hoc comparison ({PROOF_BASIS}) as {params['identity']}: "
                    f"the {fresh.get('leaky_form')} form returned {params['data_path']} twice "
                    f"({quote}) and the other form refused it twice.")
    good, why = common.confirm(tools_manager, cand, run, store, proof_kind=MODES[mode][1],
                               basis=PROOF_BASIS, hunter_id=hunter_id, artifact_id=artifact_id,
                               evidence=evidence)
    if good:
        return common.result(cand, "confirmed", evidence, 1)
    return common.inconclusive(tools_manager, cand, why)
