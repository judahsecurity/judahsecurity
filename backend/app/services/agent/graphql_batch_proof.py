"""GraphQL batching and per-operation authorization proof (parity v3).

``test_graphql_batch`` sends one bounded sequence against an observed GraphQL
endpoint and records a ``graphql_batch_probe`` receipt. Two modes:

* ``limit``: one request carries ``count`` copies of one operation (aliases in
  one document, or a JSON array of documents), each with a fresh canary
  argument; then single-operation controls are sent one by one until the
  server's limiter refuses one. Proven when every batched operation ran (a
  result per alias / array entry, no limiter error inside the batch) and the
  batch ran more operations than the limiter let single requests run
  (``count > singles_run + 1``, the ``+ 1`` being the batch request itself).
  The limiter's refusal text is quoted from the refused single and must be
  absent from the batch response.
* ``field_authz``: a read-only query for a field the actor may not read is
  sent alone (control, before and after), and once inside an aliased batch
  next to an allowed companion query. Proven when the field's value comes back
  only in the batch: quoted from the batch response, absent from both single
  responses and from every request. Mutations are refused in this mode.

``receipt_check`` re-derives every verdict from the stored exchanges. The
scripted verifier (``verify_candidate``) repeats the sequence with fresh
aliases and canaries. A limiter is per principal, and one the hunter spent
does not reset on demand: in ``limit`` mode the verifier may move to another
identity from the run's registry when the hunter's identity is refused before
any operation runs (never an identity outside the registry). Mutations need the
run's write rules (``needs write permission`` otherwise) and every mutation
request is written to the cleanup ledger.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from app.services.agent import class_proof_common as common

logger = logging.getLogger(__name__)

TOOL_NAME = "test_graphql_batch"
PROBE_KIND = "graphql_batch_probe"
TEST_TYPE = "graphql"
MODE_LIMIT = "limit"
MODE_FIELD = "field_authz"
# mode -> (vulnerability class, proof kind)
MODES = {
    MODE_LIMIT: ("graphql_batching", "graphql_batch_limit"),
    MODE_FIELD: ("authorization", "graphql_batch_field_authz"),
}
PROOF_KINDS = {kind: mode for mode, (_cls, kind) in MODES.items()}
PROOF_BASIS = "graphql_batch_differential"
LEDGER_EVENT = "graphql_batch_canary"
LEDGER_CLEANUP_EVENT = "graphql_batch_cleanup"
MIN_COUNT, MAX_COUNT = 3, 30
LIMITER = re.compile(r"too many (?:attempts|requests|operations)|rate[ -]?limit(?:ed)?|throttl\w*|"
                     r"slow down|attempts? (?:exceeded|limit)|limit (?:exceeded|reached)|"
                     r"try again later|quota exceeded", re.I)
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_FIELD_HEAD = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]{0,63})\s*(?:\(|\{|$)")
_MUTATION = re.compile(r"^\s*mutation\b", re.I)
_SKIP_HEADERS = frozenset({"host", "content-length", "cookie", "authorization", "connection",
                           "accept-encoding", "transfer-encoding", "proxy-authorization",
                           "x-api-key", "x-auth-token", "x-aegis-verify", "content-type"})


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_GRAPHQL_BATCH_PROOF", False))


# -- parameters -----------------------------------------------------------------------

def _selection(raw: Any) -> str:
    value = common.text(raw).strip()
    if not value or len(value) > 600 or "{{" in value.replace("{{canary}}", ""):
        return ""
    if value.count("{") != value.count("}") or _MUTATION.match(value) or value.lower().startswith(
            ("query", "subscription", "fragment")):
        return ""
    return value


def field_name(selection: str) -> str:
    match = _FIELD_HEAD.match(selection or "")
    return match.group(1) if match else ""


def normalize_params(raw: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    mode = common.text(raw.get("mode")).strip().lower() or MODE_LIMIT
    if mode in ("batch", "batching", "rate_limit"):
        mode = MODE_LIMIT
    if mode in ("authz", "field", "field_authorization"):
        mode = MODE_FIELD
    if mode not in MODES:
        return None, "mode must be 'limit' or 'field_authz'"
    url = common.text(raw.get("url")).strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None, "url must be the absolute http(s) GraphQL endpoint"
    style = common.text(raw.get("style")).strip().lower() or "alias"
    if style not in ("alias", "array"):
        return None, "style must be 'alias' or 'array'"
    # w1: GET transport (?query=...) where the server takes it. Queries only
    # (a GET must not change state) and aliases only (one document per URL).
    transport = common.text(raw.get("transport")).strip().lower() or "post"
    if transport not in ("post", "get"):
        return None, "transport must be 'post' or 'get'"
    if transport == "get" and style != "alias":
        return None, "GET transport batches with aliases (one document in the query string)"
    identity = common.text(raw.get("identity")).strip() or "anonymous"
    headers = {}
    for key, value in list((raw.get("headers") or {}).items())[:12] if isinstance(
            raw.get("headers"), dict) else []:
        name = common.text(key).strip()
        if name and name.lower() not in _SKIP_HEADERS and len(name) <= 64:
            headers[name] = common.text(value)[:300]
    params: Dict[str, Any] = {"mode": mode, "url": url, "style": style, "identity": identity,
                              "headers": headers, "transport": transport}
    if mode == MODE_LIMIT:
        operation = _selection(raw.get("operation"))
        if not operation or operation.count("{{canary}}") > 1:
            return None, ("operation must be one field selection, e.g. "
                          "'redeem(code: \"{{canary}}\") { ok }' ({{canary}} at most once)")
        op_type = common.text(raw.get("operation_type")).strip().lower() or "query"
        if op_type not in ("query", "mutation"):
            return None, "operation_type must be query or mutation"
        if transport == "get" and op_type != "query":
            return None, "GET transport is for queries only"
        try:
            count = int(raw.get("count") or 8)
            max_singles = int(raw.get("max_singles") or count)
        except (TypeError, ValueError):
            return None, "count and max_singles must be integers"
        if not MIN_COUNT <= count <= MAX_COUNT:
            return None, f"count must be {MIN_COUNT}..{MAX_COUNT}"
        params.update(operation=operation, field=field_name(operation), operation_type=op_type,
                      count=count, max_singles=max(1, min(max_singles, count)))
        if not params["field"]:
            return None, "operation must start with the field name"
    else:
        field_query = _selection(raw.get("field_query"))
        companion = _selection(raw.get("companion"))
        data_path = common.text(raw.get("data_path")).strip()
        if not field_query or not companion or "{{canary}}" in field_query + companion:
            return None, "field_authz needs field_query and companion (read-only selections)"
        if not re.fullmatch(r"[A-Za-z_]\w{0,63}(?:\.[A-Za-z_]\w{0,63}){0,5}", data_path):
            return None, "data_path must be the dotted path inside the field's result (e.g. secret)"
        params.update(field_query=field_query, companion=companion, data_path=data_path,
                      field=field_name(field_query), operation_type="query")
        if not params["field"] or not field_name(companion):
            return None, "field_query and companion must start with a field name"
    return params, ""


# -- documents -----------------------------------------------------------------------------

def _canary(index: int, salt: str) -> str:
    return f"p{salt}{index:02d}"


def limit_documents(params: Dict[str, Any], salt: str) -> Dict[str, Any]:
    op_type = params["operation_type"]
    operation = params["operation"]
    count = params["count"]
    aliases = [f"b{salt}_{i}" for i in range(count)]
    filled = [operation.replace("{{canary}}", _canary(i, salt)) for i in range(count)]
    if params["style"] == "alias":
        batch: Any = {"query": f"{op_type} {{ " + " ".join(
            f"{alias}: {op}" for alias, op in zip(aliases, filled)) + " }"}
    else:
        batch = [{"query": f"{op_type} {{ {op} }}"} for op in filled]
    singles = [{"query": f"{op_type} {{ " + operation.replace(
        "{{canary}}", _canary(50 + i, salt)) + " }"} for i in range(params["max_singles"])]
    return {"batch": batch, "aliases": aliases if params["style"] == "alias" else [], "singles": singles}


def field_documents(params: Dict[str, Any], salt: str) -> Dict[str, Any]:
    alias = f"f{salt}"
    companion_alias = f"c{salt}"
    single = {"query": "query { " + params["field_query"] + " }"}
    if params["style"] == "alias":
        batch: Any = {"query": f"query {{ {companion_alias}: {params['companion']} "
                               f"{alias}: {params['field_query']} }}"}
    else:
        batch = [{"query": "query { " + params["companion"] + " }"},
                 {"query": "query { " + params["field_query"] + " }"}]
    return {"batch": batch, "single": single, "alias": alias if params["style"] == "alias" else ""}


# -- reading responses ----------------------------------------------------------------------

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


def _limited(value: Any) -> bool:
    return bool(LIMITER.search(json.dumps(value, default=str))) if value is not None else False


def _documents(request: Dict[str, Any]) -> Optional[List[str]]:
    if common.text(request.get("method")).upper() == "GET":
        docs = parse_qs(urlsplit(common.text(request.get("url"))).query).get("query") or []
        return docs[:1] if len(docs) == 1 and docs[0] else None
    data = common.json_value(request.get("body"))
    items = data if isinstance(data, list) else [data]
    docs = [item.get("query") for item in items if isinstance(item, dict)]
    if not docs or len(docs) != len(items) or not all(isinstance(d, str) for d in docs):
        return None
    return docs


def batch_results(request: Dict[str, Any], response: Dict[str, Any], field: str,
                  style: str) -> Tuple[int, int, int, List[str]]:
    """(operations sent, operations that ran, limiter errors, alias names) from one exchange."""
    docs = _documents(request) or []
    data = common.json_value(common.body(response))
    if style == "alias":
        if len(docs) != 1:
            return 0, 0, 0, []
        aliases = re.findall(r"\b([A-Za-z_]\w*)\s*:\s*" + re.escape(field) + r"\s*[({]", docs[0])
        top = data.get("data") if isinstance(data, dict) else None
        errors = data.get("errors") if isinstance(data, dict) else None
        ran = sum(1 for a in aliases if isinstance(top, dict) and top.get(a) is not None
                  and not _limited(top.get(a)))
        limited = sum(1 for a in aliases if isinstance(top, dict) and _limited(top.get(a)))
        limited += 1 if _limited(errors) else 0
        return len(aliases), ran, limited, aliases
    if not all(re.search(r"\b" + re.escape(field) + r"\s*[({]", d) for d in docs):
        return 0, 0, 0, []
    entries = data if isinstance(data, list) else []
    ran = limited = 0
    for entry in entries[:len(docs)]:
        value = _get(entry, f"data.{field}") if isinstance(entry, dict) else None
        if value is not None and not _limited(value) and not (isinstance(entry, dict) and entry.get("errors")):
            ran += 1
        if _limited(entry):
            limited += 1
    return len(docs), ran, limited, []


def _single_refused(response: Dict[str, Any]) -> str:
    """The limiter text that refused a single request, or ''."""
    match = LIMITER.search(common.body(response))
    if match:
        return common.norm(match.group(0))
    return "HTTP 429" if common.status(response) == 429 else ""


def _single_ran(response: Dict[str, Any], field: str) -> bool:
    data = common.json_value(common.body(response))
    return (common.ok(response) and isinstance(data, dict)
            and _get(data, f"data.{field}") is not None and not _limited(data))


# -- receipt check (pure, from the stored exchanges) -------------------------------------

def receipt_ids(payload: Any) -> List[str]:
    steps = (payload or {}).get("steps") if isinstance((payload or {}).get("steps"), dict) else {}
    out: List[str] = []
    for value in steps.values():
        if isinstance(value, list):
            out.extend(str(v) for v in value if v)
        elif value:
            out.append(str(value))
    return out


def _rows(store: Any, payload: Dict[str, Any], names: Tuple[str, ...]) -> Tuple[Dict[str, Any], str]:
    steps = payload.get("steps") if isinstance(payload.get("steps"), dict) else {}
    rows: Dict[str, Any] = {}
    for name in names:
        value = steps.get(name)
        if isinstance(value, list):
            rows[name] = [common.row(store, v) for v in value]
            if not rows[name] or any(r is None for r in rows[name]):
                return {}, f"Recorded exchanges are missing: {name}"
        else:
            rows[name] = common.row(store, value)
            if rows[name] is None:
                return {}, f"Recorded exchanges are missing: {name}"
    return rows, ""


def receipt_check(store: Any, payload: Any) -> Tuple[bool, str]:
    if not isinstance(payload, dict) or payload.get("mode") not in MODES:
        return False, "Missing or unknown GraphQL batch receipt"
    mode = payload["mode"]
    field = common.text(payload.get("field"))
    style = common.text(payload.get("style"))
    url = common.text(payload.get("url"))
    if not _NAME.fullmatch(field or "-") or style not in ("alias", "array"):
        return False, "The receipt must name the operation field and batch style"
    names = ("batch", "singles") if mode == MODE_LIMIT else ("single_before", "batch", "single_after")
    rows, why = _rows(store, payload, names)
    if why:
        return False, why
    flat = [r for name in names for r in (rows[name] if isinstance(rows[name], list) else [rows[name]])]
    if len({r["id"] for r in flat}) != len(flat) or not common.ordered(flat):
        return False, "Each step needs its own recorded exchange, in sequence"
    identities = {common.text(r.get("identity")) for r in flat}
    if len(identities) != 1 or identities & {"", "legacy"}:
        return False, "One explicit identity must send the whole sequence"
    transport = common.text(payload.get("transport")) or "post"
    if transport not in ("post", "get") or (transport == "get" and style != "alias"):
        return False, "Unknown transport"
    for item in flat:
        req, _ = common.exchange(item)
        req_url = common.text(req.get("url"))
        if transport == "get":
            parts = urlsplit(req_url)
            # The endpoint, with nothing in the query string but the document.
            if (common.text(req.get("method")).upper() != "GET" or common.text(req.get("body"))
                    or not common.same_target(parts._replace(query="").geturl(), url)
                    or set(parse_qs(parts.query)) != {"query"}):
                return False, "Every request must be a GET of the receipt's endpoint with ?query="
        elif common.text(req.get("method")).upper() != "POST" or not common.same_target(req_url, url):
            return False, "Every request must be a POST to the receipt's endpoint"
        docs = _documents(req)
        if docs is None:
            return False, "Every request must carry GraphQL documents"
        if mode == MODE_FIELD and any(_MUTATION.match(d) for d in docs):
            return False, "Per-operation authorization is proven with read-only queries only"
        if transport == "get" and any(_MUTATION.match(d) for d in docs):
            return False, "GET transport carries queries only"
    batch_req, batch_resp = common.exchange(rows["batch"])
    sent, ran, limited, aliases = batch_results(batch_req, batch_resp, field, style)
    quotes = [common.norm(q) for q in payload.get("quotes") or [] if isinstance(q, str)]
    batch_text = common.response_text(batch_resp)
    requests_text = "\n".join(common.request_text(common.exchange(r)[0]) for r in flat)
    if mode == MODE_LIMIT:
        if sent < MIN_COUNT:
            return False, f"The batch must carry at least {MIN_COUNT} operations"
        if not common.ok(batch_resp) or limited or ran != sent:
            return False, "Not every batched operation ran (the limiter applied inside the batch)"
        singles = rows["singles"]
        refusal = ""
        executed = 0
        for index, item in enumerate(singles):
            req, resp = common.exchange(item)
            docs = _documents(req) or []
            if len(docs) != 1 or len(re.findall(r"\b" + re.escape(field) + r"\s*[({]", docs[0])) != 1:
                return False, "A single-operation control must carry one operation"
            refused = _single_refused(resp)
            if refused:
                if index != len(singles) - 1:
                    return False, "The sequence must stop at the first refusal"
                refusal = refused
                break
            if not _single_ran(resp, field):
                return False, "A single-operation control neither ran nor was refused by a limiter"
            executed += 1
        if not refusal:
            return False, "No single-operation control was refused: no limit is shown"
        if sent <= executed + 1:
            return False, "The batch did not run more operations than the limit allows"
        if not quotes or len(quotes) > 4:
            return False, "Quote the limiter refusal and a batched result"
        refusal_text = common.response_text(common.exchange(singles[-1])[1])
        limiter_quotes = [q for q in quotes if LIMITER.search(q) or q == "HTTP 429"]
        if not limiter_quotes:
            return False, "No quote shows the limiter's refusal"
        for quote in limiter_quotes:
            if quote != "HTTP 429" and quote not in refusal_text:
                return False, "The limiter quote is not in the refused single response"
            if quote != "HTTP 429" and quote in batch_text:
                return False, "The limiter quote is also in the batch response"
        if style == "alias":
            alias_quotes = [q for q in quotes if q not in limiter_quotes]
            if not alias_quotes:
                return False, "Quote one batched result from the batch response"
            for quote in alias_quotes:
                if len(quote) < 8 or quote not in batch_text or quote in requests_text:
                    return False, "A batched-result quote is not from the batch response alone"
                if not any(f'"{a}"' in quote for a in aliases):
                    return False, "A batched-result quote must name one of the batch's aliases"
        return True, ""
    # field_authz
    path = common.text(payload.get("data_path"))
    alias = common.text(payload.get("alias"))
    if style == "alias":
        batch_docs = _documents(batch_req) or []
        if len(batch_docs) != 1 or not re.search(r"\b" + re.escape(alias) + r"\s*:\s*"
                                                 + re.escape(field) + r"\b", batch_docs[0]):
            return False, "The batch must carry the field under the receipt's alias"
        value = _get(common.json_value(common.body(batch_resp)), f"data.{alias}.{path}")
    else:
        data = common.json_value(common.body(batch_resp))
        value = _get(data, f"1.data.{field}.{path}") if isinstance(data, list) else None
    if not common.ok(batch_resp) or not isinstance(value, (str, int, float)) or isinstance(value, bool) \
            or common.text(value) in ("", common.REDACTED):
        return False, "The batch did not return the field's value"
    for name in ("single_before", "single_after"):
        req, resp = common.exchange(rows[name])
        docs = _documents(req) or []
        if len(docs) != 1 or not re.search(r"\b" + re.escape(field) + r"\b", docs[0]):
            return False, "The single-operation controls must query the same field"
        single_value = _get(common.json_value(common.body(resp)), f"data.{field}.{path}")
        if single_value is not None and common.text(single_value) == common.text(value):
            return False, "The field is readable on its own: no per-operation difference"
    if not quotes or len(quotes) > 3:
        return False, "Quote the field's value from the batch response"
    leaf = path.split(".")[-1]
    singles_text = "\n".join(common.response_text(common.exchange(rows[n])[1])
                             for n in ("single_before", "single_after"))
    literal = json.dumps(value)
    for quote in quotes:
        if len(quote) < 8 or quote not in batch_text or quote in singles_text or quote in requests_text:
            return False, "A quote is not from the batch response alone"
    if not any(f'"{leaf}"' in q and literal in q for q in quotes):
        return False, "No quote carries the field's value"
    return True, ""


def _finalize(store: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
    good, why = receipt_check(store, payload)
    payload["proof_confirmed"] = good
    payload["reason"] = why
    return payload


def proof_valid(store: Any, candidate: Any, proof: Dict[str, Any],
                evidence_ids: List[str]) -> Tuple[bool, str]:
    from app.services.agent.generic_replay_proof import candidate_class

    mode = PROOF_KINDS.get(common.text(proof.get("kind")))
    if mode is None:
        return False, "Unsupported GraphQL batch proof kind"
    if candidate_class(candidate) != MODES[mode][0]:
        return False, f"{proof.get('kind')} proves only a {MODES[mode][0]} claim"
    good, why, first, second = common.pair(
        store, candidate, proof, evidence_ids, PROBE_KIND, receipt_check, receipt_ids,
        ("url", "mode", "field", "style", "operation_type", "data_path", "transport"),
        # A spent limiter does not reset on demand: the verifier may use
        # another registered principal in limit mode (checked when it runs).
        same_identity=(mode != MODE_LIMIT))
    if not good:
        return False, why
    if first.get("mode") != mode:
        return False, f"Both receipts must be {mode} runs"
    if first.get("salt") == second.get("salt"):
        return False, "The verifier must use fresh aliases and canaries"
    return True, ""


# -- the sequence --------------------------------------------------------------------------

def write_refusal(manager: Any, params: Dict[str, Any]) -> str:
    from app.services.agent.assessment_scope import assert_method_allowed

    if params.get("operation_type") != "mutation":
        return ""
    try:
        assert_method_allowed(manager, params["url"], "POST")
    except ValueError:
        return f"needs write permission: POST {urlsplit(params['url']).path or '/'} (GraphQL mutation)"
    # A read-only run (scoped policy without writes) keeps GraphQL mutations
    # closed even though GraphQL reads are POSTs too.
    if getattr(manager, "_scoped_policy_applied", False) and not getattr(
            manager, "_scoped_allow_writes", True):
        return f"needs write permission: POST {urlsplit(params['url']).path or '/'} (GraphQL mutation)"
    return ""


async def run_sequence(manager: Any, params: Dict[str, Any], *, identity: str,
                       hypothesis_id: str = "") -> Dict[str, Any]:
    from app.services.agent.assessment_scope import assert_url_in_scope

    assert_url_in_scope(manager, params["url"])
    refusal = write_refusal(manager, params)
    if refusal:
        raise PermissionError(refusal)
    salt = secrets.token_hex(2)
    named = identity not in ("", "anonymous")
    bodies: Dict[str, str] = {}

    transport = params.get("transport") or "post"

    async def send(doc: Any) -> Tuple[str, Dict[str, Any], str]:
        if transport == "get":
            from urllib.parse import urlencode

            headers = dict(params.get("headers", {}))
            sep = "&" if urlsplit(params["url"]).query else "?"
            method, target, body = "GET", params["url"] + sep + urlencode({"query": doc["query"]}), None
        else:
            headers = {**params.get("headers", {}), "Content-Type": "application/json"}
            method, target, body = "POST", params["url"], json.dumps(doc)
        result = await manager._http_exchange(
            method=method, url=target, headers=headers, body=body,
            identity=identity if named else None, use_auth_session=False,
            follow_redirects=False, map_traffic=False, hypothesis_id=hypothesis_id)
        return (str(result.get("evidence_id") or ""), result.get("response") or {},
                common.text(result.get("_body_text"))[:200000])

    payload: Dict[str, Any] = {
        "mode": params["mode"], "vulnerability_class": MODES[params["mode"]][0],
        "url": params["url"], "style": params["style"], "field": params["field"],
        "operation_type": params["operation_type"], "data_path": params.get("data_path", ""),
        "salt": salt, "identity": identity, "steps": {}, "statuses": {},
        "transport": transport,
    }
    quotes: List[str] = []
    if params["mode"] == MODE_LIMIT:
        docs = limit_documents(params, salt)
        payload["count"] = params["count"]
        eid, resp, text = await send(docs["batch"])
        payload["steps"]["batch"] = eid
        payload["statuses"]["batch"] = resp.get("status")
        bodies["batch"] = text
        singles: List[str] = []
        statuses: List[Any] = []
        refusal_text = ""
        for doc in docs["singles"]:
            sid, sresp, stext = await send(doc)
            singles.append(sid)
            statuses.append(sresp.get("status"))
            refused = _single_refused({"status": sresp.get("status"), "body": stext})
            if refused:
                refusal_text = refused
                break
            if not _single_ran({"status": sresp.get("status"), "body": stext}, params["field"]):
                break
        payload["steps"]["singles"] = singles
        payload["statuses"]["singles"] = statuses
        if refusal_text:
            quotes.append(refusal_text)
        data = common.json_value(text)
        top = data.get("data") if isinstance(data, dict) else None
        if docs["aliases"] and isinstance(top, dict) and top.get(docs["aliases"][-1]) is not None:
            last = docs["aliases"][-1]
            match = re.search(r'"' + re.escape(last) + r'"\s*:\s*[^,}\]]{0,40}', text)
            if match:
                quotes.append(common.norm(match.group(0))[:200])
    else:
        docs = field_documents(params, salt)
        payload["alias"] = docs["alias"]
        for step, doc in (("single_before", docs["single"]), ("batch", docs["batch"]),
                          ("single_after", docs["single"])):
            eid, resp, text = await send(doc)
            payload["steps"][step] = eid
            payload["statuses"][step] = resp.get("status")
            bodies[step] = text
        # From the stored (redacted) response, which receipt_check reads.
        from app.services.agent.evidence_store import evidence_store

        stored_row = common.row(evidence_store(manager), payload["steps"]["batch"])
        stored = common.body(common.exchange(stored_row)[1]) if stored_row else ""
        path = (f"data.{docs['alias']}.{params['data_path']}" if docs["alias"]
                else f"1.data.{params['field']}.{params['data_path']}")
        value = _get(common.json_value(stored), path)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            quote = common.json_member_quote(stored, params["data_path"].split(".")[-1], value)
            if quote:
                quotes.append(quote)
    payload["quotes"] = quotes
    return payload


def ledger_record(payload: Dict[str, Any], evidence_id: str) -> None:
    """Mutation requests and their (non-)cleanup, one row each; never raises."""
    if payload.get("operation_type") != "mutation":
        return
    steps = payload.get("steps") or {}
    sent = ([steps["batch"]] if steps.get("batch") else []) + list(steps.get("singles") or [])
    common.ledger(LEDGER_EVENT, TOOL_NAME, target=common.text(payload.get("url")),
                  detail=(f"{len(sent)} mutation request(s) of {payload.get('field')} "
                          f"({payload.get('count')} batched, canary arguments p{payload.get('salt')}NN)"),
                  evidence_id=evidence_id)
    common.ledger(LEDGER_CLEANUP_EVENT, TOOL_NAME, target=common.text(payload.get("url")),
                  detail=("nothing to restore: canary arguments only, no object created by the "
                          "proof; limiter counters are the server's own and are not reset"),
                  evidence_id=evidence_id)


def _remember(manager: Any, artifact_id: str, params: Dict[str, Any]) -> None:
    import copy

    saved = dict(getattr(manager, "_graphql_batch_params", None) or {})
    saved[artifact_id] = copy.deepcopy(params)
    manager._graphql_batch_params = dict(list(saved.items())[-20:])


async def run_tool(manager: Any, **kwargs: Any) -> Dict[str, Any]:
    import asyncio

    from app.services.agent.evidence_store import evidence_store

    if not enabled():
        return {"success": False, "error": "graphql_batch_disabled",
                "output": "GraphQL batch proof is off for this deployment (AGENT_GRAPHQL_BATCH_PROOF)."}
    params, why = normalize_params(kwargs)
    if params is None:
        return {"success": False, "error": "invalid_arguments", "output": why}
    hypothesis_id = common.text(kwargs.get("hypothesis_id"))
    try:
        if params["identity"] not in ("anonymous",):
            failed = await common.verify_identities(manager, [params["identity"]], params["url"])
            if failed:
                return {"success": False, "error": "identity_unverified", "output": failed}
        payload = await run_sequence(manager, params, identity=params["identity"],
                                     hypothesis_id=hypothesis_id)
    except PermissionError as exc:
        return {"success": False, "error": "needs_write_permission", "reason": str(exc),
                "output": f"{exc}. Do not retry; record the cell inconclusive with this reason."}
    except (ValueError, OSError) as exc:
        return {"success": False, "error": "graphql_batch_refused", "output": str(exc)[:300]}
    store = evidence_store(manager)
    _finalize(store, payload)
    artifact_id = store.record(PROBE_KIND, payload, target=params["url"], identity=params["identity"],
                               hypothesis_id=hypothesis_id,
                               coverage_cell_id=common.text(kwargs.get("coverage_cell_id")),
                               test_type=TEST_TYPE, success=bool(payload["proof_confirmed"]))
    _remember(manager, artifact_id, params)
    await asyncio.to_thread(ledger_record, payload, artifact_id)
    cls = MODES[params["mode"]][0]
    lines = [f"GraphQL batch ({params['mode']}, {params['style']}) -> evidence {artifact_id}",
             f"statuses: {json.dumps(payload['statuses'])[:300]}",
             f"proof_confirmed: {payload['proof_confirmed']}"
             + (f" ({payload['reason']})" if payload["reason"] else "")]
    if payload["proof_confirmed"]:
        lines.append(f"Submit with submit_finding_candidate(vulnerability_class='{cls}', "
                     f"target='{params['url']}', evidence_ids=['{artifact_id}']). The verifier "
                     "repeats the batch with fresh aliases and canaries.")
    return {"success": True, "evidence_id": artifact_id, "proof_confirmed": payload["proof_confirmed"],
            "reason": payload["reason"], "steps": payload["steps"],
            "exchanges": [{"evidence_id": eid} for eid in receipt_ids(payload)],
            "quotes": payload["quotes"], "output": "\n".join(lines)}


async def verify_candidate(tools_manager: Any, cand: Any, run: Any) -> Optional[Dict[str, Any]]:
    """Repeat the hunter's batch with fresh aliases and canaries; None if no receipt."""
    import asyncio
    import copy

    from app.services.agent.assessment_sessions import identity_registry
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
            tools_manager, cand, f"The GraphQL batch receipt is a {mode} run; submit it as "
            f"vulnerability_class='{MODES.get(mode, ('?',))[0]}'", calls=0)
    params = copy.deepcopy((getattr(tools_manager, "_graphql_batch_params", None) or {}).get(hunter_id))
    if not params:
        return common.inconclusive(tools_manager, cand,
                                   "The hunter's batch parameters are not available in this session",
                                   calls=0)
    refusal = write_refusal(tools_manager, params)
    if refusal:
        return common.inconclusive(tools_manager, cand, refusal, calls=0,
                                   next_step="Approve writes for this path, then verify again")
    hunter_identity = common.text(receipt.get("identity")) or "anonymous"
    identities = [hunter_identity]
    if mode == MODE_LIMIT:
        registry = identity_registry(tools_manager)
        identities += [name for name in list(registry.identities)
                       if name not in (hunter_identity, "anonymous", "legacy")][:1]
    failure = "The fresh batch did not reproduce"
    calls = 0
    for identity in identities:
        failed = await common.verify_identities(tools_manager, [identity], params["url"])
        if failed:
            failure = failed
            continue
        try:
            fresh = await run_sequence(tools_manager, params, identity=identity)
        except PermissionError as exc:
            return common.inconclusive(tools_manager, cand, str(exc), calls=calls)
        except Exception as exc:
            failure = f"GraphQL batch verifier replay failed: {type(exc).__name__}"
            break
        calls += 1
        _finalize(store, fresh)
        artifact_id = store.record(PROBE_KIND, fresh, target=params["url"], identity=identity,
                                   test_type=TEST_TYPE, success=bool(fresh["proof_confirmed"]))
        await asyncio.to_thread(ledger_record, fresh, artifact_id)
        if not fresh["proof_confirmed"]:
            failure = f"The fresh batch did not reproduce: {fresh['reason']}"
            batch_status = (fresh.get("statuses") or {}).get("batch")
            # Refused before any operation ran: this principal's limiter is
            # spent. Another registered principal may run the check once.
            if mode == MODE_LIMIT and (batch_status == 429 or "limiter applied" in fresh["reason"]):
                continue
            break
        evidence = (f"Fresh GraphQL batch ({PROOF_BASIS}, {mode}) as {identity}: "
                    + (f"{params['count']} {params['field']} operations ran in one request while "
                       f"single requests were refused after {len(fresh['steps']['singles']) - 1} "
                       f"({(fresh.get('quotes') or [''])[0]!r})" if mode == MODE_LIMIT else
                       f"{params['field']}.{params['data_path']} came back inside the batch and "
                       "was refused on its own before and after"))
        good, why = common.confirm(tools_manager, cand, run, store,
                                   proof_kind=MODES[mode][1], basis=PROOF_BASIS,
                                   hunter_id=hunter_id, artifact_id=artifact_id, evidence=evidence)
        if good:
            return common.result(cand, "confirmed", evidence, calls)
        failure = why
        break
    return common.inconclusive(tools_manager, cand, failure, calls=calls)
