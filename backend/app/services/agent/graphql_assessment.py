"""Schema-aware GraphQL testing: introspection, suggestions, operations, authz, IDOR, injection, abuse.

All traffic goes through ``ASMToolsManager._http_exchange`` (scope, operator
write rules, request budget, assessment proxy, ``http_exchange`` evidence).
Comparisons add a ``scoped_protocol_proof`` record (see protocol_common).
"""

from __future__ import annotations

import json
import re
import secrets
from typing import Any, Optional
from urllib.parse import urlencode, urlsplit, urlunsplit

from app.services.agent.protocol_common import (
    check_scope, compare_identities, compare_owner_data, identity_verified, json_or_text,
    method_allowed, preview, record_proof, value_set,
)
from app.services.agent.session_runtime import SessionValue

INTROSPECTION_QUERY = """query AegisIntrospection {
  __schema {
    queryType { name } mutationType { name } subscriptionType { name }
    types {
      kind name
      fields(includeDeprecated: true) { name args { name type { ...T } } type { ...T } }
      inputFields { name type { ...T } }
      enumValues(includeDeprecated: true) { name }
      possibleTypes { name }
    }
  }
}
fragment T on __Type { kind name ofType { kind name ofType { kind name ofType { kind name
  ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }"""

# Root-field guesses for the suggestion fallback (Clairvoyance-style, bounded).
ROOT_WORDS = (
    "user", "users", "me", "viewer", "node", "nodes", "account", "accounts", "order",
    "orders", "admin", "search", "product", "products", "post", "posts", "profile",
    "settings", "organization", "team", "project", "projects", "file", "files",
    "invoice", "invoices", "payment", "message", "messages", "customer", "customers",
    "item", "items", "config", "system", "debug", "version", "login", "register",
    "createUser", "updateUser", "deleteUser", "resetPassword", "updateProfile",
    "createOrder", "updateOrder", "deleteOrder", "uploadFile", "addComment",
)
TYPE_WORDS = (
    "id", "name", "email", "username", "role", "roles", "password", "token", "apiKey",
    "phone", "address", "owner", "createdAt", "status", "isAdmin", "permissions",
    "secret", "title", "description", "total", "amount",
)
WORDS_PER_REQUEST = 12
MAX_SUGGESTION_REQUESTS = 12
MAX_IDOR_IDS = 10
MAX_OPERATIONS = 50
SCALARS = {"ID": "1", "String": "aegis", "Int": 1, "Float": 1.5, "Boolean": True}

_CANNOT_QUERY = re.compile(
    r'Cannot query field "(\w+)" on type "(\w+)"\.?(?:\s*Did you mean (.+?)\?)?')
_NEEDS_SELECTION = re.compile(r'Field "(\w+)" of type "([^"]+)" must have a selection of subfields')
_REQUIRED_ARG = re.compile(r'Field "(\w+)" argument "(\w+)" of type "([^"]+)" is required')
_UNKNOWN_ARG = re.compile(r'Unknown argument "(\w+)" on field "(?:\w+\.)?(\w+)"\.?(?:\s*Did you mean (.+?)\?)?')
_DEPTH_ERROR = re.compile(r"(?i)depth|complexity|too (?:deep|complex|many)|cost|limit")
_INTROSPECTION_OFF = re.compile(r"(?i)introspection|__schema|not allowed|disabled")


# ---------------------------------------------------------------------------
# Document and schema helpers (pure)
# ---------------------------------------------------------------------------

def _strip_document(document: str) -> str:
    text = re.sub(r'"""[\s\S]*?"""', '""', document or "")
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    return re.sub(r"#[^\n]*", "", text)


def operation_type(document: str, operation_name: str = "") -> str:
    """query | mutation | subscription for the selected top-level operation."""
    text = _strip_document(document)
    depth, found = 0, []
    for match in re.finditer(r"[{}]|\b(query|mutation|subscription|fragment)\b\s*(\w*)", text):
        token = match.group(0)
        if token == "{":
            if depth == 0 and (not found or found[-1][2]):
                found.append(("query", "", False))
            elif depth == 0:
                found[-1] = (*found[-1][:2], False)
            depth += 1
        elif token == "}":
            depth = max(0, depth - 1)
            if depth == 0 and found:
                found[-1] = (*found[-1][:2], True)
        elif depth == 0:
            found.append((match.group(1), match.group(2), False))
    operations = [(kind, name) for kind, name, _ in found if kind != "fragment"]
    if not operations:
        raise ValueError("No GraphQL operation in the document")
    if operation_name:
        for kind, name in operations:
            if name == operation_name:
                return kind
        raise ValueError(f"Operation {operation_name} is not in the document")
    if len(operations) > 1:
        raise ValueError("Several operations in the document: pass operation_name")
    return operations[0][0]


def type_string(ref: Optional[dict]) -> str:
    if not isinstance(ref, dict):
        return "Unknown"
    if ref.get("kind") == "NON_NULL":
        return type_string(ref.get("ofType")) + "!"
    if ref.get("kind") == "LIST":
        return "[" + type_string(ref.get("ofType")) + "]"
    return str(ref.get("name") or "Unknown")


def named_type(type_str: str) -> str:
    return re.sub(r"[\[\]!]", "", str(type_str or ""))


def normalize_introspection(schema: dict) -> dict:
    types = {}
    for item in schema.get("types") or []:
        name = str(item.get("name") or "")
        if not name or name.startswith("__"):
            continue
        types[name] = {
            "kind": item.get("kind"),
            "fields": {f["name"]: {"type": type_string(f.get("type")),
                                   "args": {a["name"]: type_string(a.get("type"))
                                            for a in f.get("args") or []}}
                       for f in item.get("fields") or [] if f.get("name")},
            "input_fields": {f["name"]: type_string(f.get("type"))
                             for f in item.get("inputFields") or [] if f.get("name")},
            "enum_values": [e["name"] for e in item.get("enumValues") or [] if e.get("name")],
        }
    root = lambda key: ((schema.get(key) or {}).get("name") or "")  # noqa: E731
    return {"source": "introspection", "query_type": root("queryType"),
            "mutation_type": root("mutationType"),
            "subscription_type": root("subscriptionType"), "types": types}


def _is_leaf(schema: dict, type_str: str) -> bool:
    item = schema["types"].get(named_type(type_str))
    return item is None or item.get("kind") in ("SCALAR", "ENUM")


def _required(args: dict) -> bool:
    return any(str(t).endswith("!") for t in (args or {}).values())


def selection_set(schema: dict, type_name: str, depth: int = 1, limit: int = 25) -> str:
    item = schema["types"].get(type_name)
    if item is None or item.get("kind") not in ("OBJECT", "INTERFACE") or not item.get("fields"):
        return "__typename"
    parts = []
    for name, field in item["fields"].items():
        if len(parts) >= limit:
            break
        if not _required(field.get("args")) and _is_leaf(schema, field["type"]):
            parts.append(name)
    if depth > 0:
        nested = 0
        for name, field in item["fields"].items():
            if nested >= 4 or len(parts) >= limit:
                break
            if _required(field.get("args")) or _is_leaf(schema, field["type"]):
                continue
            inner = selection_set(schema, named_type(field["type"]), depth - 1, 10)
            parts.append(f"{name} {{ {inner} }}")
            nested += 1
    return " ".join(parts or ["__typename"])


def value_template(schema: dict, type_str: str, depth: int = 0) -> Any:
    type_str = str(type_str or "String").rstrip("!")
    if type_str.startswith("["):
        return [value_template(schema, type_str[1:-1], depth)]
    name = named_type(type_str)
    if name in SCALARS:
        return SCALARS[name]
    item = schema["types"].get(name) or {}
    if item.get("kind") == "ENUM":
        return (item.get("enum_values") or ["UNKNOWN"])[0]
    if item.get("kind") == "INPUT_OBJECT":
        if depth >= 3:
            return {}
        fields = item.get("input_fields") or {}
        chosen = {k: v for k, v in fields.items() if str(v).endswith("!")} or dict(list(fields.items())[:3])
        return {k: value_template(schema, v, depth + 1) for k, v in chosen.items()}
    return "aegis"


def _id_like(name: str, type_str: str) -> bool:
    lowered = name.lower()
    return named_type(type_str) == "ID" or lowered == "id" or lowered.endswith("id") or lowered.endswith("_id")


def build_operation(schema: dict, kind: str, field_name: str) -> dict:
    root = schema.get(f"{kind}_type") or ""
    field = ((schema["types"].get(root) or {}).get("fields") or {}).get(field_name)
    if field is None:
        raise ValueError(f"{kind} field {field_name} is not in the stored schema")
    args = field.get("args") or {}
    defs = ", ".join(f"${a}: {t if t != 'Unknown' else 'String'}" for a, t in args.items())
    call = ", ".join(f"{a}: ${a}" for a in args)
    selection = "" if _is_leaf(schema, field["type"]) else selection_set(schema, named_type(field["type"]))
    name = f"Aegis_{kind}_{field_name}"
    document = (f"{kind} {name}" + (f"({defs})" if defs else "") + " { " + field_name
                + (f"({call})" if call else "") + (f" {{ {selection} }}" if selection else "") + " }")
    return {
        "kind": kind, "field": field_name, "operation_name": name, "query": document,
        "variables": {a: value_template(schema, t) for a, t in args.items()},
        "id_args": [a for a, t in args.items() if _id_like(a, t)],
        "string_args": [a for a, t in args.items() if named_type(t) in ("String", "Unknown")],
        "returns": field["type"],
    }


def schema_summary(schema: dict, limit: int = 60) -> dict:
    out = {"source": schema.get("source"), "type_count": len(schema.get("types") or {})}
    for kind in ("query", "mutation", "subscription"):
        root = schema.get(f"{kind}_type")
        fields = ((schema["types"].get(root) or {}).get("fields") or {}) if root else {}
        out[f"{kind}_fields"] = [
            f"{name}({', '.join(f'{a}: {t}' for a, t in f['args'].items())}): {f['type']}"
            for name, f in list(fields.items())[:limit]
        ]
        out[f"{kind}_field_count"] = len(fields)
    return out


def parse_suggestions(errors: list) -> dict:
    """Facts from validation errors: invalid fields, suggestions, object types, args."""
    facts = {"invalid": set(), "suggested": set(), "objects": {}, "args": {}}
    for error in errors or []:
        message = str((error or {}).get("message") if isinstance(error, dict) else error)
        for match in _CANNOT_QUERY.finditer(message):
            facts["invalid"].add(match.group(1))
            facts["suggested"].update(re.findall(r'"(\w+)"', match.group(3) or ""))
        for match in _NEEDS_SELECTION.finditer(message):
            facts["objects"][match.group(1)] = match.group(2)
        for match in _REQUIRED_ARG.finditer(message):
            facts["args"].setdefault(match.group(1), {})[match.group(2)] = match.group(3)
        for match in _UNKNOWN_ARG.finditer(message):
            for arg in re.findall(r'"(\w+)"', match.group(3) or ""):
                facts["args"].setdefault(match.group(2), {}).setdefault(arg, "String")
    return facts


def _literal(type_str: str) -> str:
    name = named_type(type_str)
    return {"Int": "1", "Float": "1.5", "Boolean": "true"}.get(name, '"1"')


def set_pointer(document: Any, pointer: str, value: Any) -> Any:
    """Return a copy of JSON ``document`` with ``pointer`` (``/a/0/b`` or a top-level key) set."""
    import copy

    data = copy.deepcopy(document if document is not None else {})
    if not str(pointer).startswith("/"):
        if not isinstance(data, dict):
            raise ValueError("Top-level key needs a JSON object")
        data[str(pointer)] = value
        return data
    parts = [p.replace("~1", "/").replace("~0", "~") for p in str(pointer).split("/")[1:]]
    node = data
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node.setdefault(part, {})
    last = parts[-1]
    if isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value
    return data


def _outcome(result: dict) -> dict:
    body = result.get("json")
    data = body.get("data") if isinstance(body, dict) else None
    errors = body.get("errors") if isinstance(body, dict) else None
    messages = [str(e.get("message") if isinstance(e, dict) else e)[:300] for e in (errors or [])][:5]
    empty = data is None or (isinstance(data, dict) and all(v is None for v in data.values()))
    status = int(result.get("status") or 0)
    return {"status": status, "data": data, "errors": messages,
            "denied": status in (401, 403) or (empty and bool(errors)) or status >= 500,
            "empty": empty}


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

class GraphQLAssessment:
    _graphql_schemas = SessionValue(dict)

    @staticmethod
    def _graphql_key(url: str) -> str:
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))

    async def _graphql_send(self, url: str, payload: Any, *, identity: str = "anonymous",
                            kind: str = "query", hypothesis_id: str = "",
                            map_traffic: bool = True) -> dict:
        http_url = check_scope(self, url)
        if kind == "subscription":
            raise ValueError("GraphQL subscriptions run over WebSocket: use graphql_subscribe "
                             "(graphql-transport-ws or legacy subscriptions-transport-ws)")
        post = method_allowed(self, http_url, "POST")
        if (kind == "mutation" or isinstance(payload, list)) and not post:
            check_scope(self, url, "POST")  # raises the operator rule's message
        headers = {"Accept": "application/graphql-response+json, application/json"}
        if post:
            method, target, body = "POST", http_url, payload
            headers["Content-Type"] = "application/json"
        else:
            # GraphQL-over-HTTP allows GET for queries; the header satisfies
            # Apollo's CSRF prevention without changing the operation.
            params = {"query": payload["query"]}
            if payload.get("variables"):
                params["variables"] = json.dumps(payload["variables"], separators=(",", ":"))
            if payload.get("operationName"):
                params["operationName"] = payload["operationName"]
            parts = urlsplit(http_url)
            query = "&".join(x for x in (parts.query, urlencode(params)) if x)
            method, target, body = "GET", urlunsplit(parts._replace(query=query)), None
            headers["Apollo-Require-Preflight"] = "true"
        exchange = await self._http_exchange(
            method, target, headers=headers, body=body,
            identity=None if identity == "legacy" else (identity or "anonymous"),
            use_auth_session=identity == "legacy", follow_redirects=False,
            hypothesis_id=hypothesis_id, map_traffic=map_traffic)
        text = exchange.get("_body_text") or ""
        return {"status": exchange["response"]["status"], "method": method,
                "evidence_id": exchange["evidence_id"], "json": json_or_text(text)}

    async def _graphql_run(self, url, query, variables, operation_name, identity, hypothesis_id,
                           map_traffic=True) -> dict:
        kind = operation_type(query, operation_name)
        payload = {"query": query, "variables": variables or {}}
        if operation_name:
            payload["operationName"] = operation_name
        result = await self._graphql_send(url, payload, identity=identity, kind=kind,
                                          hypothesis_id=hypothesis_id, map_traffic=map_traffic)
        return {**result, "kind": kind, **_outcome(result)}

    async def graphql_introspect(self, url: str, identity: str = "anonymous",
                                 use_suggestions: bool = True, hypothesis_id: str = "") -> str:
        """Fetch a GraphQL schema by introspection, else by field-suggestion probing."""
        evidence = []
        result = await self._graphql_send(url, {"query": INTROSPECTION_QUERY}, identity=identity,
                                          hypothesis_id=hypothesis_id)
        evidence.append(result["evidence_id"])
        body = result["json"] if isinstance(result["json"], dict) else {}
        schema_raw = (body.get("data") or {}).get("__schema") if isinstance(body.get("data"), dict) else None
        errors = [str((e or {}).get("message", e))[:200] if isinstance(e, dict) else str(e)[:200]
                  for e in body.get("errors") or []]
        if isinstance(schema_raw, dict):
            schema = normalize_introspection(schema_raw)
            introspection = "enabled"
        else:
            introspection = "disabled" if any(_INTROSPECTION_OFF.search(e) for e in errors) or errors else "unavailable"
            if not use_suggestions:
                return json.dumps({"url": url, "introspection": introspection, "errors": errors[:3],
                                   "evidence_ids": evidence})
            schema, more = await self._graphql_suggestions(url, identity, hypothesis_id)
            evidence.extend(more)
        self._graphql_schemas[self._graphql_key(check_scope(self, url))] = schema
        summary = schema_summary(schema)
        id_targets = []
        for kind in ("query", "mutation", "subscription"):
            root = schema.get(f"{kind}_type")
            for name, field in ((schema["types"].get(root) or {}).get("fields") or {}).items():
                ids = [a for a, t in field["args"].items() if _id_like(a, t)]
                if ids:
                    id_targets.append({"kind": kind, "field": name, "id_args": ids})
        return json.dumps({
            "url": url, "identity": identity, "introspection": introspection,
            "schema": summary, "id_argument_targets": id_targets[:30],
            "finding_note": ("Introspection exposure alone is informational; use the schema to "
                             "test authorization and injection.") if introspection == "enabled" else "",
            "next": "graphql_operations(url, kind='mutation') then graphql_authz_compare / graphql_idor_probe",
            "evidence_ids": evidence,
        })

    async def _graphql_suggestions(self, url: str, identity: str, hypothesis_id: str):
        """Recover a partial schema from "Did you mean" validation errors (bounded)."""
        evidence, sent = [], 0
        schema = {"source": "field_suggestions", "query_type": "Query", "mutation_type": "",
                  "subscription_type": "", "types": {}}

        async def probe(document: str) -> dict:
            nonlocal sent
            sent += 1
            result = await self._graphql_send(url, {"query": document}, identity=identity,
                                              hypothesis_id=hypothesis_id, map_traffic=False)
            evidence.append(result["evidence_id"])
            body = result["json"] if isinstance(result["json"], dict) else {}
            facts = parse_suggestions(body.get("errors") or [])
            facts["data"] = body.get("data") if isinstance(body.get("data"), dict) else {}
            return facts

        async def discover(root_kind: str, words) -> dict:
            fields: dict[str, dict] = {}
            invalid, queue, seen = set(), list(words), set()
            while queue and sent < MAX_SUGGESTION_REQUESTS:
                batch = [w for w in queue[:WORDS_PER_REQUEST] if w not in seen]
                queue = queue[WORDS_PER_REQUEST:]
                if not batch:
                    continue
                seen.update(batch)
                keyword = "mutation " if root_kind == "mutation" else ""
                facts = await probe(keyword + "{ " + " ".join(batch) + " }")
                invalid |= facts["invalid"]
                for word in batch:
                    if word in facts["invalid"]:
                        continue
                    if word in facts["objects"] or word in facts["args"] or word in facts["data"] or (
                            facts["invalid"] and word not in facts["invalid"]):
                        fields[word] = {"type": facts["objects"].get(word, "Unknown"),
                                        "args": facts["args"].get(word, {})}
                queue.extend(s for s in sorted(facts["suggested"]) if s not in seen and s not in fields)
            return fields

        query_fields = await discover("query", ROOT_WORDS)
        mutation_fields = await discover("mutation", [w for w in ROOT_WORDS if w[0].islower() and any(
            w.startswith(p) for p in ("create", "update", "delete", "add", "upload", "reset", "login", "register"))])
        schema["types"]["Query"] = {"kind": "OBJECT", "fields": query_fields, "input_fields": {}, "enum_values": []}
        if mutation_fields:
            schema["mutation_type"] = "Mutation"
            schema["types"]["Mutation"] = {"kind": "OBJECT", "fields": mutation_fields,
                                           "input_fields": {}, "enum_values": []}
        # One level of object fields for up to three object-typed query fields.
        for name, field in list(query_fields.items()):
            type_name = named_type(field["type"])
            if sent >= MAX_SUGGESTION_REQUESTS or type_name in ("Unknown", "") or type_name in schema["types"]:
                continue
            args = ", ".join(f"{a}: {_literal(t)}" for a, t in field["args"].items() if str(t).endswith("!"))
            facts = await probe("{ " + name + (f"({args})" if args else "") + " { " + " ".join(TYPE_WORDS) + " } }")
            found = {w: {"type": facts["objects"].get(w, "Unknown"), "args": {}}
                     for w in TYPE_WORDS if w not in facts["invalid"] and facts["invalid"]}
            for word in facts["suggested"]:
                found.setdefault(word, {"type": "Unknown", "args": {}})
            schema["types"][type_name] = {"kind": "OBJECT", "fields": found, "input_fields": {}, "enum_values": []}
        for root in ("Query", "Mutation"):
            for field in (schema["types"].get(root) or {}).get("fields", {}).values():
                type_name = named_type(field["type"])
                if type_name not in ("Unknown", "") and type_name not in schema["types"]:
                    schema["types"][type_name] = {"kind": "OBJECT", "fields": {}, "input_fields": {},
                                                  "enum_values": []}
        return schema, evidence

    async def graphql_operations(self, url: str, kind: str = "all", field: str = "",
                                 limit: int = 20) -> str:
        """Schema-aware operation documents with variable templates (no traffic)."""
        schema = self._graphql_schemas.get(self._graphql_key(check_scope(self, url)))
        if not schema:
            raise ValueError("No stored schema for this endpoint: call graphql_introspect first")
        kinds = ("query", "mutation", "subscription") if kind in ("all", "", None) else (str(kind),)
        if any(k not in ("query", "mutation", "subscription") for k in kinds):
            raise ValueError("kind must be query, mutation, subscription or all")
        rows = []
        for item in kinds:
            root = schema.get(f"{item}_type")
            for name in ((schema["types"].get(root) or {}).get("fields") or {}) if root else {}:
                if field and name != field:
                    continue
                row = build_operation(schema, item, name)
                if item == "subscription":
                    # Subscriptions run over WebSocket, not graphql_request.
                    row["tool"] = "graphql_subscribe"
                    row["authz_tool"] = "graphql_subscription_authz_compare"
                rows.append(row)
        limit = max(1, min(int(limit or 20), MAX_OPERATIONS))
        # ID-bearing operations first: they are the authorization targets.
        rows.sort(key=lambda r: (not r["id_args"], {"mutation": 0, "subscription": 1}.get(r["kind"], 2)))
        return json.dumps({"url": url, "schema_source": schema.get("source"),
                           "total": len(rows), "operations": rows[:limit]})

    async def graphql_request(self, url: str, query: str, variables: Optional[dict] = None,
                              operation_name: str = "", identity: str = "anonymous",
                              hypothesis_id: str = "") -> str:
        """Send one GraphQL operation and return data/errors with its evidence_id."""
        result = await self._graphql_run(url, query, variables, operation_name, identity, hypothesis_id)
        return json.dumps({"url": url, "identity": identity, "kind": result["kind"],
                           "transport": result["method"], "status": result["status"],
                           "data": preview(result["data"]), "errors": result["errors"],
                           "evidence_id": result["evidence_id"]})

    async def graphql_authz_compare(self, url: str, query: str, owner_identity: str,
                                    other_identities: Optional[list] = None,
                                    variables: Optional[dict] = None, operation_name: str = "",
                                    include_anonymous: bool = True,
                                    readback: Optional[dict] = None,
                                    hypothesis_id: str = "") -> str:
        """Same operation under several identities; prove cross-identity reads or writes."""
        kind = operation_type(query, operation_name)
        if kind == "subscription":
            return await self.graphql_subscription_authz_compare(
                url, owner_identity, other_identities, document=query, variables=variables,
                operation_name=operation_name, include_anonymous=include_anonymous,
                hypothesis_id=hypothesis_id)
        http_url = check_scope(self, url)
        others = compare_identities(owner_identity, other_identities, include_anonymous)
        owner_ok = identity_verified(self, owner_identity, http_url)
        evidence, rows = [], []
        if kind == "mutation":
            result = await self._graphql_mutation_compare(
                url, http_url, query, variables, operation_name, owner_identity, others,
                readback, hypothesis_id, evidence)
            rows, proof, note = result
        else:
            owner = await self._graphql_run(url, query, variables, operation_name, owner_identity, hypothesis_id)
            evidence.append(owner["evidence_id"])
            exclude = value_set(variables or {})
            if "anonymous" in others:
                others = ["anonymous"] + [o for o in others if o != "anonymous"]
            proof, note = False, ""
            for name in others:
                other = await self._graphql_run(url, query, variables, operation_name, name, hypothesis_id)
                evidence.append(other["evidence_id"])
                compared = ({"verdict": "denied"} if other["denied"]
                            else compare_owner_data(owner["data"], other["data"], exclude))
                if name == "anonymous" and not other["denied"]:
                    exclude = exclude | value_set(other["data"])
                verified = name == "anonymous" or identity_verified(self, name, http_url)
                confirmed = bool(owner_ok and verified and not owner["denied"]
                                 and compared["verdict"] in ("same_data", "overlap")
                                 and compared.get("shared_values"))
                proof |= confirmed
                rows.append({"identity": name, "status": other["status"], "errors": other["errors"][:2],
                             "identity_verified": verified, **compared, "proof_confirmed": confirmed,
                             "evidence_id": other["evidence_id"]})
            rows.insert(0, {"identity": owner_identity, "role": "owner", "status": owner["status"],
                            "denied": owner["denied"], "errors": owner["errors"][:2],
                            "identity_verified": owner_ok, "evidence_id": owner["evidence_id"]})
            if not owner_ok:
                note = "Verify the owner (check_test_identity) before this can confirm a proof."
        proof_id = record_proof(self, protocol="graphql", check="authz_compare", http_url=http_url,
                                identity=owner_identity, proof_confirmed=proof, evidence_ids=evidence,
                                detail={"operation_kind": kind, "comparisons": rows},
                                hypothesis_id=hypothesis_id)
        return json.dumps({"url": url, "kind": kind, "comparisons": rows, "proof_confirmed": proof,
                           "note": note or ("Confirm the object is private to the owner before "
                                            "submitting; cite proof_evidence_id and the exchanges."),
                           "proof_evidence_id": proof_id, "evidence_ids": evidence})

    async def _graphql_mutation_compare(self, url, http_url, query, variables, operation_name,
                                        owner, others, readback, hypothesis_id, evidence):
        marker = str((readback or {}).get("marker") or "")
        if readback and (len(marker) < 6 or not readback.get("query")):
            raise ValueError("readback needs a query and a unique marker of 6+ characters")
        if marker and marker not in json.dumps(variables or {}):
            raise ValueError("The readback marker must be part of the mutation variables")

        async def marker_seen() -> bool:
            result = await self._graphql_run(url, readback["query"], readback.get("variables"),
                                             readback.get("operation_name", ""), owner, hypothesis_id)
            evidence.append(result["evidence_id"])
            return marker in json.dumps(result["data"], default=str)

        owner_ok = identity_verified(self, owner, http_url)
        rows, proof = [], False
        present = await marker_seen() if readback else False
        stale_marker = bool(present)
        for name in [o for o in others if o != "anonymous"] + (["anonymous"] if "anonymous" in others else []):
            other = await self._graphql_run(url, query, variables, operation_name, name, hypothesis_id)
            evidence.append(other["evidence_id"])
            row = {"identity": name, "status": other["status"],
                   "accepted": not other["denied"] and not other["errors"],
                   "errors": other["errors"][:2], "evidence_id": other["evidence_id"],
                   "identity_verified": name == "anonymous" or identity_verified(self, name, http_url)}
            if readback and not present and row["accepted"]:
                present = await marker_seen()
                row["owner_readback_has_marker"] = present
                row["proof_confirmed"] = bool(present and owner_ok and row["identity_verified"])
                proof |= row["proof_confirmed"]
            rows.append(row)
        baseline = await self._graphql_run(url, query, variables, operation_name, owner, hypothesis_id)
        evidence.append(baseline["evidence_id"])
        rows.insert(0, {"identity": owner, "role": "owner", "status": baseline["status"],
                        "accepted": not baseline["denied"] and not baseline["errors"],
                        "identity_verified": owner_ok, "evidence_id": baseline["evidence_id"]})
        if not readback:
            note = ("A mutation accepted for another identity is a lead; pass readback={query, marker} "
                    "so the owner's readback proves the write.")
        elif stale_marker:
            note = "The readback marker was already present before the test; use a fresh marker."
        else:
            note = ""
        return rows, proof, note

    async def graphql_idor_probe(self, url: str, query: str, id_variable: str, candidate_ids: list,
                                 identity: str, variables: Optional[dict] = None,
                                 owner_identity: str = "", operation_name: str = "",
                                 hypothesis_id: str = "") -> str:
        """Swap an ID argument through candidate values; compare with the owner's read."""
        http_url = check_scope(self, url)
        ids = list(dict.fromkeys(candidate_ids or []))[:MAX_IDOR_IDS]
        if not ids:
            raise ValueError("candidate_ids is required")
        if owner_identity and owner_identity == identity:
            raise ValueError("owner_identity and identity must differ")
        kind = operation_type(query, operation_name)
        if kind != "query":
            raise ValueError("graphql_idor_probe reads; use graphql_authz_compare with readback for mutations")
        owner_ok = bool(owner_identity) and identity_verified(self, owner_identity, http_url)
        attacker_ok = identity == "anonymous" or identity_verified(self, identity, http_url)
        evidence, rows, proof = [], [], False
        for value in ids:
            current = set_pointer(variables or {}, id_variable, value)
            owner = None
            if owner_identity:
                owner = await self._graphql_run(url, query, current, operation_name, owner_identity,
                                                hypothesis_id, map_traffic=False)
                evidence.append(owner["evidence_id"])
            other = await self._graphql_run(url, query, current, operation_name, identity,
                                            hypothesis_id, map_traffic=False)
            evidence.append(other["evidence_id"])
            row = {"id": value, "status": other["status"], "data_returned": not other["empty"],
                   "denied": other["denied"], "errors": other["errors"][:1],
                   "evidence_id": other["evidence_id"]}
            if owner is not None:
                compared = ({"verdict": "denied"} if other["denied"] or owner["denied"]
                            else compare_owner_data(owner["data"], other["data"], value_set(current)))
                row.update(compared, owner_status=owner["status"], owner_evidence_id=owner["evidence_id"])
                row["proof_confirmed"] = bool(owner_ok and attacker_ok and compared["verdict"] in ("same_data", "overlap")
                                              and compared.get("shared_values"))
                proof |= row["proof_confirmed"]
            rows.append(row)
        proof_id = record_proof(self, protocol="graphql", check="idor", http_url=http_url, identity=identity,
                                proof_confirmed=proof, evidence_ids=evidence,
                                detail={"id_variable": id_variable, "owner_identity": owner_identity,
                                        "results": rows}, hypothesis_id=hypothesis_id)
        return json.dumps({"url": url, "identity": identity, "owner_identity": owner_identity,
                           "results": rows, "proof_confirmed": proof, "proof_evidence_id": proof_id,
                           "note": "" if owner_identity else
                           "Without owner_identity, returned data is a lead: show the object belongs to another identity."})

    async def graphql_injection_probe(self, url: str, query: str, variable: str,
                                      variables: Optional[dict] = None, identity: str = "anonymous",
                                      operation_name: str = "", hypothesis_id: str = "") -> str:
        """Bounded injection payloads in one string variable versus a baseline."""
        from app.services.agent.scoped_assessment.http_observe import _sql_error_family

        http_url = check_scope(self, url)
        base_vars = variables or {}
        original = base_vars.get(variable) if not str(variable).startswith("/") else None
        original = "aegis" if original is None else str(original)
        a, b = secrets.randbelow(900) + 100, secrets.randbelow(9000) + 1000
        product = str(a * b)
        payloads = [
            ("sql_quote", original + "'"), ("sql_double_quote", original + '"'),
            ("sql_comment", original + "'-- -"), ("bool_true", original + "' OR '1'='1"),
            ("bool_false", original + "' AND '1'='2"), ("template_braces", "{{%d*%d}}" % (a, b)),
            ("template_dollar", "${%d*%d}" % (a, b)), ("nosql_operator", {"$ne": None}),
        ]
        baseline = await self._graphql_run(url, query, set_pointer(base_vars, variable, original),
                                           operation_name, identity, hypothesis_id, map_traffic=False)
        base_text = json.dumps(baseline["json"], default=str)
        evidence, rows, signals = [baseline["evidence_id"]], {}, []
        for label, payload in payloads:
            result = await self._graphql_run(url, query, set_pointer(base_vars, variable, payload),
                                             operation_name, identity, hypothesis_id, map_traffic=False)
            evidence.append(result["evidence_id"])
            text = json.dumps(result["json"], default=str)
            sql = _sql_error_family(text.encode())
            row = {"payload": label, "status": result["status"], "errors": result["errors"][:1],
                   "same_as_baseline": result["data"] == baseline["data"],
                   "evidence_id": result["evidence_id"]}
            if sql and not _sql_error_family(base_text.encode()):
                row["sql_error_family"] = sql
                signals.append({"signal": "sql_error", "payload": label, "family": sql, "proof": False})
            if label.startswith("template") and product in text and product not in base_text:
                row["template_evaluated"] = True
                signals.append({"signal": "template_evaluation", "payload": label, "proof": True})
            rows[label] = row
        if (rows["bool_true"]["same_as_baseline"] and not rows["bool_false"]["same_as_baseline"]
                and not baseline["denied"]):
            signals.append({"signal": "boolean_differential", "proof": False})
        proof = any(s["proof"] for s in signals)
        proof_id = record_proof(self, protocol="graphql", check="injection", http_url=http_url,
                                identity=identity, proof_confirmed=proof, evidence_ids=evidence,
                                detail={"variable": variable, "signals": signals, "results": rows,
                                        "factors": [a, b]}, hypothesis_id=hypothesis_id)
        return json.dumps({"url": url, "variable": variable, "signals": signals, "results": list(rows.values()),
                           "proof_confirmed": proof, "proof_evidence_id": proof_id,
                           "baseline_evidence_id": baseline["evidence_id"],
                           "note": "SQL errors and boolean differentials are leads: confirm with a "
                                   "data-extracting or timing proof before submitting."})

    async def graphql_abuse_probe(self, url: str, identity: str = "anonymous",
                                  checks: Optional[list] = None, max_batch: int = 10,
                                  max_aliases: int = 50, max_depth: int = 8,
                                  hypothesis_id: str = "") -> str:
        """Batching, alias amplification and depth-limit checks (one bounded request each)."""
        http_url = check_scope(self, url)
        checks = [c for c in (checks or ["batch", "alias", "depth"]) if c in ("batch", "alias", "depth")]
        max_batch = max(2, min(int(max_batch or 10), 25))
        max_aliases = max(2, min(int(max_aliases or 50), 100))
        max_depth = max(3, min(int(max_depth or 8), 10))
        results, evidence = {}, []
        if "batch" in checks:
            if not method_allowed(self, http_url, "POST"):
                results["batch"] = {"skipped": "array batching needs POST, which the operator rules refuse"}
            else:
                sent = await self._graphql_send(url, [{"query": "query { __typename }"}] * max_batch,
                                                identity=identity, hypothesis_id=hypothesis_id, map_traffic=False)
                evidence.append(sent["evidence_id"])
                answered = sent["json"] if isinstance(sent["json"], list) else []
                results["batch"] = {"sent": max_batch, "answered": len(answered),
                                    "batching_accepted": len(answered) == max_batch,
                                    "status": sent["status"], "evidence_id": sent["evidence_id"]}
        if "alias" in checks:
            document = "query { " + " ".join(f"a{i}: __typename" for i in range(max_aliases)) + " }"
            run = await self._graphql_run(url, document, None, "", identity, hypothesis_id, map_traffic=False)
            evidence.append(run["evidence_id"])
            returned = len(run["data"]) if isinstance(run["data"], dict) else 0
            results["alias"] = {"sent": max_aliases, "returned": returned,
                                "alias_limit_enforced": returned < max_aliases,
                                "errors": run["errors"][:1], "evidence_id": run["evidence_id"]}
        if "depth" in checks:
            document = self._graphql_deep_document(http_url, max_depth)
            run = await self._graphql_run(url, document, None, "", identity, hypothesis_id, map_traffic=False)
            evidence.append(run["evidence_id"])
            limited = any(_DEPTH_ERROR.search(e) for e in run["errors"])
            results["depth"] = {"depth": max_depth, "executed": not run["empty"] and not run["errors"],
                                "depth_limit_enforced": limited, "errors": run["errors"][:1],
                                "evidence_id": run["evidence_id"]}
        weaknesses = [name for name, row in results.items()
                      if row.get("batching_accepted") or row.get("alias_limit_enforced") is False
                      or (name == "depth" and row.get("executed"))]
        proof_id = record_proof(self, protocol="graphql", check="abuse", http_url=http_url, identity=identity,
                                proof_confirmed=False, evidence_ids=evidence,
                                detail={"results": results, "weaknesses": weaknesses},
                                hypothesis_id=hypothesis_id)
        return json.dumps({"url": url, "results": results, "weaknesses": weaknesses,
                           "proof_evidence_id": proof_id,
                           "note": "Missing batch/alias/depth limits are hardening observations "
                                   "(DoS or brute-force amplification); do not send load to prove impact."})

    def _graphql_deep_document(self, http_url: str, depth: int) -> str:
        """Nested selection along a schema cycle, else along introspection types."""
        schema = self._graphql_schemas.get(self._graphql_key(http_url))
        if schema and schema.get("source") == "introspection":
            types = schema["types"]
            root = types.get(schema.get("query_type") or "") or {}

            def edges(type_name):
                for name, field in ((types.get(type_name) or {}).get("fields") or {}).items():
                    target = named_type(field["type"])
                    if not _required(field["args"]) and (types.get(target) or {}).get("kind") == "OBJECT":
                        yield name, target

            for root_field, start in edges(schema.get("query_type") or ""):
                if root.get("fields", {}).get(root_field, {}).get("args"):
                    continue
                for first, middle in edges(start):
                    back = next((name for name, target in edges(middle) if target == start), None)
                    if back:
                        chain, path = [], [first, back]
                        for i in range(depth - 1):
                            chain.append(path[i % 2])
                        inner = "__typename"
                        for name in reversed(chain):
                            inner = f"{name} {{ {inner} }}"
                        return f"query {{ {root_field} {{ {inner} }} }}"
        inner = "name"
        for _ in range(max(1, (depth - 2) // 2)):
            inner = f"fields {{ type {{ {inner} }} }}"
        return "query { __schema { types { " + inner + " } } }"


__all__ = ["GraphQLAssessment", "operation_type", "normalize_introspection", "build_operation",
           "parse_suggestions", "set_pointer", "INTROSPECTION_QUERY"]
