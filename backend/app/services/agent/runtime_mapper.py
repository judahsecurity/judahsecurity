"""Bounded, passive application operations from observed browser/HTTP traffic.

Protocol hints describe surfaces, never vulnerability evidence. Request values,
credentials and response bodies are deliberately excluded from the inventory.
"""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import parse_qs, urlsplit, urlunsplit
import xml.etree.ElementTree as ET

from app.services.agent.static_assets import is_static_asset

MAX_BODY = 262144
MAX_OPERATIONS = 1000


def stable_id(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:24]


def normalize_request(
    request: dict, *, identity: str = "anonymous", source: str = "runtime"
) -> list[dict]:
    url = urlsplit(str(request.get("url", "")))
    if (
        url.scheme not in ("http", "https", "ws", "wss")
        or not url.hostname
        or url.username
        or url.password
    ):
        return []
    try:
        port = url.port
    except ValueError:
        return []
    host = url.hostname.lower()
    authority = f"[{host}]" if ":" in host else host
    if port and port != (443 if url.scheme in ("https", "wss") else 80):
        authority += f":{port}"
    path = url.path or "/"
    if is_static_asset(path):
        return []
    endpoint = urlunsplit((url.scheme, authority, path, "", ""))
    method = str(request.get("method") or "GET").upper()
    headers = {
        str(k).lower(): str(v) for k, v in (request.get("headers") or {}).items()
    }
    content_type = headers.get("content-type", "").lower()
    query = parse_qs(url.query, keep_blank_values=True)
    parameters = {"query:" + key for key in query}
    body = request.get("body", request.get("post_data", "")) or ""
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    truncated = len(str(body)) > MAX_BODY
    body = str(body)[:MAX_BODY]
    try:
        parsed = json.loads(body) if body else {}
    except (ValueError, TypeError):
        parsed = {}
    operations = []
    if url.scheme in ("ws", "wss") or headers.get("upgrade", "").lower() == "websocket":
        operations = [("websocket", "connect", set(), "handshake_only")]
        # v2: the browser's ws:// connect and an http:// Upgrade request to the
        # same path are one channel: key both on the ws scheme so they merge
        # instead of opening a second handshake cell.
        ws_scheme = {"http": "ws", "https": "wss"}.get(url.scheme, url.scheme)
        endpoint = urlunsplit((ws_scheme, authority, path, "", ""))
    elif "grpc-web" in content_type:
        operations = [
            ("grpc-web", path.rsplit("/", 1)[-1], set(), "method_only_no_descriptors")
        ]
    elif "soap" in content_type or "soapaction" in headers:
        action = headers.get("soapaction", "").strip('"')
        if (
            len(body) <= MAX_BODY
            and "<!DOCTYPE" not in body.upper()
            and "<!ENTITY" not in body.upper()
        ):
            try:
                root = ET.fromstring(body)
                soap_body = next(
                    (e for e in root.iter() if e.tag.rsplit("}", 1)[-1] == "Body"), None
                )
                if soap_body is not None and len(soap_body):
                    action = action or soap_body[0].tag
                    parameters.update(
                        "body:" + child.tag.rsplit("}", 1)[-1] for child in soap_body[0]
                    )
            except ET.ParseError:
                pass
        operations = [("soap", action or path, set(), "observed_envelope")]
    else:
        items = parsed if isinstance(parsed, list) else [parsed]
        for item in items[:100]:
            if not isinstance(item, dict):
                continue
            gql = item.get("query") or (query.get("query") or [""])[0]
            if not isinstance(gql, str) or not re.search(
                r"\b(query|mutation|subscription)\b|^\s*\{", gql
            ):
                continue
            match = re.search(r"\b(query|mutation|subscription)\s+(\w+)", gql)
            name = item.get("operationName") or (query.get("operationName") or [""])[0]
            name = name or (match.group(2) if match else "anonymous")
            # Preserve two different operations at the same /graphql endpoint, including anonymous operations.
            fingerprint = stable_id(gql)
            variables = item.get("variables") or {}
            keys = set(variables) if isinstance(variables, dict) else set()
            operations.append(
                (
                    "graphql",
                    f"{name}:{fingerprint}",
                    {"variable:" + k for k in keys},
                    "observed_query",
                )
            )
        if not operations:
            if isinstance(parsed, dict):
                parameters.update("body:" + key for key in parsed)
            if "application/x-www-form-urlencoded" in content_type:
                parameters.update(
                    "body:" + key for key in parse_qs(body, keep_blank_values=True)
                )
            operations = [("rest", method + " " + path, set(), "observed_request")]
    return [
        dict(
            id=stable_id(endpoint, method, protocol, operation),
            url=endpoint,
            host=host,
            path=path,
            method=method,
            protocol=protocol,
            operation=operation,
            parameters=sorted(parameters | extra),
            content_type=content_type[:100],
            # v4: no identity = agent test traffic, not an observation.
            identities=[identity] if identity else [],
            sources=[source],
            request_content_type=content_type.split(";", 1)[0][:100] if content_type else "",
            fidelity=("truncated_body:" if truncated else "") + fidelity,
            discovery_only=True,
        )
        for protocol, operation, extra, fidelity in operations
    ]


def merge_operations(existing: list[dict], incoming: list[dict]) -> list[dict]:
    rows = {row["id"]: dict(row) for row in existing}
    for item in incoming:
        if item["id"] not in rows:
            if len(rows) < MAX_OPERATIONS:
                rows[item["id"]] = dict(item)
            continue
        row = rows[item["id"]]
        for key in ("identities", "sources", "parameters", "capture_ids"):
            row[key] = sorted(set(row.get(key, [])) | set(item.get(key, [])))
        if item.get("action_refs"):
            # The first few actions that sent this operation, in order.
            refs = list(row.get("action_refs") or [])
            for ref in item["action_refs"]:
                if ref not in refs and len(refs) < 5:
                    refs.append(ref)
            row["action_refs"] = refs
        for key in ("status", "content_type", "request_content_type"):
            if item.get(key) is not None and not row.get(key):
                row[key] = item[key]
        if item.get("inferred_parameters"):
            row["inferred_parameters"] = sorted(
                set(row.get("inferred_parameters") or []) | set(item["inferred_parameters"])
            )[:60]
        if item.get("harvest_request") and not row.get("harvest_request"):
            row["harvest_request"] = item["harvest_request"]
        if item.get("server_messages") or item.get("frame_samples") or item.get("server_events"):
            from app.services.agent.stubbed_harvest import merge_frame_metadata

            merge_frame_metadata(row, item)
        if row.get("harvested_unsent") or item.get("harvested_unsent"):
            # k2: an operation known only from a request the crawler answered
            # locally stays non-citable until a real response is observed.
            unsent = row.get("status") is None and not row.get("capture_ids")
            row["harvested_unsent"] = unsent
            row["evidence_eligible"] = not unsent
    return list(rows.values())


def ingest_capability_map_operations(brain, cmap: dict) -> list[dict]:
    """Move observed/scoped API metadata into the central operation ledger.

    The map contains names and capture references, never private request values.
    Static JS routes remain discovery leads; captured browser requests carry a
    private exchange ID that the scoped executor can replay.
    """
    root = urlsplit(str(cmap.get("scope") or ""))
    if root.scheme not in ("http", "https") or not root.netloc:
        root = urlsplit(str(cmap.get("target") or ""))
    if root.scheme not in ("http", "https") or not root.netloc:
        return []
    from app.services.agent.parameter_inventory import collect_parameter_inventory

    parameter_inventory = collect_parameter_inventory(cmap)
    incoming = []
    for endpoint in (cmap.get("api_endpoints") or [])[:300]:
        if not isinstance(endpoint, dict):
            continue
        method = str(endpoint.get("method") or "GET").upper()
        path = str(endpoint.get("path") or "")
        if is_static_asset(path):
            continue
        host = str(endpoint.get("host") or root.netloc).lower()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"} or not path.startswith("/") or path.startswith("//"):
            continue
        if ("?" in path or "#" in path or len(path) > 512 or host != root.netloc.lower()):
            continue
        url = f"{root.scheme}://{root.netloc}{path}"
        normalized = normalize_request({"url": url, "method": method},
                                       identity=str(endpoint.get("identity") or "anonymous"),
                                       source=str(endpoint.get("source") or "capability_map"))
        if not normalized:
            continue
        row = normalized[0]
        captured_graphql = (
            endpoint.get("protocol") == "graphql"
            and endpoint.get("graphql_operation_type") in {"query", "mutation", "subscription"}
            and isinstance(endpoint.get("graphql_document_sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", endpoint["graphql_document_sha256"])
            and bool(endpoint.get("artifact_id"))
        )
        if captured_graphql:
            operation_name = str(endpoint.get("graphql_operation_name") or "anonymous")
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", operation_name):
                operation_name = "anonymous"
            row["protocol"] = "graphql"
            row["operation"] = (
                f"{endpoint['graphql_operation_type']}:{operation_name}:"
                f"{endpoint['graphql_document_sha256'][:16]}"
            )
            row["id"] = stable_id(url, method, row["protocol"], row["operation"])
            row["fidelity"] = "browser_observed_operation"
            row["graphql_operation_type"] = endpoint["graphql_operation_type"]
            row["graphql_operation_name"] = operation_name
        parameter_rows = (
            (cmap.get("parameter_inventory") or []) if captured_graphql
            else parameter_inventory
        )
        row["parameters"] = sorted({
            f"{part.get('location')}:{part.get('name')}"
            for part in parameter_rows
            if isinstance(part, dict) and part.get("method") == method
            and (part.get("host") in (None, "", root.netloc.lower()))
            and part.get("path") == path
            and (not captured_graphql or part.get("artifact_id") == endpoint.get("artifact_id"))
            and part.get("location") and part.get("name")
        })
        if endpoint.get("artifact_id"):
            row["capture_ids"] = [str(endpoint["artifact_id"])[:80]]
        if endpoint.get("status") is not None:
            row["status"] = endpoint["status"]
        if endpoint.get("content_type"):
            row["content_type"] = str(endpoint["content_type"])[:100]
        incoming.append(row)
    brain.application_operations = merge_operations(brain.application_operations, incoming)
    ingest_operations(brain, [])
    return incoming


def ingest_operations(
    brain, requests: list[dict], *, identity="anonymous", source="runtime"
) -> list[dict]:
    from app.services.agent.engagement_brain import Hypothesis
    from app.services.agent.penetration_task_graph import sync_graph_from_brain

    incoming = [
        op
        for req in requests[:MAX_OPERATIONS]
        if isinstance(req, dict)
        for op in normalize_request(req, identity=identity, source=source)
    ]
    brain.application_operations = merge_operations(
        brain.application_operations, incoming
    )
    known = {h.id for h in brain.hypotheses}
    for op in brain.application_operations:
        hid = "operation-" + op["id"]
        if hid in known:
            continue
        brain.hypotheses.append(
            Hypothesis(
                id=hid,
                title=f"Assess {op['protocol']} {op['method']} {op['path']}",
                assumption="Observed operation requires authorization and input-boundary assessment",
                test="Generate identity matrix; establish controlled objects and explicit access expectations",
                pass_criteria="Independent reproduction with a content or persisted-state proof",
                kill_criteria="Controlled test refutes this specific operation and identity hypothesis",
                # v2: object- and function-level authorization of an observed
                # operation (and its identity-matrix cells) is api_authz work;
                # auth_logic keeps login, session, token and CSRF checks, and a
                # WebSocket connect (auth on upgrade, foreign Origin) with them.
                specialist="auth_logic" if op.get("protocol") == "websocket" else "api_authz",
                target=op["url"],
                source="runtime",
                operation_id=op["id"],
            )
        )
    # k2: harvested (never sent) writes get mass-assignment, write-authz and
    # stored-XSS hypotheses so their coverage cells reach the right specialist.
    from app.services.agent.stubbed_harvest import seed_harvest_hypotheses

    seed_harvest_hypotheses(brain)
    brain.task_graph = sync_graph_from_brain(brain).to_dict()
    return incoming
