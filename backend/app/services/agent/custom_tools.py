"""Admin-registered custom agent tools (parity P23).

Definitions live in ``agent_custom_tools``. The agent sees enabled tools (and
their JSON parameter schemas) in its tool list and calls one with
``custom_tool_call(tool, params)``. Each call:

1. passes the confirmation gate under the policy key ``custom:<name>``
   (``confirmation_service.gate``): when no policy pattern names it, the
   decision is ``confirm`` even if the org turned confirmations off;
2. validates ``params`` against the tool's schema;
3. runs:

   * ``http``: the URL / headers / body templates are filled in, the URL must
     be inside the run's assessment scope (``assessment_scope``) and the method
     allowed by the write policy; the request goes through the assessment
     transport (proxy, egress governor, request budget hooks) and redirects
     are not followed;
   * ``sandbox_script``: the script runs in the isolated probe runner only
     (``custom_probe.run_custom_probe_isolated``); with any other probe mode the
     call is refused.

Secrets are referenced as ``{{secret.NAME}}`` in headers and bodies only
(never in URLs), stored encrypted, masked in API responses, and redacted from
tool output.
"""

from __future__ import annotations

import copy
import json
import re
from contextvars import ContextVar
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

KINDS = ("http", "sandbox_script")
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
BODY_TYPES = ("none", "json", "form", "text")
NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
_SPECIALIST = re.compile(r"^(\*|[a-z0-9_]{1,64})$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_SECRET_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.]{0,80})\s*\}\}")
POLICY_PREFIX = "custom:"
CUSTOM_DISPATCH = "custom_tool_call"
MAX_SCRIPT_CHARS = 12_000
MAX_TEMPLATE_CHARS = 20_000
MAX_OUTPUT_CHARS = 8_000
MAX_PARAMS = 30
SCHEMA_TYPES = ("string", "integer", "number", "boolean", "array")
TOOLS_PER_ORG = 100

current_specialist: ContextVar[str] = ContextVar("current_custom_tool_specialist", default="")


class CustomToolError(ValueError):
    pass


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_CUSTOM_TOOLS_ENABLED", True))


def policy_key(name: str) -> str:
    return f"{POLICY_PREFIX}{name}"


# ---------------------------------------------------------------------------
# Parameter schema (a small JSON Schema subset, validated without jsonschema)
# ---------------------------------------------------------------------------


def validate_schema(schema: Any) -> Dict[str, Any]:
    if schema in (None, {}):
        return {"type": "object", "properties": {}, "required": []}
    if not isinstance(schema, dict) or schema.get("type", "object") != "object":
        raise CustomToolError("parameters schema must be a JSON object schema (type: object)")
    props = schema.get("properties") or {}
    if not isinstance(props, dict) or len(props) > MAX_PARAMS:
        raise CustomToolError(f"properties must be an object with at most {MAX_PARAMS} entries")
    clean_props: Dict[str, Any] = {}
    for name, spec in props.items():
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$", str(name)) or name in ("secret", "target"):
            raise CustomToolError(f"parameter name not allowed: {str(name)[:64]}")
        if not isinstance(spec, dict):
            raise CustomToolError(f"parameter {name}: spec must be an object")
        ptype = spec.get("type", "string")
        if ptype not in SCHEMA_TYPES:
            raise CustomToolError(f"parameter {name}: type must be one of {', '.join(SCHEMA_TYPES)}")
        item: Dict[str, Any] = {"type": ptype}
        if spec.get("description"):
            item["description"] = str(spec["description"])[:300]
        if "enum" in spec:
            if not isinstance(spec["enum"], list) or not spec["enum"] or len(spec["enum"]) > 50:
                raise CustomToolError(f"parameter {name}: enum must be a non-empty list (max 50)")
            item["enum"] = spec["enum"]
        for key in ("maxLength", "minimum", "maximum", "maxItems", "pattern", "default"):
            if key in spec:
                item[key] = spec[key]
        if "pattern" in item:
            try:
                re.compile(str(item["pattern"]))
            except re.error:
                raise CustomToolError(f"parameter {name}: invalid pattern") from None
        if ptype == "array":
            sub = (spec.get("items") or {}).get("type", "string")
            if sub not in ("string", "integer", "number", "boolean"):
                raise CustomToolError(f"parameter {name}: array items must be scalar")
            item["items"] = {"type": sub}
        clean_props[str(name)] = item
    required = schema.get("required") or []
    if not isinstance(required, list) or any(r not in clean_props for r in required):
        raise CustomToolError("required must list declared properties")
    return {"type": "object", "properties": clean_props, "required": list(required)}


def _check_type(name: str, value: Any, spec: Dict[str, Any]) -> Any:
    ptype = spec.get("type", "string")
    if ptype == "string":
        if not isinstance(value, str):
            raise CustomToolError(f"{name}: expected a string")
        if len(value) > int(spec.get("maxLength") or 4000):
            raise CustomToolError(f"{name}: longer than {int(spec.get('maxLength') or 4000)} characters")
        if spec.get("pattern") and not re.fullmatch(str(spec["pattern"]), value):
            raise CustomToolError(f"{name}: does not match the required pattern")
    elif ptype == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise CustomToolError(f"{name}: expected an integer")
    elif ptype == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise CustomToolError(f"{name}: expected a number")
    elif ptype == "boolean":
        if not isinstance(value, bool):
            raise CustomToolError(f"{name}: expected true or false")
    elif ptype == "array":
        if not isinstance(value, list) or len(value) > int(spec.get("maxItems") or 50):
            raise CustomToolError(f"{name}: expected a list of at most {int(spec.get('maxItems') or 50)} items")
        sub = {"type": (spec.get("items") or {}).get("type", "string")}
        value = [_check_type(f"{name}[]", v, sub) for v in value]
    if ptype in ("integer", "number"):
        if "minimum" in spec and value < spec["minimum"]:
            raise CustomToolError(f"{name}: below minimum {spec['minimum']}")
        if "maximum" in spec and value > spec["maximum"]:
            raise CustomToolError(f"{name}: above maximum {spec['maximum']}")
    if "enum" in spec and value not in spec["enum"]:
        raise CustomToolError(f"{name}: not one of the allowed values")
    return value


def validate_params(schema: Dict[str, Any], params: Any) -> Dict[str, Any]:
    if params is None:
        params = {}
    if isinstance(params, str):
        try:
            params = json.loads(params) if params.strip() else {}
        except ValueError:
            raise CustomToolError("params must be a JSON object") from None
    if not isinstance(params, dict):
        raise CustomToolError("params must be an object")
    props = (schema or {}).get("properties") or {}
    unknown = [k for k in params if k not in props]
    if unknown:
        raise CustomToolError(f"unknown parameter(s): {', '.join(sorted(unknown))[:200]}")
    out: Dict[str, Any] = {}
    for name, spec in props.items():
        if name in params:
            out[name] = _check_type(name, params[name], spec)
        elif "default" in spec:
            out[name] = spec["default"]
        elif name in ((schema or {}).get("required") or []):
            raise CustomToolError(f"missing required parameter: {name}")
    return out


# ---------------------------------------------------------------------------
# Definition validation
# ---------------------------------------------------------------------------


def _placeholders(text: str) -> List[str]:
    return [m.group(1) for m in _PLACEHOLDER.finditer(text or "")]


def validate_definition(name: Any, description: Any, kind: Any, schema: Any, config: Any,
                        secrets: Any, allowed_specialists: Any) -> Dict[str, Any]:
    name = str(name or "").strip().lower()
    if not NAME_RE.match(name):
        raise CustomToolError("name: start with a letter; lowercase letters, digits and '_' (2-48)")
    description = " ".join(str(description or "").split())
    if not description or len(description) > 1000:
        raise CustomToolError("description is required (at most 1000 characters)")
    kind = str(kind or "").strip()
    if kind not in KINDS:
        raise CustomToolError("kind must be http or sandbox_script")
    schema = validate_schema(schema)
    if not isinstance(secrets, dict) or len(secrets) > 20:
        raise CustomToolError("secrets must be an object with at most 20 entries")
    clean_secrets: Dict[str, str] = {}
    for key, value in secrets.items():
        if not _SECRET_NAME.match(str(key)):
            raise CustomToolError(f"secret name not allowed: {str(key)[:64]}")
        value = str(value if value is not None else "")
        if len(value) > 4000 or "\n" in value or "\r" in value:
            raise CustomToolError(f"secret {key}: value not allowed")
        clean_secrets[str(key)] = value
    config = config if isinstance(config, dict) else {}
    params = set((schema.get("properties") or {}).keys())
    if kind == "http":
        clean = _validate_http(config, params, set(clean_secrets))
    else:
        clean = _validate_script(config)
    specialists: List[str] = []
    for item in allowed_specialists or []:
        item = str(item).strip().lower()
        if not _SPECIALIST.match(item):
            raise CustomToolError(f"not a specialist name: {item[:64]}")
        if item not in specialists:
            specialists.append(item)
    return {"name": name, "description": description, "kind": kind, "parameters_schema": schema,
            "config": clean, "secrets": clean_secrets, "allowed_specialists": specialists}


def _check_refs(text: str, params: set, secrets: set, *, where: str, allow_secrets: bool) -> None:
    for ref in _placeholders(text):
        if ref == "target":
            continue
        if ref.startswith("secret."):
            if not allow_secrets:
                raise CustomToolError(f"{where}: secrets are not allowed here")
            if ref[7:] not in secrets:
                raise CustomToolError(f"{where}: unknown secret {ref[7:]}")
            continue
        if ref not in params:
            raise CustomToolError(f"{where}: unknown parameter {ref}")


def _validate_http(config: Dict[str, Any], params: set, secrets: set) -> Dict[str, Any]:
    method = str(config.get("method") or "GET").upper()
    if method not in METHODS:
        raise CustomToolError(f"method must be one of {', '.join(METHODS)}")
    url = str(config.get("url") or "").strip()
    if not url or len(url) > 2000:
        raise CustomToolError("url template is required (at most 2000 characters)")
    if not (url.startswith(("http://", "https://")) or url.startswith("{{target}}")
            or re.match(r"^\{\{\s*target\s*\}\}", url)):
        raise CustomToolError("url must start with http://, https:// or {{target}}")
    _check_refs(url, params, secrets, where="url", allow_secrets=False)
    host_part = urlsplit(_PLACEHOLDER.sub("x", url)).netloc if "://" in url else ""
    if host_part and _PLACEHOLDER.search(url.split("://", 1)[1].split("/", 1)[0]):
        raise CustomToolError("url host must be fixed or {{target}}; parameters may only fill path and query")
    headers = config.get("headers") or {}
    if not isinstance(headers, dict) or len(headers) > 20:
        raise CustomToolError("headers must be an object with at most 20 entries")
    clean_headers: Dict[str, str] = {}
    for key, value in headers.items():
        key = str(key).strip()
        if not _HEADER_NAME.match(key) or key.lower() in {"host", "content-length", "transfer-encoding"}:
            raise CustomToolError(f"header name not allowed: {key[:64]}")
        value = str(value)
        if "\n" in value or "\r" in value or len(value) > 4000:
            raise CustomToolError(f"header value not allowed for {key}")
        _check_refs(value, params, secrets, where=f"header {key}", allow_secrets=True)
        clean_headers[key] = value
    body_type = str(config.get("body_type") or "none")
    if body_type not in BODY_TYPES:
        raise CustomToolError(f"body_type must be one of {', '.join(BODY_TYPES)}")
    body = config.get("body")
    if body_type == "none":
        body = None
    elif body_type == "json":
        if isinstance(body, str):
            try:
                body = json.loads(body) if body.strip() else {}
            except ValueError:
                raise CustomToolError("json body template must be valid JSON") from None
        _check_refs(json.dumps(body), params, secrets, where="body", allow_secrets=True)
    elif body_type == "form":
        if not isinstance(body, dict):
            raise CustomToolError("form body must be an object of field -> template")
        body = {str(k): str(v) for k, v in body.items()}
        _check_refs(json.dumps(body), params, secrets, where="body", allow_secrets=True)
    else:
        body = str(body or "")
        _check_refs(body, params, secrets, where="body", allow_secrets=True)
    if body is not None and len(json.dumps(body)) > MAX_TEMPLATE_CHARS:
        raise CustomToolError("body template is too large")
    timeout = float(config.get("timeout_sec") or 20)
    return {"method": method, "url": url, "headers": clean_headers, "body_type": body_type,
            "body": body, "timeout_sec": max(1.0, min(timeout, 60.0))}


def _validate_script(config: Dict[str, Any]) -> Dict[str, Any]:
    script = str(config.get("script") or "")
    if not script.strip():
        raise CustomToolError("script is required")
    if len(script) > MAX_SCRIPT_CHARS:
        raise CustomToolError(f"script is longer than {MAX_SCRIPT_CHARS} characters")
    from app.services.agent.custom_probe import validate_probe_source

    errors = validate_probe_source(_script_with_inputs(script, {}, {}))
    if errors:
        raise CustomToolError("script rejected by the probe sandbox: " + "; ".join(errors[:5]))
    timeout = float(config.get("timeout_sec") or 20)
    return {"script": script, "timeout_sec": max(3.0, min(timeout, 45.0))}


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _fill(text: str, params: Dict[str, Any], secrets: Dict[str, str], target: str, *,
          encode: bool) -> str:
    def repl(match: "re.Match[str]") -> str:
        ref = match.group(1)
        if ref == "target":
            return target
        if ref.startswith("secret."):
            return secrets.get(ref[7:], "")
        value = params.get(ref, "")
        value = json.dumps(value) if isinstance(value, (list, dict)) else (
            ("true" if value else "false") if isinstance(value, bool) else str(value))
        return quote(value, safe="") if encode else value

    return _PLACEHOLDER.sub(repl, text or "")


def _fill_json(node: Any, params: Dict[str, Any], secrets: Dict[str, str], target: str) -> Any:
    if isinstance(node, dict):
        return {k: _fill_json(v, params, secrets, target) for k, v in node.items()}
    if isinstance(node, list):
        return [_fill_json(v, params, secrets, target) for v in node]
    if isinstance(node, str):
        whole = _PLACEHOLDER.fullmatch(node.strip())
        if whole and not whole.group(1).startswith("secret.") and whole.group(1) != "target":
            return params.get(whole.group(1))
        return _fill(node, params, secrets, target, encode=False)
    return node


def target_base(target: str) -> str:
    target = str(target or "").strip()
    if not target:
        return ""
    if "://" not in target:
        target = f"https://{target}"
    parts = urlsplit(target)
    return f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""


def render_http(config: Dict[str, Any], params: Dict[str, Any], secrets: Dict[str, str],
                target: str) -> Dict[str, Any]:
    base = target_base(target)
    url = config["url"]
    if "target" in _placeholders(url) and not base:
        raise CustomToolError("this tool needs a primary target ({{target}}) and none is set")
    url = _fill(url, params, secrets, base, encode=True)
    headers = {k: _fill(v, params, secrets, base, encode=False) for k, v in config["headers"].items()}
    for key, value in headers.items():
        if "\n" in value or "\r" in value:
            raise CustomToolError(f"header {key} would contain a line break")
    body_type = config.get("body_type") or "none"
    request: Dict[str, Any] = {"method": config["method"], "url": url, "headers": headers}
    if body_type == "json":
        request["json"] = _fill_json(copy.deepcopy(config.get("body")), params, secrets, base)
    elif body_type == "form":
        request["data"] = {k: _fill(v, params, secrets, base, encode=False)
                           for k, v in (config.get("body") or {}).items()}
    elif body_type == "text":
        request["content"] = _fill(str(config.get("body") or ""), params, secrets, base, encode=False)
    return request


def _script_with_inputs(script: str, params: Dict[str, Any], secrets: Dict[str, str]) -> str:
    return ("PARAMS = json.loads(" + repr(json.dumps(params)) + ")\n"
            "SECRETS = json.loads(" + repr(json.dumps(secrets)) + ")\n" + script)


def redact(text: str, secrets: Dict[str, str]) -> str:
    for value in sorted((v for v in secrets.values() if v and len(v) >= 4), key=len, reverse=True):
        text = text.replace(value, "[secret]")
    return text


# ---------------------------------------------------------------------------
# Rows, prompt docs, specialists
# ---------------------------------------------------------------------------


def secrets_of(row: Any) -> Dict[str, str]:
    from app.services.secret_box import decrypt_json

    return {str(k): str(v) for k, v in decrypt_json(row.secrets_encrypted or "").items()}


def specialist_allowed(row: Any, specialist: str) -> bool:
    if not specialist:
        return True
    allowed = [str(s).lower() for s in (row.allowed_specialists or [])]
    return "*" in allowed or specialist.lower() in allowed


def tools_for(organization_id: Optional[int], specialist: str = "") -> List[Any]:
    """Enabled tools this agent may call (detached rows). Blocking."""
    if not organization_id or not enabled():
        return []
    from app.db.database import SessionLocal
    from app.models.agent_custom_tool import AgentCustomTool

    with SessionLocal() as db:
        rows = db.query(AgentCustomTool).filter(
            AgentCustomTool.organization_id == int(organization_id),
            AgentCustomTool.enabled.is_(True)).order_by(AgentCustomTool.name).all()
        for row in rows:
            db.expunge(row)
    return [row for row in rows if specialist_allowed(row, specialist)]


def specialist_has_tools(organization_id: Optional[int], specialist: str) -> bool:
    try:
        return bool(tools_for(organization_id, specialist))
    except Exception:
        return False


def docs_for_prompt(rows: List[Any]) -> str:
    if not rows:
        return ""
    lines = ["### Organization custom tools (call with custom_tool_call(tool, params); "
             "every call waits for operator approval unless policy allows it)"]
    for row in rows[:40]:
        schema = row.parameters_schema or {}
        props = schema.get("properties") or {}
        required = set(schema.get("required") or [])
        args = ", ".join(f"{k}{'' if k in required else '?'}: {v.get('type', 'string')}"
                         for k, v in props.items())
        lines.append(f"- **{row.name}** ({row.kind}): {row.description[:300]} "
                     f"Params: {{{args}}}")
    return "\n".join(lines)


def describe_for_agent(organization_id: Optional[int], specialist: str = "") -> str:
    rows = tools_for(organization_id, specialist)
    if not rows:
        return "No custom tools are registered for this agent."
    return json.dumps([{"name": r.name, "kind": r.kind, "description": r.description,
                        "parameters": r.parameters_schema or {}} for r in rows], indent=2)


def get_tool(organization_id: int, name: str, specialist: str = "") -> Any:
    for row in tools_for(organization_id, specialist):
        if row.name == str(name or "").strip().lower():
            return row
    raise CustomToolError(f"no custom tool named '{str(name)[:64]}' is available to this agent")


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------


async def execute(row: Any, params: Any, manager: Any, *, target: str = "",
                  test: bool = False) -> Dict[str, Any]:
    """Run a custom tool. ``manager`` supplies the assessment scope (tools.ToolManager)."""
    secrets = secrets_of(row)
    values = validate_params(row.parameters_schema or {}, params)
    if row.kind == "http":
        result = await _execute_http(row, values, secrets, manager, target)
    elif row.kind == "sandbox_script":
        result = await _execute_script(row, values, secrets, manager)
    else:
        raise CustomToolError("unknown tool kind")
    for key in ("output", "error", "stderr"):
        if isinstance(result.get(key), str):
            result[key] = redact(result[key], secrets)
    result["tool"] = row.name
    result["kind"] = row.kind
    return result


async def _execute_http(row: Any, values: Dict[str, Any], secrets: Dict[str, str],
                        manager: Any, target: str) -> Dict[str, Any]:
    import httpx

    from app.services.agent.assessment_proxy import assessment_httpx_options, pin_assessment_options
    from app.services.agent.assessment_scope import assert_method_allowed, assert_url_in_scope

    request = render_http(row.config or {}, values, secrets, target)
    try:
        assert_url_in_scope(manager, request["url"])
        assert_method_allowed(manager, request["url"], request["method"])
    except ValueError as exc:
        return {"success": False, "error": "scope_denied", "output": str(exc)}
    from app.services.agent.tool_guard import check_tool_call

    guard = check_tool_call("custom_tool_call", {"url": request["url"]})
    if guard.blocked:
        return {"success": False, "error": "tool_guard_blocked", "output": guard.to_result("custom_tool_call").get("output", "blocked")}
    timeout = float((row.config or {}).get("timeout_sec") or 20)
    options = pin_assessment_options(assessment_httpx_options())
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, **options) as client:
            response = await client.request(**request)
    except httpx.HTTPError as exc:
        return {"success": False, "error": "request_failed", "output": type(exc).__name__}
    body = response.text[:MAX_OUTPUT_CHARS]
    result = {
        "success": response.status_code < 400,
        "status": response.status_code,
        "method": request["method"],
        "url": request["url"],
        "headers": {k: v for k, v in list(response.headers.items())[:40]
                    if k.lower() not in {"set-cookie"}},
        "output": body,
        "truncated": len(response.text) > MAX_OUTPUT_CHARS,
    }
    if 300 <= response.status_code < 400:
        result["redirect_not_followed"] = response.headers.get("location", "")
    return result


async def _execute_script(row: Any, values: Dict[str, Any], secrets: Dict[str, str],
                          manager: Any) -> Dict[str, Any]:
    from app.services.agent.assessment_scope import allowed_hosts
    from app.services.agent.custom_probe import custom_probe_mode, run_custom_probe_isolated

    if custom_probe_mode() != "isolated":
        return {"success": False, "error": "isolation_unavailable",
                "output": "sandbox_script tools run only in the isolated probe runner "
                          "(AGENT_CUSTOM_PROBE_MODE=isolated); this deployment has none."}
    hosts = sorted(allowed_hosts(manager)) if manager is not None else []
    if not hosts:
        return {"success": False, "error": "scope_denied",
                "output": "No assessment scope is registered for this run."}
    method_policy = manager._probe_method_policy() if hasattr(manager, "_probe_method_policy") else None
    source = _script_with_inputs((row.config or {}).get("script") or "", values, secrets)
    result = await run_custom_probe_isolated(
        source, allowed_hosts=hosts,
        timeout_sec=float((row.config or {}).get("timeout_sec") or 20),
        method_policy=method_policy, oob_allowed=bool(getattr(manager, "_oob_callbacks_allowed", False)),
    )
    if hasattr(manager, "_record_sandbox_streams"):
        manager._record_sandbox_streams(result)
    exchanges = result.get("exchanges") or []
    if exchanges and hasattr(manager, "_record_probe_exchanges"):
        exchanges = manager._record_probe_exchanges(exchanges)
    return {
        "success": bool(result.get("ok")),
        "exit_code": result.get("exit_code"),
        "output": str(result.get("stdout") or "")[:MAX_OUTPUT_CHARS],
        "stderr": str(result.get("stderr") or "")[:2000],
        "error": result.get("error") or "",
        "exchanges": exchanges,
        "allowed_hosts": hosts,
    }


# ---------------------------------------------------------------------------
# Rendered preview for interception rules and the risk score (d1, P23)
# ---------------------------------------------------------------------------

MASKED_SECRET = "[secret]"
TARGET_PLACEHOLDER = "https://{{target}}"


def render_preview(row: Any, params: Any, target: str = "") -> Dict[str, Any]:
    """What a call would send or run, with every secret masked.

    Interception rules and the risk score read this rather than the bare
    params, so a rule on a URL, header, body or script text also meets a call
    whose params only fill a template. Secrets are masked so a rule can never
    be used to probe a stored secret's value. Without a target, ``{{target}}``
    stays visible as ``https://{{target}}``. Raises ``CustomToolError`` for
    params the tool would refuse anyway."""
    values = validate_params(row.parameters_schema or {}, params)
    masked = {name: MASKED_SECRET for name in secrets_of(row)}
    if row.kind == "http":
        config = row.config or {}
        request = render_http(config, values, masked, target or TARGET_PLACEHOLDER)
        out: Dict[str, Any] = {"kind": "http", "method": request["method"], "url": request["url"],
                               "headers": request["headers"]}
        for key in ("json", "data", "content"):
            if key in request:
                out["body"] = request[key]
        return out
    if row.kind == "sandbox_script":
        script = (row.config or {}).get("script") or ""
        return {"kind": "sandbox_script", "script": _script_with_inputs(script, values, masked)}
    raise CustomToolError("unknown tool kind")


def preview_for_call(organization_id: Optional[int], tool_args: Any, target: str = "",
                     specialist: str = "") -> Optional[Dict[str, Any]]:
    """The rendered preview of a ``custom_tool_call``, or None when the call
    names no available tool or has params the tool refuses. Blocking."""
    if not organization_id or not isinstance(tool_args, dict):
        return None
    params = tool_args.get("params", tool_args.get("arguments"))
    try:
        row = get_tool(int(organization_id), str(tool_args.get("tool") or ""), specialist)
        return render_preview(row, params, target)
    except CustomToolError:
        return None


def split_policy_name(tool_name: str, tool_args: Any) -> Tuple[str, bool]:
    """(policy name, is_custom) for the confirmation gate."""
    if tool_name == "custom_tool_call" and isinstance(tool_args, dict):
        name = str(tool_args.get("tool") or "").strip().lower()
        return policy_key(name or "?"), True
    return tool_name, False
