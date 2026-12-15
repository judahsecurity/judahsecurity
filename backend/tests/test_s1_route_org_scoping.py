"""s1-tenancy-auth item 5: guard that every id / organization_id route is org-scoped.

Walks every route of every router that ``app/main.py`` registers (parsed from
main.py, because importing main.py connects to the production database) and
classifies each route whose path has an id parameter or which accepts an
``organization_id`` / ``org_id`` (query or body field):

- ``superuser-only``: the dependency chain contains ``get_current_superuser``.
- ``org-checked (<marker>)``: the endpoint, or a same-module helper it calls
  (three levels deep), contains a known org check, e.g. ``check_org_access``,
  ``_review_finding``, ``resolve_org_id``, ``get_scoped_or_404`` or a
  comparison against ``current_user.organization_id``.
- an ``ALLOWLIST`` entry with a reason: intentionally global routes (catalog
  lookups, service-key routes) and routes scoped by a helper the scanner
  does not recognise, verified by hand.

A route that takes ``organization_id`` must also show that the *parameter*
is validated (not only that the user's org appears somewhere).

Anything else fails the test. Print the full table with
``S1_PRINT_ROUTE_SCOPING=1 pytest -s backend/tests/test_s1_route_org_scoping.py``.

The scanner is a heuristic: it proves a check is present, not that it is
correct. Ids passed in a request body (lists of ids) are not covered; those
were reviewed by hand in s1 (see docs/parity/s1-tenancy-auth.md).
"""

from __future__ import annotations

import ast
import importlib
import inspect
import os
import re
import sys
import textwrap
from pathlib import Path

from fastapi.routing import APIRoute, APIWebSocketRoute

MAIN = Path(__file__).resolve().parents[1] / "app" / "main.py"

# Markers that prove an org check on the caller (strong evidence).
ORG_CHECK = re.compile(
    r"check_org_access|_check_org_access|_review_finding|resolve_org_id|_resolve_org_id|"
    r"_resolve_organization_id|_resolve_agent_organization_id|get_scoped_or_404|ensure_org_access|"
    r"can_access_org|_require_session_org|_require_org\w*|_require_netblock_org|_session_org|"
    r"_owned_session|_own_chat|_asset_for_user|_managed_user|"
    r"(current_user|user)\.organization_id\s*(!=|==)|==\s*(current_user|user)\.organization_id|"
    r"\b_org\(|\b_org_id\(|\b_get_org_id\(|\b_org_for\w*\(|"
    r"user_id\s*==\s*current_user\.id|is_superuser"
)
# The organization_id *parameter* itself is validated against the caller.
ORG_PARAM_CHECK = re.compile(
    r"(check_org_access|_check_org_access|resolve_org_id|_resolve_org_id|_resolve_organization_id|"
    r"_require_org\w*|_require_netblock_org|ensure_org_access|can_access_org|\b_org|_org_id)"
    r"\([^)]*(organization_id|org_id)|"
    r"(organization_id|org_id)\s*!=\s*(current_user|user)\.organization_id|"
    r"(current_user|user)\.organization_id\s*!=\s*(\w+\.)?(organization_id|org_id)|"
    r"is_superuser"
)
SUPERUSER_DEPS = {"get_current_superuser"}
SERVICE_KEY_DEPS = {"_require_prowl_key": "PROWL service key (X-Prowl-Key); machine-to-machine, the caller names the org"}

_CATALOG = "global catalog lookup, no tenant data"
# (METHOD, path) -> reason. Keep each reason specific.
ALLOWLIST: dict[tuple[str, str], str] = {
    ("POST", "/api/v1/auth/register"): "public self-registration; organization_id is ignored (always None)",
    ("GET", "/api/v1/nuclei/findings"): "stub that returns an empty list, reads no data",
    ("GET", "/api/v1/nuclei/scan/{scan_id}"): "stub that returns a constant 'unknown' status, reads no data",
    ("GET", "/api/v1/tools/{tool_id}"): "tool install/health status from the static TOOLS table",
    ("POST", "/api/v1/tools/{tool_id}/test"): "tool self-test from the static TOOLS table",
    ("GET", "/api/v1/oracle/cve/{cve_id}"): _CATALOG,
    ("POST", "/api/v1/threat-intel/analyze/{cve_id}"): "CVE analysis against the public KEV feed; no tenant data",
    ("GET", "/api/v1/remediation/playbooks/{playbook_id}"): _CATALOG,
    ("GET", "/api/v1/remediation/cwe/{cwe_id}"): _CATALOG,
    ("GET", "/api/v1/remediation/nuclei-templates/{template_id}"): "official Nuclei template catalog on disk",
    ("GET", "/api/v1/delphi/lookup/{cve_id}"): _CATALOG,
    ("GET", "/api/v1/mitre/lookup/{cwe_id}"): _CATALOG,
    ("GET", "/api/v1/mitre/techniques/{technique_id}"): _CATALOG,
    ("GET", "/api/v1/workflow-tools/{tool_id}"): "static workflow tool registry",
    ("GET", "/api/v1/agent/conversations/{session_id}"): "filtered by AgentConversation.user_id == current_user.id",
    ("DELETE", "/api/v1/agent/conversations/{session_id}"): "filtered by AgentConversation.user_id == current_user.id",
    ("PUT", "/api/v1/agent/interception/builtin-rules/{rule_id}"):
        "rule_id names a built-in rule; the override is stored in the caller org's settings (_org)",
    ("WS", "/api/v1/agent/ws/browser/{session_id}"):
        "websocket authenticates in-band and checks the session owner org (sec2 tenant guard)",
    ("GET", "/api/v1/graph/vulnerability/{vuln_id}/impact"):
        "graph service is called with the caller's organization_id and filters by it",
}


def _routers():
    tree = ast.parse(MAIN.read_text())
    alias: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "app.api.routes":
            for a in node.names:
                alias[a.asname or a.name] = a.name
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "include_router":
            arg = node.args[0]
            assert isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name), ast.unparse(arg)
            found.append((alias.get(arg.value.id, arg.value.id), arg.attr))
    return found


def _import_route_module(name: str):
    try:
        return importlib.import_module(f"app.api.routes.{name}")
    except ModuleNotFoundError as exc:
        # optional third-party SDK missing in the test venv (e.g. PyGithub)
        if exc.name and not exc.name.startswith("app"):
            from unittest import mock

            sys.modules[exc.name] = mock.MagicMock(name=exc.name)
            return importlib.import_module(f"app.api.routes.{name}")
        raise


def _walk(routes, prefix=""):
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:  # FastAPI >= 0.120 keeps included routers lazy
            yield from _walk(inner.routes, prefix + getattr(r.include_context, "prefix", ""))
        elif isinstance(r, (APIRoute, APIWebSocketRoute)):
            yield prefix + r.path, r


def _source(fn, depth=3, seen=None) -> str:
    seen = set() if seen is None else seen
    fn = inspect.unwrap(fn)
    if fn in seen:
        return ""
    seen.add(fn)
    try:
        src = inspect.getsource(fn)
    except (OSError, TypeError):
        return ""
    parts = [src]
    mod = sys.modules.get(getattr(fn, "__module__", ""), None)
    if depth > 0 and mod is not None:
        try:
            tree = ast.parse(textwrap.dedent(src))
        except SyntaxError:
            return src
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                obj = getattr(mod, node.func.id, None)
                if inspect.isfunction(obj) and obj.__module__.startswith("app."):
                    parts.append(_source(obj, depth - 1, seen))
    return "\n".join(parts)


def _dep_calls(dependant, acc):
    for d in dependant.dependencies:
        if d.call is not None:
            acc.append(d.call)
            _dep_calls(d, acc)
    return acc


def _candidate(path, route):
    params = re.findall(r"\{([^}:]+)", path)
    has_id = any(p == "id" or p.endswith("id") for p in params)
    dep = route.dependant
    names = {p.name for p in dep.query_params} | {p.name for p in dep.path_params}
    for b in dep.body_params:
        names.add(b.name)
        names |= set(getattr(getattr(b.field_info, "annotation", None), "model_fields", {}) or {})
    takes_org = bool(names & {"organization_id", "org_id"})
    return has_id, takes_org


def route_scoping_table():
    from fastapi import FastAPI

    app = FastAPI()
    for module, attr in _routers():
        app.include_router(getattr(_import_route_module(module), attr), prefix="/api/v1")
    table = []
    for path, route in _walk(app.routes):
        has_id, takes_org = _candidate(path, route)
        if not (has_id or takes_org):
            continue
        methods = sorted(getattr(route, "methods", None) or ["WS"])
        calls = {getattr(c, "__name__", type(c).__name__) for c in _dep_calls(route.dependant, [])}
        src = _source(route.endpoint)
        for method in methods:
            key = (method, path)
            if key in ALLOWLIST:
                how = f"allowlisted: {ALLOWLIST[key]}"
            elif calls & SUPERUSER_DEPS:
                how = "superuser-only"
            elif calls & set(SERVICE_KEY_DEPS):
                how = "service key: " + SERVICE_KEY_DEPS[next(iter(calls & set(SERVICE_KEY_DEPS)))]
            else:
                m = ORG_CHECK.search(src)
                if not m:
                    how = "UNSCOPED"
                elif takes_org and not ORG_PARAM_CHECK.search(src):
                    how = "UNSCOPED (organization_id parameter not validated)"
                else:
                    how = f"org-checked ({m.group(0).strip()})"
            table.append((method, path, route.endpoint.__module__.rsplit(".", 1)[-1], how))
    return table


def test_every_id_or_org_route_is_org_scoped():
    table = route_scoping_table()
    if os.environ.get("S1_PRINT_ROUTE_SCOPING"):
        for row in table:
            print(" | ".join(row))
    assert len(table) > 500  # sanity: the walk found the app's routes
    unscoped = [f"{m} {p} ({mod}): {how}" for m, p, mod, how in table if how.startswith("UNSCOPED")]
    assert not unscoped, "routes without an org check:\n" + "\n".join(unscoped)


def test_allowlist_has_no_stale_entries():
    seen = {(m, p) for m, p, _mod, _how in route_scoping_table()}
    stale = sorted(set(ALLOWLIST) - seen)
    assert not stale, f"allowlisted routes no longer exist: {stale}"


def test_org_access_helpers_do_not_treat_org_admins_as_global():
    """Org admins are tenant admins, not platform admins: every route module's
    ``check_org_access(user, org_id)`` must refuse another organization."""
    from types import SimpleNamespace

    from app.models.user import UserRole

    admin = SimpleNamespace(is_superuser=False, organization_id=1, role=UserRole.ADMIN, id=1)
    checked = []
    for module, _attr in _routers():
        mod = _import_route_module(module)
        helper = getattr(mod, "check_org_access", None)
        if helper is None or getattr(helper, "__module__", "") != mod.__name__:
            continue
        params = list(inspect.signature(helper).parameters)
        if params[:2] != ["user", "org_id"] and params[:2] != ["user", "organization_id"]:
            continue
        checked.append(module)
        assert helper(admin, 2) is False, f"{module}.check_org_access lets an org admin into another org"
        assert helper(admin, 1) is True
    assert "screenshots" in checked and "external_discovery" in checked
