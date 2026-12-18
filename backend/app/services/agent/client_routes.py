"""Client-side routes and auth gates read from JavaScript bundles (m2).

A single-page app often ships views that no link points to: an admin console
reachable only by typing its URL, or a settings page the menu shows only to a
privileged role. The crawler follows links, so those views never render and
their API calls never reach the operation map.

* :func:`extract_client_routes` reads router definitions (React Router,
  Vue Router, Angular, generic ``{path: ..., component: ...}`` tables) and
  programmatic navigations (``navigate('/x')``, ``router.push('/x')``,
  ``<Link to="/x">``) from bundle text.
* :func:`extract_auth_gates` reads the role, permission and flag names the
  bundle checks before it shows a view (``hasRole('admin')``,
  ``meta: {roles: [...]}``, ``user.isSuperAdmin``). The stubbed login user is
  shaped from them so gated views render.
* :func:`force_client_routes` navigates an already-loaded SPA to each route
  with ``history.pushState`` plus a ``popstate`` event (or a hash change for
  hash routers), so the router renders the view without a page load. The
  crawl's own listeners and the harvest stub see every request the view makes.

Everything here is read-only text analysis plus client-side navigation; the
requests a forced view makes go through the same routes (scope, harvest stub)
as any other crawl request.
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

MAX_SOURCE_CHARS = 2_000_000
MAX_ROUTES = 300
MAX_GATE_NAMES = 40
DEFAULT_MAX_FORCED_ROUTES = 15
DEFAULT_ROUTE_SECONDS = 4.0

_STR = r"""["'`]([^"'`\n]{1,200})["'`]"""

# A ``path:`` key followed, within one object literal, by a key that only a
# route record has. Plain ``path:`` alone matches far too much.
_ROUTE_RECORD = re.compile(
    r"""\bpath\s*:\s*""" + _STR + r"""(?=[^{}]{0,400}?\b(?:component|element|Component|"""
    r"""loadChildren|loadComponent|children|redirectTo|lazy|render|canActivate|meta|"""
    r"""beforeEnter|views|handle|loader)\s*:)""",
)
# Keys may come before ``path`` too: {name: 'x', component: X, path: '/x'}.
_ROUTE_RECORD_AFTER = re.compile(
    r"""\b(?:component|element|Component|loadChildren|loadComponent|lazy)\s*:[^{}]{0,300}?"""
    r"""\bpath\s*:\s*""" + _STR,
)
_JSX_ROUTE = re.compile(r"""<Route\b[^>]{0,300}?\bpath\s*=\s*\{?\s*""" + _STR)
_NAVIGATION = re.compile(
    r"""\b(?:navigate|navigateByUrl|push|replace|replaceState|pushState|redirect|"""
    r"""navigateTo|goto|go)\s*\(\s*(?:null\s*,\s*["'`]{2}\s*,\s*|\{\s*path\s*:\s*)?""" + _STR,
)
_LINK_TO = re.compile(r"""\b(?:to|routerLink|href)\s*[:=]\s*\{?\s*""" + _STR)

_API_LIKE = re.compile(r"(?:^|/)(?:api|graphql|rest|rpc|ajax|_next|static|assets|v\d+)(?:/|$)",
                       re.IGNORECASE)
_ASSET_EXT = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|json|xml|txt|"
                        r"html?|pdf|zip|webp|mp4|webm)$", re.IGNORECASE)
_SEGMENT_OK = re.compile(r"^(?::[A-Za-z_]\w{0,40}\??|\[\.{0,3}[A-Za-z_]\w{0,40}\]|"
                         r"\$[A-Za-z_]\w{0,40}|\{[A-Za-z_]\w{0,40}\}|[A-Za-z0-9_~.@-]{1,60})$")
_PARAM_SEGMENT = re.compile(r"^(?::[A-Za-z_]\w*\??|\[\.{0,3}[A-Za-z_]\w*\]|\$[A-Za-z_]\w*|"
                            r"\{[A-Za-z_]\w*\})$")
_UUID_NAME = re.compile(r"uuid|guid", re.IGNORECASE)


def _clean_route(raw: str, *, relative_ok: bool) -> Optional[str]:
    value = str(raw or "").strip()
    # Template expressions (``${id}``), wildcards and prose are not one view.
    if (not value or len(value) > 200 or "${" in value
            or not re.fullmatch(r"[#/A-Za-z0-9_~.:@\-\[\]{}$?]+", value)):
        return None
    hash_route = value.startswith("#/")
    if hash_route:
        value = value[1:]
    if value.startswith(("http://", "https://", "//", "mailto:", "tel:", "javascript:", "data:")):
        return None
    if "*" in value or "(" in value:
        return None
    if not value.startswith("/"):
        if not relative_ok or not re.match(r"^[A-Za-z][A-Za-z0-9_\-]", value):
            return None
        value = "/" + value
    value = value.split("#", 1)[0].split("?", 1)[0].rstrip("/") or "/"
    segments = [s for s in value.split("/") if s]
    if not segments or len(segments) > 8:
        return None
    if not all(_SEGMENT_OK.match(s) for s in segments):
        return None
    path = "/" + "/".join(segments)
    if _API_LIKE.search(path) or _ASSET_EXT.search(path):
        return None
    return ("#" + path) if hash_route else path


def extract_client_routes(text: str) -> List[str]:
    """Client-side route templates a bundle defines or navigates to.

    Templates keep their parameter segments (``/users/:id``); hash routes keep
    a leading ``#``. Output is deduplicated, in first-seen order, bounded.
    """
    text = str(text or "")[:MAX_SOURCE_CHARS]
    out: Dict[str, None] = {}

    def add(raw: str, relative_ok: bool) -> None:
        if len(out) >= MAX_ROUTES:
            return
        route = _clean_route(raw, relative_ok=relative_ok)
        if route:
            out.setdefault(route, None)

    for pattern in (_ROUTE_RECORD, _ROUTE_RECORD_AFTER):
        for match in pattern.finditer(text):
            add(match.group(1), True)
    for match in _JSX_ROUTE.finditer(text):
        add(match.group(1), True)
    for pattern in (_NAVIGATION, _LINK_TO):
        for match in pattern.finditer(text):
            add(match.group(1), False)
    return list(out)


def materialize_route(template: str) -> str:
    """A concrete path for a route template (parameters filled with ``1``)."""
    hash_route = template.startswith("#")
    path = template[1:] if hash_route else template
    parts = []
    for seg in path.split("/"):
        if not seg:
            continue
        if _PARAM_SEGMENT.match(seg):
            name = re.sub(r"[^A-Za-z_]", "", seg)
            parts.append("00000000-0000-4000-8000-000000000001" if _UUID_NAME.search(name) else "1")
        else:
            parts.append(seg)
    concrete = "/" + "/".join(parts)
    return ("#" + concrete) if hash_route else concrete


# -- auth gates --------------------------------------------------------------

_NAME = r"""["'`]([A-Za-z][\w:.\-]{0,48})["'`]"""
_ROLE_CALL = re.compile(
    r"""\b(?:hasRole|hasAnyRole|hasAllRoles|isInRole|userHasRole|checkRole|requireRole|"""
    r"""hasAuthority|hasAnyAuthority|withRole|RequireRole|roleGuard)\s*\(\s*(?:\[\s*)?""" + _NAME
)
_PERM_CALL = re.compile(
    r"""\b(?:hasPermission|hasAnyPermission|hasAllPermissions|hasPermi|checkPermission|"""
    r"""requirePermission|userCan|isAllowed|hasAccess|hasScope|hasPrivilege|"""
    r"""checkAccess|v-permission|permission)\s*\(\s*(?:\[\s*)?""" + _NAME
)
_ROLE_LIST = re.compile(
    r"""\b(?:roles|allowedRoles|requiredRoles|requiresRoles|authorities|authorize|"""
    r"""role|requiredRole|accessRoles)\s*:\s*\[([^\]]{1,400})\]"""
)
_PERM_LIST = re.compile(
    r"""\b(?:permissions|requiredPermissions|requiresPermissions|permission|perms|"""
    r"""scopes|requiredScopes|privileges|access)\s*:\s*\[([^\]]{1,400})\]"""
)
_ROLE_EQ = re.compile(r"""\.role(?:Name|_name|Type)?\s*[!=]==?\s*""" + _NAME
                      + r"""|""" + _NAME + r"""\s*[!=]==?\s*[\w$.]*\.role\b""")
_ROLE_INCLUDES = re.compile(r"""\.roles?\s*\.\s*(?:includes|indexOf|has|some)\s*\(\s*""" + _NAME)
_PERM_INCLUDES = re.compile(
    r"""\.(?:permissions|perms|scopes|authorities|privileges)\s*\.\s*(?:includes|indexOf|has)\s*\(\s*"""
    + _NAME)
_FLAG = re.compile(
    r"""\.\s*(is_?(?:[Ss]uper_?)?[Aa]dmin|is_?[Ss]uper_?[Uu]ser|is_?[Ss]taff|is_?[Oo]wner|"""
    r"""is_?[Mm]anager|is_?[Mm]oderator|is_?[Rr]oot|is_?[Ii]nternal|is_?[Ee]mployee|"""
    r"""is_?[Ss]upport|is_?[Ee]ditor|is_?[Vv]erified|is_?[Pp]remium|is_?[Pp]ro|"""
    r"""can[A-Z][A-Za-z]{2,30})\b"""
)
_QUOTED = re.compile(_NAME)
_NOT_A_NAME = frozenset({
    "get", "post", "put", "patch", "delete", "true", "false", "null", "undefined", "string",
    "object", "function", "number", "boolean", "default", "click", "submit", "button", "div",
    "span", "input", "text", "click", "id", "name", "type", "value", "key", "role", "roles",
})


def _names(values: Iterable[str]) -> List[str]:
    out: Dict[str, None] = {}
    for value in values:
        name = str(value or "").strip()
        if (not name or name.lower() in _NOT_A_NAME or len(name) > 48
                or not re.fullmatch(r"[A-Za-z][\w:.\-]{0,47}", name)):
            continue
        out.setdefault(name, None)
        if len(out) >= MAX_GATE_NAMES:
            break
    return list(out)


def extract_auth_gates(text: str) -> Dict[str, List[str]]:
    """Role, permission and flag names a bundle checks before showing a view."""
    text = str(text or "")[:MAX_SOURCE_CHARS]
    roles: List[str] = []
    perms: List[str] = []
    flags: List[str] = []
    roles += [m.group(1) for m in _ROLE_CALL.finditer(text)]
    perms += [m.group(1) for m in _PERM_CALL.finditer(text)]
    for match in _ROLE_LIST.finditer(text):
        roles += _QUOTED.findall(match.group(1))
    for match in _PERM_LIST.finditer(text):
        perms += _QUOTED.findall(match.group(1))
    for match in _ROLE_EQ.finditer(text):
        roles.append(match.group(1) or match.group(2))
    roles += [m.group(1) for m in _ROLE_INCLUDES.finditer(text)]
    perms += [m.group(1) for m in _PERM_INCLUDES.finditer(text)]
    flags += [m.group(1) for m in _FLAG.finditer(text)]
    return {"roles": _names(roles), "permissions": _names(perms), "flags": _names(flags)}


def merge_auth_gates(*gates: Dict[str, Any]) -> Dict[str, List[str]]:
    merged: Dict[str, List[str]] = {"roles": [], "permissions": [], "flags": []}
    for gate in gates:
        if not isinstance(gate, dict):
            continue
        for key in merged:
            merged[key] = _names([*merged[key], *[str(v) for v in (gate.get(key) or [])
                                                  if isinstance(v, str)]])
    return merged


def auth_gates_from_js_intelligence(js_intelligence: Any) -> Dict[str, List[str]]:
    """Auth gates recorded by ``collect_js_intelligence`` (brain.js_intelligence)."""
    if not isinstance(js_intelligence, dict):
        return merge_auth_gates()
    gates = []
    for source in (js_intelligence.get("sources") or [])[:200]:
        if isinstance(source, dict):
            gates.append({"roles": source.get("auth_gate_roles") or [],
                          "permissions": source.get("auth_gate_permissions") or [],
                          "flags": source.get("auth_gate_flags") or []})
    return merge_auth_gates(*gates)


def shape_user(base: Dict[str, Any], gates: Dict[str, Any],
               explicit: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The synthetic user with every gated role, permission and flag granted.

    Values the caller set explicitly (``stub_login.user``) always win.
    """
    user = dict(base)
    roles = list(gates.get("roles") or [])
    perms = list(gates.get("permissions") or [])
    flags = list(gates.get("flags") or [])
    if roles:
        privileged = next((r for r in roles if re.search(r"admin|super|root|owner|staff", r, re.I)),
                          roles[0])
        user["role"] = privileged
        user["roles"] = list(dict.fromkeys([privileged, *roles, *(user.get("roles") or [])]))
        user["authorities"] = list(dict.fromkeys(
            [*user["roles"], *("ROLE_" + r.upper() for r in user["roles"]
                               if not r.upper().startswith("ROLE_"))]))[:80]
    if perms:
        user["permissions"] = list(dict.fromkeys([*(user.get("permissions") or []), *perms]))
        user["scopes"] = list(perms)
    for flag in flags:
        user[flag] = True
    if roles or perms or flags:
        user["auth_gates_applied"] = {"roles": len(roles), "permissions": len(perms),
                                      "flags": len(flags)}
    if isinstance(explicit, dict):
        user.update({str(k)[:60]: v for k, v in list(explicit.items())[:40]})
    return user


# -- forcing -------------------------------------------------------------------

def forceable_routes(templates: Iterable[str], *, visited_paths: Iterable[str],
                     limit: int, score: Optional[Callable[[str], int]] = None) -> List[str]:
    """Concrete routes worth forcing: unvisited, not state-changing, bounded."""
    from app.services.agent.stubbed_harvest import is_state_changing_get

    seen = {str(p).rstrip("/") or "/" for p in visited_paths}
    out: Dict[str, None] = {}
    for template in templates:
        concrete = materialize_route(template)
        path = concrete.lstrip("#")
        key = path.rstrip("/") or "/"
        if key in seen or concrete in out or key == "/":
            continue
        if is_state_changing_get("http://x" + path):
            continue
        out.setdefault(concrete, None)
    ranked = list(out)
    if score is not None:
        ranked.sort(key=lambda r: -score(r.lstrip("#")))
    return ranked[:max(0, int(limit))]


FORCE_ROUTE_JS = r"""
(route) => {
  const before = location.pathname + location.hash;
  try {
    if (route.startsWith('#')) {
      location.hash = route.slice(1);
    } else {
      history.pushState({ prowl: 1 }, '', route);
      window.dispatchEvent(new PopStateEvent('popstate', { state: { prowl: 1 } }));
      // Some routers (Vue 2 hash/history, Backbone) only listen for hashchange.
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    }
  } catch (e) { return { ok: false, error: String(e).slice(0, 120), before }; }
  return { ok: true, before, after: location.pathname + location.hash };
}
"""

# s5: navigate through the app's own router instance when one is reachable.
# Returns {ok, via} or null (no router found; the caller falls back to
# history.pushState). Read-only discovery of objects the page already holds.
ROUTER_NAV_JS = r"""
(route) => {
  const target = route.startsWith('#') ? route.slice(1) : route;
  const call = (fn, via) => {
    try {
      const r = fn();
      if (r && typeof r.catch === 'function') r.catch(() => {});
      return { ok: true, via };
    } catch (e) { return null; }
  };
  try {
    const nx = window.next && window.next.router;
    if (nx && typeof nx.push === 'function') return call(() => nx.push(target), 'next_router');
  } catch (e) {}
  for (const k of ['__reactRouterDataRouter', '__remixRouter', '__router']) {
    try {
      const r = window[k];
      if (r && typeof r.navigate === 'function') return call(() => r.navigate(target), 'react_router');
    } catch (e) {}
  }
  const roots = Array.from(document.querySelectorAll('[data-v-app], #app, #root, body > div, body > main'))
    .slice(0, 20);
  for (const el of roots) {
    try {
      const app = el.__vue_app__;
      const r = app && app.config && app.config.globalProperties && app.config.globalProperties.$router;
      if (r && typeof r.push === 'function') return call(() => r.push(target), 'vue_router');
    } catch (e) {}
    try {
      const vm = el.__vue__;
      const r = vm && (vm.$router || (vm.$root && vm.$root.$router));
      if (r && typeof r.push === 'function') return call(() => r.push(target), 'vue_router');
    } catch (e) {}
  }
  const ngRoot = document.querySelector('[ng-version]');
  if (ngRoot) {
    try {
      if (window.ng && typeof window.ng.getComponent === 'function') {
        const c = window.ng.getComponent(ngRoot);
        if (c) {
          for (const k of Object.keys(c)) {
            const v = c[k];
            if (v && typeof v.navigateByUrl === 'function') {
              return call(() => v.navigateByUrl(target), 'angular_router');
            }
          }
        }
      }
    } catch (e) {}
    if (location.hash.startsWith('#/') && !route.startsWith('#')) {
      try { location.hash = target; return { ok: true, via: 'angular_hash' }; } catch (e) {}
    }
  }
  // React Router: a <Router navigator> / <RouterProvider router> / v5 history prop in the fiber tree.
  for (const el of roots) {
    let fiber = null;
    try {
      for (const key of Object.keys(el)) {
        if (key.startsWith('__reactContainer$') || key.startsWith('__reactFiber$')) { fiber = el[key]; break; }
      }
      if (!fiber && el._reactRootContainer) {
        const rc = el._reactRootContainer;
        fiber = (rc._internalRoot || rc).current || null;
      }
    } catch (e) { fiber = null; }
    if (!fiber) continue;
    const stack = [fiber];
    let seen = 0;
    while (stack.length && seen < 4000) {
      const f = stack.pop();
      seen += 1;
      if (!f) continue;
      const p = f.memoizedProps;
      try {
        if (p && typeof p === 'object') {
          if (p.router && typeof p.router.navigate === 'function') return call(() => p.router.navigate(target), 'react_router');
          if (p.navigator && typeof p.navigator.push === 'function') return call(() => p.navigator.push(target), 'react_router');
          if (p.history && typeof p.history.push === 'function' && typeof p.history.listen === 'function') {
            return call(() => p.history.push(target), 'react_router');
          }
        }
      } catch (e) {}
      if (f.sibling) stack.push(f.sibling);
      if (f.child) stack.push(f.child);
    }
  }
  return null;
}
"""

DOM_SIGNATURE_JS = r"""
() => {
  const b = document.body;
  if (!b) return '';
  const t = (b.innerText || '').slice(0, 4000);
  return String(b.querySelectorAll('*').length) + ':' + t.length + ':' + t.slice(0, 200);
}
"""


async def force_client_routes(page, routes: List[str], *, origin_url: str,
                              per_route_seconds: float = DEFAULT_ROUTE_SECONDS,
                              deadline: Optional[float] = None,
                              on_route: Optional[Callable[[str], Awaitable[None]]] = None,
                              on_action_start: Optional[Callable[[str, str], str]] = None,
                              on_action_complete: Optional[Callable[..., None]] = None,
                              use_router: bool = True,
                              full_load_fallback: bool = True,
                              ) -> List[Dict[str, Any]]:
    """Navigate the loaded SPA to each route client-side; returns one row per route.

    The page must already hold the app (the crawl's seed page). A route that
    leaves the origin, or a router that answers with a real navigation to
    another origin, stops the pass. ``on_route`` runs after each view settles
    (surface harvest, stubbed submits), inside the per-route time limit.

    s5: the app's own router instance is used when one is detectable
    (``use_router``: Next.js, React Router, Vue Router, Angular); otherwise
    ``history.pushState``. When the view does not change, a path route is
    opened with a full page load (``full_load_fallback``), a same-origin GET
    through the same routes as every other navigation. Each row says ``via``.
    """
    from app.services.agent.evidence_store import origin

    try:
        expected = origin(origin_url)
    except ValueError:
        return []
    rows: List[Dict[str, Any]] = []
    for route in routes:
        if deadline is not None and time.monotonic() >= deadline:
            rows.append({"route": route, "status": "budget_exhausted"})
            break
        try:
            if origin(page.url) != expected:
                rows.append({"route": route, "status": "left_origin"})
                break
        except ValueError:
            break
        ref = on_action_start("force_route", route) if on_action_start else ""
        before_path = urlsplit(page.url).path or "/"
        status = "completed"
        changed = False
        via = ""

        async def settle() -> None:
            try:
                await page.wait_for_load_state("networkidle", timeout=int(per_route_seconds * 400))
            except Exception:
                pass

        async def one() -> None:
            nonlocal changed, status, via
            before = await page.evaluate(DOM_SIGNATURE_JS)
            outcome = None
            if use_router:
                try:
                    outcome = await page.evaluate(ROUTER_NAV_JS, route)
                except Exception:
                    outcome = None
            if isinstance(outcome, dict) and outcome.get("ok"):
                via = str(outcome.get("via") or "router")[:40]
            else:
                outcome = await page.evaluate(FORCE_ROUTE_JS, route)
                if not outcome.get("ok"):
                    status = "error"
                    return
                via = "hash" if route.startswith("#") else "history"
            await settle()
            after = await page.evaluate(DOM_SIGNATURE_JS)
            changed = before != after
            if not changed and full_load_fallback and route.startswith("/"):
                # The router did not react (server-rendered route, custom
                # LocationStrategy, ...): open the route as a real page load.
                base = urlsplit(origin_url)
                target = f"{base.scheme}://{base.netloc}{route}"
                await page.goto(target, wait_until="domcontentloaded",
                                timeout=int(per_route_seconds * 600))
                await settle()
                try:
                    if origin(page.url) != expected:
                        status = "left_origin"
                        return
                except ValueError:
                    status = "left_origin"
                    return
                after = await page.evaluate(DOM_SIGNATURE_JS)
                changed = before != after
                via = "full_load"
            if on_route is not None:
                await on_route(route)

        try:
            await asyncio.wait_for(one(), timeout=per_route_seconds)
        except asyncio.TimeoutError:
            status = "timeout"
        except Exception as exc:  # navigation away, closed frame, ...
            status = type(exc).__name__
        if on_action_complete is not None:
            on_action_complete(ref, "force_route", route, status, before_path,
                               urlsplit(page.url).path or "/")
        rows.append({"route": route, "status": status, "view_changed": changed, "via": via})
    return rows


__all__ = [
    "DEFAULT_MAX_FORCED_ROUTES", "DEFAULT_ROUTE_SECONDS", "auth_gates_from_js_intelligence",
    "extract_auth_gates", "extract_client_routes", "force_client_routes", "forceable_routes",
    "materialize_route", "merge_auth_gates", "shape_user",
]
