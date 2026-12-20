"""Named test identities and RFC-aware HTTP cookie transport."""

from __future__ import annotations

import time
from copy import deepcopy
from http.cookiejar import Cookie, CookieJar, DefaultCookiePolicy
from urllib.parse import urlsplit

import httpx

from app.services.agent.evidence_store import origin


def effective_host(host: str | None) -> str:
    """http.cookiejar's effective request host: a dotless name gets ".local"."""
    import ipaddress

    name = str(host or "").lower()
    try:
        ipaddress.ip_address(name.strip("[]"))
        return name
    except ValueError:
        pass
    return name if "." in name or not name else name + ".local"


def cookie_jar(url: str, stored: list | None = None, explicit=None) -> httpx.Cookies:
    origin(url)
    host = urlsplit(url).hostname
    jar = CookieJar(
        policy=DefaultCookiePolicy(
            strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain
        )
    )
    entries = list(stored or [])
    if isinstance(explicit, dict):
        entries.extend({"name": k, "value": v} for k, v in explicit.items())
    elif isinstance(explicit, list):
        entries.extend(explicit)
    effective = effective_host(host)
    for item in entries:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        domain = str(item.get("domain") or host).lower()
        domain_cookie = domain.startswith(".")
        if not domain_cookie and domain in (str(host or "").lower(), effective):
            # w1: http.cookiejar matches a host-only cookie against the
            # request's effective host, which is "<host>.local" for a dotless
            # host (localhost, a Docker service name). Stored as the bare host,
            # the identity's cookies were never sent there.
            domain = effective
        expires = item.get("expires")
        expires = (
            int(expires) if isinstance(expires, (float, int)) and expires > 0 else None
        )
        if expires is not None and expires <= time.time():
            continue
        jar.set_cookie(
            Cookie(
                version=0,
                name=str(item["name"]),
                value=str(item.get("value", "")),
                port=None,
                port_specified=False,
                domain=domain,
                domain_specified=domain_cookie,
                domain_initial_dot=domain_cookie,
                path=item.get("path") or "/",
                path_specified=True,
                secure=bool(item.get("secure")),
                expires=expires,
                discard=expires is None,
                comment=None,
                comment_url=None,
                rest=_registry_rest(item),
                rfc2109=False,
            )
        )
    return httpx.Cookies(jar)


# w1: cookie attributes survive the registry -> jar -> registry round trip.
# Before, every identity request rewrote the stored cookies without HttpOnly,
# SameSite or Partitioned, so a later browser context or the WebSocket
# SameSite check saw them as plain cookies.
_REGISTRY_MARK = "x-prowl-registry"
_SAMESITE = {"strict": "Strict", "lax": "Lax", "none": "None"}


def samesite_value(value) -> str:
    """'Strict' / 'Lax' / 'None' for a recognised SameSite value, else ''."""
    return _SAMESITE.get(str(value or "").strip().lower(), "")


def _registry_rest(item: dict) -> dict:
    rest = {"HttpOnly": bool(item.get("httpOnly")), _REGISTRY_MARK: "1"}
    samesite = samesite_value(item.get("sameSite", item.get("samesite")))
    if samesite:
        rest["SameSite"] = samesite
    if item.get("partitioned"):
        rest["Partitioned"] = True
    return rest


def _rest_attr(cookie, name: str):
    rest = getattr(cookie, "_rest", None) or {}
    for key, value in rest.items():
        if str(key).lower() == name.lower():
            return True, value
    return False, None


def cookie_entry(cookie) -> dict:
    """A registry cookie entry for one jar cookie, attributes included.

    A cookie the jar parsed from Set-Cookie carries its flags as nonstandard
    attributes (a bare ``HttpOnly`` has the value None); one built from the
    registry carries the stored ones.
    """
    entry = dict(name=cookie.name, value=cookie.value, domain=cookie.domain, path=cookie.path,
                 secure=cookie.secure, expires=cookie.expires)
    has_http, http_value = _rest_attr(cookie, "httponly")
    entry["httpOnly"] = bool(has_http and http_value is not False)
    has_samesite, samesite = _rest_attr(cookie, "samesite")
    if has_samesite and samesite_value(samesite):
        entry["sameSite"] = samesite_value(samesite)
    elif has_samesite or not _rest_attr(cookie, _REGISTRY_MARK)[0]:
        # Set by the server with SameSite missing or unrecognised: the
        # browser's default applies (recorded, so it is not "unknown").
        entry["sameSite_attr"] = "absent"
    if _rest_attr(cookie, "partitioned")[0]:
        entry["partitioned"] = True
    return entry


class IdentityRegistry:
    def __init__(self):
        self.identities: dict[str, dict] = {}
        self._sessions: dict[tuple, dict] = {}
        # Operator-saved identities (session_credentials.py) waiting for the
        # engagement scope to include their origin. They never widen scope:
        # each one registers on first use once its origin is in scope.
        self.pending: dict[str, dict] = {}

    def add_pending(self, name: str, material: dict) -> None:
        self.pending[name] = deepcopy(material)

    def activate_pending(self, name: str = "") -> list[str]:
        """Register pending identities whose origin is now in scope."""
        done = []
        for key in ([name] if name else list(self.pending)):
            item = self.pending.get(key)
            if not item:
                continue
            try:
                self.register(key, item["target"], cookies=item.get("cookies"),
                              headers=item.get("headers"), role=item.get("role", ""),
                              tenant=item.get("tenant", ""))
            except (ValueError, KeyError):
                continue
            session = self._sessions[(key, origin(item["target"]))]
            session["persisted"] = True
            if item.get("username") or item.get("password"):
                session["login"] = {"username": item.get("username", ""),
                                    "password": item.get("password", "")}
            self.pending.pop(key, None)
            done.append(key)
        return done

    def register(
        self,
        name: str,
        target: str,
        *,
        cookies=None,
        headers=None,
        storage_state=None,
        role: str = "",
        tenant: str = "",
    ) -> dict:
        if not name or name in ("anonymous", "legacy"):
            raise ValueError(
                "Use a unique identity name other than anonymous or legacy"
            )
        origin(target)
        # Identities may use existing engagement scope; they cannot expand it.
        from app.services.agent.assessment_scope import assert_url_in_scope

        manager = getattr(self, "_manager", None)
        if manager is not None:
            assert_url_in_scope(manager, target)
        if headers and any(str(key).lower() == 'host' for key in headers):
            raise ValueError('Identity registration cannot override Host')
        if isinstance(cookies, dict):
            cookies = [dict(name=key, value=value) for key, value in cookies.items()]
        session = {
            'target': target, 'cookies': cookies or (storage_state or {}).get('cookies') or [],
            'headers': headers or {}, 'storage_state': storage_state or {},
            'role': role, 'tenant': tenant, 'authenticated': False,
        }
        session = deepcopy(session)
        # A registry entry owns only one exact origin, including browser storage.
        expected_origin = origin(target)
        session['storage_state']['origins'] = [o for o in session['storage_state'].get('origins', [])
                                               if origin(o.get('origin', '')) == expected_origin]
        self._sessions[(name, expected_origin)] = session
        self.identities[name] = session
        self.sync_matrix()
        return self.describe(name, target)

    def mark_login(self, name: str, ok: bool, reason: str = "") -> None:
        """Record whether an identity can authenticate (k1 identity matrix).

        A failed check marks it blocked: its matrix cells close with one
        reason instead of staying open. A later success reopens them.
        """
        session = self.identities.get(name)
        if session is None:
            return
        if ok:
            session.pop("login_failed", None)
        else:
            session["login_failed"] = str(reason or "identity check failed")[:240]
        self.sync_matrix()

    def sync_matrix(self) -> None:
        """Copy this roster onto the run's engagement brain (identity_matrix.py)."""
        manager = getattr(self, "_manager", None)
        if manager is None or not hasattr(manager, "_engagement_brain"):
            return
        try:
            from app.services.agent.identity_matrix import sync_roster

            sync_roster(manager)
        except Exception:  # the matrix never blocks identity registration
            import logging

            logging.getLogger(__name__).debug("identity matrix sync failed", exc_info=True)

    def resolve(self, name: str, url: str) -> dict:
        if name == 'anonymous':
            return {'cookies': [], 'headers': {}, 'authenticated': False}
        session = self._sessions.get((name, origin(url)))
        if session is None and name in self.pending:
            self.activate_pending(name)
            session = self._sessions.get((name, origin(url)))
        if session is None:
            raise ValueError(f"Unknown test identity: {name}")
        if origin(session["target"]) != origin(url):
            raise ValueError(f"Identity {name} is not registered for this origin")
        return session

    def describe(self, name: str, target: str = '') -> dict:
        item = self.resolve(name, target) if target else self.identities[name]
        out = {'name': name, 'target': item['target'], 'role': item['role'],
               'tenant': item['tenant'], 'authenticated': item['authenticated']}
        if item.get('persisted'):
            out['saved_by_operator'] = True
        if item.get('login'):
            out['has_login'] = True
        return out

    def describe_all(self) -> list[dict]:
        if self.pending:
            self.activate_pending()
        rows = [self.describe(name, session['target']) for (name, _), session in self._sessions.items()]
        rows.extend({'name': name, 'target': item.get('target', ''), 'role': item.get('role', ''),
                     'tenant': item.get('tenant', ''), 'authenticated': False,
                     'saved_by_operator': True, 'waiting_for_scope': True}
                    for name, item in self.pending.items())
        return rows


def identity_registry(manager) -> IdentityRegistry:
    if getattr(manager, "_identity_registry", None) is None:
        manager._identity_registry = IdentityRegistry()
        manager._identity_registry._manager = manager
    return manager._identity_registry


def browser_storage_state(session: dict, target: str) -> dict:
    """Translate this origin's HTTP jar to a standalone browser identity context."""
    host = urlsplit(target).hostname
    cookies = []
    for cookie in cookie_jar(target, session.get('cookies', [])).jar:
        domain = cookie.domain.lstrip('.')
        if domain == effective_host(host) and domain != host:
            domain = host  # the jar's "<host>.local" for a dotless host
        if host != domain and not (cookie.domain_initial_dot and host.endswith('.' + domain)):
            continue
        entry = cookie_entry(cookie)
        row = dict(name=cookie.name, value=cookie.value, domain=host, path=cookie.path,
                   expires=cookie.expires if cookie.expires is not None else -1,
                   secure=cookie.secure, httpOnly=entry["httpOnly"])
        # Chromium refuses SameSite=None without Secure; leave it to the default.
        if entry.get("sameSite") and (entry["sameSite"] != "None" or cookie.secure):
            row["sameSite"] = entry["sameSite"]
        cookies.append(row)
    return dict(cookies=cookies, origins=deepcopy(session.get('storage_state', {}).get('origins', [])))


async def configure_browser_origin(
    context, target: str, *, allowed_methods: list[str] | None = None,
    approved_post_paths: list[str] | None = None,
    approved_delete_paths: list[str] | None = None,
    phase: str = "testing",
    identity: str = "",
) -> None:
    """Apply the same exact-origin boundary to browser and crawler contexts.

    ``phase`` is the request-ceiling share this context draws from: crawlers
    pass "discovery" so they cannot spend the reserve kept for input testing.
    """
    expected_origin = origin(target)
    from app.services.agent.pilot_policy import PilotDenied, current_pilot
    from app.services.agent.request_budget import RequestBudgetExhausted, active
    pilot = current_pilot()
    budget = active()
    methods = set(allowed_methods or ()) if allowed_methods is not None else None
    post_paths = set(approved_post_paths or ())
    delete_paths = set(approved_delete_paths or ())
    async def scope_route(route):
        try:
            permitted = origin(route.request.url) == expected_origin
        except ValueError:
            permitted = False
        if permitted and methods is not None:
            method = route.request.method.upper()
            path = urlsplit(route.request.url).path or "/"
            permitted = (method in methods or (method == "POST" and path in post_paths)
                         or (method == "DELETE" and path in delete_paths))
        if permitted and pilot is not None:
            try:
                await pilot.acquire(route.request.url, route.request.method)
            except PilotDenied:
                permitted = False
        if permitted and budget is not None:
            try:
                await budget.acquire_async(phase)
            except RequestBudgetExhausted:
                permitted = False
        await route.continue_() if permitted else await route.abort()
    await context.route("**/*", scope_route)

    # Writes the page sends (form posts, XHR) go on record. Playwright calls
    # listeners outside this task's context, so the run id is captured here.
    from app.services.agent.action_ledger import active_run_id
    from app.services.agent.write_ledger import WRITE_METHODS, record_write

    from app.services.agent.live_hunt import current_lead_manager, observe_response
    from app.services.agent.tools import current_session_id

    run_id = active_run_id.get()
    lead_manager = current_lead_manager.get()
    lead_session = current_session_id.get()

    def record_browser_write(response):
        try:
            request = response.request
            if origin(request.url) != expected_origin:
                return
            # k2: a stubbed harvest answer never reached the target; it is not
            # a write on record and not a lead.
            from app.services.agent.stubbed_harvest import STUB_MARKER_HEADER
            if STUB_MARKER_HEADER in (response.headers or {}):
                return
            if request.method.upper() in WRITE_METHODS:
                record_write(request.method, request.url, response.status,
                             headers=dict(response.headers or {}), source="browser",
                             run_id=run_id)
            # API calls the page makes can be new leads. Page loads are the
            # crawl's own map, not leads.
            if lead_manager is not None and request.resource_type in ("xhr", "fetch"):
                observe_response(request.method, request.url, response.status,
                                 source="browser", manager=lead_manager,
                                 session_id=lead_session, identity=identity)
        except Exception:
            pass

    register = getattr(context, "on", None)
    if callable(register):
        register("response", record_browser_write)
    def scope_socket_route(socket):
        if pilot is not None:
            socket.close()
            return
        try:
            socket_url = socket.url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
            permitted = origin(socket_url) == expected_origin
        except ValueError:
            permitted = False
        if permitted:
            socket.connect_to_server()
        else:
            socket.close()
    if not hasattr(context, "route_web_socket"):
        raise RuntimeError("Identity browser isolation requires Playwright 1.48 or newer")
    await context.route_web_socket("**/*", scope_socket_route)
