"""Run scope: growth to discovered subdomains, and the worker kit's scope check.

ARTEX lets a run add assets it discovers to its scope (``add_task_scope``)
and lists the ones nobody has tested yet (``list_untested_assets``). David
does the same, with tighter rules:

* the planner may add only a subdomain of an in-scope registrable domain
  (or, on a shared hosting platform, of the in-scope host itself);
* the host must appear in this run's own recorded tool output: David adds
  what it found, never what a model made up;
* the host must resolve, and only to public addresses (the request-time
  guards still apply on every connection; this check refuses early);
* at most ``SCOPE_GROWTH_MAX`` hosts per run, each audited with who added
  it, why, and the activity it was found in.

The operator can add or remove any host through the API. Removed hosts are
taken out of the live tool scope the next time a worker starts.

``kit_refusal`` is the worker's own check for command-line tools whose
arguments are free text (sqlmap, nuclei, ...): every URL or host named in
the arguments must be in the run's scope before the call is made.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy.orm import Session

from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S

SCOPE_GROWTH_MAX = 10
SCOPE_GROWTH_MODES = ("subdomains", "off")
# Shared hosting platforms: two tenants under one of these are unrelated,
# so growth stays under the in-scope host itself.
SHARED_PARENTS = frozenset({
    "github.io", "gitlab.io", "herokuapp.com", "azurewebsites.net", "cloudapp.net",
    "cloudfront.net", "amazonaws.com", "appspot.com", "vercel.app", "netlify.app",
    "pages.dev", "workers.dev", "firebaseapp.com", "web.app", "onrender.com",
    "fly.dev", "ngrok.io", "ngrok-free.app", "blogspot.com", "wordpress.com",
    "myshopify.com", "azurestaticapps.net", "trycloudflare.com", "repl.co",
})
# Second-level labels used under two-letter country TLDs (example.co.uk).
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"})
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
_URL_RE = re.compile(r"(?i)\b(?:https?|wss?)://[^\s'\"<>]+")
_BARE_HOST_RE = re.compile(r"(?i)(?<![\w.@/-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?::\d{1,5})?(?![\w-])")
# Argument keys that name the target for command-line tools.
_HOST_ARG_KEYS = ("url", "target", "target_url", "base_url", "endpoint", "domain", "host")

Resolver = Callable[[str], List[str]]


def _resolve(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    return sorted({str(i[4][0]) for i in infos})


def normalize_host(value: str) -> str:
    from app.services.agent.david import activity as act

    v = (value or "").strip().lower().rstrip(".")
    host = act.host_of(v) if v else ""
    return host.rstrip(".")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def registrable(host: str) -> str:
    """Best-effort registrable domain (no public-suffix list is bundled).

    Two labels, or three under a two-letter TLD whose second label is a
    common second-level suffix (example.co.uk). IPs and single labels have
    none.
    """
    h = (host or "").lower().strip(".")
    if not h or _is_ip(h):
        return ""
    parts = h.split(".")
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def growth_parents(hosts: Iterable[str]) -> List[str]:
    """The domains a run's scope hosts let it grow under."""
    out: List[str] = []
    for h in hosts:
        h = (h or "").lower().strip(".")
        reg = registrable(h)
        if not reg:
            continue
        parent = h if reg in SHARED_PARENTS or registrable(reg) in SHARED_PARENTS else reg
        if parent not in out:
            out.append(parent)
    return out


def scope_hosts(db: Session, run_id: str) -> List[str]:
    hosts: List[str] = []
    for t in gs.run_context(db, run_id).get("scope_targets") or []:
        h = normalize_host(str(t))
        if h and h not in hosts:
            hosts.append(h)
    return hosts


def mode() -> str:
    from app.core.config import settings

    m = str(getattr(settings, "AGENT_DAVID_SCOPE_GROWTH", "subdomains") or "subdomains").strip().lower()
    return m if m in SCOPE_GROWTH_MODES else "off"


def _found_in(db: Session, run_id: str, host: str) -> str:
    """The id of a recorded activity whose output names the host, or ''."""
    from app.models.david_exploration import DavidActivity

    row = (db.query(DavidActivity.id)
           .filter(DavidActivity.run_id == run_id, DavidActivity.output.contains(host))
           .order_by(DavidActivity.created_at).first())
    return str(row[0]) if row else ""


def _public_addresses(host: str, resolver: Resolver) -> Tuple[bool, str]:
    addrs = resolver(host)
    if not addrs:
        return False, f"{host} does not resolve"
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a.split("%", 1)[0])
        except ValueError:
            return False, f"{host} resolved to an unparseable address"
        if not ip.is_global:
            return False, f"{host} resolves to a non-public address ({a})"
    return True, ""


def growth_refusal(
    db: Session, run_id: str, host: str, *, resolver: Optional[Resolver] = None,
) -> Tuple[str, str]:
    """Why the planner may not add ``host`` ('' if it may), and the activity it was found in."""
    if mode() == "off":
        return "scope growth is off for this deployment", ""
    h = normalize_host(host)
    if not h or not _HOST_RE.match(h) or _is_ip(h):
        return f"{host!r} is not a hostname", ""
    current = scope_hosts(db, run_id)
    if h in current:
        return f"{h} is already in scope", ""
    added = [a for a in gs.run_context(db, run_id).get("scope_added") or [] if isinstance(a, dict)]
    if h in {str(a.get("host")) for a in added if a.get("removed")}:
        return f"the operator removed {h} from scope", ""
    if sum(1 for a in added if a.get("by") == "planner") >= SCOPE_GROWTH_MAX:
        return f"this run already added {SCOPE_GROWTH_MAX} hosts", ""
    parents = growth_parents(current)
    if not any(h.endswith("." + p) for p in parents):
        return (f"{h} is not a subdomain of an in-scope domain"
                + (f" ({', '.join(parents[:5])})" if parents else " (the scope has no domain names)")), ""
    activity_id = _found_in(db, run_id, h)
    if not activity_id:
        return f"{h} does not appear in this run's recorded tool output", ""
    ok, why = _public_addresses(h, resolver or _resolve)
    if not ok:
        return why, activity_id
    return "", activity_id


def _scheme(db: Session, run_id: str) -> str:
    for t in gs.run_context(db, run_id).get("scope_targets") or []:
        if str(t).lower().startswith("http://"):
            return "http"
    return "https"


def _add(db: Session, run_id: str, host: str, by: str, reason: str, activity_id: str,
         url: str = "") -> str:
    from app.services.agent.david import coverage

    rc = gs.run_context(db, run_id)
    target = url or f"{_scheme(db, run_id)}://{host}"
    targets = [str(t) for t in rc.get("scope_targets") or []] + [target]
    added = [a for a in rc.get("scope_added") or [] if isinstance(a, dict) and a.get("host") != host]
    added.append({"host": host, "url": target, "by": by, "reason": reason[:300],
                  "activity_id": activity_id, "at": gs.utcnow().isoformat()})
    gs.save_run_context(db, run_id, scope_targets=targets, scope_added=added[-50:])
    if coverage.mode(db, run_id) != "off":
        coverage.seed(db, run_id, [target],
                      list(gs.run_context(db, run_id).get("coverage_classes") or coverage.DEFAULT_CLASSES))
    gs.add_node(
        db, run_id, kind=S.KIND_HINT, state="active", origin=by,
        payload={"text": f"{by} added {host} to scope" + (f": {reason[:300]}" if reason else ""),
                 "action": "scope_added", "target_id": host,
                 **({"activity_id": activity_id} if activity_id else {})},
    )
    return target


def planner_add(
    db: Session, run_id: str, items: Any, *, resolver: Optional[Resolver] = None, limit: int = 3,
) -> Tuple[List[str], List[str]]:
    """Apply the planner's ``add_scope`` items. Returns (added hosts, refusals)."""
    added: List[str] = []
    refused: List[str] = []
    for item in (items if isinstance(items, list) else [])[:limit]:  # type: ignore[union-attr]
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "")  # type: ignore[union-attr]
        reason = " ".join(str(item.get("reason") or "").split())  # type: ignore[union-attr]
        if not reason:
            refused.append(f"add_scope refused for {host!r}: give a reason")
            continue
        why, activity_id = growth_refusal(db, run_id, host, resolver=resolver)
        if why:
            refused.append(f"add_scope refused: {why}")
            continue
        h = normalize_host(host)
        _add(db, run_id, h, "planner", reason, activity_id)
        added.append(h)
    return added, refused


def operator_add(db: Session, run_id: str, url: str, reason: str = "") -> Tuple[bool, str]:
    """The operator adds a host (any host they are authorized for) to the run's scope."""
    u = (url or "").strip()
    h = normalize_host(u)
    if not h or "://" not in u or not u.lower().startswith(("http://", "https://")):
        return False, "give the host as an absolute http(s) URL"
    if h in scope_hosts(db, run_id):
        return False, f"{h} is already in scope"
    from urllib.parse import urlsplit

    parts = urlsplit(u)
    _add(db, run_id, h, "operator", reason, "", url=f"{parts.scheme}://{parts.netloc}")
    return True, f"added {h} to scope"


def operator_remove(db: Session, run_id: str, host: str, reason: str = "") -> Tuple[bool, str]:
    """Take an added host out of scope: its open work stops and its coverage is waived."""
    from app.services.agent.david import coverage

    h = normalize_host(host)
    rc = gs.run_context(db, run_id)
    added = [a for a in rc.get("scope_added") or [] if isinstance(a, dict)]
    entry = next((a for a in added if a.get("host") == h and not a.get("removed")), None)
    if entry is None:
        return False, f"{h or host!r} was not added during this run (retarget to change the original scope)"
    entry["removed"] = True
    entry["removed_reason"] = reason[:300]
    targets = [str(t) for t in rc.get("scope_targets") or [] if normalize_host(str(t)) != h]
    removed = [str(x) for x in rc.get("scope_removed") or []]
    gs.save_run_context(db, run_id, scope_targets=targets, scope_added=added,
                        scope_removed=sorted(set(removed + [h])))
    stopped = 0
    for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT, [S.INTENT_OPEN, S.INTENT_RUNNING, S.INTENT_PAUSED]):
        p: Dict[str, Any] = dict(n.payload or {})
        blob = " ".join([str(p.get("summary") or ""), str(p.get("target") or ""),
                         " ".join(str(t) for t in p.get("targets") or [])]).lower()
        if h in blob:
            p["cancel_cause"] = "operator_scope_removed"
            n.payload = p
            n.state, n.unclaim_token, n.heartbeat = S.INTENT_STOPPED, "", None
            n.updated_at = gs.utcnow()
            stopped += 1
    db.commit()
    if coverage.mode(db, run_id) != "off":
        for c in coverage.open_cells(db, run_id):
            if c.surface.split("/", 1)[0].rsplit(":", 1)[0] == h:
                coverage.waive(db, run_id, c.surface, c.risk_class, f"operator removed {h} from scope")
    gs.add_node(
        db, run_id, kind=S.KIND_HINT, state="active", origin="operator",
        payload={"text": f"operator removed {h} from scope" + (f": {reason[:300]}" if reason else ""),
                 "action": "scope_removed", "target_id": h, "operator_text": reason[:300]},
    )
    return True, f"removed {h} from scope; {stopped} intent(s) on it stopped"


def sync(db: Session, run_id: str, tools_manager: Any) -> None:
    """Bring the live tool scope in line with the run's scope.

    Adds every current scope host and drops hosts the operator removed. Never
    touches anything else in the manager's scope (identities, seed target).
    """
    from app.services.agent.assessment_scope import register_scope

    targets = [str(t) for t in gs.run_context(db, run_id).get("scope_targets") or []]
    if targets:
        register_scope(tools_manager, *targets)
    scope = getattr(tools_manager, "_assessment_scope", None)
    if isinstance(scope, set):
        keep = set(scope_hosts(db, run_id))
        for h in gs.run_context(db, run_id).get("scope_removed") or []:
            if str(h) not in keep:
                scope.discard(str(h))


def untested(db: Session, run_id: str) -> List[str]:
    """Added hosts no worker has sent a request to yet (ARTEX list_untested_assets)."""
    from app.models.david_exploration import DavidActivity

    out: List[str] = []
    for a in gs.run_context(db, run_id).get("scope_added") or []:
        if not isinstance(a, dict) or a.get("removed"):
            continue
        h = str(a.get("host") or "")
        hit = (db.query(DavidActivity.id)
               .filter(DavidActivity.run_id == run_id, DavidActivity.host == h).first())
        if h and hit is None:
            out.append(h)
    return out


def render(db: Session, run_id: str) -> str:
    """The planner's view of the scope: what it may grow under and what it added."""
    if mode() == "off":
        return ""
    hosts = scope_hosts(db, run_id)
    parents = growth_parents(hosts)
    added = [a for a in gs.run_context(db, run_id).get("scope_added") or []
             if isinstance(a, dict) and not a.get("removed")]
    if not parents and not added:
        return ""
    used = sum(1 for a in added if a.get("by") == "planner")
    lines = [f"In scope: {', '.join(hosts[:20])}"]
    if parents:
        lines.append(f"You may add discovered subdomains of: {', '.join(parents[:10])} "
                     f"({SCOPE_GROWTH_MAX - used} additions left)")
    if added:
        lines.append("Added this run: " + ", ".join(f"{a.get('host')} (by {a.get('by')})" for a in added[:20]))
    gaps = untested(db, run_id)
    if gaps:
        lines.append("Added but not yet tested: " + ", ".join(gaps[:10]))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Worker kit scope check
# ---------------------------------------------------------------------------

# Command-line tools whose free-text arguments name their targets. Other
# tools either enforce scope themselves (the HTTP replay tools, and the
# probe runner's scope-checked proxies for sandbox_shell/run_custom_probe)
# or legitimately carry outside hosts as payloads (open-redirect, SSRF).
CLI_TOOLS = frozenset({
    "execute_sqlmap", "execute_nuclei", "execute_httpx", "execute_nmap", "execute_dalfox",
    "execute_commix", "execute_katana", "execute_ffuf", "execute_feroxbuster", "execute_arjun",
    "execute_jwt", "execute_subfinder", "execute_dnsx", "execute_crtsh",
})
# Passive discovery tools: they ask third-party sources about a domain and
# may name the in-scope registrable domain (or its growth parent).
DISCOVERY_TOOLS = frozenset({"execute_subfinder", "execute_dnsx", "execute_crtsh"})
# Hosts that may appear in arguments without being targets.
_BENIGN_HOSTS = frozenset({"example.com", "localhost.localdomain"})


def _named_hosts(args: Dict[str, Any]) -> List[str]:
    found: List[str] = []
    texts: List[str] = []
    for k, v in args.items():
        if isinstance(v, str):
            texts.append(v)
            if k in _HOST_ARG_KEYS and "://" not in v:
                h = normalize_host(v)
                if h:
                    found.append(h)
        elif isinstance(v, list):
            texts.extend(str(x) for x in v if isinstance(x, str))  # type: ignore[union-attr]
    for text in texts:
        for m in _URL_RE.finditer(text):
            h = normalize_host(m.group(0))
            if h:
                found.append(h)
        stripped = _URL_RE.sub(" ", text)
        for m in _BARE_HOST_RE.finditer(stripped):
            cand = m.group(1).lower()
            # File names and flags (wordlist.txt, payload.json) are not hosts.
            if cand.rsplit(".", 1)[-1] in {"txt", "json", "yaml", "yml", "xml", "csv", "lst", "py", "sh", "html", "js", "php"}:
                continue
            found.append(cand)
    out: List[str] = []
    for h in found:
        if h not in out:
            out.append(h)
    return out


def kit_refusal(tool: str, args: Dict[str, Any], allowed: Sequence[str]) -> str:
    """Why a command-line tool call names an out-of-scope host ('' if it does not)."""
    if tool not in CLI_TOOLS:
        return ""
    allowed_set = {h.lower().strip(".") for h in allowed if h}
    parents = set(growth_parents(allowed_set)) if tool in DISCOVERY_TOOLS else set()
    for h in _named_hosts(args):
        if h in allowed_set or h in _BENIGN_HOSTS:
            continue
        if any(a.startswith("*.") and h.endswith(a[1:]) for a in allowed_set):
            continue
        if h in parents or any(h.endswith("." + p) for p in parents):
            continue
        return (f"Refused: {tool} names {h}, which is not in this run's scope. "
                "Only in-scope hosts may be targeted; ask the planner to add a discovered subdomain.")
    return ""
