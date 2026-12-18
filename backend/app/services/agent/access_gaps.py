"""Passive access gaps: who reached what, from recorded traffic alone (q2, T76).

``object_flow`` (g1) tells actors apart by identity label or by a hash of the
credential headers, so a renewed session cookie looks like a new person and a
login is never followed. This module builds a small actor model over the
run's recorded exchanges, in time order, from the pre-redaction facts
``traffic_meta`` keeps (hashes only):

* a registered identity label is that actor;
* a JWT ``sub`` claim is one actor, whichever token carries it;
* a successful login (POST to a login-shaped route answered 2xx/3xx) binds
  the session cookies it sets to the account named in the form (hashed), so
  every later request carrying them is that account;
* a Set-Cookie answered to an actor's request renews that actor's session:
  the new cookie stays the same actor;
* a logout unbinds the cookies it was sent with;
* anything else with credentials is a session actor of its own; no
  credentials is ``anonymous``.

Two kinds of lead come out of it, both only when the run has at least two
actors:

* ``access_refused_only``: a route one actor requested and was refused
  (401, 403, or a redirect to a login page) that no other actor ever tried;
* ``access_single_actor``: an object route (an id in the path) that exactly
  one signed-in actor reached with 2xx and nobody else requested.

Leads join the passive lead book (``passive_signals``) and, where the
identity matrix (``identity_matrix``) has open cells for the route, those
cells are marked priority. Actors are shown as ``anonymous``, a registered
identity label, or ``actor-N``; account names and credentials never are.

Idea from ARTEX (traffic access gaps with session following); independent
implementation.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from app.services.agent import traffic_analyzers as ta

MAX_GAP_LEADS = 30
MAX_MARKS = 100
_LOGIN_PAGE = re.compile(r"(?i)(?:^|/)(?:log-?in|sign-?in|signon|auth|sso|session/new)(?:/|$|\.|\?)")
_STATIC = re.compile(r"(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4)$")
_ADMINISH = re.compile(r"(?i)(?:^|/)(?:admin\w*|manage\w*|internal|staff|settings|config\w*|"
                       r"roles?|permissions?|billing|users?)(?:/|$)")
_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def gaps_enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return True
    return bool(getattr(settings, "AGENT_PASSIVE_ACCESS_GAPS", True))


def summarize(row: Dict[str, Any], record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The few fields the actor model needs from one exchange (hashes, no values)."""
    request, response = ta.parts_of(record)
    url = str(request.get("url") or row.get("url") or "")
    parts = urlsplit(url)
    path = ta.url_path(url)
    if _STATIC.search(path):
        return None
    try:
        status = int(response.get("status") or row.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    if not status or status == 404:
        return None
    meta = record.get("traffic_meta") if isinstance(record.get("traffic_meta"), dict) else {}
    location = ta.lower_headers(response.get("headers")).get("location", "")
    login_redirect = 300 <= status < 400 and bool(_LOGIN_PAGE.search(
        urlsplit(location).path if location else ""))
    label = str(request.get("identity") or record.get("identity") or "").strip()
    if label.lower() in ("", "anonymous", "anon", "none", "[redacted]", "unspecified", "legacy"):
        label = ""
    cookies = [c for c in meta.get("set_cookies") or [] if isinstance(c, dict) and c.get("session")]
    issued_subjects = [j.get("sub") for j in meta.get("jwt") or []
                       if isinstance(j, dict) and j.get("sub")
                       and str(j.get("where") or "") in ("response_body", "set_cookie")]
    return {
        "id": str(row.get("id") or record.get("id") or ""),
        "ts": float(row.get("created_at") or record.get("created_at") or 0),
        "origin": f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else "",
        "host": (parts.hostname or str(row.get("host") or "")).lower(),
        "method": str(request.get("method") or row.get("method") or "GET").upper()[:10],
        "path": ta.template_path(path),
        "status": status,
        "login_redirect": login_redirect,
        "identity": label[:60],
        "actor_fp": str(record.get("actor_fp") or ""),
        "creds": list(meta.get("creds") or [])[:8],
        "subject": str(meta.get("subject") or ""),
        "set_session": ["c:" + c["h"] for c in cookies if c.get("h") and not c.get("cleared")],
        "issued_subject": str(issued_subjects[0]) if issued_subjects else "",
        "login": bool(meta.get("login")),
        "login_account": str(meta.get("login_account") or ""),
        "logout": bool(meta.get("logout")),
    }


def resolve_actors(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Each summary (time order) with an ``actor`` key: follows logins and renewals."""
    bound: Dict[str, str] = {}
    out = []
    for row in sorted(rows, key=lambda r: (r.get("ts") or 0, r.get("id") or "")):
        creds = list(row.get("creds") or [])
        if row.get("identity"):
            actor = "id:" + row["identity"]
        elif row.get("subject"):
            actor = "sub:" + row["subject"]
        else:
            known = [bound[c] for c in creds if c in bound]
            if known:
                actor = known[0]
            elif creds:
                actor = "session:" + creds[0]
            elif row.get("actor_fp"):
                actor = str(row["actor_fp"])
            else:
                actor = ta.ANON_ACTOR
        for cred in creds:
            bound.setdefault(cred, actor)
        status = int(row.get("status") or 0)
        succeeded = 200 <= status < 400 and not row.get("login_redirect")
        fresh = list(row.get("set_session") or [])
        if row.get("login") and succeeded and (fresh or row.get("issued_subject")):
            if row.get("issued_subject"):
                account = "sub:" + row["issued_subject"]
            elif row.get("login_account"):
                account = "account:" + row["login_account"]
            elif actor != ta.ANON_ACTOR:
                account = actor
            else:
                account = "session:" + fresh[0]
            for cred in fresh:
                bound[cred] = account
        else:
            for cred in fresh:
                if actor != ta.ANON_ACTOR:
                    bound[cred] = actor  # a renewed cookie stays the same actor
                else:
                    bound.setdefault(cred, "session:" + cred)
        if row.get("logout"):
            for cred in creds:
                bound.pop(cred, None)
        out.append({**row, "actor": actor})
    return out


def _labels(actors: Iterable[str]) -> Dict[str, str]:
    names: Dict[str, str] = {}
    counter = 0
    for actor in actors:
        if actor in names:
            continue
        if actor == ta.ANON_ACTOR:
            names[actor] = "anonymous"
        elif actor.startswith("id:"):
            names[actor] = actor[3:]
        else:
            counter += 1
            names[actor] = f"actor-{counter}"
    return names


def analyze(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Gap leads as ``LeadBook.add`` keyword arguments (at most ``MAX_GAP_LEADS``)."""
    resolved = resolve_actors(rows)
    names = _labels(r["actor"] for r in resolved)
    if len(names) < 2:
        return []
    signed_in = [a for a in names if a != ta.ANON_ACTOR]
    routes: "OrderedDict[tuple, Dict[str, Any]]" = OrderedDict()
    for row in resolved:
        key = (row["host"], row["method"], row["path"])
        entry = routes.setdefault(key, {"origin": row["origin"], "requesters": OrderedDict(),
                                        "ok": OrderedDict(), "refused": OrderedDict()})
        actor = row["actor"]
        entry["requesters"].setdefault(actor, row["id"])
        status = int(row.get("status") or 0)
        if status in (401, 403) or row.get("login_redirect"):
            entry["refused"].setdefault(actor, row["id"])
        elif 200 <= status < 300:
            entry["ok"].setdefault(actor, row["id"])
    out: List[Dict[str, Any]] = []
    for (host, method, path), entry in routes.items():
        if len(out) >= MAX_GAP_LEADS:
            break
        requesters = list(entry["requesters"])
        if len(requesters) != 1:
            continue
        actor = requesters[0]
        others = len(names) - 1
        sensitive = method in _WRITES or bool(_ADMINISH.search(path))
        if actor in entry["refused"] and actor not in entry["ok"]:
            out.append({
                "kind": "access_refused_only", "klass": "authz",
                "severity": "medium" if sensitive else "low",
                "origin": entry["origin"], "host": host, "method": method, "path": path,
                "name": names[actor], "evidence_id": entry["refused"][actor],
                "detail": (f"refused to {names[actor]}; none of the other {others} actor(s) "
                           "requested it: replay as each of them"),
            })
        elif ("{id}" in path and actor in entry["ok"] and actor != ta.ANON_ACTOR
              and len(signed_in) >= 2):
            out.append({
                "kind": "access_single_actor", "klass": "authz",
                "severity": "high" if method in _WRITES else "medium",
                "origin": entry["origin"], "host": host, "method": method, "path": path,
                "name": names[actor], "evidence_id": entry["ok"][actor],
                "detail": (f"object route reached only by {names[actor]}; replay it as the other "
                           f"{others} actor(s) and compare (BOLA/IDOR lead)"),
            })
    return out


def _cells(brain: Any) -> List[Dict[str, Any]]:
    if isinstance(brain, dict):
        cells = brain.get("coverage_cells")
    else:
        cells = getattr(brain, "coverage_cells", None)
    return [c for c in cells or [] if isinstance(c, dict)]


def mark_matrix_priority(brain: Any, leads: Iterable[Any]) -> int:
    """Mark open identity-matrix cells of gap routes as priority; returns cells marked."""
    from app.services.agent.coverage_cells import CELL_TERMINAL
    from app.services.agent.identity_matrix import SOURCE

    wanted = {}
    for lead in leads:
        kind = getattr(lead, "kind", "")
        if not str(kind).startswith("access_"):
            continue
        wanted[(lead.host.split(":")[0], lead.method, lead.path)] = kind
    if not wanted:
        return 0
    marked = 0
    for cell in _cells(brain):
        if marked >= MAX_MARKS:
            break
        if cell.get("source") != SOURCE or cell.get("status") in CELL_TERMINAL:
            continue
        host = str(cell.get("host") or "").split(":")[0].lower()
        raw_path = str(cell.get("path") or "/")
        if "://" in raw_path:
            host = host or (urlsplit(raw_path).hostname or "").lower()
            raw_path = urlsplit(raw_path).path or "/"
        key = (host, str(cell.get("method") or "GET").upper(), ta.template_path(raw_path))
        kind = wanted.get(key)
        if kind is None:
            continue
        if cell.get("passive_access_gap") != kind or cell.get("priority_rank") != 0:
            cell["priority_rank"] = 0
            cell["passive_access_gap"] = kind
            marked += 1
    return marked


__all__ = ["analyze", "gaps_enabled", "mark_matrix_priority", "resolve_actors", "summarize"]
