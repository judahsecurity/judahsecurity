"""Deterministic target fingerprint at run start (no model).

ARTEX's idea, our implementation. Before the planner's first round, each
in-scope target gets a few read-only requests through the guarded tool
chokepoint (so scope, egress and the per-host baseline apply as usual):

* the target URL itself, following same-host redirects (up to three hops):
  final URL, status, title, ``Server`` header, content type, and whether
  it redirects to a different host (a canonical-vhost mismatch the planner
  should know about; that host is noted, never requested);
* ``/login``, ``/signup``, ``/app``, ``/docs`` on the same origin: which
  answer (not 404), and whether each looks like JSON or an HTML page.

The result is one fact per host (deduplicated across resumes). It is
recorded as tool output, *inferred*: context for planning, never proof.
Target text in it (title, server) is shortened and framed downstream like
every other fact.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy.orm import Session

from app.services.agent.david import activity as act
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S

PROBE_PATHS = ("/login", "/signup", "/app", "/docs")
FINGERPRINT_TOOL = "replay_http_request"
TITLE_CHARS = 120
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _origin(url: str) -> str:
    u = url if "://" in url else "http://" + url
    p = urlsplit(u)
    return urlunsplit((p.scheme or "http", p.netloc, "", "", ""))


def _response(output: str) -> Dict[str, Any]:
    try:
        data = json.loads(output)
    except Exception:
        return {}
    resp = data.get("response") if isinstance(data, dict) else None
    return resp if isinstance(resp, dict) else {}


def _header(resp: Dict[str, Any], name: str) -> str:
    headers = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
    for k, v in (headers or {}).items():
        if str(k).lower() == name:
            return " ".join(str(v).split())[:120]
    return ""


def _kind(resp: Dict[str, Any]) -> str:
    ctype = _header(resp, "content-type").lower()
    body = str(resp.get("body_preview") or resp.get("body") or "").lstrip()
    if "json" in ctype or body[:1] in ("{", "["):
        return "json"
    if "html" in ctype or body[:1] == "<":
        return "html"
    return ctype.split(";")[0] or "other"


async def _get(db: Session, run_id: str, tools_manager: Any, url: str) -> Optional[Any]:
    # Anonymous: the fingerprint is what an outsider sees.
    args = {"method": "GET", "url": url, "use_auth_session": False}
    try:
        result = await tools_manager.execute(FINGERPRINT_TOOL, args)
    except Exception as exc:
        result = {"success": False, "output": f"{type(exc).__name__}: {exc}"}
    return act.record(db, run_id, "", FINGERPRINT_TOOL, args, result)


MAX_HOPS = 3


def _location(resp: Dict[str, Any], base: str) -> str:
    from urllib.parse import urljoin

    status = resp.get("status")
    loc = _header(resp, "location")
    return urljoin(base, loc) if isinstance(status, int) and 300 <= status < 400 and loc else ""


def describe(target: str, main: Dict[str, Any], probes: Dict[str, Dict[str, Any]],
             offsite: str = "") -> Dict[str, Any]:
    """The fingerprint of one target from its responses (pure, for tests)."""
    body = str(main.get("body_preview") or main.get("body") or "")
    m = _TITLE.search(body)
    final = str(main.get("url") or target)
    want_host = act.host_of(target)
    got_host = act.host_of(offsite) if offsite else act.host_of(final)
    return {
        "target": target,
        "status": main.get("status"),
        "final_url": final,
        "redirected_host": got_host if got_host and got_host != want_host else "",
        "title": " ".join(m.group(1).split())[:TITLE_CHARS] if m else "",
        "server": _header(main, "server"),
        "kind": _kind(main) if main else "",
        "paths": {
            path: {"status": r.get("status"), "kind": _kind(r)}
            for path, r in probes.items() if r and r.get("status") not in (None, 404)
        },
    }


def summary_line(fp: Dict[str, Any]) -> str:
    parts = [f"Fingerprint {fp['target']}: status {fp['status']}"]
    if fp["final_url"] and fp["final_url"] != fp["target"]:
        parts.append(f"lands on {fp['final_url']}")
    if fp["redirected_host"]:
        parts.append(f"REDIRECTS TO ANOTHER HOST {fp['redirected_host']} (canonical vhost mismatch)")
    if fp["title"]:
        parts.append(f"title {fp['title']!r}")
    if fp["server"]:
        parts.append(f"server {fp['server']}")
    if fp["kind"]:
        parts.append(f"serves {fp['kind']}")
    if fp["paths"]:
        parts.append("answers " + ", ".join(f"{p} ({v['status']} {v['kind']})" for p, v in fp["paths"].items()))
    return "; ".join(parts)[:500]


async def fingerprint_targets(db: Session, run_id: str, tools_manager: Any, targets: List[str]) -> int:
    """Fingerprint each in-scope target once per run. Returns facts written."""
    if tools_manager is None or not hasattr(tools_manager, "execute"):
        return 0
    done = set(gs.run_context(db, run_id).get("fingerprinted") or [])
    written = 0
    for target in targets[:5]:
        host = act.host_of(target)
        if not host or host in done:
            continue
        main_row = await _get(db, run_id, tools_manager, target)
        main = _response(main_row.output) if main_row is not None else {}
        url, offsite = target, ""
        for _hop in range(MAX_HOPS):
            nxt = _location(main, str(main.get("url") or url))
            if not nxt:
                break
            if act.host_of(nxt) != host:
                offsite = nxt  # noted, never requested: it may be out of scope
                break
            url = nxt
            hop_row = await _get(db, run_id, tools_manager, nxt)
            hop = _response(hop_row.output) if hop_row is not None else {}
            if not hop:
                break
            main = {**hop, "url": hop.get("url") or nxt}
        probes: Dict[str, Dict[str, Any]] = {}
        if main:
            origin = _origin(target)
            for path in PROBE_PATHS:
                row = await _get(db, run_id, tools_manager, origin + path)
                probes[path] = _response(row.output) if row is not None else {}
        fp = describe(target, main, probes, offsite) if main else {"target": target, "status": None}
        line = summary_line(fp) if main else f"Fingerprint {target}: no HTTP response ({(main_row.output if main_row else '')[:160]})"
        gs.add_node(
            db, run_id, kind=S.KIND_FACT, state="confirmed", origin="fingerprint", priority=7,
            payload={**S.FactPayload(
                summary=line, source=S.SOURCE_TOOL_OUTPUT, confidence=S.CONFIDENCE_INFERRED,
                provenance=S.PROVENANCE_UNVERIFIED,
            ).to_dict(), "fingerprint": fp, "activity_id": main_row.id if main_row else ""},
        )
        done.add(host)
        written += 1
    gs.save_run_context(db, run_id, fingerprinted=sorted(done))
    return written
