"""What David, the Rust agent, learns from and adds to an asset's application
graph (``app_graph``), the memory it shares with the platform's own agent.

``load`` gives a run what earlier runs learned about its hosts: endpoints,
tests with their outcome, leads and saved findings. ``save`` files what a run
learned, as its ``memory`` events report it.

Both only touch assets of the run's organization, which the backend decides
and David never names. A host that is not in the inventory has no memory; none
is created for it. Like the graph itself, everything here is value-free:
endpoint shapes, parameter names and statuses, never values, tokens or bodies.
Memory helps a run but is never needed for one, so no failure here reaches it.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Tuple

from app.services import app_graph as ag

logger = logging.getLogger(__name__)

# Most of each kind given to a run, per host.
MAX_ENDPOINTS = 400
# Of all hosts together: David's service takes requests of at most 2 MB.
MAX_ENDPOINTS_TOTAL = 1500
MAX_TESTS = 60
MAX_FACTS = 12
MAX_FINDINGS = 30
# Most taken from one memory event, per host.
MAX_NODES_IN = 2000
MAX_EDGES_IN = 4000
MAX_HOSTS = 50

_METHOD = re.compile(r"^[A-Z]{1,16}$")
_NAME = re.compile(r"^[A-Za-z_][\w\-\[\].]{0,79}$")
_WORD = re.compile(r"^[a-z0-9_]{1,40}$")
_KINDS = ("page", "api", "form", "script")
_OUTCOMES = ("finding", "tested_clean", "inconclusive")
_RELATIONS = ("defines", "redirects_to")


def _assets(db: Any, organization_id: int, hosts: Iterable[str]) -> List[Tuple[str, Any]]:
    """The organization's asset for each host, each asset once."""
    from app.services.sitemap_service import find_asset_for_host

    out, seen = [], set()
    for host in list(hosts)[:MAX_HOSTS]:
        asset = find_asset_for_host(db, int(organization_id), str(host or ""))
        if asset is not None and asset.id not in seen:
            seen.add(asset.id)
            out.append((str(host), asset))
    return out


# -- for a run that starts ------------------------------------------------------------

def _endpoints(graph: Dict[str, Any]) -> List[Dict[str, Any]]:
    nodes = graph["nodes"]
    rows = [(label, node) for label, node in nodes.items()
            if node.get("kind") not in ("script", "external") and not ag._STATIC.search(label)]
    # Named in JavaScript with no known method.
    named = {e["dst"] for e in graph["edges"] if e.get("rel") == "defines" and e["dst"].startswith("* ")}
    rows += [(label, {}) for label in named
             if not any(ag._matches(label, other) for other in nodes)]
    rank = {"api": 0, "form": 1}
    rows.sort(key=lambda r: (rank.get(r[1].get("kind"), 2), r[0]))
    out = []
    for label, node in rows[:MAX_ENDPOINTS]:
        method, path = ag._split_label(label)
        out.append({"method": None if method == "*" else method, "path": path,
                    "parameters": [str(p) for p in node.get("parameters") or []][:20],
                    "statuses": {str(k): int(v) for k, v in (node.get("statuses") or {}).items()
                                 if str(v).isdigit()}})
    return out


def _tests(nodes: Dict[str, Dict[str, Any]]) -> List[Dict[str, str]]:
    out = []
    for label, node in nodes.items():
        method, path = ag._split_label(label)
        for key, test in (node.get("tests") or {}).items():
            if not isinstance(test, dict):
                continue
            kind, _, parameter = key.partition(":")
            out.append({"method": method, "path": path, "test": kind, "parameter": parameter,
                        "outcome": str(test.get("outcome") or ""),
                        "identity": str(test.get("identity") or ""), "at": str(test.get("at") or "")})
    out.sort(key=lambda t: t["at"], reverse=True)
    return out[:MAX_TESTS]


def _findings(db: Any, asset_id: int) -> List[Dict[str, str]]:
    """Saved findings, worst first. False positives stay in, marked as such:
    a person judged them, so they are not to be reported again."""
    from app.models.vulnerability import Vulnerability

    rows = (db.query(Vulnerability).filter(Vulnerability.asset_id == asset_id)
            .order_by(Vulnerability.id.desc()).limit(300).all())
    out = []
    for vuln in rows:
        row = ag._finding_row(vuln)
        where = ag._FINDING_PATH.search(str(vuln.affected_component or "")[:1000])
        out.append({"title": row["title"], "severity": row["severity"], "status": row["status"],
                    "endpoint": ag.path_shape(where.group(2)) if where else ""})
    order = ag.SEVERITY_ORDER
    out.sort(key=lambda f: order.index(f["severity"]) if f["severity"] in order else len(order))
    return out[:MAX_FINDINGS]


def load(organization_id: int, hosts: Iterable[str]) -> List[Dict[str, Any]]:
    """What is known of each host, for the start of a run; the first hosts have
    the first claim on the space. Never raises."""
    if not ag.graph_enabled():
        return []
    try:
        from app.db.database import SessionLocal

        with SessionLocal() as db:
            out, room = [], MAX_ENDPOINTS_TOTAL
            for host, asset in _assets(db, organization_id, hosts):
                nodes, edges = ag.load_asset_graph(db, int(organization_id), int(asset.id))
                graph = ag.build_graph({}, None, None, nodes, edges)
                facts = [f["summary"] for f in ag.facts_from_graph(graph)
                         if not f["key"].startswith("graph:earlier:")]  # these are the tests
                known = {"host": host, "endpoints": _endpoints(graph)[:room], "tests": _tests(nodes),
                         "facts": facts[:MAX_FACTS], "findings": _findings(db, int(asset.id))}
                room -= len(known["endpoints"])
                if any(known[k] for k in ("endpoints", "tests", "facts", "findings")):
                    out.append(known)
            return out
    except Exception:
        logger.warning("loading the asset graph for David failed", exc_info=True)
        return []


# -- from a run -----------------------------------------------------------------------

def _label(method: Any, path: Any, *, any_method: bool = False) -> str:
    """A node's label, or "" for something that is not an endpoint."""
    method, path = str(method or "").upper(), str(path or "")
    if not path.startswith("/") or len(path) > 500 or re.search(r"[\s%?#<>\"'\\]", path):
        return ""
    if not (_METHOD.match(method) or any_method and method == "*"):
        return ""
    label = ag.node_label(method, path)
    return "" if ag._STATIC.search(label) else label


def _split(value: Any) -> Tuple[str, str]:
    method, _, path = str(value or "").partition(" ")
    return method, path


def _items(value: Any, most: int) -> List[Dict[str, Any]]:
    return [v for v in value[:most] if isinstance(v, dict)] if isinstance(value, list) else []


def graph_from_event(entry: Dict[str, Any], session_id: str) -> Dict[str, Any]:
    """A host's part of a ``memory`` event as an application graph. The names in
    it were read from a target, so only what has the expected form is kept."""
    stamp = datetime.utcnow().isoformat() + "Z"
    nodes: Dict[str, Dict[str, Any]] = {}
    for raw in _items(entry.get("nodes"), MAX_NODES_IN):
        label = _label(raw.get("method"), raw.get("path"))
        if not label:
            continue
        node = nodes.setdefault(label, {"kind": "page", "parameters": [], "statuses": {}, "tests": {},
                                        "candidates": []})
        if raw.get("kind") in _KINDS:
            node["kind"] = raw["kind"]
        names = raw.get("parameters") if isinstance(raw.get("parameters"), list) else []
        node["parameters"] += [p for p in names[:60] if isinstance(p, str) and _NAME.match(p)
                               and p not in node["parameters"]]
        statuses = raw.get("statuses") if isinstance(raw.get("statuses"), dict) else {}
        node["statuses"].update({str(who)[:40]: code for who, code in list(statuses.items())[:20]
                                 if type(code) is int and 100 <= code <= 599})
        for test in _items(raw.get("tests"), 100):
            kind, outcome = str(test.get("test") or ""), test.get("outcome")
            if not _WORD.match(kind) or outcome not in _OUTCOMES:
                continue
            parameter = str(test.get("parameter") or "")
            if not _NAME.match(parameter):
                parameter = "endpoint"
            node["tests"][f"{kind}:{parameter}"] = {
                "outcome": outcome, "session": session_id, "identity": str(test.get("identity") or "")[:40],
                "at": str(test.get("at") or stamp)[:40]}
    edges = []
    for raw in _items(entry.get("edges"), MAX_EDGES_IN):
        src = _label(*_split(raw.get("src")))
        dst = _label(*_split(raw.get("dst")), any_method=raw.get("rel") == "defines")
        if raw.get("rel") in _RELATIONS and src and dst and src != dst:
            edges.append(ag._edge(raw["rel"], src, dst, identity=str(raw.get("identity") or "")[:64]))
    # An endpoint an edge names is a node too, as in ag.build_graph.
    for edge in edges:
        for label in (edge["src"], edge["dst"]):
            if not label.startswith("* "):
                nodes.setdefault(label, {"kind": "script" if label.endswith(".js") else "page",
                                         "parameters": [], "statuses": {}, "tests": {}, "candidates": []})
    return {"nodes": nodes, "edges": edges}


def save(organization_id: int, session_id: str, hosts: Any) -> int:
    """Folds a ``memory`` event into the graphs of the organization's assets.
    Returns how many hosts were filed. Never raises."""
    entries = {str(h.get("host") or ""): h for h in _items(hosts, MAX_HOSTS)}
    if not entries or not ag.graph_enabled():
        return 0
    filed = 0
    try:
        from app.db.database import SessionLocal
        from app.services.sitemap_service import find_asset_for_host

        with SessionLocal() as db:
            for host, entry in entries.items():
                asset = find_asset_for_host(db, int(organization_id), host)
                if asset is None:
                    continue
                ag.save_graph(db, int(organization_id), int(asset.id), graph_from_event(entry, session_id))
                db.commit()
                filed += 1
    except Exception:
        logger.warning("saving David's memory for %s failed", session_id, exc_info=True)
    return filed
