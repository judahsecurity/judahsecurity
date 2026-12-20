"""Test leads as they turn up, not after each stage ends.

Three parts, all feeding the hunt engine (hunt_engine.py):

* Hunting during the crawl. ``streaming_first_pass`` starts the hunt in the
  background as soon as the partial map holds a lead (a first-pass signal or
  a map lead), and the crawl tool waits for that hunt before it returns, so
  the orchestrator still runs one tool at a time.
* Live traffic. Every response the agent receives, whichever tool sent it
  (HTTP exchanges, the probe sandbox, the agent's browsers, counted httpx
  clients), goes through ``observe_response``. A new in-scope endpoint, a new
  parameter on a known endpoint, or a server error becomes a lead in the
  session's ``LeadInbox``. Leads become hunt facts, and a running hunt is
  woken to plan over them.
* Open-ended hunting. The hunt keeps going while leads arrive, until its
  time, the run's request ceiling or its model spend limit runs out
  (``hunt_limits`` / ``hunt_stop_reason``), instead of a fixed two runs.

None of this widens what the agent may send: every request still goes
through scope, the method policy, the request ceiling and the publication
gate.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import OrderedDict
from contextvars import ContextVar
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

logger = logging.getLogger(__name__)

MAX_LEADS = 150
MAX_SESSIONS = 64
# q2: the per-endpoint parameter memory used to grow with every template seen.
MAX_PARAM_TEMPLATES = 2000
MAX_PARAMS_PER_TEMPLATE = 64
_STATIC = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|webm|mp3)$",
                     re.IGNORECASE)
_SEGMENT = re.compile(r"^[A-Za-z0-9._~@:+-]{1,64}$")
_PARAM = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,40}$")
_ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{24,})$",
    re.IGNORECASE)


# -- endpoint shapes -------------------------------------------------------------

def endpoint_template(path: str) -> Optional[str]:
    """``/api/Users/21`` -> ``/api/Users/{id}``; None for payload-like paths."""
    segments = [s for s in str(path or "/").split("/") if s]
    out = []
    for segment in segments[:12]:
        if not _SEGMENT.match(segment):
            return None  # a probe payload in the path, not an endpoint
        out.append("{id}" if _ID_SEGMENT.match(segment) else segment)
    return "/" + "/".join(out)


def _host(url: str) -> str:
    return (urlsplit(str(url or "")).hostname or "").lower()


def _known_shapes(capability_map: Any) -> set:
    """(template) of every path the map already holds, so leads are only new things."""
    cmap = capability_map if isinstance(capability_map, dict) else {}
    urls: List[str] = []
    for key in ("api_endpoints", "api_samples", "discovered_links", "pages_visited", "forms"):
        for row in cmap.get(key) or []:
            if isinstance(row, dict):
                urls.append(str(row.get("url") or row.get("action") or row.get("path") or ""))
            else:
                urls.append(str(row))
    shapes = set()
    for url in urls:
        template = endpoint_template(urlsplit(url).path)
        if template:
            shapes.add(template)
    return shapes


# -- inbox -----------------------------------------------------------------------

class LeadInbox:
    """New things seen in live traffic for one session, deduplicated by key."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._leads: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._params: "OrderedDict[Tuple[str, str], set]" = OrderedDict()
        self._listeners: List[Callable[[], None]] = []
        self.dropped = 0

    def add_listener(self, callback: Callable[[], None]) -> None:
        with self._lock:
            self._listeners.append(callback)

    def remove_listener(self, callback: Callable[[], None]) -> None:
        with self._lock:
            if callback in self._listeners:
                self._listeners.remove(callback)

    def poke(self) -> None:
        """Tell listeners something outside the inbox changed (the map grew)."""
        with self._lock:
            listeners = list(self._listeners)
        self._call(listeners)

    def _add(self, key: str, row: Dict[str, Any]) -> bool:
        with self._lock:
            if key in self._leads:
                return False
            if len(self._leads) >= MAX_LEADS:
                self.dropped += 1
                return False
            self._leads[key] = {**row, "key": key, "seen_at": time.time()}
            listeners = list(self._listeners)
        self._call(listeners)
        return True

    def add_external(self, key: str, row: Dict[str, Any]) -> bool:
        """A lead from outside live traffic (q2: a late OOB callback); wakes listeners."""
        clean = {"summary": str(row.get("summary") or "")[:600],
                 "target": str(row.get("target") or "")[:2000],
                 "parameter": str(row.get("parameter") or "")[:200],
                 "evidence_ids": [str(i) for i in (row.get("evidence_ids") or [])][:6],
                 "source": str(row.get("source") or "external")[:40]}
        if not clean["summary"]:
            return False
        return self._add(str(key)[:300], clean)

    @staticmethod
    def _call(listeners: List[Callable[[], None]]) -> None:
        for callback in listeners:
            try:
                callback()
            except Exception:
                logger.debug("lead listener failed", exc_info=True)

    def observe(self, method: str, url: str, status: int, *, known: set,
                source: str = "", evidence_id: str = "") -> Optional[str]:
        """Record what is new about one in-scope response; returns the lead key."""
        method = str(method or "GET").upper()
        try:
            status = int(status or 0)
        except (TypeError, ValueError):
            status = 0
        parts = urlsplit(str(url or ""))
        if not status or status == 404 or _STATIC.search(parts.path or ""):
            return None
        template = endpoint_template(parts.path)
        if template is None:
            return None
        names = sorted({n for n, _ in parse_qsl(parts.query, keep_blank_values=True)
                        if _PARAM.match(n)})[:12]
        evidence = [evidence_id] if evidence_id else []
        origin = f"{parts.scheme}://{parts.netloc}"
        if status >= 500:
            return self._key_if(self._add(f"live:5xx:{method}:{template}", {
                "summary": (f"{method} {template} returned HTTP {status} in live traffic"
                            + (f" (query: {', '.join(names)})" if names else "")
                            + "; a server error is an injection or logic lead"),
                "target": origin + template, "parameter": ",".join(names),
                "evidence_ids": evidence, "source": "live_traffic",
            }), f"live:5xx:{method}:{template}")
        with self._lock:
            seen = self._params.get((method, template))
            if seen is None:
                seen = self._params[(method, template)] = set()
                while len(self._params) > MAX_PARAM_TEMPLATES:
                    self._params.popitem(last=False)
            new_names = [n for n in names if n not in seen]
            seen.update(new_names[:max(0, MAX_PARAMS_PER_TEMPLATE - len(seen))])
        if template not in known:
            key = f"live:endpoint:{method}:{template}"
            return self._key_if(self._add(key, {
                "summary": (f"New endpoint seen in live traffic: {method} {template} -> {status}"
                            + (f" (query: {', '.join(names)})" if names else "")
                            + (f"; reached via {source}" if source else "")),
                "target": origin + template, "parameter": ",".join(names),
                "evidence_ids": evidence, "source": "live_traffic",
            }), key)
        if new_names and len(seen) > len(new_names):
            key = f"live:params:{method}:{template}:{','.join(new_names)}"
            return self._key_if(self._add(key, {
                "summary": (f"{method} {template} also takes {', '.join(new_names)} "
                            "(seen in live traffic, not in the map)"),
                "target": origin + template, "parameter": ",".join(new_names),
                "evidence_ids": evidence, "source": "live_traffic",
            }), key)
        return None

    @staticmethod
    def _key_if(added: bool, key: str) -> Optional[str]:
        return key if added else None

    def facts(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = list(self._leads.values())
        return [{"key": row["key"], "summary": row["summary"],
                 "source": row.get("source") or "live_traffic",
                 "confidence": "observed", "target": row.get("target", ""),
                 "parameter": row.get("parameter", ""),
                 "evidence_ids": list(row.get("evidence_ids") or [])} for row in rows]

    def keys(self) -> List[str]:
        with self._lock:
            return list(self._leads)


_INBOXES: "OrderedDict[str, LeadInbox]" = OrderedDict()
_INBOX_LOCK = threading.Lock()


def _session_key(session_id: Optional[str] = None) -> str:
    if session_id:
        return str(session_id)
    from app.services.agent.tools import current_session_id

    return str(current_session_id.get() or "")


def inbox(session_id: Optional[str] = None, *, create: bool = True) -> Optional[LeadInbox]:
    key = _session_key(session_id)
    if not key:
        return None
    with _INBOX_LOCK:
        box = _INBOXES.get(key)
        if box is None and create:
            box = _INBOXES[key] = LeadInbox()
            while len(_INBOXES) > MAX_SESSIONS:
                _INBOXES.popitem(last=False)
        elif box is not None:
            _INBOXES.move_to_end(key)
        return box


def live_traffic_enabled() -> bool:
    from app.core.config import settings
    from app.services.agent.pilot_policy import current_pilot

    return bool(getattr(settings, "AGENT_HUNT_LIVE_TRAFFIC", False)) and current_pilot() is None


# The manager whose scope and map a response is checked against. Set by the
# tool manager when a run starts using it; browser callbacks pass it in.
current_lead_manager: ContextVar[Any] = ContextVar("current_lead_manager", default=None)


def observe_response(method: str, url: str, status: Any, *, source: str = "",
                     evidence_id: str = "", manager: Any = None,
                     session_id: Optional[str] = None, identity: str = "",
                     location: str = "") -> Optional[str]:
    """Hook for every transport. Never raises; a no-op when disabled or out of scope.

    In-scope responses also feed the application graph (statuses per identity,
    redirects), which works whether or not live-traffic leads are on.
    """
    try:
        from app.services.app_graph import graph_enabled

        graph_on = graph_enabled()
        if not live_traffic_enabled() and not graph_on:
            return None
        manager = manager if manager is not None else current_lead_manager.get()
        if manager is None:
            return None
        from app.services.agent.assessment_scope import assert_url_in_scope

        try:
            assert_url_in_scope(manager, str(url or ""))
        except ValueError:
            return None
        target = str(getattr(manager, "_fallback_target", "") or "")
        if target and _host(target) and _host(url) != _host(target) and not getattr(
                manager, "_scoped_policy_applied", False):
            return None  # unscoped runs: only the assessment host itself
        if graph_on:
            from app.services.app_graph import live_graph

            graph = live_graph(manager)
            if graph is not None:
                graph.observe(method, url, status, identity=identity,
                              location=location, host=_host(url))
        if not live_traffic_enabled():
            return None
        box = inbox(session_id)
        if box is None:
            return None
        known = _known_shapes(getattr(manager, "_capability_map", None))
        return box.observe(method, url, status, known=known, source=source,
                           evidence_id=evidence_id)
    except Exception:
        logger.debug("live traffic observation failed", exc_info=True)
        return None


# -- limits ----------------------------------------------------------------------

# Model spend of the hunt (planner and workers), shared by the tasks a hunt
# starts. _ledger_llm_call adds each call's estimated cost here.
hunt_spend_meter: ContextVar[Optional[Dict[str, float]]] = ContextVar("hunt_spend_meter", default=None)


def record_llm_spend(llm: Any, response: Any) -> None:
    meter = hunt_spend_meter.get()
    if meter is None:
        return
    try:
        from app.services.agent.observability import (
            estimate_cost_usd, model_id, pricing_from_llm, pricing_from_response,
            usage_from_llm_response,
        )

        usage = usage_from_llm_response(response)
        # The serving member's own (org-scoped) prices, never a shared
        # model-name table (x2, audit security 2).
        prices = pricing_from_response(response) or pricing_from_llm(llm)
        meter["usd"] = float(meter.get("usd") or 0) + estimate_cost_usd(
            model_id(llm), usage["input_tokens"], usage["output_tokens"],
            usage.get("cache_read_tokens", 0), usage.get("cache_write_tokens", 0),
            prices=prices)
        meter["calls"] = int(meter.get("calls") or 0) + 1
    except Exception:
        logger.debug("hunt spend metering failed", exc_info=True)


def run_spend_meter(manager: Any) -> Dict[str, float]:
    """The run-wide hunt spend (all hunts in this run share one limit)."""
    from app.services.agent.action_ledger import active_run_id

    run_id = str(active_run_id.get() or "")
    meter = getattr(manager, "_hunt_spend", None)
    if not isinstance(meter, dict) or meter.get("run_id") != run_id:
        meter = {"run_id": run_id, "usd": 0.0, "calls": 0}
        try:
            manager._hunt_spend = meter
        except Exception:
            pass
    return meter


def _setting(name: str, default: float) -> float:
    from app.core.config import settings

    try:
        return float(getattr(settings, name, default))
    except (TypeError, ValueError):
        return float(default)


def turn_seconds_left() -> Optional[float]:
    from app.services.agent.orchestrator import turn_deadline_value

    deadline = turn_deadline_value()
    return None if deadline is None else deadline - time.monotonic()


def hunt_limits(requested_seconds: float = 0.0) -> Dict[str, float]:
    """Time and spend limits for one hunt, inside what is left of the turn."""
    seconds = float(requested_seconds or 0) or _setting("AGENT_HUNT_AUTO_SECONDS", 1800)
    left = turn_seconds_left()
    if left is not None:
        # Leave room for the final report and the rest of the pipeline.
        seconds = min(seconds, max(60.0, left - _setting("AGENT_HUNT_TURN_RESERVE_SECONDS", 600)))
    return {
        "max_seconds": max(60.0, seconds),
        "max_spend_usd": max(0.0, _setting("AGENT_HUNT_MAX_SPEND_USD", 25)),
        "linger_seconds": max(0.0, _setting("AGENT_HUNT_LINGER_SECONDS", 90)),
    }


def hunt_stop_reason(manager: Any, session_id: Optional[str]) -> str:
    """Why a hunt must stop now ("" to keep going): operator stop, request ceiling, spend."""
    from app.services.agent.request_budget import active as active_budget
    from app.services.agent.run_control import is_stop_requested

    if session_id and is_stop_requested(session_id):
        return "stopped"
    budget = active_budget()
    if budget is not None and budget.exhausted:
        return "request_ceiling"
    cap = max(0.0, _setting("AGENT_HUNT_MAX_SPEND_USD", 25))
    if cap and float(run_spend_meter(manager).get("usd") or 0) >= cap:
        return "spend_limit"
    return ""


def tool_cap_seconds(tool_name: str, tool_args: Dict[str, Any], base: float) -> float:
    """The orchestrator's per-tool hard cap, stretched to fit a hunt.

    The default 600-second cap used to cancel a 900-second hunt part way.
    """
    if tool_name == "run_hunt_engine":
        try:
            requested = float((tool_args or {}).get("max_seconds") or 0)
        except (TypeError, ValueError):
            requested = 0.0
        return max(base, hunt_limits(requested)["max_seconds"] + 120)
    if tool_name == "execute_deep_crawl" and hunt_during_crawl_enabled():
        return base + hunt_limits()["max_seconds"] + 120
    return base


def hunt_during_crawl_enabled() -> bool:
    from app.core.config import settings
    from app.services.agent.pilot_policy import current_pilot

    return (bool(getattr(settings, "AGENT_HUNT_DURING_CRAWL", False))
            and bool(getattr(settings, "AGENT_HUNT_ENGINE", False))
            and current_pilot() is None)
