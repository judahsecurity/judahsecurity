"""WAF-event corroboration of an agent run (n5, T62).

Given the requests a run sent (the session's recorded traffic, or an exported
assessment: a HAR file or a plain request list) and the WAF's events for the
same period (fetched from the organization's Cloudflare or Akamai connector,
or uploaded as ``prowl.waf_events.v1`` JSON), label every run request:

* ``corroborated``: a WAF event for the same host and path, with the same
  method, from one of the run's egress IPs, within the time window;
* ``candidate``: an event for the same host and path within the window that
  does not contradict the request, but the method or the client IP cannot be
  confirmed (the event lacks it, or no egress IPs were given);
* ``outside_window``: only events outside the window match host and path;
* ``unmatched``: the WAF data covers the host and the time, and holds no
  event for the request (the WAF did not log it: a detection gap or a
  pass-through rule);
* ``unresolved``: the request cannot be judged: no time or host, or the WAF
  data does not cover its host or its time.

Each WAF event is used for at most one request (the nearest in time), so one
logged event never vouches for a burst of identical requests. The summary
counts labels, matched requests per action (blocked / challenged / logged /
allowed) and per rule, so an analyst sees which tests the WAF detected and
how it reacted. ``to_csv`` exports the per-request rows.

The event schema is documented in docs/parity/n5-shells-gate-waf.md with an
example in docs/examples/prowl-waf-events.json.
"""

from __future__ import annotations

import base64
import csv
import io
import ipaddress
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

logger = logging.getLogger(__name__)

SCHEMA = "prowl.waf_events.v1"
LABELS = ("corroborated", "candidate", "outside_window", "unmatched", "unresolved")
ACTIONS = ("blocked", "challenged", "logged", "allowed", "other")
MAX_EVENTS = 50_000
MAX_REQUESTS = 20_000
DEFAULT_WINDOW_SECONDS = 5.0
MAX_WINDOW_SECONDS = 3600.0

_ACTION_MAP = {
    "block": "blocked", "blocked": "blocked", "deny": "blocked", "drop": "blocked",
    "connectionclose": "blocked", "connection_close": "blocked", "tarpit": "blocked",
    "challenge": "challenged", "challenged": "challenged", "jschallenge": "challenged",
    "js_challenge": "challenged", "managed_challenge": "challenged",
    "managedchallenge": "challenged", "challenge_solved": "challenged", "captcha": "challenged",
    "log": "logged", "logged": "logged", "alert": "logged", "monitor": "logged",
    "count": "logged", "detect": "logged",
    "allow": "allowed", "allowed": "allowed", "skip": "allowed", "bypass": "allowed",
    "whitelist": "allowed",
}


class WafInputError(ValueError):
    pass


# ---------------------------------------------------------------------------
# parsing
# ---------------------------------------------------------------------------

def parse_time(value: Any) -> Optional[float]:
    """Unix seconds from epoch seconds / milliseconds or an ISO-8601 string."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        return number / 1000.0 if number > 1e11 else number
    text = str(value).strip()
    try:
        number = float(text)
    except ValueError:
        pass
    else:
        return number / 1000.0 if number > 1e11 else number
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


def normalize_action(value: Any) -> str:
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    if text in _ACTION_MAP:
        return _ACTION_MAP[text]
    if text.startswith("deny"):
        return "blocked"  # Akamai deny_custom_<id>
    if "challenge" in text:
        return "challenged"
    return "other" if text else "logged"


def _host(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if "://" in text:
        text = (urlsplit(text).hostname or "").rstrip(".")
    if text.startswith("[") and "]" in text:
        return text[1:text.index("]")]
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text


def _path(value: Any, include_query: bool) -> str:
    text = str(value or "").strip() or "/"
    if "://" in text:
        parts = urlsplit(text)
        text = parts.path or "/"
        if include_query and parts.query:
            text += "?" + parts.query
    elif not include_query:
        text = text.split("?", 1)[0].split("#", 1)[0]
    text = unquote(text)
    if not text.startswith("/"):
        text = "/" + text
    if len(text) > 1:
        text = text.rstrip("/") or "/"
    return text


def _ip(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return ""


def parse_events(doc: Any, *, include_query: bool = False) -> Dict[str, Any]:
    """Normalised events plus the coverage the document declares."""
    if isinstance(doc, list):
        doc = {"events": doc}
    if not isinstance(doc, dict):
        raise WafInputError("WAF events must be a JSON object with an events list, or a list")
    schema = doc.get("schema")
    if schema not in (None, SCHEMA):
        raise WafInputError(f"unsupported schema {schema!r}; expected {SCHEMA}")
    raw = doc.get("events")
    if not isinstance(raw, list):
        raise WafInputError("events must be a list")
    if len(raw) > MAX_EVENTS:
        raise WafInputError(f"at most {MAX_EVENTS} events")
    events: List[Dict[str, Any]] = []
    skipped = 0
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            skipped += 1
            continue
        ts = parse_time(item.get("time") if "time" in item else item.get("timestamp"))
        path_value = item.get("path")
        if path_value is None and item.get("url"):
            path_value = item.get("url")
        host = _host(item.get("host") or (item.get("url") if "://" in str(item.get("url") or "") else ""))
        if ts is None or not host:
            skipped += 1
            continue
        if include_query and item.get("query") and "?" not in str(path_value or ""):
            path_value = f"{path_value or '/'}?{str(item['query']).lstrip('?')}"
        events.append({
            "id": str(item.get("id") or f"e{index}")[:120],
            "ts": ts, "host": host, "path": _path(path_value, include_query),
            "method": str(item.get("method") or "").strip().upper()[:12],
            "client_ip": _ip(item.get("client_ip")),
            "action": normalize_action(item.get("action")),
            "raw_action": str(item.get("action") or "")[:40],
            "rule_id": str(item.get("rule_id") or "")[:120],
            "rule": str(item.get("rule") or item.get("rule_message") or "")[:300],
            "status": item.get("status") if isinstance(item.get("status"), int) else None,
        })
    window = doc.get("window") if isinstance(doc.get("window"), dict) else {}
    hosts = [h for h in (_host(h) for h in (doc.get("hosts") or [])) if h]
    return {"source": str(doc.get("source") or "upload")[:40], "events": events,
            "skipped": skipped, "from": parse_time(window.get("from")),
            "to": parse_time(window.get("to")), "hosts": sorted(set(hosts))}


def requests_from_document(doc: Any) -> List[Dict[str, Any]]:
    """Run requests from an exported assessment: HAR, or a list of
    ``{time, method, url, status?, id?}`` (also under ``requests``)."""
    rows: List[Dict[str, Any]] = []
    if isinstance(doc, dict) and isinstance((doc.get("log") or {}).get("entries"), list):
        for index, entry in enumerate(doc["log"]["entries"][:MAX_REQUESTS]):
            if not isinstance(entry, dict):
                continue
            request = entry.get("request") if isinstance(entry.get("request"), dict) else {}
            response = entry.get("response") if isinstance(entry.get("response"), dict) else {}
            rows.append({"id": str(entry.get("_prowl_evidence_id") or f"har-{index}"),
                         "time": entry.get("startedDateTime"), "method": request.get("method"),
                         "url": request.get("url"), "status": response.get("status")})
    else:
        items = doc.get("requests") if isinstance(doc, dict) else doc
        if not isinstance(items, list):
            raise WafInputError("requests must be a HAR document or a list of requests")
        for index, item in enumerate(items[:MAX_REQUESTS]):
            if isinstance(item, dict):
                rows.append({"id": str(item.get("id") or item.get("evidence_id") or f"r{index}"),
                             "time": item.get("time") if "time" in item else item.get("created_at"),
                             "method": item.get("method"), "url": item.get("url"),
                             "status": item.get("status")})
    return rows


def requests_from_store(store: Any, *, limit: int = MAX_REQUESTS) -> List[Dict[str, Any]]:
    """The session's recorded exchanges, oldest first."""
    if store is None:
        return []
    rows: List[Dict[str, Any]] = []
    index = store.index()
    offset = 0
    while len(rows) < limit:
        page = index.browse(limit=500, offset=offset, oldest_first=True)
        items = page.get("items") or []
        for item in items:
            rows.append({"id": item.get("evidence_id"), "time": item.get("created_at"),
                         "method": item.get("method"), "url": item.get("url"),
                         "host": item.get("host"), "path": item.get("path"),
                         "status": item.get("status"), "source": item.get("source") or ""})
        if len(items) < 500:
            break
        offset += 500
    return rows[:limit]


def _normalize_requests(rows: Iterable[Dict[str, Any]], include_query: bool) -> List[Dict[str, Any]]:
    out = []
    for row in rows:
        url = str(row.get("url") or "")
        host = _host(row.get("host") or url)
        path_source = url if "://" in url else (row.get("path") or url or "/")
        out.append({"id": str(row.get("id") or "")[:120], "ts": parse_time(row.get("time")),
                    "method": str(row.get("method") or "").strip().upper()[:12],
                    "host": host, "path": _path(path_source, include_query),
                    "status": row.get("status"), "source": str(row.get("source") or "")[:40]})
    return out


# ---------------------------------------------------------------------------
# correlation
# ---------------------------------------------------------------------------

def _conflicts(event: Dict[str, Any], request: Dict[str, Any], egress: set) -> bool:
    if event["method"] and request["method"] and event["method"] != request["method"]:
        return True
    return bool(egress and event["client_ip"] and event["client_ip"] not in egress)


def _proves(event: Dict[str, Any], request: Dict[str, Any], egress: set) -> bool:
    return (bool(event["method"]) and event["method"] == request["method"]
            and bool(egress) and event["client_ip"] in egress)


def correlate(requests: List[Dict[str, Any]], events_doc: Dict[str, Any], *,
              egress_ips: Iterable[str] = (), window_seconds: float = DEFAULT_WINDOW_SECONDS,
              include_query: bool = False) -> Dict[str, Any]:
    """Label each request against the parsed WAF events (``parse_events``)."""
    window = max(0.0, min(float(window_seconds or 0), MAX_WINDOW_SECONDS))
    egress = {ip for ip in (_ip(x) for x in egress_ips or ()) if ip}
    events = events_doc["events"]
    reqs = _normalize_requests(requests, include_query)
    times = [e["ts"] for e in events]
    start = events_doc.get("from")
    end = events_doc.get("to")
    if start is None and times:
        start = min(times) - window
    if end is None and times:
        end = max(times) + window
    covered_hosts = set(events_doc.get("hosts") or []) or {e["host"] for e in events}
    by_key: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for event in events:
        by_key.setdefault((event["host"], event["path"]), []).append(event)
    used: set = set()
    rows: List[Dict[str, Any]] = []
    order = sorted(range(len(reqs)), key=lambda i: (reqs[i]["ts"] is None, reqs[i]["ts"] or 0))
    labelled: Dict[int, Dict[str, Any]] = {}
    for i in order:
        request = reqs[i]
        row = {**{k: request[k] for k in ("id", "method", "host", "path", "status", "source")},
               "time": _iso(request["ts"]), "label": "", "reason": "", "event_id": "",
               "rule_id": "", "rule": "", "action": "", "client_ip": "", "delta_s": None}
        if request["ts"] is None or not request["host"]:
            row.update(label="unresolved", reason="the request has no time or host")
        elif request["host"] not in covered_hosts:
            row.update(label="unresolved", reason="the WAF data does not cover this host")
        elif start is None or end is None or not (start <= request["ts"] <= end):
            row.update(label="unresolved", reason="outside the time range of the WAF data")
        else:
            same = [e for e in by_key.get((request["host"], request["path"]), [])
                    if id(e) not in used and not _conflicts(e, request, egress)]
            near = sorted((e for e in same if abs(e["ts"] - request["ts"]) <= window),
                          key=lambda e: abs(e["ts"] - request["ts"]))
            proven = [e for e in near if _proves(e, request, egress)]
            if proven:
                chosen = proven[0]
                row.update(label="corroborated", reason="host, path, method and egress IP match")
            elif near:
                chosen = near[0]
                missing = []
                if not chosen["method"]:
                    missing.append("the event has no method")
                if not egress:
                    missing.append("no egress IPs given")
                elif not chosen["client_ip"]:
                    missing.append("the event has no client IP")
                row.update(label="candidate", reason="; ".join(missing) or "not fully confirmed")
            else:
                chosen = None
                if same:
                    nearest = min(same, key=lambda e: abs(e["ts"] - request["ts"]))
                    row.update(label="outside_window",
                               reason=f"nearest matching event {nearest['ts'] - request['ts']:+.1f}s away",
                               event_id=nearest["id"],
                               delta_s=round(nearest["ts"] - request["ts"], 3))
                else:
                    row.update(label="unmatched", reason="no WAF event for this request")
            if chosen is not None:
                used.add(id(chosen))
                row.update(event_id=chosen["id"], rule_id=chosen["rule_id"], rule=chosen["rule"],
                           action=chosen["action"], client_ip=chosen["client_ip"],
                           delta_s=round(chosen["ts"] - request["ts"], 3))
        labelled[i] = row
    rows = [labelled[i] for i in range(len(reqs))]
    return {"rows": rows, "summary": summarize(rows, events, used, egress, events_doc,
                                               window, start, end)}


def _iso(ts: Optional[float]) -> str:
    if ts is None:
        return ""
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds") \
            .replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return ""


def summarize(rows: List[Dict[str, Any]], events: List[Dict[str, Any]], used: set, egress: set,
              events_doc: Dict[str, Any], window: float, start, end) -> Dict[str, Any]:
    labels = {label: 0 for label in LABELS}
    for row in rows:
        labels[row["label"]] += 1
    judged = len(rows) - labels["unresolved"]
    matched = [r for r in rows if r["label"] in ("corroborated", "candidate")]
    by_action = {action: {"corroborated": 0, "candidate": 0} for action in ACTIONS}
    rules: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for row in matched:
        action = row["action"] if row["action"] in ACTIONS else "other"
        by_action[action][row["label"]] += 1
        key = (row["rule_id"], row["rule"], action)
        entry = rules.setdefault(key, {"rule_id": row["rule_id"], "rule": row["rule"],
                                       "action": action, "corroborated": 0, "candidate": 0,
                                       "hosts": set()})
        entry[row["label"]] += 1
        entry["hosts"].add(row["host"])
    by_rule = sorted(({**v, "hosts": sorted(v["hosts"])[:10]} for v in rules.values()),
                     key=lambda r: (-(r["corroborated"] + r["candidate"]), r["rule_id"]))
    leftover = [e for e in events if id(e) not in used]
    from_egress = sum(1 for e in leftover if egress and e["client_ip"] in egress)
    return {
        "requests": len(rows),
        "labels": labels,
        "judged_requests": judged,
        "detection_coverage": round(labels["corroborated"] / judged, 4) if judged else None,
        "detection_coverage_incl_candidates": (round(len(matched) / judged, 4) if judged else None),
        "by_action": by_action,
        "by_rule": by_rule[:200],
        "events": {"total": len(events), "matched": len(events) - len(leftover),
                   "unmatched": len(leftover), "unmatched_from_egress_ips": from_egress,
                   "skipped_invalid": int(events_doc.get("skipped") or 0)},
        "window_seconds": window, "egress_ips": sorted(egress),
        "coverage": {"from": _iso(start), "to": _iso(end),
                     "hosts": sorted(set(events_doc.get("hosts") or []) or {e["host"] for e in events})[:50]},
        "source": events_doc.get("source") or "upload",
    }


CSV_COLUMNS = ("id", "time", "method", "host", "path", "status", "source", "label", "reason",
               "event_id", "action", "rule_id", "rule", "client_ip", "delta_s")


def to_csv(rows: List[Dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_COLUMNS)
    for row in rows:
        values = []
        for column in CSV_COLUMNS:
            value = row.get(column)
            text = "" if value is None else str(value)
            # Spreadsheet formula injection: neutralise leading = + - @.
            if text[:1] in ("=", "+", "-", "@") and column not in ("delta_s",):
                text = "'" + text
            values.append(text)
        writer.writerow(values)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# connectors (Cloudflare GraphQL firewall events, Akamai SIEM)
# ---------------------------------------------------------------------------

_transport = None  # httpx transport override (tests)

CF_GRAPHQL = "https://api.cloudflare.com/client/v4/graphql"
CF_QUERY = """
query ProwlWafEvents($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(filter: $filter, limit: 10000, orderBy: [datetime_ASC]) {
        action clientIP clientRequestHTTPHost clientRequestHTTPMethodName
        clientRequestPath clientRequestQuery datetime rayName ruleId source description
        edgeResponseStatus
      }
    }
  }
}
"""


def _client(**kwargs):
    import httpx

    if _transport is not None:
        kwargs["transport"] = _transport
    return httpx.AsyncClient(**kwargs)


def _iso_z(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


async def fetch_cloudflare(integration: Any, *, start: float, end: float,
                           hosts: Iterable[str]) -> Dict[str, Any]:
    """Firewall events of the zones that serve ``hosts`` in [start, end]."""
    from app.services.cloudflare_waf_service import CloudflareClient

    token = integration.get_api_token()
    if not token:
        raise WafInputError("the Cloudflare connection has no API token")
    client = CloudflareClient(token)
    zones, err = await client.list_zones()
    if err:
        raise WafInputError(f"Cloudflare zones: {err}")
    wanted_hosts = {h for h in (_host(h) for h in hosts) if h}
    allowed = {str(z or "").strip().lower().rstrip(".") for z in (integration.zones or []) if z}
    chosen = []
    for zone in zones:
        name = str(zone.get("name") or "").lower()
        if not zone.get("id") or (allowed and name not in allowed):
            continue
        if wanted_hosts and not any(h == name or h.endswith("." + name) for h in wanted_hosts):
            continue
        chosen.append(zone)
    events: List[Dict[str, Any]] = []
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    async with _client(timeout=60, headers=headers) as http:
        for zone in chosen[:20]:
            variables = {"zoneTag": zone["id"], "filter": {
                "datetime_geq": _iso_z(start), "datetime_leq": _iso_z(end),
                **({"clientRequestHTTPHost_in": sorted(wanted_hosts)[:100]} if wanted_hosts else {})}}
            response = await http.post(CF_GRAPHQL, json={"query": CF_QUERY, "variables": variables})
            try:
                payload = response.json()
            except ValueError:
                raise WafInputError(f"Cloudflare GraphQL returned HTTP {response.status_code}") from None
            if payload.get("errors"):
                message = "; ".join(str(e.get("message", e)) for e in payload["errors"]
                                    if isinstance(e, dict))[:300]
                raise WafInputError(f"Cloudflare GraphQL: {message}")
            for zone_data in ((payload.get("data") or {}).get("viewer") or {}).get("zones") or []:
                for item in zone_data.get("firewallEventsAdaptive") or []:
                    events.append(cloudflare_event(item))
    names = [str(z.get("name") or "").lower() for z in chosen[:20]]
    covered = sorted(h for h in wanted_hosts if any(h == n or h.endswith("." + n) for n in names))
    return {"schema": SCHEMA, "source": "cloudflare",
            "window": {"from": _iso_z(start), "to": _iso_z(end)},
            # Only hosts under a zone read here count as covered.
            "hosts": covered or ["-"], "events": events[:MAX_EVENTS],
            "zones": [z.get("name") for z in chosen[:20]]}


def cloudflare_event(item: Dict[str, Any]) -> Dict[str, Any]:
    query = str(item.get("clientRequestQuery") or "")
    return {"id": str(item.get("rayName") or ""), "time": item.get("datetime"),
            "host": item.get("clientRequestHTTPHost"),
            "method": item.get("clientRequestHTTPMethodName"),
            "path": str(item.get("clientRequestPath") or "/"),
            "query": query.lstrip("?"),
            "client_ip": item.get("clientIP"), "action": item.get("action"),
            "rule_id": item.get("ruleId"),
            "rule": item.get("description") or item.get("source") or "",
            "status": item.get("edgeResponseStatus")}


def _akamai_list(value: Any) -> List[str]:
    """Akamai SIEM fields: ';'-separated, each base64 of URL-encoded text."""
    out = []
    for part in str(value or "").split(";"):
        if not part:
            continue
        try:
            out.append(unquote(base64.b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "replace")))
        except (ValueError, TypeError):
            out.append(unquote(part))
    return out


def akamai_events(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One SIEM record -> one event per triggered rule (rule, action)."""
    attack = record.get("attackData") if isinstance(record.get("attackData"), dict) else {}
    message = record.get("httpMessage") if isinstance(record.get("httpMessage"), dict) else {}
    rules = _akamai_list(attack.get("rules")) or [""]
    actions = _akamai_list(attack.get("ruleActions"))
    texts = _akamai_list(attack.get("ruleMessages"))
    base = {"time": message.get("start"), "host": message.get("host"),
            "method": message.get("method"), "path": message.get("path") or "/",
            "query": message.get("query") or "", "client_ip": attack.get("clientIP"),
            "status": int(message["status"]) if str(message.get("status") or "").isdigit() else None}
    request_id = str(message.get("requestId") or "")
    out = []
    # The strongest action of the record decides how the request was treated.
    for index, rule in enumerate(rules):
        out.append({**base, "id": f"{request_id}:{index}" if request_id else "",
                    "rule_id": rule, "rule": texts[index] if index < len(texts) else "",
                    "action": actions[index] if index < len(actions) else "alert"})
    order = {"blocked": 0, "challenged": 1, "logged": 2, "allowed": 3, "other": 4}
    out.sort(key=lambda e: order.get(normalize_action(e["action"]), 9))
    return out[:1]


async def fetch_akamai(integration: Any, *, start: float, end: float,
                       config_ids: Iterable[Any] = (), hosts: Iterable[str] = ()) -> Dict[str, Any]:
    """Security events from the Akamai SIEM API for these configurations."""
    from app.services.akamai_waf_service import AkamaiAppSecClient, _edgegrid_auth_header

    client = AkamaiAppSecClient(integration.api_host, integration.get_client_token() or "",
                                integration.get_client_secret() or "",
                                integration.get_access_token() or "")
    ids = [str(c) for c in config_ids or () if str(c).strip().isdigit()][:10]
    if not ids:
        configs, err = await client.list_configs()
        if err:
            raise WafInputError(f"Akamai configurations: {err}")
        ids = [str(c.get("id")) for c in configs if str(c.get("id") or "").isdigit()][:10]
    if not ids:
        raise WafInputError("no Akamai security configuration to read events from")
    url = (f"{client.base_url}/siem/v1/configs/{';'.join(ids)}"
           f"?from={int(start)}&to={int(end)}&limit=50000")
    auth = _edgegrid_auth_header(method="GET", url=url, client_token=client.client_token,
                                 client_secret=client.client_secret,
                                 access_token=client.access_token)
    async with _client(timeout=120) as http:
        response = await http.get(url, headers={"Authorization": auth, "Accept": "application/json"})
    if response.status_code != 200:
        raise WafInputError(f"Akamai SIEM returned HTTP {response.status_code}")
    wanted = {h for h in (_host(h) for h in hosts) if h}
    events: List[Dict[str, Any]] = []
    for line in response.text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict) or "attackData" not in record:
            continue  # the trailing offset/context line
        for event in akamai_events(record):
            if not wanted or _host(event["host"]) in wanted:
                events.append(event)
        if len(events) >= MAX_EVENTS:
            break
    return {"schema": SCHEMA, "source": "akamai",
            "window": {"from": _iso_z(start), "to": _iso_z(end)},
            "hosts": sorted(wanted), "events": events, "config_ids": ids}
