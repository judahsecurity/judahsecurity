"""Blind differential leads from recorded traffic: zero extra requests.

Specialists send boolean, timing and quote probes all the time, each judging
only its own few responses. This pass reads every recorded HTTP exchange of
the run together, groups them by route, and compares exchanges that differ in
exactly one parameter's value:

* ``boolean_differential``      a true-condition payload (``1=1``) and its
                                false twin (``1=2``) get clearly different
                                responses, and the true one matches the plain
                                value's response when that was recorded
* ``timing_differential``       a sleep/delay payload took several seconds
                                longer than every plain value on that input
* ``quote_error_differential``  a value with a stray quote turned a 2xx into
                                a 5xx

Each one becomes a lead (an open hypothesis through ``passive_signals``),
never a finding: the specialist still has to reproduce and prove it.

Idea from ARTEX's blind diff oracles (github.com/BaaRai/ARTEX,
traffic/blind_diff.go); independent implementation.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

MAX_RECORDS = 3000
MAX_LEADS = 10
TIMING_MARGIN_S = 4.0       # slower than the slowest plain value by at least this
TIMING_FLOOR_S = 4.0        # and at least this slow in absolute terms
LENGTH_DELTA_MIN = 40       # bytes; and LENGTH_DELTA_RATIO of the larger body
LENGTH_DELTA_RATIO = 0.05
SAME_RATIO = 0.02           # "same" response: lengths within 2% (and same status)

# The closing quote is optional: classic payloads ("' AND '1'='1") borrow the
# application's own.
_TRUE = re.compile(r"(?:\b(\d+)\s*=\s*\1\b|'(\w+)'\s*=\s*'\2(?:'|\b)|\btrue\b)", re.I)
_FALSE = re.compile(
    r"(?:\b(\d+)\s*=\s*(?!\1\b)\d+\b|'(\w+)'\s*=\s*'(?!\2(?:'|\b))\w+|\bfalse\b)", re.I)
_BOOLEAN_CONTEXT = re.compile(r"\b(?:and|or)\b|&&|\|\|", re.I)
_DELAY = re.compile(
    r"sleep\s*\(|pg_sleep|waitfor\s+delay|benchmark\s*\(|dbms_lock\.sleep|"
    r"(?:^|[;&|`$(\s])sleep\s+\d|ping\s+-[cn]\s*\d|timeout\s+/?t?\s*\d", re.I)
_SHELL_DELAY = re.compile(r"(?:^|[;&|`$(\s])sleep\s+\d|ping\s+-[cn]|timeout\s", re.I)
_QUOTE = re.compile(r"['\"`]")


def _params(request: Mapping[str, Any], url: str) -> Dict[str, str]:
    out = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    body = request.get("body")
    ctype = ""
    headers = request.get("headers")
    if isinstance(headers, Mapping):
        ctype = str(next((v for k, v in headers.items() if str(k).lower() == "content-type"), ""))
    if isinstance(body, str) and body and "=" in body and (
            "x-www-form-urlencoded" in ctype.lower() or not ctype):
        for name, value in parse_qsl(body, keep_blank_values=True):
            out.setdefault(name, value)
    return out


def _length(response: Mapping[str, Any]) -> Optional[int]:
    for key in ("length", "body_len"):
        if isinstance(response.get(key), (int, float)):
            return int(response[key])
    body = response.get("body")
    if body is None:
        body = response.get("body_preview")
    return len(body) if isinstance(body, str) else None


def _row(record: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        return None
    request, response = payload.get("request"), payload.get("response")
    if not isinstance(request, Mapping) or not isinstance(response, Mapping):
        return None
    url = str(request.get("url") or record.get("target") or "")
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return None
    status = response.get("status")
    try:
        status = int(status)
    except (TypeError, ValueError):
        return None
    try:
        elapsed = float(response.get("elapsed_s")) if response.get("elapsed_s") is not None else None
    except (TypeError, ValueError):
        elapsed = None
    return {
        "id": str(record.get("id") or ""),
        "method": str(request.get("method") or "GET").upper(),
        "url": url,
        "route": (parts.netloc.lower(), parts.path or "/"),
        "identity": str(record.get("identity") or request.get("identity") or "anonymous"),
        "params": _params(request, url),
        "status": status,
        "length": _length(response),
        "elapsed": elapsed,
    }


def _same(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    if a["status"] != b["status"] or a["length"] is None or b["length"] is None:
        return False
    big = max(a["length"], b["length"], 1)
    return abs(a["length"] - b["length"]) <= max(8, big * SAME_RATIO)


def _differs(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    if a["status"] != b["status"]:
        return True
    if a["length"] is None or b["length"] is None:
        return False
    big = max(a["length"], b["length"], 1)
    return abs(a["length"] - b["length"]) >= max(LENGTH_DELTA_MIN, big * LENGTH_DELTA_RATIO)


def _is_payload(value: str) -> bool:
    return bool(_TRUE.search(value) or _FALSE.search(value) or _DELAY.search(value)
                or _QUOTE.search(value))


def _lead(row: Dict[str, Any], name: str, signal: str, detail: str,
          specialist: str = "") -> Dict[str, Any]:
    return {"url": row["url"], "method": row["method"], "evidence_id": row["id"],
            "identity": row["identity"], "parameter": name, "signal": signal,
            "detail": detail, "specialist": specialist}


def _input_groups(rows: List[Dict[str, Any]]):
    """(method, route, identity, parameter, other params) -> rows varying only that parameter."""
    groups: Dict[Tuple, List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        params = row["params"]
        for name in params:
            rest = tuple(sorted((k, v) for k, v in params.items() if k != name))
            groups[(row["method"], row["route"], row["identity"], name, rest)].append(row)
    return groups


def differential_leads(records: Iterable[Mapping[str, Any]],
                       limit: int = MAX_LEADS) -> List[Dict[str, Any]]:
    """Leads from all recorded exchanges taken together (newest ``MAX_RECORDS``)."""
    rows = [r for r in (_row(rec) for rec in list(records)[-MAX_RECORDS:]) if r and r["params"]]
    leads: List[Dict[str, Any]] = []
    seen = set()

    def add(lead: Dict[str, Any]) -> None:
        key = (lead["signal"], lead["method"], urlsplit(lead["url"]).path, lead["parameter"])
        if key not in seen and len(leads) < limit:
            seen.add(key)
            leads.append(lead)

    for (_method, _route, _ident, name, _rest), group in _input_groups(rows).items():
        if len(group) < 2:
            continue
        plain = [r for r in group if not _is_payload(r["params"][name])]

        # Boolean: a true payload vs. a false payload on the same input.
        trues = [r for r in group if _BOOLEAN_CONTEXT.search(r["params"][name])
                 and _TRUE.search(r["params"][name]) and not _FALSE.search(r["params"][name])]
        falses = [r for r in group if _BOOLEAN_CONTEXT.search(r["params"][name])
                  and _FALSE.search(r["params"][name])]
        for t in trues:
            hit = next((f for f in falses if _differs(t, f)), None)
            if hit is None:
                continue
            # With a plain baseline, the true branch must look like it; else
            # the difference may just be "any payload breaks the page".
            if plain and not any(_same(t, p) for p in plain):
                continue
            add(_lead(t, name, "boolean_differential",
                      f"{name}: true/false payloads differ (status {t['status']}/{hit['status']}, "
                      f"length {t['length']}/{hit['length']}; false twin evidence {hit['id']})",
                      "sqli"))
            break

        # Timing: a delay payload far slower than every plain value.
        timed_plain = [r["elapsed"] for r in plain if r["elapsed"] is not None]
        if timed_plain:
            ceiling = max(timed_plain)
            for r in group:
                value = r["params"][name]
                if r["elapsed"] is None or not _DELAY.search(value):
                    continue
                if r["elapsed"] >= TIMING_FLOOR_S and r["elapsed"] >= ceiling + TIMING_MARGIN_S:
                    add(_lead(r, name, "timing_differential",
                              f"{name}: delay payload took {r['elapsed']:.1f}s vs at most "
                              f"{ceiling:.1f}s for plain values",
                              "injection" if _SHELL_DELAY.search(value) else "sqli"))
                    break

        # Quote: a stray quote turns success into a server error.
        ok_plain = [r for r in plain if 200 <= r["status"] < 300]
        if ok_plain:
            for r in group:
                value = r["params"][name]
                if (r["status"] >= 500 and _QUOTE.search(value)
                        and not _DELAY.search(value) and not _TRUE.search(value)):
                    add(_lead(r, name, "quote_error_differential",
                              f"{name}: a quote in the value returned {r['status']} where the "
                              f"plain value returned {ok_plain[0]['status']}", "sqli"))
                    break
    return leads


__all__ = ["differential_leads"]
