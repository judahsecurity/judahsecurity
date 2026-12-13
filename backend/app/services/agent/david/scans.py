"""Typed scan ingestion: discovery tool output → typed facts and surfaces.

Workers run bounded discovery tools (ffuf, feroxbuster, arjun, and nmap,
nuclei or httpx where the kit has them). Their raw text is recorded as an
activity like any other call; this module reads it once more and lifts the
parts the planner can use into typed records:

* ``path``  — a URL the tool saw answer (status, size);
* ``param`` — a parameter name the tool says the endpoint reads;
* ``port``  — an open port and the service the tool named;
* ``lead``  — a scanner's own claim (a nuclei template hit). A lead is
  never a finding: it only points at somewhere to look.

Everything is pure parsing plus one fact per activity. Records outside the
run's scope are dropped, names are restricted to a plain character set and
capped, and the summary that reaches a model is framed as untrusted.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy.orm import Session

from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S

SCAN_TOOLS = frozenset({
    "execute_ffuf", "execute_feroxbuster", "execute_arjun",
    "execute_nmap", "execute_nuclei", "execute_httpx",
})
MAX_RECORDS = 60
SUMMARY_SHOWN = 12
_MISS_STATUSES = frozenset({404})
_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")
_URL = r"https?://[^\s\"'<>\]\[]{1,1024}"

_FFUF_LINE = re.compile(r"^(?P<word>\S{1,200})\s+\[Status:\s*(?P<status>\d{3}),\s*Size:\s*(?P<size>\d+)")
_FEROX_LINE = re.compile(
    r"^(?P<status>\d{3})\s+(?P<method>[A-Z]{3,7})\s+\d+l\s+\d+w\s+(?P<size>\d+)c\s+(?P<url>" + _URL + ")")
_ARJUN_FOUND = re.compile(r"(?:parameters? found|parameter detected)\s*:\s*(?P<names>[^\n]{1,2000})", re.I)
_NMAP_PORT = re.compile(r"^(?P<port>\d{1,5})/(?P<proto>tcp|udp)\s+open\s+(?P<service>\S{1,40})(?:\s+(?P<version>[^\n]{0,120}))?")
_NMAP_HOST = re.compile(r"Nmap scan report for (?P<host>[^\s(]{1,255})")
_NUCLEI_LINE = re.compile(
    r"^\[(?P<template>[\w.:\-/]{1,120})\]\s+\[(?P<proto>[\w\-]{1,20})\]\s+"
    r"\[(?P<severity>info|low|medium|high|critical|unknown)\]\s+(?P<url>" + _URL + ")", re.I)
_HTTPX_LINE = re.compile(r"^(?P<url>" + _URL + r")\s+\[(?P<status>\d{3})\]")
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _arg_url(args: Dict[str, Any]) -> str:
    """The target URL a CLI scan was pointed at (``-u``/``--url`` or ``url``)."""
    for key in ("url", "target"):
        v = args.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    raw = str(args.get("args") or "")
    m = re.search(r"(?:^|\s)(?:-u|--url|-target|-host)\s+['\"]?(" + _URL + ")", raw)
    if m:
        return m.group(1)
    m = re.search(_URL, raw)
    return m.group(0) if m else ""


def _arg_host(args: Dict[str, Any]) -> str:
    url = _arg_url(args)
    if url:
        return (urlsplit(url).hostname or "").lower()
    raw = str(args.get("args") or args.get("target") or "")
    tokens = [t for t in raw.split() if not t.startswith("-") and re.fullmatch(r"[A-Za-z0-9.\-]{1,255}", t)]
    return tokens[-1].lower() if tokens else ""


def _clean_url(url: str) -> str:
    parts = urlsplit(url.strip().rstrip(".,;)"))
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        return ""
    path = parts.path or "/"
    if len(path) > 300:
        return ""
    return urlunsplit((parts.scheme, parts.netloc.lower(), path, "", ""))


def _status(v: Any) -> Optional[int]:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if 100 <= n <= 599 else None


def _parse_ffuf(output: str, args: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        doc = json.loads(output)
    except (ValueError, TypeError):
        doc = None
    if isinstance(doc, dict) and isinstance(doc.get("results"), list):
        for e in doc["results"]:
            if isinstance(e, dict) and isinstance(e.get("url"), str):
                out.append({"kind": "path", "url": _clean_url(e["url"]), "status": _status(e.get("status")),
                            "size": e.get("length") if isinstance(e.get("length"), int) else None})
        return out
    base = _arg_url(args)
    if "FUZZ" not in base:
        return out
    for line in output.splitlines():
        m = _FFUF_LINE.match(line.strip())
        if m:
            out.append({"kind": "path", "url": _clean_url(base.replace("FUZZ", m.group("word"))),
                        "status": _status(m.group("status")), "size": int(m.group("size"))})
    return out


def _parse_ferox(output: str, args: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for line in output.splitlines():
        m = _FEROX_LINE.match(line.strip())
        if m:
            out.append({"kind": "path", "url": _clean_url(m.group("url")), "status": _status(m.group("status")),
                        "size": int(m.group("size")), "method": m.group("method")})
    return out


def _parse_arjun(output: str, args: Dict[str, Any]) -> List[Dict[str, Any]]:
    url = _clean_url(_arg_url(args))
    out = []
    for m in _ARJUN_FOUND.finditer(output):
        for raw in re.split(r"[,\s]+", m.group("names")):
            name = raw.strip().strip("'\"")
            if name.lower() in ("based", "on:", "on"):
                break
            if name and _NAME.match(name):
                out.append({"kind": "param", "url": url, "name": name})
    return out


def _parse_nmap(output: str, args: Dict[str, Any]) -> List[Dict[str, Any]]:
    host = _arg_host(args)
    out = []
    for line in output.splitlines():
        h = _NMAP_HOST.search(line)
        if h:
            host = h.group("host").lower()
            continue
        m = _NMAP_PORT.match(line.strip())
        if m and host:
            out.append({"kind": "port", "host": host, "port": int(m.group("port")), "proto": m.group("proto"),
                        "service": m.group("service"), "version": (m.group("version") or "").strip()[:120]})
    return out


def _parse_nuclei(output: str, args: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for line in output.splitlines():
        m = _NUCLEI_LINE.match(line.strip())
        if m:
            out.append({"kind": "lead", "url": _clean_url(m.group("url")), "template": m.group("template"),
                        "severity": m.group("severity").lower()})
    return out


def _parse_httpx(output: str, args: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for line in output.splitlines():
        m = _HTTPX_LINE.match(line.strip())
        if m:
            out.append({"kind": "path", "url": _clean_url(m.group("url")), "status": _status(m.group("status"))})
    return out


_PARSERS = {
    "execute_ffuf": _parse_ffuf,
    "execute_feroxbuster": _parse_ferox,
    "execute_arjun": _parse_arjun,
    "execute_nmap": _parse_nmap,
    "execute_nuclei": _parse_nuclei,
    "execute_httpx": _parse_httpx,
}


def parse(tool: str, output: str, args: Dict[str, Any], scope: Iterable[str]) -> List[Dict[str, Any]]:
    """Typed, in-scope, de-duplicated records from one scan's output."""
    from app.services.agent.david.lessons import scope_host

    parser = _PARSERS.get(tool)
    if parser is None or not output:
        return []
    allowed = {s for s in scope if s}
    allowed_hosts = {s.split(":", 1)[0] for s in allowed}
    text = _ANSI.sub("", output)
    seen: set = set()
    kept: List[Dict[str, Any]] = []
    for rec in parser(text, args or {}):
        if rec["kind"] == "port":
            if rec["host"] not in allowed_hosts:
                continue
            key: tuple = ("port", rec["host"], rec["port"], rec["proto"])
        else:
            if not rec.get("url") or scope_host(rec["url"]) not in allowed:
                continue
            if rec["kind"] == "path" and rec.get("status") in _MISS_STATUSES:
                continue
            key = (rec["kind"], rec["url"], rec.get("name") or rec.get("template") or "")
        if key in seen:
            continue
        seen.add(key)
        kept.append(rec)
        if len(kept) >= MAX_RECORDS:
            break
    return kept


def _line(rec: Dict[str, Any]) -> str:
    k = rec["kind"]
    if k == "path":
        return f"path {rec['url']} status {rec.get('status')}"
    if k == "param":
        return f"param {rec['name']} on {rec['url']}"
    if k == "port":
        return f"port {rec['host']}:{rec['port']}/{rec['proto']} {rec['service']} {rec.get('version') or ''}".strip()
    return f"scanner lead {rec['template']} [{rec['severity']}] at {rec['url']} (unconfirmed)"


def summary(tool: str, records: List[Dict[str, Any]]) -> str:
    counts: Dict[str, int] = {}
    for r in records:
        counts[r["kind"]] = counts.get(r["kind"], 0) + 1
    head = f"{tool} found " + ", ".join(f"{n} {k}{'s' if n != 1 else ''}" for k, n in sorted(counts.items()))
    shown = "; ".join(_line(r) for r in records[:SUMMARY_SHOWN])
    more = f"; +{len(records) - SUMMARY_SHOWN} more" if len(records) > SUMMARY_SHOWN else ""
    return f"{head}: {shown}{more}"[:500]


def ingest(db: Session, run_id: str, intent_id: str, row: Any) -> int:
    """Turn one recorded scan activity into a typed fact and coverage surfaces.

    Returns the number of records kept. A fact is written only when the scan
    produced something in scope; scanner leads stay leads.
    """
    if row is None or row.tool not in SCAN_TOOLS or not row.ok:
        return 0
    from app.services.agent.david import coverage

    records = parse(row.tool, row.output or "", dict(row.args or {}), coverage.scope_hosts(db, run_id))
    if not records:
        return 0
    gs.add_node(
        db, run_id, kind=S.KIND_FACT, state="confirmed", origin="scan", priority=6,
        payload={**S.FactPayload(
            summary=summary(row.tool, records), source=S.SOURCE_TOOL_OUTPUT,
            confidence=S.CONFIDENCE_INFERRED, provenance=S.PROVENANCE_UNVERIFIED,
        ).to_dict(), "scan": {"tool": row.tool, "records": records}, "activity_id": row.id},
        parents=[intent_id] if intent_id else None, parent_edge=S.EDGE_YIELDS,
    )
    urls = [r["url"] for r in records if r["kind"] in ("path", "param", "lead")]
    coverage.seed_surfaces(db, run_id, urls, origin="scan")
    return len(records)
