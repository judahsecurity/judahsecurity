"""Deterministic scanner-output ingest (E55).

``ingest_scan_output`` parses a scanner's raw output in code and writes the
result to the run's memory instead of handing the raw text to the model:

* **nmap** XML (``-oX``): hosts, hostnames, open ports with service,
  product and version;
* **nuclei** JSONL (``-jsonl``): template id, name, severity, matched URL;
* **httpx** JSONL (``-json``): URL, status, title, web server, technologies;
* **ffuf** JSON (``-of json``): URL, status, length, words, the fuzz input.

Each parsed row becomes a fact (``source=tool_output``, ``origin=ingest``,
scoped to its host/path) and, for in-scope hosts only, an organization asset
when it does not exist yet. A nuclei match is recorded as a positive fact,
never as a finding: it still needs proof. The model receives a summary
(counts and the top rows), not the file.

Input comes from a background tool execution (``execution_id``), a recorded
evidence artifact (``evidence_id``) or a file under ``AGENT_SCAN_INGEST_DIR``
(paths outside it are refused; the setting is empty by default, which
disables path input).

Idea borrowed from ARTEX (agent/scan_ingest*.go); independent
implementation.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import urlsplit

FORMATS = ("nmap_xml", "nuclei_jsonl", "httpx_jsonl", "ffuf_json")
MAX_BYTES = 20 * 1024 * 1024
MAX_ROWS = 5000
MAX_FACTS = 200
MAX_NEW_ASSETS = 100
SUMMARY_ROWS = 12


class IngestError(ValueError):
    pass


def detect_format(text: str) -> str:
    head = text.lstrip()[:2000]
    if head.startswith("<?xml") or "<nmaprun" in head:
        return "nmap_xml"
    if head.startswith("{") and '"results"' in head and ('"commandline"' in head or '"config"' in head):
        return "ffuf_json"
    first = head.splitlines()[0] if head else ""
    if '"template-id"' in first or '"template_id"' in first or '"matched-at"' in first:
        return "nuclei_jsonl"
    if '"status_code"' in first or '"status-code"' in first or '"webserver"' in first:
        return "httpx_jsonl"
    raise IngestError("could not detect the format; pass format=" + "|".join(FORMATS))


def _host_path(url: str) -> tuple:
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        return (parts.hostname or "").lower(), parts.path or "/"
    except ValueError:
        return "", ""


def parse_nmap_xml(text: str) -> List[Dict[str, Any]]:
    from lxml import etree

    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False,
                             load_dtd=False)
    try:
        root = etree.fromstring(text.encode(), parser=parser)
    except etree.XMLSyntaxError as exc:
        raise IngestError(f"invalid nmap XML: {exc}")
    rows = []
    for host in root.iter("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        address = next((a.get("addr") for a in host.findall("address")
                        if a.get("addrtype") in ("ipv4", "ipv6")), "")
        names = [h.get("name") for h in host.iter("hostname") if h.get("name")]
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            rows.append({
                "host": (names[0] if names else address).lower(), "address": address,
                "hostnames": names[:5], "port": int(port.get("portid") or 0),
                "protocol": port.get("protocol") or "tcp",
                "service": service.get("name") if service is not None else "",
                "product": service.get("product") if service is not None else "",
                "version": service.get("version") if service is not None else "",
            })
            if len(rows) >= MAX_ROWS:
                return rows
    return rows


def _jsonl(text: str) -> Iterable[Dict[str, Any]]:
    for count, line in enumerate(text.splitlines()):
        if count >= MAX_ROWS:
            return
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            yield item


def parse_nuclei(text: str) -> List[Dict[str, Any]]:
    rows = []
    for item in _jsonl(text):
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        matched = str(item.get("matched-at") or item.get("matched_at") or item.get("host") or "")
        host, path = _host_path(matched)
        rows.append({"template": str(item.get("template-id") or item.get("template_id") or ""),
                     "name": str(info.get("name") or ""), "severity": str(info.get("severity") or ""),
                     "matched": matched, "host": host, "path": path,
                     "matcher": str(item.get("matcher-name") or "")})
    return rows


def parse_httpx(text: str) -> List[Dict[str, Any]]:
    rows = []
    for item in _jsonl(text):
        url = str(item.get("url") or item.get("input") or "")
        host, path = _host_path(url)
        tech = item.get("tech") or item.get("technologies") or []
        rows.append({"url": url, "host": host, "path": path,
                     "status": item.get("status_code") or item.get("status-code"),
                     "title": str(item.get("title") or "")[:200],
                     "webserver": str(item.get("webserver") or "")[:120],
                     "tech": [str(t)[:60] for t in tech][:10] if isinstance(tech, list) else []})
    return rows


def parse_ffuf(text: str) -> List[Dict[str, Any]]:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise IngestError(f"invalid ffuf JSON: {exc}")
    rows = []
    for item in (data.get("results") or [])[:MAX_ROWS] if isinstance(data, dict) else []:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "")
        host, path = _host_path(url)
        fuzz = item.get("input") if isinstance(item.get("input"), dict) else {}
        rows.append({"url": url, "host": host, "path": path, "status": item.get("status"),
                     "length": item.get("length"), "words": item.get("words"),
                     "input": {str(k)[:20]: str(v)[:120] for k, v in list(fuzz.items())[:3]}})
    return rows


PARSERS = {"nmap_xml": parse_nmap_xml, "nuclei_jsonl": parse_nuclei,
           "httpx_jsonl": parse_httpx, "ffuf_json": parse_ffuf}


def parse(text: str, fmt: str = "") -> tuple:
    if len(text.encode()) > MAX_BYTES:
        raise IngestError("scan output is larger than 20 MiB")
    fmt = (fmt or "").strip().lower().replace("-", "_") or detect_format(text)
    aliases = {"nmap": "nmap_xml", "xml": "nmap_xml", "nuclei": "nuclei_jsonl",
               "httpx": "httpx_jsonl", "ffuf": "ffuf_json"}
    fmt = aliases.get(fmt, fmt)
    if fmt not in PARSERS:
        raise IngestError(f"format must be one of {', '.join(FORMATS)}")
    return fmt, PARSERS[fmt](text)


def fact_for(fmt: str, row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if fmt == "nmap_xml":
        service = " ".join(x for x in (row["service"], row["product"], row["version"]) if x)
        return {"summary": f"{row['host']} port {row['port']}/{row['protocol']} open"
                           + (f" ({service})" if service else ""),
                "scope": {"host": row["host"]}}
    if fmt == "nuclei_jsonl":
        return {"summary": f"nuclei {row['template']} ({row['severity'] or 'info'}) matched "
                           f"{row['matched']}: unproven scanner match",
                "scope": {"host": row["host"], "path": row["path"]}}
    if fmt == "httpx_jsonl":
        extra = ", ".join(x for x in (row["webserver"], ", ".join(row["tech"][:4])) if x)
        return {"summary": f"{row['url']} answered {row['status']}"
                           + (f" [{row['title'][:60]}]" if row["title"] else "")
                           + (f" ({extra})" if extra else ""),
                "scope": {"host": row["host"], "path": row["path"], "method": "GET",
                          "status_code": row["status"] if isinstance(row["status"], int) else None}}
    if fmt == "ffuf_json":
        return {"summary": f"{row['url']} answered {row['status']} length {row['length']}",
                "scope": {"host": row["host"], "path": row["path"], "method": "GET",
                          "status_code": row["status"] if isinstance(row["status"], int) else None}}
    return None


def summarize(fmt: str, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    hosts = sorted({r.get("host") for r in rows if r.get("host")})
    out: Dict[str, Any] = {"format": fmt, "rows": len(rows), "hosts": len(hosts),
                           "sample_hosts": hosts[:10]}
    if fmt == "nmap_xml":
        ports: Dict[str, int] = {}
        for r in rows:
            label = f"{r['port']}/{r['service'] or '?'}"
            ports[label] = ports.get(label, 0) + 1
        out["open_ports"] = dict(sorted(ports.items(), key=lambda kv: -kv[1])[:SUMMARY_ROWS])
    elif fmt == "nuclei_jsonl":
        sev: Dict[str, int] = {}
        for r in rows:
            sev[r["severity"] or "info"] = sev.get(r["severity"] or "info", 0) + 1
        out["by_severity"] = sev
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        top = sorted(rows, key=lambda r: rank.get(r["severity"], 9))[:SUMMARY_ROWS]
        out["top"] = [f"{r['severity']} {r['template']} {r['matched']}" for r in top]
    else:
        status: Dict[str, int] = {}
        for r in rows:
            status[str(r.get("status"))] = status.get(str(r.get("status")), 0) + 1
        out["by_status"] = status
        out["top"] = [f"{r.get('status')} {r.get('url')}" for r in rows[:SUMMARY_ROWS]]
    return out


def read_path(path: str, organization_id: Any) -> str:
    """Read a scan file from the organization's folder of the ingest directory.

    Files live under ``AGENT_SCAN_INGEST_DIR/<organization_id>/`` (sec2): the
    directory is shared by every tenant on the host, so a run reads only its
    own organization's folder.
    """
    from app.core.config import settings

    root = str(getattr(settings, "AGENT_SCAN_INGEST_DIR", "") or "").strip()
    if not root:
        raise IngestError("path input is disabled (AGENT_SCAN_INGEST_DIR is not set); "
                          "use execution_id or evidence_id")
    try:
        org = int(organization_id)
    except (TypeError, ValueError):
        org = 0
    if org <= 0:
        raise IngestError("path input needs the run's organization")
    base = (Path(root) / str(org)).resolve()
    target = (base / path).resolve() if not os.path.isabs(path) else Path(path).resolve()
    if base != target and base not in target.parents:
        raise IngestError("path is outside the scan ingest directory")
    if not target.is_file():
        raise IngestError("no such file")
    if target.stat().st_size > MAX_BYTES:
        raise IngestError("file is larger than 20 MiB")
    return target.read_text(errors="replace")


def _in_scope(host: str, scope: Set[str]) -> bool:
    return any(host == s or host.endswith("." + s) for s in scope if s)


def ensure_assets(organization_id: int, hosts: Iterable[str], scope: Set[str]) -> Dict[str, int]:
    """Asset id per in-scope host; creates missing ones (bounded)."""
    import ipaddress

    from app.models.asset import Asset, AssetStatus, AssetType
    from app.services.agent import engine_store

    out: Dict[str, int] = {}
    created = 0
    with engine_store.session() as s:
        for host in sorted(set(hosts)):
            if not host or not _in_scope(host, scope):
                continue
            row = (s.query(Asset).filter(Asset.organization_id == int(organization_id),
                                         Asset.value == host).first())
            if row is None:
                if created >= MAX_NEW_ASSETS:
                    continue
                try:
                    ipaddress.ip_address(host)
                    kind = AssetType.IP_ADDRESS
                except ValueError:
                    kind = AssetType.SUBDOMAIN if host.count(".") >= 2 else AssetType.DOMAIN
                parts = host.split(".")
                row = Asset(organization_id=int(organization_id), name=host, value=host,
                            asset_type=kind,
                            root_domain=".".join(parts[-2:]) if kind != AssetType.IP_ADDRESS else None,
                            discovery_source="agent_scan_ingest", status=AssetStatus.DISCOVERED)
                s.add(row)
                s.flush()
                created += 1
            out[host] = row.id
        s.commit()
    out["__created__"] = created
    return out


def ingest(organization_id: int, session_id: str, text: str, *, fmt: str = "",
           scope: Iterable[str] = (), source_label: str = "") -> Dict[str, Any]:
    from app.services.agent import fact_store

    fmt, rows = parse(text, fmt)
    scope_set = {str(h).lower() for h in scope if h}
    assets = ensure_assets(organization_id, (r.get("host") for r in rows), scope_set) \
        if scope_set else {"__created__": 0}
    created = assets.pop("__created__", 0)
    facts = 0
    out_of_scope = sorted({r.get("host") for r in rows
                           if r.get("host") and scope_set and not _in_scope(r["host"], scope_set)})
    for row in rows:
        if facts >= MAX_FACTS:
            break
        if scope_set and not _in_scope(row.get("host") or "", scope_set):
            continue
        fact = fact_for(fmt, row)
        if not fact:
            continue
        scope_fields = {k: v for k, v in fact["scope"].items() if v not in (None, "")}
        try:
            result = fact_store.record_fact(
                organization_id, session_id, summary=fact["summary"], source="tool_output",
                outcome="positive" if fmt != "nuclei_jsonl" else "neutral",
                confidence="observed", observation_scope=scope_fields,
                asset_ids=[assets[row["host"]]] if row.get("host") in assets else None,
                origin="ingest", origin_detail=(source_label or fmt)[:120])
            if not result["duplicate"]:
                facts += 1
        except fact_store.FactError:
            continue
    summary = summarize(fmt, rows)
    summary.update({"facts_recorded": facts, "assets_linked": len(assets),
                    "assets_created": created, "out_of_scope_hosts": out_of_scope[:10],
                    "note": "Rows are stored as facts (origin=ingest); scanner matches are "
                            "leads, not findings. Use list_facts / graph_overview to read them."})
    return summary


__all__ = ["FORMATS", "IngestError", "detect_format", "ingest", "parse", "read_path", "summarize"]
