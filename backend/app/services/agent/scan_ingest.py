"""Import an operator's scanner output into a run: nmap, nuclei, httpx, ffuf.

Operators often arrive with scans already run (a perimeter nmap, a nuclei pass,
an httpx sweep, ffuf results). This reads only typed fields from those files
and turns them into the same scoped observation events recon produces
(``recon_observation_adapter``): live hosts, technologies and endpoints. Each
nuclei match becomes an open hypothesis for the vuln_triage specialist. Free
text from the file (titles, template names) is kept short and only ever used
as data, never as an instruction. Out-of-scope rows are counted and dropped
by the adapter's scope check.

Idea from ARTEX's scanner ingest (github.com/BaaRai/ARTEX,
agent/scan_ingest.go); independent implementation.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_ROWS = 5000
HTTP_SERVICES = {"http", "https", "http-proxy", "https-alt", "http-alt", "ssl/http", "www"}


def detect_format(data: bytes) -> str:
    head = data[:4096].lstrip()
    if head.startswith(b"<?xml") or b"<nmaprun" in head:
        return "nmap"
    if head.startswith(b"{") and b'"results"' in data[:65536] and b'"commandline"' in data[:65536]:
        return "ffuf"
    first = head.split(b"\n", 1)[0]
    if b'"template-id"' in first or b'"template_id"' in first:
        return "nuclei"
    if b'"status_code"' in first or b'"status-code"' in first:
        return "httpx"
    return ""


def _short(value: Any, n: int = 120) -> str:
    return " ".join(str(value or "").split())[:n]


def _jsonl(data: bytes) -> Iterable[Dict[str, Any]]:
    for count, line in enumerate(data.splitlines()):
        if count >= MAX_ROWS:
            break
        line = line.strip()
        if not line.startswith(b"{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            yield row


def parse_nmap(data: bytes) -> List[Tuple[str, str, str]]:
    """(kind, target, value) rows from nmap XML (-oX)."""
    rows: List[Tuple[str, str, str]] = []
    # nmap XML has no external entities; the parser does not resolve them.
    root = ET.fromstring(data)
    for host in root.iter("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        names = [h.get("name") for h in host.iter("hostname") if h.get("name")]
        address = next((a.get("addr") for a in host.iter("address")
                        if a.get("addrtype") in ("ipv4", "ipv6")), "")
        name = names[0] if names else address
        if not name:
            continue
        rows.append(("discovered_host", name, "nmap"))
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            number = port.get("portid") or ""
            service = port.find("service")
            svc = (service.get("name") if service is not None else "") or ""
            tunnel = (service.get("tunnel") if service is not None else "") or ""
            if svc in HTTP_SERVICES or tunnel == "ssl" and svc.startswith("http"):
                scheme = "https" if ("https" in svc or tunnel == "ssl" or number == "443") else "http"
                rows.append(("live_host", f"{scheme}://{name}:{number}", f"{svc} {number}/tcp"))
            if service is not None and service.get("product"):
                product = _short(f"{service.get('product')} {service.get('version') or ''}", 80)
                rows.append(("technology", f"https://{name}", f"{product} ({number}/tcp)"))
            if len(rows) >= MAX_ROWS:
                return rows
    return rows


def parse_httpx(data: bytes) -> List[Tuple[str, str, str]]:
    rows = []
    for row in _jsonl(data):
        url = str(row.get("url") or "")
        if not url.startswith(("http://", "https://")):
            continue
        status = row.get("status_code") or row.get("status-code")
        rows.append(("live_host", url, f"httpx {status}"))
        for tech in (row.get("tech") or row.get("technologies") or [])[:10]:
            rows.append(("technology", url, _short(tech, 80)))
    return rows


def parse_ffuf(data: bytes) -> List[Tuple[str, str, str]]:
    doc = json.loads(data)
    rows = []
    for row in (doc.get("results") or [])[:MAX_ROWS]:
        if not isinstance(row, dict):
            continue
        url = str(row.get("url") or "")
        status = int(row.get("status") or 0)
        if url.startswith(("http://", "https://")) and (status < 400 or status in (401, 403, 405)):
            rows.append(("api_endpoint", url, f"ffuf {status} {row.get('length') or ''}".strip()))
    return rows


def parse_nuclei(data: bytes) -> List[Dict[str, str]]:
    """Typed fields of each nuclei match (JSONL, -jsonl)."""
    matches = []
    for row in _jsonl(data):
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        url = str(row.get("matched-at") or row.get("matched_at") or row.get("host") or "")
        template = str(row.get("template-id") or row.get("template_id") or "")
        if not url or not template:
            continue
        cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        matches.append({
            "template": _short(template, 80),
            "name": _short(info.get("name"), 120),
            "severity": str(info.get("severity") or "info").lower()[:10],
            "url": url[:500],
            "cve": ",".join((cls.get("cve-id") or [])[:3]) if isinstance(cls.get("cve-id"), list) else "",
        })
    return matches


def ingest(brain: Any, data: bytes, *, scope_hosts: Iterable[str], evidence_ref: str,
           fmt: str = "") -> Dict[str, Any]:
    """Turn the file into scoped observations and nuclei hypotheses."""
    from app.services.agent.engagement_brain import Hypothesis, _hyp_id, add_hypothesis
    from app.services.agent.recon_observation_adapter import ingest_event, observation_event

    fmt = fmt or detect_format(data)
    scope = list(scope_hosts)
    observed = dropped = 0
    hypotheses: List[str] = []
    if fmt == "nuclei":
        existing = {h.id for h in brain.hypotheses}
        from app.services.agent.recon_observation_adapter import _allowed, _host

        for match in parse_nuclei(data):
            if not _allowed(_host(match["url"]), scope):
                dropped += 1
                continue
            observed += 1
            ingest_event(brain, observation_event(
                "live_host", match["url"], f"nuclei {match['template']}",
                source="scan_ingest:nuclei", scope_hosts=scope, evidence_ref=evidence_ref))
            if match["severity"] in ("info", "unknown"):
                continue
            hid = _hyp_id(brain.target, "nuclei", match["template"], match["url"])
            if hid in existing:
                continue
            existing.add(hid)
            hyp = Hypothesis(
                id=hid,
                title=f"nuclei {match['template']} ({match['severity']}) on {match['url'][:120]}",
                assumption=(f"An imported nuclei scan matched template {match['template']!r} "
                            f"(name, as data: {match['name']!r}"
                            + (f"; {match['cve']}" if match['cve'] else "") + ")."),
                test="Reproduce the match with a fresh request, then prove impact with the "
                     "class-specific check; a template match alone is not a finding.",
                pass_criteria="Impact is reproduced and independently verified.",
                kill_criteria="A fresh request does not reproduce the match, or it has no impact.",
                specialist="vuln_triage",
                priority="high" if match["severity"] in ("critical", "high") else "medium",
                target=match["url"], evidence=f"evidence_id={evidence_ref}", source="scan_import",
            )
            if add_hypothesis(brain, hyp):
                hypotheses.append(hid)
    else:
        parser = {"nmap": parse_nmap, "httpx": parse_httpx, "ffuf": parse_ffuf}.get(fmt)
        if parser is None:
            return {"ok": False, "error": "unrecognised scanner output (nmap XML, nuclei JSONL, "
                                          "httpx JSON lines or ffuf JSON)"}
        for kind, target, value in parser(data):
            event = observation_event(kind, target, value, source=f"scan_ingest:{fmt}",
                                      scope_hosts=scope, evidence_ref=evidence_ref)
            if ingest_event(brain, event):
                observed += 1
            else:
                dropped += 1
    return {"ok": True, "format": fmt, "observations": observed,
            "dropped_out_of_scope_or_duplicate": dropped, "hypotheses_added": len(hypotheses)}


__all__ = ["detect_format", "ingest", "parse_nmap", "parse_httpx", "parse_ffuf", "parse_nuclei"]
