"""Import bbot scan output (``output.json`` NDJSON or a JSON array of events).

Typed handling for DNS_NAME, IP_ADDRESS, OPEN_TCP_PORT, URL (and
URL_UNVERIFIED), TECHNOLOGY, FINDING and VULNERABILITY events. Other event
types are counted and skipped.

Scope: an event is imported only when bbot itself marked it in scope
(``scope_distance == 0``) AND the org's scope rules accept its host
(``import_scope.ImportScope``). Everything else is reported in the summary
(``out_of_scope``) and never written.

The file is data: free-text fields (descriptions, titles, technology names)
are stored as inert plain text (``asset_import_merge.inert_text``) and nothing
in it is executed, fetched or rendered as HTML.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.services.asset_import_merge import (
    MergeStats, inert_text, upsert_finding, upsert_host, upsert_port, upsert_url,
    link_technology,
)
from app.services.import_scope import ImportScope, is_ip, normalize_host

logger = logging.getLogger(__name__)

SOURCE = "bbot"
SUPPORTED = ("DNS_NAME", "IP_ADDRESS", "OPEN_TCP_PORT", "URL", "URL_UNVERIFIED",
             "TECHNOLOGY", "FINDING", "VULNERABILITY")
MAX_REPORTED = 200


class BbotParseError(ValueError):
    pass


@dataclass
class BbotEvent:
    type: str
    host: str
    data: Any
    scope_distance: Optional[int]
    module: str = ""
    tags: List[str] = field(default_factory=list)
    resolved_hosts: List[str] = field(default_factory=list)


def iter_raw_events(raw: bytes | str, *, max_events: int) -> Iterator[Tuple[int, Any]]:
    """Yield ``(line_no, decoded)`` for NDJSON or a single JSON array.

    Undecodable lines yield ``(line_no, None)`` so they are counted, not fatal.
    """
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else raw
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            items = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise BbotParseError(f"Not valid JSON: {exc.msg}") from exc
        if not isinstance(items, list):
            raise BbotParseError("Expected a JSON array of bbot events")
        for idx, item in enumerate(items[:max_events], start=1):
            yield idx, item
        return
    count = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        count += 1
        if count > max_events:
            return
        try:
            yield idx, json.loads(line)
        except json.JSONDecodeError:
            yield idx, None


def _int_or_none(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_event(item: Any) -> Optional[BbotEvent]:
    if not isinstance(item, dict):
        return None
    etype = str(item.get("type") or "").strip().upper()
    if not etype:
        return None
    data = item.get("data")
    if data is None and isinstance(item.get("data_json"), (dict, list)):
        data = item.get("data_json")
    host = item.get("host")
    if not host:
        if isinstance(data, dict):
            host = data.get("host") or data.get("url") or ""
        elif isinstance(data, str):
            host = data
    tags = item.get("tags") if isinstance(item.get("tags"), list) else []
    resolved = item.get("resolved_hosts") if isinstance(item.get("resolved_hosts"), list) else []
    return BbotEvent(
        type=etype, host=normalize_host(str(host or "")), data=data,
        scope_distance=_int_or_none(item.get("scope_distance")),
        module=inert_text(item.get("module"), 64),
        tags=[inert_text(t, 64) for t in tags if isinstance(t, str)][:20],
        resolved_hosts=[str(h) for h in resolved if isinstance(h, str)][:16],
    )


def _split_host_port(value: str) -> Tuple[str, Optional[int]]:
    text = str(value or "").strip()
    if text.startswith("["):  # [v6]:port
        end = text.find("]")
        host, rest = text[1:end], text[end + 1:]
        return host.lower(), _int_or_none(rest.lstrip(":")) if rest else None
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        return host.lower(), _int_or_none(port)
    return text.lower(), None


@dataclass
class BbotImportResult:
    events_total: int = 0
    imported: int = 0
    invalid_lines: int = 0
    unsupported: Dict[str, int] = field(default_factory=dict)
    out_of_scope_count: int = 0
    out_of_scope: List[Dict[str, Any]] = field(default_factory=list)
    by_type: Dict[str, int] = field(default_factory=dict)
    stats: MergeStats = field(default_factory=MergeStats)
    truncated: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "events_total": self.events_total,
            "imported": self.imported,
            "invalid_lines": self.invalid_lines,
            "unsupported": self.unsupported,
            "out_of_scope_count": self.out_of_scope_count,
            "out_of_scope": self.out_of_scope,
            "by_type": self.by_type,
            "truncated": self.truncated,
            **self.stats.counts,
        }


def _report_out(result: BbotImportResult, ev: BbotEvent, reason: str) -> None:
    result.out_of_scope_count += 1
    if len(result.out_of_scope) < MAX_REPORTED:
        result.out_of_scope.append({"type": ev.type, "host": ev.host[:255],
                                    "scope_distance": ev.scope_distance, "reason": reason})


def import_bbot_events(db: Session, organization_id: int, items: Iterable[Tuple[int, Any]],
                       *, scope: Optional[ImportScope] = None,
                       dry_run: bool = False, session_id: Optional[str] = None) -> BbotImportResult:
    """Import parsed bbot items into the org. Commits unless ``dry_run``.

    f6: the org's asset block/allow rules (and the run's, with ``session_id``)
    are part of the scope; ``AssetRulesUnavailable`` propagates (nothing written).
    """
    from app.core.config import settings

    scope = scope or ImportScope.load(db, organization_id, session_id)
    result = BbotImportResult()
    stats = result.stats
    max_events = int(getattr(settings, "BBOT_IMPORT_MAX_EVENTS", 200000) or 200000)
    hosts: Dict[str, Any] = {}

    def host_asset(host: str, resolved: Optional[list] = None):
        if host not in hosts:
            hosts[host] = upsert_host(db, organization_id, host, source=SOURCE, stats=stats,
                                      reason="Imported from bbot scan output", ips=resolved)
        elif resolved and hosts[host] is not None:
            for ip in resolved:
                ip = normalize_host(ip)
                if ip and ip != host and is_ip(ip):
                    hosts[host].add_ip_address(ip)
        return hosts[host]

    for _line, item in items:
        result.events_total += 1
        if result.events_total > max_events:
            result.truncated = True
            break
        if item is None:
            result.invalid_lines += 1
            continue
        ev = parse_event(item)
        if ev is None:
            result.invalid_lines += 1
            continue
        if ev.type not in SUPPORTED:
            if ev.type != "SCAN":
                result.unsupported[ev.type] = result.unsupported.get(ev.type, 0) + 1
            continue
        if ev.scope_distance != 0:
            _report_out(result, ev, f"bbot scope_distance={ev.scope_distance}")
            continue
        ok, reason = scope.check(ev.host)
        if not ok:
            _report_out(result, ev, reason)
            continue
        # Resolved IPs are recorded on the host asset as DNS data; they only
        # become IP assets through their own in-scope IP_ADDRESS events.
        resolved = ev.resolved_hosts
        imported = True
        if ev.type in ("DNS_NAME", "IP_ADDRESS"):
            host_asset(ev.host, resolved)
        elif ev.type == "OPEN_TCP_PORT":
            raw = ev.data if isinstance(ev.data, str) else ""
            _host, port = _split_host_port(raw)
            asset = host_asset(ev.host, resolved)
            if port is None:
                imported = False
                result.invalid_lines += 1
            elif asset is not None:
                upsert_port(db, asset, port, source=SOURCE, stats=stats)
        elif ev.type in ("URL", "URL_UNVERIFIED"):
            url = ev.data if isinstance(ev.data, str) else (ev.data or {}).get("url", "")
            asset = host_asset(ev.host, resolved)
            status = None
            for tag in ev.tags:
                if tag.startswith("status-"):
                    status = _int_or_none(tag[7:])
            if not upsert_url(db, organization_id, url, source=SOURCE, stats=stats, parent=asset,
                              status=status if ev.type == "URL" else None):
                imported = False
        elif ev.type == "TECHNOLOGY":
            data = ev.data if isinstance(ev.data, dict) else {"technology": ev.data}
            asset = host_asset(ev.host, resolved)
            name = data.get("technology") or data.get("name") or ""
            if asset is not None and name:
                link_technology(db, asset, str(name), stats=stats,
                                version=str(data.get("version") or ""))
            else:
                imported = False
        else:  # FINDING / VULNERABILITY
            data = ev.data if isinstance(ev.data, dict) else {"description": ev.data}
            asset = host_asset(ev.host, resolved)
            description = inert_text(data.get("description"), 8000)
            severity = data.get("severity") if ev.type == "VULNERABILITY" else "info"
            title = description.splitlines()[0][:200] if description else f"bbot {ev.type.lower()}"
            if asset is not None:
                upsert_finding(db, asset, title=f"[bbot] {title}", severity=str(severity or "info"),
                               description=description, source=SOURCE, stats=stats,
                               evidence=str(data.get("url") or ""),
                               tags=["bbot", ev.type.lower()] + ([ev.module] if ev.module else []))
            else:
                imported = False
        if imported:
            result.imported += 1
            result.by_type[ev.type] = result.by_type.get(ev.type, 0) + 1
    if dry_run:
        db.rollback()
    else:
        db.commit()
    return result


def import_bbot_file(db: Session, organization_id: int, raw: bytes | str, *,
                     dry_run: bool = False, session_id: Optional[str] = None) -> Dict[str, Any]:
    from app.core.config import settings

    limit = int(getattr(settings, "BBOT_IMPORT_MAX_BYTES", 52428800) or 52428800)
    if len(raw) > limit:
        raise BbotParseError(f"File is larger than the {limit // (1024 * 1024)} MiB import limit")
    max_events = int(getattr(settings, "BBOT_IMPORT_MAX_EVENTS", 200000) or 200000)
    items = iter_raw_events(raw, max_events=max_events + 1)
    result = import_bbot_events(db, organization_id, items, dry_run=dry_run, session_id=session_id)
    out = result.as_dict()
    out["dry_run"] = dry_run
    return out
