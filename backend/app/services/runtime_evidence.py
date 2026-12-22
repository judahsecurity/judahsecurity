"""Turn runtime agent reports into host evidence (docs/RUNTIME_AGENT.md).

A report says which packages a host has, which of them running processes
have loaded, and where the host connects. This module:

  1. stores the host and its derived component state (``RuntimeHost``),
  2. ties the host to exactly one asset, or leaves it unmatched,
  3. answers the ``components.<name>.{installed,used,executing}`` questions
     that the asset's open findings ask, as verified signals on the asset
     (source ``runtime_agent``), and
  4. re-queues those findings for Oracle when an answer changes.

Absence is only claimed where the agent could have seen presence: never for
a package without native code, never ``used = false`` without 24 hours of
lossless eBPF tracing, and never for a component the inventory does not list.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from app.schemas.runtime import RuntimeReport

logger = logging.getLogger(__name__)

SOURCE = "runtime_agent"
USED_WINDOW = timedelta(hours=24)
CONNECTION_RETENTION = timedelta(days=7)
MAX_STORED_CONNECTIONS = 10_000
ANSWERED_STATES = ("installed", "used", "executing")


def component_key(name: str) -> str:
    """Same normalization as Oracle's component names (letters and digits)."""
    return re.sub(r"[^a-z0-9]+", "", str(name or "").lower())


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    value = _utc(value)
    return value.isoformat() if value else None


def _parse(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return _utc(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
    except ValueError:
        return None


def _naive(value: datetime | None) -> datetime | None:
    value = _utc(value)
    return value.replace(tzinfo=None) if value else None


# ── Derivation (pure) ───────────────────────────────────────────────────────

def derive_components(report: RuntimeReport, previous: dict[str, Any] | None = None) -> dict[str, Any]:
    """Component state keyed by normalized package name.

    ``last_used_at`` carries over from earlier reports so ``used`` covers the
    last 24 hours, not just this window. ``executing`` is from this report's
    snapshot only.
    """
    previous = previous or {}
    ended = _utc(report.window.ended_at)
    state: dict[str, dict[str, Any]] = {}

    def entry(name: str) -> dict[str, Any]:
        key = component_key(name)
        if key not in state:
            prior = previous.get(key) or {}
            state[key] = {
                "name": name, "installed": False, "native": None, "versions": [],
                "last_used_at": prior.get("last_used_at"), "last_used_by": prior.get("last_used_by"),
                "executing": False, "executing_by": None,
            }
        return state[key]

    for pkg in report.packages:
        if not component_key(pkg.name):
            continue
        item = entry(pkg.name)
        item["installed"] = True
        if pkg.version and pkg.version not in item["versions"] and len(item["versions"]) < 20:
            item["versions"].append(pkg.version)
        if pkg.has_native_code is True:
            item["native"] = True
        elif pkg.has_native_code is False and item["native"] is None:
            item["native"] = False

    exes = {p.key: p.exe for p in report.processes}
    observed = [(lib.package, lib.running, lib.last_seen, lib.path, lib.process_keys) for lib in report.libraries]
    observed += [(p.package, p.running, p.last_seen, p.exe, [p.key]) for p in report.processes]
    for package, running, last_seen, path, process_keys in observed:
        if package is None or not component_key(package.name):
            continue
        item = entry(package.name)
        # Something from the package was mapped executable or executed, so it has native code.
        item["native"] = True
        seen = _utc(last_seen) or ended
        prior = _parse(item["last_used_at"])
        if prior is None or (seen and seen >= prior):
            by = exes.get(process_keys[0]) if process_keys else None
            item["last_used_at"] = _iso(seen)
            item["last_used_by"] = f"{path} in {by}" if by and by != path else path
        if running:
            item["executing"] = True
            if item["executing_by"] is None:
                by = exes.get(process_keys[0]) if process_keys else None
                item["executing_by"] = f"{path} in {by}" if by and by != path else path

    # Components no longer reported keep their history so "used" stays true for 24h.
    for key, prior in previous.items():
        if key not in state and _parse(prior.get("last_used_at")) and ended and \
                ended - _parse(prior.get("last_used_at")) < USED_WINDOW:
            state[key] = {**prior, "installed": False, "executing": False, "executing_by": None}
    return state


def answer(state: dict[str, Any] | None, signal_state: str, *, mode: str | None,
           continuous_since: datetime | None, lost_events: int, now: datetime) -> tuple[str, str] | None:
    """(value, evidence) for one component question, or None when unknown."""
    if not state:
        return None  # not in the inventory: a missing alias must not read as absence
    installed = bool(state.get("installed"))
    native = state.get("native") is True
    last_used = _parse(state.get("last_used_at"))
    if signal_state == "installed":
        if installed:
            versions = ", ".join(state.get("versions") or []) or "version not reported"
            return "true", f"{state.get('name')} {versions} in the host's package inventory"
        return None
    if signal_state == "used":
        if last_used and now - last_used < USED_WINDOW:
            return "true", f"Loaded at {last_used.isoformat()}: {state.get('last_used_by')}"
        since = _utc(continuous_since)
        if installed and native and mode == "ebpf" and not lost_events and since and now - since >= USED_WINDOW:
            return "false", (f"Not loaded by any process since eBPF tracing began at {since.isoformat()} "
                             "with no lost events")
        return None
    if signal_state == "executing":
        if state.get("executing"):
            return "true", f"Loaded by a running process: {state.get('executing_by')}"
        if installed and native:
            return "false", "Installed, but no running process has it loaded at the latest snapshot"
        return None
    return None


def component_state(components: dict[str, Any], component: str) -> dict[str, Any] | None:
    """Merge the host packages that are this component (component_aliases).

    Presence anywhere counts. A merged "native" is true only when every
    installed member has native code, so absence is only claimed where the
    agent could have seen every member load.
    """
    from app.services.component_aliases import matches

    members = [(k, v) for k, v in (components or {}).items() if matches(component, k)]
    if not members:
        return None
    installed = [v for _, v in members if v.get("installed")]
    used = [v for _, v in members if _parse(v.get("last_used_at"))]
    latest = max(used, key=lambda v: _parse(v["last_used_at"]), default=None)
    running = next((v for _, v in members if v.get("executing")), None)
    return {
        "name": ", ".join(sorted({str(v.get("name") or k) for k, v in members})),
        "installed": bool(installed),
        "native": bool(installed) and all(v.get("native") is True for v in installed),
        "versions": [f"{v.get('name')} {ver}" for v in installed for ver in (v.get("versions") or [])][:20],
        "last_used_at": latest.get("last_used_at") if latest else None,
        "last_used_by": latest.get("last_used_by") if latest else None,
        "executing": running is not None,
        "executing_by": running.get("executing_by") if running else None,
    }


def answer_component(components: dict[str, Any], component: str, signal_state: str, **kw: Any) -> tuple[str, str] | None:
    """Answer for a component by its package aliases; vendored components never read as absent."""
    from app.services.component_aliases import vendored

    state = component_state(components, component)
    got = answer(state, signal_state, **kw)
    if got and got[0] == "true" and signal_state == "installed" and state:
        got = ("true", f"In the host's package inventory: {', '.join(state['versions']) or state['name']}")
    if got and got[0] == "false" and vendored(component):
        return None  # often bundled or statically linked where the agent cannot see it load
    return got


def requested_components(vulns: Iterable[Any]) -> set[tuple[str, str]]:
    """(component, state) pairs the open findings' Oracle tasks ask about."""
    wanted: set[tuple[str, str]] = set()
    for vuln in vulns:
        meta = getattr(vuln, "metadata_", None) or {}
        oracle = meta.get("oracle") if isinstance(meta, dict) else None
        signals = [t.get("expected_signal_path") for t in ((oracle or {}).get("verification_tasks") or [])
                   if isinstance(t, dict)]
        signals += [p.get("verification_signal") for p in ((oracle or {}).get("preconditions") or [])
                    if isinstance(p, dict)]
        for signal in signals:
            parts = str(signal or "").split(".")
            if len(parts) == 3 and parts[0] == "components" and parts[2] in ANSWERED_STATES:
                wanted.add((component_key(parts[1]), parts[2]))
    return wanted


def apply_signals(asset: Any, answers: dict[str, tuple[str, str]], observed_at: datetime, host_label: str) -> int:
    """Write answers as verified signals; return how many values changed."""
    meta = dict(getattr(asset, "metadata_", None) or {})
    verified = dict(meta.get("verified_signals") or {})
    changed = 0
    for path, (value, evidence) in answers.items():
        prior = verified.get(path) or {}
        if prior.get("value") != value:
            changed += 1
        verified[path] = {
            "value": value,
            "observed_at": _iso(observed_at),
            "source": SOURCE,
            "evidence": f"{host_label}: {evidence}"[:500],
            "task_id": None,
        }
    if answers:
        meta["verified_signals"] = verified
        asset.metadata_ = meta
    return changed


def merge_connections(previous: list[dict[str, Any]], report: RuntimeReport) -> list[dict[str, Any]]:
    """Keep each remote endpoint seen in the last 7 days, newest first."""
    ended = _utc(report.window.ended_at)
    merged: dict[tuple[str, int], dict[str, Any]] = {}
    for item in previous or []:
        when = _parse(item.get("last_seen"))
        if when and ended and ended - when < CONNECTION_RETENTION:
            merged[(item["remote_ip"], int(item["remote_port"]))] = dict(item)
    for conn in report.connections:
        if conn.protocol != "tcp":
            continue
        key = (conn.remote_ip, conn.remote_port)
        item = merged.get(key) or {"remote_ip": conn.remote_ip, "remote_port": conn.remote_port, "count": 0}
        item["count"] = int(item.get("count") or 0) + conn.count
        item["last_seen"] = _iso(conn.last_seen) or _iso(ended)
        merged[key] = item
    rows = sorted(merged.values(), key=lambda r: r.get("last_seen") or "", reverse=True)
    return rows[:MAX_STORED_CONNECTIONS]


# ── Matching ────────────────────────────────────────────────────────────────

def _asset_ips(asset: Any) -> set[str]:
    ips = {str(ip) for ip in (getattr(asset, "ip_addresses", None) or []) if ip}
    if getattr(asset, "ip_address", None):
        ips.add(str(asset.ip_address))
    return ips


def match_asset(db: Any, organization_id: int, host: Any) -> tuple[int | None, str, str | None]:
    """(asset_id, status, basis). Never picks one of several candidates."""
    from app.models.asset import Asset

    if host.falcon_aid:
        try:
            from app.models.crowdstrike_integration import CrowdStrikeAssetLink, CrowdStrikeIntegration

            ids = {row[0] for row in db.query(CrowdStrikeAssetLink.asset_id).join(CrowdStrikeIntegration).filter(
                CrowdStrikeIntegration.organization_id == organization_id,
                CrowdStrikeAssetLink.source_kind == "host",
                CrowdStrikeAssetLink.source_id == host.falcon_aid,
                CrowdStrikeAssetLink.is_active.is_(True),
            ).all()}
            if len(ids) == 1:
                return ids.pop(), "matched", "falcon_aid"
            if len(ids) > 1:
                return None, "ambiguous", "falcon_aid"
        except Exception as exc:  # noqa: BLE001 — Falcon tables absent on older schemas
            logger.debug("Falcon link lookup unavailable: %s", exc)

    assets = db.query(Asset).filter(Asset.organization_id == organization_id).all()

    if host.cloud_instance_id:
        wanted = host.cloud_instance_id.strip()
        ids = set()
        for asset in assets:
            wiz = (asset.metadata_ or {}).get("wiz") if isinstance(asset.metadata_, dict) else None
            unique = str((wiz or {}).get("provider_unique_id") or "")
            if unique and (unique == wanted or unique.endswith("/" + wanted)):
                ids.add(asset.id)
        if len(ids) == 1:
            return ids.pop(), "matched", "cloud_instance_id"
        if len(ids) > 1:
            return None, "ambiguous", "cloud_instance_id"

    if host.hostname:
        name = host.hostname.strip().lower().rstrip(".")
        ids = {a.id for a in assets if str(a.value or "").strip().lower().rstrip(".") == name}
        if len(ids) == 1:
            return ids.pop(), "matched", "hostname"
        if len(ids) > 1:
            return None, "ambiguous", "hostname"

    host_ips = set()
    for ip in host.ips:
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not (parsed.is_loopback or parsed.is_link_local):
            host_ips.add(str(parsed))
    if host_ips:
        ids = {a.id for a in assets if _asset_ips(a) & host_ips}
        if len(ids) == 1:
            return ids.pop(), "matched", "ip"
        if len(ids) > 1:
            return None, "ambiguous", "ip"
    return None, "unmatched", None


# ── Ingestion ───────────────────────────────────────────────────────────────

def ingest_report(db: Any, organization_id: int, report: RuntimeReport, *, api_key_id: int | None = None,
                  now: datetime | None = None) -> dict[str, Any]:
    from app.models.asset import Asset
    from app.models.runtime_host import RuntimeHost
    from app.models.vulnerability import Vulnerability, VulnerabilityStatus

    now = _utc(now) or datetime.now(timezone.utc)
    if _utc(report.window.ended_at) > now + timedelta(minutes=10):
        raise ValueError("Report window ends in the future")

    info = report.host
    host = db.query(RuntimeHost).filter(
        RuntimeHost.organization_id == organization_id, RuntimeHost.host_id == info.host_id,
    ).first()
    if host is None:
        host = RuntimeHost(organization_id=organization_id, host_id=info.host_id, first_seen=_naive(now),
                           components={}, listeners=[], connections=[], counts={})
        db.add(host)
    elif host.window_ended_at and _utc(report.window.ended_at) <= _utc(host.window_ended_at):
        return {"accepted": False, "reason": "stale_window", "host_id": host.id}

    host.hostname = info.hostname
    host.ips = list(info.ips)
    host.cloud_instance_id = info.cloud_instance_id
    host.falcon_aid = info.falcon_aid
    host.os = info.os
    host.kernel = info.kernel
    host.agent_version = report.agent.version
    host.mode = report.agent.mode
    host.api_key_id = api_key_id
    host.last_report_at = _naive(now)
    host.window_ended_at = _naive(report.window.ended_at)
    host.continuous_since = _naive(report.window.continuous_since) if report.agent.mode == "ebpf" else None
    host.lost_events = report.window.lost_events
    host.components = derive_components(report, host.components or {})
    exes = {p.key: p.exe for p in report.processes}
    host.listeners = [{"protocol": l.protocol, "address": l.address, "port": l.port,
                       "process": exes.get(l.process_key)} for l in report.listeners]
    host.connections = merge_connections(host.connections or [], report)
    host.counts = {name: len(getattr(report, name))
                   for name in ("packages", "processes", "libraries", "listeners", "connections")}

    # A manual link or unlink is never overridden; an automatic match is kept
    # while its asset exists.
    keep = host.match_status == "manual" or (
        host.match_status == "matched" and host.asset_id is not None
        and db.query(Asset.id).filter(Asset.id == host.asset_id).first() is not None)
    if not keep:
        host.asset_id, host.match_status, host.match_basis = match_asset(db, organization_id, info)

    result: dict[str, Any] = {"accepted": True, "match_status": host.match_status, "signals_written": 0,
                              "signals_changed": 0, "findings_requeued": 0}
    if host.asset_id:
        asset = db.query(Asset).filter(Asset.id == host.asset_id, Asset.organization_id == organization_id).first()
        vulns = db.query(Vulnerability).filter(
            Vulnerability.asset_id == host.asset_id,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_PROGRESS]),
        ).all() if asset else []
        answers = {}
        for key, state_name in sorted(requested_components(vulns)):
            got = answer_component(host.components, key, state_name, mode=host.mode,
                                   continuous_since=_utc(host.continuous_since),
                                   lost_events=host.lost_events or 0, now=now)
            if got:
                answers[f"components.{key}.{state_name}"] = got
        label = host.hostname or f"host {info.host_id[:12]}"
        changed = apply_signals(asset, answers, _utc(report.window.ended_at), label) if asset else 0
        if asset is not None:
            # Lets verification planning route component questions to this agent
            # instead of asking an analyst to approve an active check.
            meta = dict(asset.metadata_ or {})
            meta["runtime_agent"] = {"host_id": host.host_id, "mode": host.mode, "last_report_at": _iso(now)}
            asset.metadata_ = meta
        result.update(signals_written=len(answers), signals_changed=changed)
    db.commit()
    db.refresh(host)
    result["host_id"] = host.id

    if result["signals_changed"]:
        try:
            from app.services.scoring_pipeline import resubmit_for_gate

            result["findings_requeued"] = resubmit_for_gate(db, [host.asset_id])
        except Exception as exc:  # noqa: BLE001 — the next scheduled scoring pass catches up
            logger.warning("Runtime evidence: re-queue failed for asset %s: %s", host.asset_id, exc)
    return result


# ── Graph ───────────────────────────────────────────────────────────────────

def load_runtime_edges(db: Any, organization_id: int) -> list[dict[str, Any]]:
    """Asset → asset edges from observed outbound connections.

    The remote IP must belong to exactly one asset of the same organization.
    """
    from app.models.asset import Asset
    from app.models.runtime_host import RuntimeHost

    hosts = db.query(RuntimeHost).filter(
        RuntimeHost.organization_id == organization_id, RuntimeHost.asset_id.isnot(None),
    ).all()
    if not hosts:
        return []
    owners: dict[str, set[int]] = {}
    for asset_id, ip, ips in db.query(Asset.id, Asset.ip_address, Asset.ip_addresses).filter(
            Asset.organization_id == organization_id).all():
        for value in {ip, *(ips or [])}:
            if value:
                owners.setdefault(str(value), set()).add(asset_id)
    edges: dict[tuple[int, int, int], dict[str, Any]] = {}
    for host in hosts:
        for conn in host.connections or []:
            targets = owners.get(str(conn.get("remote_ip")))
            if not targets or len(targets) != 1:
                continue
            dst = next(iter(targets))
            if dst == host.asset_id:
                continue
            key = (host.asset_id, dst, int(conn.get("remote_port") or 0))
            edges[key] = {"from_asset_id": host.asset_id, "to_asset_id": dst, "port": key[2],
                          "last_seen": conn.get("last_seen"), "count": conn.get("count")}
    return list(edges.values())
