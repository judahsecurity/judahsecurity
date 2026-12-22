"""
Oracle → Vanguard verification loop (Decision 2 in
docs/EXPLOITABILITY_PRIORITIZATION.md).

Oracle lists the preconditions it could not resolve as verification tasks,
each naming the asset signal that would settle it (``network.waf``,
``auth.required``, ``runtime_flags.node``…). This module:

  1. **Plans** — sorts every task into a tier:
       read_only            checked automatically, in scope (a plain request)
       needs_approval       an active check; runs only after an analyst approves
       needs_host_evidence  needs data from the host (EDR / eBPF / manual)
       manual               no automated check exists
       out_of_scope         the asset is not in approved scope; never runs
  2. **Checks** the read-only tier from the scanner worker: TCP reachability,
     WAF and auth headers, and technology banners. Only conclusive answers are
     kept: a missing header proves nothing, so it is "inconclusive", never
     "false".
  3. **Writes back** each conclusive answer as a dated verified signal on the
     asset (``Asset.metadata_["verified_signals"]``). Oracle's asset payload
     includes it, the finding's context changes, and the next analysis
     re-evaluates the precondition and re-scores OPES.

Read-only checks are retried at most once per ``RETRY_HOURS`` per task, which
also matches how long Oracle treats the evidence as fresh.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

RETRY_HOURS = 24
VERIFY_SOURCE = "vanguard_readonly"
VALIDATION_KIND = "preconditions"

READ_ONLY = "read_only"
NEEDS_APPROVAL = "needs_approval"
NEEDS_HOST = "needs_host_evidence"
RUNTIME_AGENT = "runtime_agent"
MANUAL = "manual"
OUT_OF_SCOPE = "out_of_scope"

TIER_REASONS = {
    READ_ONLY: "Checked automatically with a plain request (read-only, in scope)",
    NEEDS_APPROVAL: "Active check: runs only after an analyst approves it",
    NEEDS_HOST: "Needs evidence from the host (EDR, eBPF agent or an engineer)",
    RUNTIME_AGENT: "Answered passively by the runtime agent on this host at its next report",
    MANUAL: "No automated check for this signal yet",
    OUT_OF_SCOPE: "Asset is not in approved scan scope: never tested",
}

_READ_ONLY_EXACT = {"network.internet_facing", "network.waf", "auth.required", "auth.method"}
_HOST_PREFIXES = ("runtime_flags.", "container.", "tenant.", "fs.")
_ACTIVE_COMPONENT_STATES = {"enabled", "used", "executing", "attacker_reachable", "idle_on_demand"}
# Component states the runtime agent answers (docs/RUNTIME_AGENT.md).
_RUNTIME_STATES = {"installed", "used", "executing"}
RUNTIME_AGENT_FRESH = timedelta(hours=2)

# Response header markers → WAF / edge security product.
_WAF_HEADERS = (
    ("cf-ray", None, "cloudflare"),
    ("x-sucuri-id", None, "sucuri"),
    ("x-iinfo", None, "imperva"),
    ("x-cdn", "imperva", "imperva"),
    ("x-azure-ref", None, "azure_front_door"),
    ("server", "akamaighost", "akamai"),
    ("server", "cloudflare", "cloudflare"),
    ("x-amzn-waf-action", None, "aws_waf"),
    ("server", "bigip", "f5_bigip"),
)
_AUTH_SCHEMES = ("basic", "bearer", "digest", "ntlm", "negotiate")


# ── Planning ────────────────────────────────────────────────────────────────

def has_runtime_agent(asset: Any, now: datetime | None = None) -> bool:
    """A runtime agent on this asset reported recently."""
    meta = getattr(asset, "metadata_", None) or {}
    info = meta.get("runtime_agent") if isinstance(meta, dict) else None
    reported = _parse((info or {}).get("last_report_at"))
    return reported is not None and (now or _now()) - reported < RUNTIME_AGENT_FRESH


def classify(task: dict[str, Any], in_scope: bool, runtime_agent: bool = False) -> str:
    signal = str(task.get("expected_signal_path") or "").strip()
    kind = str(task.get("task_kind") or "").strip()
    parts = signal.split(".")
    if runtime_agent and len(parts) == 3 and parts[0] == "components" and parts[2] in _RUNTIME_STATES:
        # Passive host evidence: no traffic to the target, so scope does not gate it.
        return RUNTIME_AGENT
    if kind in ("container_inspect", "config_check") or signal.startswith(_HOST_PREFIXES):
        tier = NEEDS_HOST
    elif kind == "nuclei_run":
        tier = NEEDS_APPROVAL
    elif signal in _READ_ONLY_EXACT or signal.startswith("tech_stack."):
        tier = READ_ONLY
    elif signal.startswith("components."):
        state = signal.rsplit(".", 1)[-1]
        tier = READ_ONLY if state == "installed" else (
            NEEDS_APPROVAL if state in _ACTIVE_COMPONENT_STATES else MANUAL)
    else:
        tier = MANUAL
    # Scope gates everything Judah would send traffic for.
    if tier in (READ_ONLY, NEEDS_APPROVAL) and not in_scope:
        return OUT_OF_SCOPE
    return tier


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(ts: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def plan(vuln: Any, asset: Any) -> list[dict[str, Any]]:
    """One entry per open Oracle verification task, keeping earlier results."""
    meta = getattr(vuln, "metadata_", None) or {}
    oracle = meta.get("oracle") if isinstance(meta, dict) else None
    tasks = (oracle or {}).get("verification_tasks") or []
    # Match earlier results by precondition + signal, not task id: Oracle's
    # task ids embed its finding id, which can change between analyses, and
    # a re-analysis must not look like new, never-checked work.
    previous = {t.get("key"): t for t in ((meta.get("verification") or {}).get("tasks") or [])}
    in_scope = bool(getattr(asset, "in_scope", False)) if asset is not None else False
    runtime_agent = asset is not None and has_runtime_agent(asset)
    out = []
    for task in tasks:
        if not isinstance(task, dict) or (task.get("status") or "open") != "open":
            continue
        task_id = str(task.get("id") or task.get("precondition_id") or "")
        if not task_id:
            continue
        tier = classify(task, in_scope, runtime_agent)
        key = f"{task.get('precondition_id') or task_id}|{task.get('expected_signal_path') or ''}"
        entry = {
            "id": task_id,
            "key": key,
            "precondition_id": task.get("precondition_id"),
            "summary": task.get("summary"),
            "signal": task.get("expected_signal_path"),
            "expected_match": task.get("expected_match"),
            "method": task.get("command"),
            "tier": tier,
            "tier_reason": TIER_REASONS[tier],
            "status": "pending",
        }
        old = previous.get(key) or {}
        for key in ("status", "result", "checked_at", "approval"):
            if key in old:
                entry[key] = old[key]
        out.append(entry)
    return out


def due_read_only(tasks: Iterable[dict[str, Any]], now: datetime | None = None) -> list[dict[str, Any]]:
    """Read-only tasks never checked, or last checked over RETRY_HOURS ago."""
    now = now or _now()
    due = []
    for task in tasks:
        if task.get("tier") != READ_ONLY:
            continue
        checked = _parse(task.get("checked_at"))
        if checked is None or now - checked >= timedelta(hours=RETRY_HOURS):
            due.append(task)
    return due


def refresh_plan(vuln: Any, asset: Any) -> list[dict[str, Any]]:
    tasks = plan(vuln, asset)
    meta = dict(getattr(vuln, "metadata_", None) or {})
    if tasks or meta.get("verification"):
        meta["verification"] = {"tasks": tasks, "planned_at": _now().isoformat()}
        vuln.metadata_ = meta
    return tasks


def queue_read_only(db: Any, vuln: Any, asset: Any) -> int | None:
    """Plan the finding's tasks and queue a read-only check run on the scanner
    worker when any are due. Returns the queued validation id, if any. The
    caller commits."""
    from app.models.finding_validation import FindingValidation, ValidationStatus

    tasks = refresh_plan(vuln, asset)
    if not due_read_only(tasks):
        return None
    in_flight = (
        db.query(FindingValidation)
        .filter(
            FindingValidation.vulnerability_id == vuln.id,
            FindingValidation.kind == VALIDATION_KIND,
            FindingValidation.status.in_([ValidationStatus.QUEUED, ValidationStatus.RUNNING]),
        )
        .first()
    )
    if in_flight:
        return in_flight.id
    run = FindingValidation(
        vulnerability_id=vuln.id,
        organization_id=asset.organization_id,
        status=ValidationStatus.QUEUED,
        kind=VALIDATION_KIND,
    )
    db.add(run)
    db.flush()
    return run.id


# ── Read-only checks (run on the scanner worker) ────────────────────────────

@dataclass
class HttpSnapshot:
    url: str
    status: int | None
    headers: dict[str, str]
    error: str | None = None


def _host_of(value: str) -> str:
    value = (value or "").strip()
    if "://" in value:
        return urlparse(value).hostname or ""
    return value.split("/")[0].split(":")[0]


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def default_http(url: str, timeout: float = 6.0) -> HttpSnapshot:
    """One GET, no redirects followed, no body kept beyond the status."""
    import http.client

    parsed = urlparse(url)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    kwargs: dict[str, Any] = {"timeout": timeout}
    if parsed.scheme == "https":
        kwargs["context"] = ssl._create_unverified_context()  # noqa: S323 — observe, don't trust
    try:
        conn = conn_cls(parsed.hostname, parsed.port, **kwargs)
        conn.request("GET", parsed.path or "/", headers={"User-Agent": "judah-verify/1.0"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return HttpSnapshot(url, resp.status, headers)
    except Exception as exc:  # noqa: BLE001 — a failed probe is just inconclusive
        return HttpSnapshot(url, None, {}, str(exc)[:200])


def default_tcp(host: str, port: int, timeout: float = 4.0) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _first_http(host: str, http: Callable[[str], HttpSnapshot]) -> HttpSnapshot | None:
    for url in (f"https://{host}/", f"http://{host}/"):
        snap = http(url)
        if snap.status is not None:
            return snap
    return None


def _result(task: dict[str, Any], value: str | None, evidence: str) -> dict[str, Any]:
    return {
        "task_id": task["id"],
        "signal": task.get("signal"),
        "conclusive": value is not None,
        "value": value,
        "evidence": evidence[:300],
        "observed_at": _now().isoformat(),
        "source": VERIFY_SOURCE,
    }


def check_task(
    task: dict[str, Any],
    host: str,
    ips: list[str],
    ports: list[int],
    *,
    http: Callable[[str], HttpSnapshot] | None = None,
    tcp: Callable[[str, int], bool] | None = None,
    snapshot: HttpSnapshot | None = None,
) -> dict[str, Any]:
    http = http or default_http
    tcp = tcp or default_tcp
    signal = str(task.get("signal") or "")

    if signal == "network.internet_facing":
        public = [ip for ip in ips if _is_public(ip)]
        if not public:
            return _result(task, None, "No public IP: the scanner is not on the internet path to private addresses")
        for ip in public:
            for port in ports or [443, 80]:
                if tcp(ip, port):
                    return _result(task, "true", f"TCP {ip}:{port} accepted a connection from the internet scanner")
        return _result(task, None, "No tested port answered; a firewall may still allow other sources")

    snap = snapshot if snapshot is not None else _first_http(host, http)
    if snap is None:
        return _result(task, None, "No HTTP(S) response")
    headers = snap.headers

    if signal == "network.waf":
        for header, needle, product in _WAF_HEADERS:
            value = headers.get(header)
            if value is not None and (needle is None or needle in value.lower()):
                return _result(task, product, f"{snap.url}: header {header}: {value[:80]}")
        return _result(task, None, f"{snap.url}: no WAF header seen (absence does not prove there is none)")

    challenge = headers.get("www-authenticate", "")
    if signal == "auth.required":
        if snap.status == 401 or challenge:
            return _result(task, "true", f"{snap.url}: HTTP {snap.status}, WWW-Authenticate: {challenge[:80]}")
        return _result(task, None, f"{snap.url}: HTTP {snap.status} without an auth challenge on this path")

    if signal == "auth.method":
        scheme = challenge.split(" ", 1)[0].strip().lower()
        if scheme in _AUTH_SCHEMES:
            return _result(task, scheme, f"{snap.url}: WWW-Authenticate: {challenge[:80]}")
        return _result(task, None, f"{snap.url}: no recognised auth challenge")

    if signal.startswith(("tech_stack.", "components.")):
        parts = signal.split(".")
        name = parts[1] if len(parts) > 1 else ""
        banner = " ".join(headers.get(h, "") for h in ("server", "x-powered-by", "x-aspnet-version"))
        match = re.search(rf"(?i)\b{re.escape(name)}\b[/ ]?v?([0-9][\w.\-]*)?", banner) if name else None
        if not match:
            return _result(task, None, f"{snap.url}: {name or 'component'} not named in response banners")
        if signal.startswith("components."):
            return _result(task, "true", f"{snap.url}: banner '{match.group(0)}'")
        version = match.group(1)
        if version:
            return _result(task, version, f"{snap.url}: banner '{match.group(0)}'")
        return _result(task, None, f"{snap.url}: {name} named without a version")

    return _result(task, None, "No read-only check for this signal")


def run_read_only(
    tasks: list[dict[str, Any]],
    asset: Any,
    *,
    http: Callable[[str], HttpSnapshot] | None = None,
    tcp: Callable[[str, int], bool] | None = None,
) -> list[dict[str, Any]]:
    http = http or default_http
    tcp = tcp or default_tcp
    host = _host_of(getattr(asset, "value", "") or "")
    ips = [ip for ip in [getattr(asset, "ip_address", None), *(getattr(asset, "ip_addresses", None) or [])] if ip]
    ips = list(dict.fromkeys(str(ip) for ip in ips))
    if not ips and host:
        try:
            ipaddress.ip_address(host)
            ips = [host]
        except ValueError:
            pass
    ports = sorted({
        int(ps.port) for ps in (getattr(asset, "port_services", None) or [])
        if getattr(ps, "port", None) and str(getattr(getattr(ps, "state", None), "value", ps.state)).lower() == "open"
    })
    snapshot: HttpSnapshot | None = None
    needs_http = any(t.get("signal") != "network.internet_facing" for t in tasks)
    if needs_http and host:
        snapshot = _first_http(host, http)
    results = []
    for task in tasks:
        if task.get("tier") != READ_ONLY:
            continue
        results.append(check_task(task, host, ips, ports, http=http, tcp=tcp,
                                  snapshot=snapshot if needs_http else None))
    return results


# ── Write-back ──────────────────────────────────────────────────────────────

def apply_results(vuln: Any, asset: Any, results: list[dict[str, Any]]) -> int:
    """Record results on the finding and conclusive ones on the asset.
    Returns the number of new or changed asset signals. The caller commits."""
    changed = 0
    asset_meta = dict(getattr(asset, "metadata_", None) or {})
    verified = dict(asset_meta.get("verified_signals") or {})
    for res in results:
        if not res.get("conclusive") or not res.get("signal"):
            continue
        path = res["signal"]
        if (verified.get(path) or {}).get("value") != res["value"]:
            changed += 1
        verified[path] = {
            "value": res["value"],
            "observed_at": res["observed_at"],
            "source": res["source"],
            "evidence": res["evidence"],
            "task_id": res["task_id"],
        }
    if changed or verified != (asset_meta.get("verified_signals") or {}):
        asset_meta["verified_signals"] = verified
        asset.metadata_ = asset_meta

    meta = dict(getattr(vuln, "metadata_", None) or {})
    state = dict(meta.get("verification") or {})
    by_id = {r["task_id"]: r for r in results}
    tasks = []
    for task in state.get("tasks") or []:
        res = by_id.get(task.get("id"))
        if res is not None:
            task = {**task, "status": "verified" if res["conclusive"] else "inconclusive",
                    "checked_at": res["observed_at"],
                    "result": {k: res[k] for k in ("value", "evidence", "source")}}
        tasks.append(task)
    state["tasks"] = tasks
    meta["verification"] = state
    vuln.metadata_ = meta
    return changed


def fresh_verified_signals(asset: Any, now: datetime | None = None) -> dict[str, dict[str, Any]]:
    """Verified signals still within the evidence window (for Oracle)."""
    now = now or _now()
    meta = getattr(asset, "metadata_", None) or {}
    out = {}
    for path, item in ((meta.get("verified_signals") if isinstance(meta, dict) else None) or {}).items():
        when = _parse((item or {}).get("observed_at"))
        if when is not None and now - when < timedelta(hours=RETRY_HOURS):
            out[path] = item
    return out
