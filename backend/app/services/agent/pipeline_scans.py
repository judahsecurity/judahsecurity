"""CI pipeline scans: Prowl runs requested with an agent API key.

A pipeline scan is the same durable, bounded agent work item that scheduled
hunts use (``durable_hunt``), with ``origin="pipeline"`` and no schedule. This
module owns everything that differs from a scheduled hunt:

* who may ask: an active agent API key whose scopes *explicitly* include
  ``pipeline:scan`` (an empty scope list grants nothing here), created by a user
  who still has analyst access in the key's organization;
* what it may test: only hosts covered by the assets on the key's
  ``allowed_asset_ids`` list, and only if the organization's Rules of
  Engagement allow them;
* how it runs: a fixed profile (``pr`` or ``nightly``) with hard turn, spend,
  and time caps, read/probe actions only, and no operator to answer prompts;
* what comes back: the session's published findings, split into verified and
  unverified, each with a stable fingerprint and a baseline flag so old,
  already-triaged findings do not fail new builds.

The pass/fail decision is made by the client (``aegis-scan``), not here.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from app.models.agent_api_key import AgentAPIKey
from app.models.agent_autonomy_work import AgentAutonomyWork
from app.models.asset import Asset, AssetType
from app.models.user import User, UserRole

PIPELINE_SCOPE = "pipeline:scan"
PIPELINE_ORIGIN = "pipeline"
MAX_ACTIVE_JOBS_PER_KEY = 3
MAX_EXTRA_SCOPE_HOSTS = 10
MAX_CHANGED_FILES = 2000
MAX_STORED_ROUTES = 1500
SOURCE_UPLOAD_WINDOW_MINUTES = 30
AWAITING_SOURCE = "awaiting_source"
ACTIVE_STATUSES = ("queued", "running", AWAITING_SOURCE)
TERMINAL_STATUSES = frozenset({"completed", "blocked", "cancelled"})
VERIFIED_LEVEL = "exploit_verified"


@dataclass(frozen=True)
class Profile:
    max_turns: int
    price_limit_usd: float
    max_total_seconds: int
    assessment_mode: str
    max_iterations: int


PROFILES: dict[str, Profile] = {
    # Short, standard-depth run for pull requests against a preview or staging URL.
    "pr": Profile(max_turns=2, price_limit_usd=5.0, max_total_seconds=900,
                  assessment_mode="standard", max_iterations=30),
    # Longer, deep run for nightly or release pipelines.
    "nightly": Profile(max_turns=4, price_limit_usd=15.0, max_total_seconds=3600,
                       assessment_mode="deep", max_iterations=40),
}

PIPELINE_PROMPT_NOTE = (
    "\n\nThis run was started by a CI pipeline. No operator is present: do not ask "
    "questions or request approval. Skip any test that would need approval or a "
    "state-changing action and report it as blocked coverage. Publish only findings "
    "that pass the normal proof gates."
)
SOURCE_PROMPT_NOTE = (
    "\n\nThe application's source code is attached. Call ingest_source_routes first so "
    "routes declared in code (and any static-analysis leads) join coverage. Routes in "
    "files this change touched come first: test them before anything else. Read a "
    "handler with source_read before probing it. Source tells you where to look; only "
    "a live, verified request proves a finding."
)


class PipelineError(Exception):
    """A request the pipeline API must refuse, with an HTTP status."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------

def key_has_pipeline_scope(key: Optional[AgentAPIKey]) -> bool:
    """Strict check: unlike ingestion scopes, an empty list grants nothing."""
    return bool(key is not None and PIPELINE_SCOPE in (key.scopes or []))


def key_is_usable(key: Optional[AgentAPIKey], *, now: Optional[datetime] = None) -> bool:
    now = now or datetime.utcnow()
    return bool(
        key is not None and key.is_active and key.revoked_at is None
        and (key.expires_at is None or key.expires_at > now)
        and key_has_pipeline_scope(key)
    )


def _host(value: str) -> str:
    text = (value or "").strip()
    parsed = urlsplit(text if "://" in text else f"https://{text}")
    return (parsed.hostname or "").lower().rstrip(".")


def parse_target(target: str) -> tuple[str, str]:
    """Return ``(normalized_url, host)`` for an http(s) target or raise."""
    text = (target or "").strip()
    parsed = urlsplit(text)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise PipelineError(422, "target must be an absolute http(s) URL")
    if parsed.username or parsed.password:
        raise PipelineError(422, "target must not contain credentials")
    host = parsed.hostname.lower().rstrip(".")
    return text, host


def asset_covers_host(asset: Asset, host: str) -> bool:
    """Does this registered asset cover ``host``?

    Domains and subdomains cover themselves and every name beneath them, so a
    registered ``preview.example.com`` asset covers ``pr-42.preview.example.com``.
    URL and API assets cover their own host only; IP assets cover that address.
    """
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    kind = asset.asset_type
    if kind in (AssetType.DOMAIN, AssetType.SUBDOMAIN):
        root = _host(asset.value)
        return bool(root) and (host == root or host.endswith("." + root))
    if kind in (AssetType.URL, AssetType.API_ENDPOINT, AssetType.IP_ADDRESS):
        return host == _host(asset.value)
    return False


def allowed_assets(db: Any, key: AgentAPIKey) -> list[Asset]:
    ids = [int(i) for i in (key.allowed_asset_ids or []) if str(i).isdigit()]
    if not ids:
        return []
    return db.query(Asset).filter(
        Asset.id.in_(ids), Asset.organization_id == key.organization_id,
    ).all()


def covering_asset(assets: Iterable[Asset], host: str) -> Optional[Asset]:
    for asset in assets:
        if asset_covers_host(asset, host):
            return asset
    return None


def _creator_has_access(db: Any, key: AgentAPIKey) -> tuple[Optional[User], str]:
    user = db.get(User, key.created_by_user_id) if key.created_by_user_id else None
    if user is None:
        return None, "The API key has no creating user to run the assessment as"
    if (not user.is_active or user.role not in {UserRole.ADMIN, UserRole.ANALYST}
            or not (user.is_superuser or user.organization_id == key.organization_id)):
        return None, "The API key's creator no longer has analyst access"
    return user, ""


def _check_roe(db: Any, organization_id: int, targets: list[str]) -> str:
    from app.services.scan_guardrails import validate_rules_of_engagement

    try:
        validate_rules_of_engagement(db, organization_id, targets, "tester_process")
    except Exception as exc:
        return f"Rules of engagement do not permit this target: {str(exc)[:180]}"
    return ""


def authorize_pipeline_work(db: Any, row: AgentAutonomyWork) -> tuple[bool, str]:
    """Re-check a queued pipeline turn just before it runs."""
    key = db.get(AgentAPIKey, row.api_key_id) if row.api_key_id else None
    if not key_is_usable(key):
        return False, "The pipeline API key was revoked, expired, or lost the pipeline:scan scope"
    if key.organization_id != row.organization_id:
        return False, "The pipeline API key's organization changed"
    if (row.job_config or {}).get("cancel_requested"):
        return False, "Cancelled by the pipeline"
    user, reason = _creator_has_access(db, key)
    if user is None or user.id != row.user_id:
        return False, reason or "The API key's creator changed"
    assets = allowed_assets(db, key)
    hosts = list((row.limits or {}).get("allowed_hosts") or [_host(row.target)])
    for host in hosts:
        if covering_asset(assets, host) is None:
            return False, f"{host} is no longer covered by an asset allowed for this API key"
    reason = _check_roe(db, row.organization_id, [row.target, *hosts])
    return (not reason), reason


# ---------------------------------------------------------------------------
# Enqueue
# ---------------------------------------------------------------------------

def _work_identity(key: AgentAPIKey, idempotency_key: str) -> tuple[str, str]:
    digest = hashlib.sha256(f"pipeline:{key.id}:{idempotency_key}".encode()).hexdigest()
    return digest[:40], f"pipe-{key.organization_id}-{digest[:24]}"


def _clean_context(raw: dict[str, Any] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, limit in (("repository", 200), ("ref", 200), ("commit_sha", 64), ("run_url", 500)):
        value = (raw or {}).get(name)
        if isinstance(value, str) and value.strip():
            out[name] = value.strip()[:limit]
    pr_number = (raw or {}).get("pr_number")
    if isinstance(pr_number, int) and pr_number > 0:
        out["pr_number"] = pr_number
    return out


def enqueue_pipeline_scan(
    db: Any,
    key: AgentAPIKey,
    *,
    target: str,
    profile: str = "pr",
    scope: Optional[list[str]] = None,
    idempotency_key: Optional[str] = None,
    max_spend_usd: Optional[float] = None,
    max_seconds: Optional[int] = None,
    context: Optional[dict[str, Any]] = None,
    with_source: bool = False,
    changed_files: Optional[list[str]] = None,
    leads: Optional[list[dict[str, Any]]] = None,
) -> tuple[AgentAutonomyWork, bool]:
    """Validate and queue one pipeline scan. Returns ``(row, created)``.

    Raises ``PipelineError`` for anything the caller may not do. The caller
    commits.
    """
    from app.services.agent.autonomy_limits import limits_from_config
    from app.services.agent.playbooks import build_initial_objective

    if not key_is_usable(key):
        raise PipelineError(403, f"API key lacks the {PIPELINE_SCOPE} scope or is inactive")
    chosen = PROFILES.get(profile)
    if chosen is None:
        raise PipelineError(422, f"profile must be one of {sorted(PROFILES)}")
    url, host = parse_target(target)
    if (changed_files or leads) and not with_source:
        raise PipelineError(422, "changed_files and leads need with_source: upload the source too")
    clean_changed = _clean_changed_files(changed_files)
    from app.services.agent.source_leads import MAX_LEADS, normalize_lead

    if leads and len(leads) > MAX_LEADS:
        raise PipelineError(422, f"at most {MAX_LEADS} leads per scan")
    clean_leads = [lead for lead in (normalize_lead(raw) for raw in (leads or [])) if lead]
    extra_hosts = sorted({_host(item) for item in (scope or []) if _host(item)} - {host})
    if len(extra_hosts) > MAX_EXTRA_SCOPE_HOSTS:
        raise PipelineError(422, f"scope may list at most {MAX_EXTRA_SCOPE_HOSTS} extra hosts")

    user, reason = _creator_has_access(db, key)
    if user is None:
        raise PipelineError(403, reason)
    assets = allowed_assets(db, key)
    if not assets:
        raise PipelineError(403, "This API key has no allowed assets; an admin must add them")
    primary = covering_asset(assets, host)
    if primary is None:
        raise PipelineError(403, f"{host} is not covered by an asset allowed for this API key")
    for extra in extra_hosts:
        if covering_asset(assets, extra) is None:
            raise PipelineError(403, f"{extra} is not covered by an asset allowed for this API key")
    reason = _check_roe(db, key.organization_id, [url, *extra_hosts])
    if reason:
        raise PipelineError(403, reason)

    idem = (idempotency_key or "").strip()[:128]
    if idem:
        work_id, session_id = _work_identity(key, idem)
        existing = db.get(AgentAutonomyWork, work_id)
        if existing is not None:
            if existing.target != url or (existing.job_config or {}).get("profile") != profile:
                raise PipelineError(409, "idempotency_key was already used for a different scan")
            return existing, False
    else:
        work_id, session_id = _work_identity(key, f"{url}:{datetime.utcnow().isoformat()}")

    active = db.query(AgentAutonomyWork).filter(
        AgentAutonomyWork.api_key_id == key.id,
        AgentAutonomyWork.status.in_(ACTIVE_STATUSES),
    ).count()
    if active >= MAX_ACTIVE_JOBS_PER_KEY:
        raise PipelineError(429, f"This API key already has {active} scans queued or running")

    price = chosen.price_limit_usd
    if isinstance(max_spend_usd, (int, float)) and max_spend_usd > 0:
        price = min(price, float(max_spend_usd))
    seconds = chosen.max_total_seconds
    if isinstance(max_seconds, int) and max_seconds > 0:
        seconds = max(120, min(seconds, max_seconds))

    objective, _ = build_initial_objective("tester_process", url)
    limits = limits_from_config(
        {"allowed_hosts": [host, *extra_hosts], "allowed_actions": ["read", "probe"]},
        target=url,
    )
    row = AgentAutonomyWork(
        id=work_id,
        schedule_id=None,
        origin=PIPELINE_ORIGIN,
        api_key_id=key.id,
        organization_id=key.organization_id,
        user_id=user.id,
        target=url,
        session_id=session_id,
        status=AWAITING_SOURCE if with_source else "queued",
        prompt=(objective or f"Run tester-process on {url}") + PIPELINE_PROMPT_NOTE
        + (SOURCE_PROMPT_NOTE if with_source else ""),
        revisions=[],
        turns=0,
        max_turns=chosen.max_turns,
        price_limit_usd=price,
        spent_usd=0.0,
        max_total_seconds=seconds,
        limits=limits.__dict__,
        lease_owner="",
        stop_reason="",
        answer="",
        notification_sent=False,
        job_config={
            "profile": profile,
            "assessment_mode": chosen.assessment_mode,
            "max_iterations": chosen.max_iterations,
            "asset_id": primary.id,
            "context": _clean_context(context),
            **({"source": {"expected": True, "ready": False, "changed_files": clean_changed,
                           "leads": clean_leads}} if with_source else {}),
        },
    )
    db.add(row)
    return row, True


def _clean_changed_files(files: Optional[list[str]]) -> list[str]:
    from app.services.agent.source_routes import clean_relpath

    if files and len(files) > MAX_CHANGED_FILES:
        raise PipelineError(422, f"at most {MAX_CHANGED_FILES} changed files")
    out = {clean_relpath(raw)[:400] for raw in files or [] if isinstance(raw, str)}
    return sorted(out - {""})


def attach_source(db: Any, row: AgentAutonomyWork, data: bytes) -> dict[str, Any]:
    """Store an uploaded source archive and release the job to the workers.

    Caller commits. Raises PipelineError for a job that is not waiting for
    source or an archive that cannot be accepted.
    """
    from app.services.agent.source_store import SourceArchiveError, extract_archive, source_dir

    config = dict(row.job_config or {})
    source = dict(config.get("source") or {})
    if row.status != AWAITING_SOURCE or not source.get("expected"):
        raise PipelineError(409, "This scan is not waiting for a source upload")
    try:
        stats = extract_archive(data, source_dir(row.organization_id, row.id))
    except SourceArchiveError as exc:
        raise PipelineError(422, f"Source archive rejected: {exc}") from None
    source.update({"ready": True, **stats})
    config["source"] = source
    row.job_config = config
    row.status = "queued"
    # The time budget starts when the scan can run, not when it was announced.
    row.created_at = datetime.utcnow()
    return stats


def expire_unuploaded(db: Any, *, now: Optional[datetime] = None) -> int:
    """Cancel scans whose source never arrived. Caller commits."""
    from datetime import timedelta

    now = now or datetime.utcnow()
    rows = db.query(AgentAutonomyWork).filter(
        AgentAutonomyWork.status == AWAITING_SOURCE,
        AgentAutonomyWork.created_at < now - timedelta(minutes=SOURCE_UPLOAD_WINDOW_MINUTES),
    ).all()
    for row in rows:
        row.status = "cancelled"
        row.stop_reason = "The source upload never arrived"
        row.finished_at = now
        row.notification_sent = True
    return len(rows)


def source_context_for(row: AgentAutonomyWork):
    """SourceContext for a claimed job whose source was uploaded, else None."""
    from app.services.agent.source_context import SourceContext
    from app.services.agent.source_store import source_dir

    source = (row.job_config or {}).get("source") or {}
    if not source.get("ready"):
        return None
    root = source_dir(row.organization_id, row.id)
    if not root.is_dir():
        return None
    parsed = urlsplit(row.target)
    return SourceContext(
        root=str(root),
        base_url=f"{parsed.scheme}://{parsed.netloc}",
        changed_files=tuple(source.get("changed_files") or ()),
        leads=tuple(source.get("leads") or ()),
    )


def remember_routes(row: AgentAutonomyWork, routes: list[Any]) -> None:
    """Keep a compact route index on the job, so results can point at code
    after the source itself is deleted. Caller commits."""
    config = dict(row.job_config or {})
    source = dict(config.get("source") or {})
    if source.get("routes") is not None:
        return
    source["routes"] = [[r.method, r.path, r.file, r.line] for r in routes[:MAX_STORED_ROUTES]]
    source["routes_total"] = len(routes)
    config["source"] = source
    row.job_config = config


def request_cancel(db: Any, row: AgentAutonomyWork) -> str:
    """Cancel queued work now; flag running work for its worker. Caller commits."""
    if row.status in TERMINAL_STATUSES:
        return row.status
    config = dict(row.job_config or {})
    config["cancel_requested"] = True
    row.job_config = config
    if row.status in ("queued", AWAITING_SOURCE):
        row.status = "cancelled"
        row.stop_reason = "Cancelled by the pipeline"
        row.finished_at = datetime.utcnow()
        row.notification_sent = True
        from app.services.agent.source_store import delete_source

        delete_source(row.organization_id, row.id)
    return row.status


def cancel_requested(work_id: str) -> bool:
    from app.db.database import SessionLocal

    with SessionLocal() as db:
        row = db.get(AgentAutonomyWork, work_id)
        return bool(row and (row.job_config or {}).get("cancel_requested"))


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

def _severity(vuln: Any) -> str:
    raw = getattr(vuln, "severity", None)
    return str(getattr(raw, "value", raw) or "info").lower()


def _status(vuln: Any) -> str:
    raw = getattr(vuln, "status", None)
    return str(getattr(raw, "value", raw) or "open").lower()


def finding_url(vuln: Any) -> str:
    detection = (getattr(vuln, "metadata_", None) or {}).get("agent_detection") or {}
    for value in detection.get("assets") or []:
        if isinstance(value, str) and value.startswith(("http://", "https://")):
            return value
    asset = getattr(vuln, "asset", None)
    return str(getattr(asset, "value", "") or "")


def finding_fingerprint(vuln: Any) -> str:
    """Stable across runs and hosts: same title, same path shape, same parameter.

    The host is left out on purpose: each pull request gets its own preview
    host (and the agent files each host as its own asset), but it is the same
    app. Baseline lookups are limited to hosts under one allowed asset, so
    different apps do not share fingerprints.
    """
    from app.services.agent.independent_verify import normalized_endpoint

    trace = (getattr(vuln, "metadata_", None) or {}).get("trace") or {}
    url = finding_url(vuln)
    endpoint = normalized_endpoint(url) if url else ""
    path = "/" + endpoint.split("/", 1)[1] if "/" in endpoint else "/"
    blob = "|".join((
        " ".join(str(getattr(vuln, "title", "") or "").lower().split()),
        path,
        str(trace.get("parameter") or "").strip().lower(),
    ))
    return hashlib.sha256(blob.encode()).hexdigest()[:32]


def _session_of(vuln: Any) -> str:
    detection = (getattr(vuln, "metadata_", None) or {}).get("agent_detection") or {}
    return str(detection.get("session_id") or "")


def session_findings(db: Any, row: AgentAutonomyWork) -> list[Any]:
    from app.models.vulnerability import Vulnerability

    candidates = db.query(Vulnerability).join(Asset, Vulnerability.asset_id == Asset.id).filter(
        Asset.organization_id == row.organization_id,
        Vulnerability.detected_by == "agent",
        Vulnerability.created_at >= row.created_at,
    ).all()
    return [vuln for vuln in candidates if _session_of(vuln) == row.session_id]


def _same_change_sessions(db: Any, row: AgentAutonomyWork) -> set[str]:
    """Sessions of earlier pipeline scans of the same pull request (or ref).

    Their findings are not baseline: otherwise re-running a failed PR scan
    would pass because the first run already filed the finding.
    """
    context = (row.job_config or {}).get("context") or {}
    repository = context.get("repository")
    change = ("pr_number", context["pr_number"]) if context.get("pr_number") else (
        ("ref", context["ref"]) if context.get("ref") else None)
    if not repository or change is None:
        return set()
    earlier = db.query(AgentAutonomyWork).filter(
        AgentAutonomyWork.organization_id == row.organization_id,
        AgentAutonomyWork.origin == PIPELINE_ORIGIN,
        AgentAutonomyWork.id != row.id,
    ).all()
    out = set()
    for other in earlier:
        ctx = (other.job_config or {}).get("context") or {}
        if ctx.get("repository") == repository and ctx.get(change[0]) == change[1]:
            out.add(other.session_id)
    return out


def baseline_fingerprints(db: Any, row: AgentAutonomyWork, findings: list[Any]) -> set[str]:
    """Fingerprints Prowl published before this job, under the same allowed asset.

    Excluded: findings marked resolved (reappearing is a regression) and
    findings from earlier scans of the same change.
    """
    from app.models.vulnerability import Vulnerability, VulnerabilityStatus

    if not findings:
        return set()
    scope_asset = db.get(Asset, (row.job_config or {}).get("asset_id"))
    if scope_asset is None:
        return set()
    root = _host(scope_asset.value)
    prior = db.query(Vulnerability).join(Asset, Vulnerability.asset_id == Asset.id).filter(
        Asset.organization_id == row.organization_id,
        Asset.value.ilike(f"%{root}%"),
        Vulnerability.detected_by == "agent",
        Vulnerability.created_at < row.created_at,
        Vulnerability.status != VulnerabilityStatus.RESOLVED,
    ).all()
    skip = _same_change_sessions(db, row)
    return {
        finding_fingerprint(v) for v in prior
        if _session_of(v) not in skip and asset_covers_host(scope_asset, _host(finding_url(v)))
    }


def finding_record(vuln: Any, *, baseline: bool) -> dict[str, Any]:
    """CI-safe summary. Evidence and proof stay on the platform: CI logs are
    widely readable and responses captured from the target can hold secrets."""
    level = str(getattr(vuln, "verification_level", "") or "")
    return {
        "id": vuln.id,
        "title": str(vuln.title or "")[:300],
        "severity": _severity(vuln),
        "status": _status(vuln),
        "verification_level": level or None,
        "verified": level == VERIFIED_LEVEL,
        "url": finding_url(vuln),
        "fingerprint": finding_fingerprint(vuln),
        "baseline": baseline,
        "cwe_id": getattr(vuln, "cwe_id", None),
        "summary": str(getattr(vuln, "description", "") or "")[:1000],
        "remediation": str(getattr(vuln, "remediation", "") or "")[:1000] or None,
        "platform_path": f"/vulnerabilities/{vuln.id}",
    }


def job_status(row: AgentAutonomyWork) -> dict[str, Any]:
    config = row.job_config or {}
    return {
        "job_id": row.id,
        "status": row.status,
        "terminal": row.status in TERMINAL_STATUSES,
        "complete": row.status == "completed",
        "target": row.target,
        "profile": config.get("profile"),
        "turns": row.turns,
        "max_turns": row.max_turns,
        "spent_usd": round(float(row.spent_usd or 0), 4),
        "price_limit_usd": row.price_limit_usd,
        "max_total_seconds": row.max_total_seconds,
        "stop_reason": row.stop_reason or None,
        "cancel_requested": bool(config.get("cancel_requested")),
        "context": config.get("context") or {},
        "source": _source_summary(config),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "finished_at": row.finished_at.isoformat() if row.finished_at else None,
    }


def _source_summary(config: dict[str, Any]) -> Optional[dict[str, Any]]:
    source = config.get("source")
    if not source:
        return None
    return {
        "ready": bool(source.get("ready")),
        "files": source.get("files"),
        "changed_files": len(source.get("changed_files") or []),
        "leads": len(source.get("leads") or []),
        "routes": source.get("routes_total"),
    }


def _route_regex(path: str) -> "re.Pattern[str]":
    parts = re.split(r"(\{[^}]+\})", path.rstrip("/") or "/")
    body = "".join("[^/]+" if part.startswith("{") else re.escape(part) for part in parts)
    return re.compile(f"^{body}/?$")


def code_location(row: AgentAutonomyWork, url: str) -> Optional[dict[str, Any]]:
    """The handler (file:line) whose route matches a finding's URL path."""
    routes = ((row.job_config or {}).get("source") or {}).get("routes") or []
    if not routes or not url:
        return None
    path = urlsplit(url).path or "/"
    best = None
    for method, template, file, line in routes:
        if not _route_regex(template).match(path):
            continue
        literal = len(re.sub(r"\{[^}]+\}", "", template))
        if best is None or literal > best[0]:
            best = (literal, {"file": file, "line": line, "route": f"{method} {template}"})
    return best[1] if best else None


def job_results(db: Any, row: AgentAutonomyWork) -> dict[str, Any]:
    findings = session_findings(db, row)
    known = baseline_fingerprints(db, row, findings)
    records = [finding_record(v, baseline=finding_fingerprint(v) in known) for v in findings]
    for record in records:
        location = code_location(row, record["url"])
        if location:
            record["code_location"] = location
    records.sort(key=lambda r: (r["baseline"], not r["verified"], _SEVERITY_RANK.get(r["severity"], 9)))
    return {
        **job_status(row),
        "summary": row.answer[:800] if row.answer else None,
        "counts": {
            "total": len(records),
            "verified": sum(1 for r in records if r["verified"]),
            "new_verified": sum(1 for r in records if r["verified"] and not r["baseline"]),
            "baseline": sum(1 for r in records if r["baseline"]),
        },
        "findings": records,
    }


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
