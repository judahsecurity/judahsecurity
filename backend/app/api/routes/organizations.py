"""Organization routes."""

import ipaddress
import re

from typing import List, Dict, Any
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from sqlalchemy.orm import Session
from sqlalchemy import func
from pydantic import BaseModel

from app.db.database import get_db
from app.models.organization import Organization
from app.models.asset import Asset, AssetType
from app.models.netblock import Netblock
from app.models.scan_schedule import ScanSchedule, CONTINUOUS_SCAN_TYPES
from app.models.scan import Scan, ScanType, ScanStatus
from app.models.vulnerability import Vulnerability, Severity
from app.models.user import User, UserRole
from app.models.project_settings import (
    ProjectSettings, ALL_MODULES, get_default_config, MODULE_COMMONCRAWL, MODULE_NOTIFICATIONS,
)
from app.schemas.organization import (
    OrganizationCreate,
    OrganizationUpdate,
    OrganizationResponse,
    DiscoverySettingsUpdate,
    DiscoverySettingsResponse,
    OrganizationOnboard,
    OrganizationOnboardResult,
)
from app.api.deps import get_current_active_user, require_admin
from app.api.routes.scans import send_scan_to_sqs
from app.api.routes.scan_schedules import config_for_new_schedule

router = APIRouter(prefix="/organizations", tags=["Organizations"])


def build_org_response(db: Session, org: Organization) -> dict:
    """Build organization response with computed counts."""
    # Get asset count
    asset_count = db.query(func.count(Asset.id)).filter(
        Asset.organization_id == org.id
    ).scalar() or 0
    
    # Get vulnerability counts by severity
    vuln_counts = db.query(
        Vulnerability.severity,
        func.count(Vulnerability.id)
    ).join(Asset).filter(
        Asset.organization_id == org.id
    ).group_by(Vulnerability.severity).all()
    
    counts = {sev: cnt for sev, cnt in vuln_counts}
    
    return {
        **org.__dict__,
        "asset_count": asset_count,
        "vulnerability_count": sum(counts.values()),
        "critical_count": counts.get(Severity.CRITICAL, 0),
        "high_count": counts.get(Severity.HIGH, 0),
        "medium_count": counts.get(Severity.MEDIUM, 0),
        "low_count": counts.get(Severity.LOW, 0),
    }


@router.get("/", response_model=List[OrganizationResponse])
def list_organizations(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """List organizations. Superusers see all; everyone else sees only their own."""
    query = db.query(Organization).filter(Organization.is_active == True)

    if not current_user.is_superuser:
        # Org admins, analysts, and viewers are scoped to their own organization only
        if current_user.organization_id:
            query = query.filter(Organization.id == current_user.organization_id)
        else:
            return []

    organizations = query.offset(skip).limit(limit).all()
    return [build_org_response(db, org) for org in organizations]


def queue_domain_discovery(
    db: Session,
    organization_id: int,
    domain: str,
    started_by: str,
    triggered_by: str,
    include_subdomain_enum: bool = False,
) -> List[int]:
    """Create and enqueue the discovery scans for a root domain; return scan ids.

    TLD discovery finds sibling domains the organization owns; CommonCrawl CDX
    enumeration (tuned per org in project settings) finds historical
    subdomains. Subdomain enumeration is optional because creating a DOMAIN
    asset through the assets API already queues one.
    """
    domain = domain.strip().lower()
    cc_settings = ProjectSettings.get_config(db, organization_id, MODULE_COMMONCRAWL)
    scans = [
        Scan(
            name=f"TLD discovery: {domain}",
            scan_type=ScanType.TLDFINDER,
            organization_id=organization_id,
            targets=[domain],
            config={
                "discovery_mode": "domain",
                "max_time_minutes": 10,
                "triggered_by": triggered_by,
            },
            started_by=started_by,
            status=ScanStatus.PENDING,
        ),
        Scan(
            name=f"CommonCrawl subdomain discovery: {domain}",
            scan_type=ScanType.COMMONCRAWL_ENUM,
            organization_id=organization_id,
            targets=[domain],
            config={
                "years": cc_settings.get("years", "last1"),
                "max_per_year": cc_settings.get("max_per_year", 1),
                "timeout": cc_settings.get("timeout", 120),
                "max_results_per_release": cc_settings.get("max_results_per_release", 100000),
                "triggered_by": triggered_by,
            },
            started_by=started_by,
            status=ScanStatus.PENDING,
        ),
    ]
    if include_subdomain_enum:
        scans.append(Scan(
            name=f"Subdomain enumeration: {domain}",
            scan_type=ScanType.SUBDOMAIN_ENUM,
            organization_id=organization_id,
            targets=[domain],
            config={"domain": domain, "triggered_by": triggered_by},
            started_by=started_by,
            status=ScanStatus.PENDING,
        ))
    ids = []
    for scan in scans:
        db.add(scan)
        db.commit()
        db.refresh(scan)
        send_scan_to_sqs(scan)
        ids.append(scan.id)
    return ids


@router.post("/", response_model=OrganizationResponse, status_code=status.HTTP_201_CREATED)
def create_organization(
    org_data: OrganizationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin)
):
    """Create a new organization (superusers only)."""
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only platform superusers can create organizations."
        )
    # Check if organization already exists
    existing = db.query(Organization).filter(Organization.name == org_data.name).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Organization with this name already exists"
        )
    
    new_org = Organization(**org_data.model_dump())
    db.add(new_org)
    db.commit()
    db.refresh(new_org)
    ProjectSettings.ensure_defaults(db, new_org.id)

    # Kick off TLD/domain discovery for the org so we find all domains owned by the organization.
    # After this runs, subdomain enumeration and other processes can use the discovered domains.
    if new_org.domain and new_org.domain.strip():
        queue_domain_discovery(
            db, new_org.id, new_org.domain, current_user.username,
            triggered_by="organization_created",
        )

    return build_org_response(db, new_org)


ONBOARDING_SOURCE = "onboarding_wizard"


def _netblock_for(cidr: str, organization_id: int) -> Netblock:
    net = ipaddress.ip_network(cidr, strict=False)
    first, last = net.network_address, net.broadcast_address
    return Netblock(
        organization_id=organization_id,
        inetnum=f"{first} - {last}",
        start_ip=str(first),
        end_ip=str(last),
        cidr_notation=str(net),
        # ip_count is a BIGINT; IPv6 ranges (a /48 is 2**80) must be capped.
        ip_count=min(net.num_addresses, 2**63 - 1),
        ip_version=f"ipv{net.version}",
        is_owned=True,
        in_scope=True,
        ownership_confidence=100,
        description="Added during organization setup",
        discovery_source=ONBOARDING_SOURCE,
    )


@router.post("/onboard", response_model=OrganizationOnboardResult, status_code=status.HTTP_201_CREATED)
def onboard_organization(
    data: OrganizationOnboard,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Create an organization with its seed scope in one step (setup wizard).

    Creates the organization, its root domains (DOMAIN assets), IP addresses
    (IP_ADDRESS assets) and CIDR ranges (owned, in-scope netblocks), stores
    the company search terms used by CommonCrawl and SNI discovery, and
    optionally a recurring port discovery schedule. All rows are written in a
    single transaction, so a failure leaves nothing half-created. Discovery
    scans are queued only after the commit.
    """
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only platform superusers can create organizations."
        )
    if db.query(Organization).filter(func.lower(Organization.name) == data.name.lower()).first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Organization with this name already exists"
        )

    single_ips = [v for v in data.ip_ranges if "/" not in v]
    cidrs = [v for v in data.ip_ranges if "/" in v]

    try:
        org = Organization(
            name=data.name,
            description=(data.description or "").strip() or None,
            industry=(data.industry or "").strip() or None,
            domain=data.domains[0] if data.domains else None,
            commoncrawl_org_name=data.name if data.search_terms else None,
            commoncrawl_keywords=list(data.search_terms),
            sni_keywords=list(data.search_terms),
        )
        db.add(org)
        db.flush()

        for domain in data.domains:
            db.add(Asset(
                organization_id=org.id,
                name=domain,
                value=domain,
                asset_type=AssetType.DOMAIN,
                in_scope=True,
                is_owned=True,
                discovery_source=ONBOARDING_SOURCE,
                association_reason="Root domain added during organization setup",
            ))
        for ip in single_ips:
            db.add(Asset(
                organization_id=org.id,
                name=ip,
                value=ip,
                asset_type=AssetType.IP_ADDRESS,
                ip_address=ip,
                ip_addresses=[ip],
                in_scope=True,
                is_owned=True,
                discovery_source=ONBOARDING_SOURCE,
                association_reason="IP address added during organization setup",
            ))
        for cidr in cidrs:
            db.add(_netblock_for(cidr, org.id))

        schedule = None
        if data.port_schedule is not None:
            ps = data.port_schedule
            # A brand-new organization has no Rules of Engagement yet (they are
            # per-org and off by default), so there is nothing to check here;
            # the schedule worker re-checks RoE on every run.
            schedule = ScanSchedule(
                name=f"{org.name} - {CONTINUOUS_SCAN_TYPES[ps.scan_type]['name']}",
                description="Created by the organization setup wizard. "
                            "Targets every in-scope domain, IP and netblock.",
                organization_id=org.id,
                scan_type=ps.scan_type,
                targets=[],
                label_ids=[],
                config=config_for_new_schedule(ps.scan_type, None),
                frequency=ps.frequency,
                run_at_hour=ps.run_at_hour,
                run_on_day=ps.run_on_day,
                timezone=ps.timezone,
                is_enabled=True,
                notify_on_findings=True,
                created_by=current_user.username,
            )
            schedule.next_run_at = schedule.calculate_next_run()
            db.add(schedule)

        db.flush()
        # ensure_defaults commits, which also commits everything above.
        ProjectSettings.ensure_defaults(db, org.id)
    except HTTPException:
        db.rollback()
        raise
    except (ValueError, ImportError) as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception:
        db.rollback()
        raise

    db.refresh(org)

    from app.services.platform_audit import record as audit
    audit("organization.onboard", user=current_user, organization_id=org.id, target=org.name,
          detail={
              "domains": len(data.domains),
              "ip_addresses": len(single_ips),
              "netblocks": len(cidrs),
              "search_terms": len(data.search_terms),
              "port_schedule": data.port_schedule.model_dump(mode="json") if data.port_schedule else None,
          })

    scans_queued: List[int] = []
    if data.run_initial_discovery:
        for domain in data.domains:
            scans_queued += queue_domain_discovery(
                db, org.id, domain, current_user.username,
                triggered_by="organization_onboarding",
                include_subdomain_enum=True,
            )

    return {
        "organization": build_org_response(db, org),
        "domains_added": data.domains,
        "ips_added": single_ips,
        "netblocks_added": cidrs,
        "search_terms": data.search_terms,
        "schedule_id": schedule.id if schedule else None,
        "scans_queued": scans_queued,
    }


@router.get("/{org_id}", response_model=OrganizationResponse)
def get_organization(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """Get organization by ID."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    
    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found"
        )
    
    # Check access
    if not current_user.is_superuser and current_user.organization_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    return build_org_response(db, org)


@router.put("/{org_id}", response_model=OrganizationResponse)
def update_organization(
    org_id: int,
    org_data: OrganizationUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin)
):
    """Update organization. Superusers can update any org; org admins can only update their own."""
    org = db.query(Organization).filter(Organization.id == org_id).first()

    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found"
        )

    # Org-level admins may only edit their own organization
    if not current_user.is_superuser and current_user.organization_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )

    update_data = org_data.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(org, field, value)

    db.commit()
    db.refresh(org)
    return org


@router.delete("/{org_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_organization(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin)
):
    """Delete organization (superusers only)."""
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only platform superusers can delete organizations."
        )

    org = db.query(Organization).filter(Organization.id == org_id).first()

    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found"
        )

    db.delete(org)
    db.commit()
    return None


@router.get("/{org_id}/discovery-settings", response_model=DiscoverySettingsResponse)
def get_discovery_settings(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """Get discovery keyword settings for an organization."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    
    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found"
        )
    
    # Check access
    if not current_user.is_superuser and current_user.organization_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    return DiscoverySettingsResponse(
        organization_id=org.id,
        commoncrawl_org_name=org.commoncrawl_org_name,
        commoncrawl_keywords=org.commoncrawl_keywords or [],
        sni_keywords=org.sni_keywords or [],
    )


@router.put("/{org_id}/discovery-settings", response_model=DiscoverySettingsResponse)
def update_discovery_settings(
    org_id: int,
    settings: DiscoverySettingsUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """Update discovery keyword settings for an organization."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    
    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found"
        )
    
    # Check access - analysts and admins can update discovery settings
    if not current_user.is_superuser and current_user.organization_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Update fields if provided
    if settings.commoncrawl_org_name is not None:
        org.commoncrawl_org_name = settings.commoncrawl_org_name
    if settings.commoncrawl_keywords is not None:
        org.commoncrawl_keywords = settings.commoncrawl_keywords
    if settings.sni_keywords is not None:
        org.sni_keywords = settings.sni_keywords
    
    db.commit()
    db.refresh(org)
    from app.services.platform_audit import record as audit

    audit("settings.update", user=current_user, organization_id=org_id, target="discovery",
          detail={"changed": settings.model_dump(exclude_none=True)})
    
    return DiscoverySettingsResponse(
        organization_id=org.id,
        commoncrawl_org_name=org.commoncrawl_org_name,
        commoncrawl_keywords=org.commoncrawl_keywords or [],
        sni_keywords=org.sni_keywords or [],
    )


def _check_org_access(db: Session, org_id: int, current_user: User) -> Organization:
    """Return org if exists and user has access."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    if not current_user.is_superuser and current_user.organization_id != org_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
    return org


@router.get("/{org_id}/settings", response_model=Dict[str, Any])
def get_all_project_settings(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get all project settings for an organization (per-org scan/agent config)."""
    _check_org_access(db, org_id, current_user)
    return {
        module: _public_module_config(module, ProjectSettings.get_config(db, org_id, module))
        for module in ALL_MODULES
    }


def _public_module_config(module: str, config: Dict[str, Any]) -> Dict[str, Any]:
    """Notification secrets never leave the server: replace them with flags."""
    if module != MODULE_NOTIFICATIONS:
        return config
    from app.services.chat_notifier import public_config

    return public_config(config)


@router.get("/{org_id}/settings/{module}", response_model=Dict[str, Any])
def get_project_settings_module(
    org_id: int,
    module: str,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get one module's project settings. The ETag header versions the config."""
    _check_org_access(db, org_id, current_user)
    if module not in ALL_MODULES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unknown module: {module}")
    response.headers["ETag"] = ProjectSettings.config_version(db, org_id, module)
    return _public_module_config(module, ProjectSettings.get_config(db, org_id, module))


class ProjectSettingsUpdate(BaseModel):
    config: Dict[str, Any]


@router.put("/{org_id}/settings/{module}", response_model=Dict[str, Any])
def update_project_settings_module(
    org_id: int,
    module: str,
    body: ProjectSettingsUpdate,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    if_match: str | None = Header(default=None),
):
    """Update one module's project settings (partial merge).

    Send the ETag from the last GET as ``If-Match``: if someone else saved
    this module since, the save is refused with 409 instead of overwriting
    their change. Saves without ``If-Match`` keep the old last-write-wins
    behavior.
    """
    _check_org_access(db, org_id, current_user)
    if module not in ALL_MODULES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unknown module: {module}")
    if module == MODULE_NOTIFICATIONS:
        _require_org_admin(current_user, target=module)
        _validate_notifications_config(body.config)
        _validate_bridge_config(db, org_id, body.config)
    if module == "agent" and any(key.startswith(_APPROVAL_POLICY_PREFIXES) for key in body.config):
        # Approval policy decides what the agent may run without a person.
        _require_org_admin(current_user, target="agent.approval_policy")
        reviewer = body.config.get("tool_confirmation_reviewer")
        if reviewer is not None and reviewer not in ("human", "ai"):
            raise HTTPException(status_code=422, detail="tool_confirmation_reviewer must be 'human' or 'ai'")
    if if_match and if_match.strip() != "*":
        current = ProjectSettings.config_version(db, org_id, module, lock=True)
        expected = {tag.strip() for tag in if_match.split(",")}
        if current not in expected and current.strip('"') not in expected:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=("These settings were changed by someone else since you loaded them. "
                        "Your edits were not saved; reload to see the latest values, then "
                        "reapply your changes."),
                headers={"ETag": current},
            )
    ProjectSettings.set_config(db, org_id, module, body.config)
    db.commit()
    from app.services.platform_audit import record as audit

    audit("settings.update", user=current_user, organization_id=org_id, target=module,
          detail={"changed": _public_module_config(module, body.config) if module == MODULE_NOTIFICATIONS
                  else body.config})
    response.headers["ETag"] = ProjectSettings.config_version(db, org_id, module)
    return _public_module_config(module, ProjectSettings.get_config(db, org_id, module))


_APPROVAL_POLICY_PREFIXES = ("tool_confirmation", "ai_reviewer", "agent_autonomous_auto_approve")


def _require_org_admin(user: User, target: str = MODULE_NOTIFICATIONS) -> None:
    if not (getattr(user, "is_superuser", False) or getattr(user, "role", None) == UserRole.ADMIN):
        from app.services.platform_audit import record as audit

        audit("settings.update", user=user, target=target, outcome="denied",
              detail={"reason": "admin role required"})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Only organization admins can change notification settings")


def _validate_notifications_config(config: Dict[str, Any]) -> None:
    from app.services.chat_notifier import SEVERITY_RANK, valid_chat_ids

    if "telegram_chat_ids" in config:
        raw = config["telegram_chat_ids"]
        items = raw if isinstance(raw, list) else str(raw or "").replace(",", " ").split()
        valid = valid_chat_ids(items)
        if len(valid) != len([i for i in items if str(i).strip()]):
            raise HTTPException(status_code=422, detail=(
                "telegram_chat_ids must be numeric chat IDs (groups are negative) or "
                "@channel usernames, at most 10, no duplicates"))
        config["telegram_chat_ids"] = valid
    if "min_severity" in config and str(config["min_severity"]).lower() not in SEVERITY_RANK:
        raise HTTPException(status_code=422, detail="min_severity must be one of "
                            + ", ".join(SEVERITY_RANK))
    from app.services.chat_notifier import (SECRET_KEYS, SLACK_WEBHOOK, encrypt_secret,
                                            valid_emails, webhook_url_refusal)

    for key in [*SECRET_KEYS, "slack_configured", "webhook_configured", "webhook_secret_configured"]:
        config.pop(key, None)  # server-managed; never taken from a client
    for key in ("telegram_enabled", "slack_enabled", "email_enabled", "webhook_enabled",
                "notify_findings", "notify_run_finished", "notify_needs_input"):
        if key in config and not isinstance(config[key], bool):
            raise HTTPException(status_code=422, detail=f"{key} must be true or false")
    if "email_addresses" in config:
        raw = config["email_addresses"]
        items = raw if isinstance(raw, list) else [p for p in re.split(r"[\s,;]+", str(raw or "")) if p]
        valid = valid_emails(items)
        if len(valid) != len([i for i in items if str(i).strip()]):
            raise HTTPException(status_code=422, detail=(
                "email_addresses must be valid addresses, at most 10, no duplicates"))
        config["email_addresses"] = valid
    if "slack_webhook_url" in config:
        url = str(config.pop("slack_webhook_url") or "").strip()
        if url and not SLACK_WEBHOOK.match(url):
            raise HTTPException(status_code=422, detail=(
                "slack_webhook_url must be a Slack incoming webhook (https://hooks.slack.com/services/...)"))
        config["slack_webhook_encrypted"] = encrypt_secret(url) if url else ""
    if "webhook_url" in config:
        url = str(config.pop("webhook_url") or "").strip()
        if url:
            if len(url) > 2000:
                raise HTTPException(status_code=422, detail="webhook_url is too long")
            why = webhook_url_refusal(url)
            if why:
                raise HTTPException(status_code=422, detail=f"webhook_url refused: {why}")
        config["webhook_url_encrypted"] = encrypt_secret(url) if url else ""
    if "webhook_secret" in config:
        secret = str(config.pop("webhook_secret") or "")
        if secret and not 16 <= len(secret) <= 256:
            raise HTTPException(status_code=422, detail="webhook_secret must be 16 to 256 characters")
        config["webhook_secret_encrypted"] = encrypt_secret(secret) if secret else ""


def _validate_bridge_config(db: Session, org_id: int, config: Dict[str, Any]) -> None:
    from app.services.chat_bridge import normalize_bridge_users, valid_chat_refs

    if "bridge_enabled" in config and not isinstance(config["bridge_enabled"], bool):
        raise HTTPException(status_code=422, detail="bridge_enabled must be true or false")
    if "bridge_chats" in config:
        raw = config["bridge_chats"]
        items = raw if isinstance(raw, list) else [p for p in re.split(r"[\s,]+", str(raw or "")) if p]
        valid = valid_chat_refs(items)
        if len(valid) != len([i for i in items if str(i).strip()]):
            raise HTTPException(status_code=422, detail=(
                "bridge_chats must be telegram:<chat ID> or slack:<channel ID>, at most 10, no duplicates"))
        config["bridge_chats"] = valid
    if "bridge_users" in config:
        users, why = normalize_bridge_users(db, org_id, config["bridge_users"])
        if why:
            raise HTTPException(status_code=422, detail=f"bridge_users: {why}")
        config["bridge_users"] = users


@router.post("/{org_id}/notifications/test")
def send_test_notification(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Send a test message to every channel this org enabled; returns per-channel results.

    Telegram results are keyed by chat ID; the others by channel name.
    """
    _check_org_access(db, org_id, current_user)
    _require_org_admin(current_user, target="notifications.test")
    from app.services.chat_notifier import _other_channels, default_notifier, dispatch, valid_chat_ids

    config = ProjectSettings.get_config(db, org_id, MODULE_NOTIFICATIONS)
    test_text = "Judah notifications are connected for this organization."
    telegram_ready = (default_notifier() is not None and bool(config.get("telegram_enabled"))
                      and bool(valid_chat_ids(config.get("telegram_chat_ids"))))
    others = _other_channels(config, "test", test_text, {"organization_id": org_id})
    if not telegram_ready and not others:
        if default_notifier() is None and config.get("telegram_enabled"):
            detail = "TELEGRAM_BOT_TOKEN is not configured on the server"
        else:
            detail = ("No channel can deliver yet: enable Telegram (with chat IDs), Slack, email "
                      "(needs SMTP_HOST on the server) or a webhook first")
        raise HTTPException(status_code=409, detail=detail)
    results = dispatch(org_id, "test", test_text, background=False,
                       config={**config, "notify_test": True}, channels=others,
                       data={"test": True})
    from app.services.platform_audit import record as audit

    audit("notifications.test", user=current_user, organization_id=org_id, target="notifications",
          detail={"results": results or {}})
    return {"results": results or {}}


@router.post("/{org_id}/settings/ensure-defaults")
def ensure_project_settings_defaults(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Ensure all module rows exist for this org with defaults."""
    _check_org_access(db, org_id, current_user)
    ProjectSettings.ensure_defaults(db, org_id)
    return {"status": "ok", "message": "Defaults ensured for all modules"}















