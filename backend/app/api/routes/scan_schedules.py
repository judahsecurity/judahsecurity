"""Scan Schedule API routes for continuous monitoring."""

from typing import List, Optional
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.scan_schedule import ScanSchedule, ScheduleFrequency, CONTINUOUS_SCAN_TYPES, CRITICAL_PORTS, ALL_CRITICAL_PORTS, ICS_OT_PORTS, ALL_ICS_OT_PORTS
from app.models.scan import Scan, ScanStatus
from app.models.asset import Asset, AssetType
from app.models.label import Label
from app.models.user import User
from app.models.netblock import Netblock
from app.schemas.scan_schedule import (
    ScanScheduleCreate,
    ScanScheduleUpdate,
    ScanScheduleResponse,
    ScanScheduleSummary,
    ManualTriggerRequest,
)
from app.api.deps import get_current_active_user, require_analyst
from app.services.scan_guardrails import RulesOfEngagementViolation, validate_rules_of_engagement
from app.services.scan_registry import resolve_scan_type
import ipaddress
import re

router = APIRouter(prefix="/scan-schedules", tags=["Scan Schedules"])


def config_for_new_schedule(scan_type: str, supplied: dict | None) -> dict:
    """Apply current defaults only on creation; retain explicit opt-outs."""
    defaults = CONTINUOUS_SCAN_TYPES[scan_type].get("default_config", {})
    if scan_type in ("tester_process", "agent_run"):
        return {**defaults, **(supplied or {})}
    return supplied or defaults


def validate_agent_run_config(db: Session, organization_id: int, scan_type: str, config: dict | None) -> None:
    """An ``agent_run`` schedule must name a run template of the schedule's organization."""
    if scan_type != "agent_run":
        return
    from app.services.agent import run_templates

    cfg = config or {}
    try:
        template_id = int(cfg.get("run_template_id"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="agent_run schedules need config.run_template_id")
    if run_templates.get(db, organization_id, template_id) is None:
        raise HTTPException(status_code=400, detail="config.run_template_id is not a run template of this organization")
    try:
        max_targets = int(cfg.get("max_targets") or 1)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="config.max_targets must be a number")
    if not 1 <= max_targets <= 10:
        raise HTTPException(status_code=400, detail="config.max_targets must be between 1 and 10")

# Scan types that require IPv4 only (don't support IPv6)
IPV4_ONLY_SCAN_TYPES = [
    "port_scan", "masscan", "critical_ports", 
    "http_probe", "screenshot", "login_portal",
    "nuclei", "nuclei_critical", "nuclei_high", "nuclei_critical_high",
    "nuclei_medium", "nuclei_low_info", "nuclei_ics", "vulnerability", "technology",
    "katana", "paramspider", "waybackurls",
    # ICS/OT scan types
    "ics_ot_ports", "ics_plc_scan", "ics_scada_scan", 
    "ics_building_automation", "ics_full_discovery",
    "logix_runtime_status", "logix_program_inventory",
]


def filter_ipv6_targets(targets: List[str], scan_type: str) -> tuple:
    """
    Filter out IPv6 targets for scan types that don't support them.
    
    Returns: (filtered_targets, ipv6_skipped_count)
    """
    if scan_type not in IPV4_ONLY_SCAN_TYPES:
        return targets, 0
    
    filtered = []
    ipv6_count = 0
    
    for target in targets:
        target = target.strip()
        if not target:
            continue
        
        # Quick check for IPv6 (contains colon but isn't a URL port)
        if ':' in target:
            # IPv6 addresses have multiple colons or are in brackets
            if target.count(':') > 1 or target.startswith('['):
                ipv6_count += 1
                continue
        
        # For CIDRs, check if IPv6
        if '/' in target:
            try:
                network = ipaddress.ip_network(target, strict=False)
                if network.version == 6:
                    ipv6_count += 1
                    continue
            except ValueError:
                pass  # Not a valid CIDR
        
        filtered.append(target)
    
    return filtered, ipv6_count


def check_org_access(user: User, org_id: int) -> bool:
    """Check if user has access to organization."""
    if user.is_superuser:
        return True
    return user.organization_id == org_id


def enforce_rules_of_engagement(db: Session, organization_id: int, targets: List[str], scan_type: str) -> None:
    # s3: every target must be in the organization's approved scope (403
    # naming the host and reason, audited), then the RoE checks below.
    from app.services.target_scope import refuse_unless_in_scope

    refuse_unless_in_scope(db, organization_id=organization_id, targets=targets or [],
                           action="scan_schedule")
    try:
        validate_rules_of_engagement(db, organization_id, targets, scan_type)
    except RulesOfEngagementViolation as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "Rules of Engagement violation", "reason": exc.reason, "rejected_targets": exc.rejected_targets},
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to validate Rules of Engagement; schedule was not changed",
        ) from exc


def calculate_target_stats(targets: List[str]) -> dict:
    """
    Calculate statistics for targets including total IPs from CIDR blocks.
    
    Returns:
        {
            "targets_original": number of target entries,
            "targets_expanded": total number of IPs/hosts,
            "cidr_count": number of CIDR ranges,
            "host_count": number of individual hosts/domains
        }
    """
    total_ips = 0
    cidr_count = 0
    host_count = 0
    
    cidr_pattern = re.compile(r'^[\d.:a-fA-F]+/\d+$')
    
    for target in targets:
        target = target.strip()
        if not target:
            continue
            
        # Check if it's a CIDR notation
        if cidr_pattern.match(target):
            try:
                network = ipaddress.ip_network(target, strict=False)
                total_ips += network.num_addresses
                cidr_count += 1
            except ValueError:
                # Invalid CIDR, count as 1
                total_ips += 1
                host_count += 1
        else:
            # It's a domain, subdomain, or single IP
            total_ips += 1
            host_count += 1
    
    return {
        "targets_original": len(targets),
        "targets_expanded": total_ips,
        "cidr_count": cidr_count,
        "host_count": host_count
    }


@router.get("/scan-types")
def get_available_scan_types():
    """Get available scan types for continuous monitoring."""
    return CONTINUOUS_SCAN_TYPES


@router.get("/critical-ports")
def get_critical_ports():
    """Get the list of critical ports monitored by the system."""
    return {
        "categories": CRITICAL_PORTS,
        "all_ports": ALL_CRITICAL_PORTS,
        "total_count": len(ALL_CRITICAL_PORTS),
        "description": "These ports are monitored for exposure and generate security findings when found open."
    }


@router.get("/ics-ot-ports")
def get_ics_ot_ports():
    """
    Get the list of ICS/OT/SCADA ports monitored by the system.
    
    These are industrial control system ports that should NEVER be exposed
    to untrusted networks. Exposure indicates critical infrastructure risk.
    """
    return {
        "categories": ICS_OT_PORTS,
        "all_ports": ALL_ICS_OT_PORTS,
        "total_count": len(ALL_ICS_OT_PORTS),
        "description": "Industrial Control System and Operational Technology ports. Exposure is a CRITICAL finding.",
        "compliance_frameworks": [
            "NERC CIP (Power Grid)",
            "IEC 62443 (Industrial Automation)",
            "NIST SP 800-82 (ICS Security)",
            "TSA Security Directive (Pipelines)",
        ],
        "port_details": {
            "102": "Siemens S7comm (Stuxnet targeted)",
            "502": "Modbus/TCP (No authentication)",
            "20000": "DNP3 (SCADA/Utilities)",
            "44818": "EtherNet/IP (Rockwell/Allen-Bradley)",
            "47808": "BACnet (Building Automation)",
            "2404": "IEC 60870-5-104 (Power Grid)",
            "4840": "OPC UA (Industrial Data)",
            "9600": "OMRON FINS",
            "5007": "Mitsubishi MELSEC",
        }
    }


@router.get("/", response_model=List[ScanScheduleResponse])
def list_scan_schedules(
    organization_id: Optional[int] = None,
    scan_type: Optional[str] = None,
    is_enabled: Optional[bool] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """List scan schedules with filtering options."""
    query = db.query(ScanSchedule)
    
    # Organization filter
    if current_user.is_superuser:
        if organization_id:
            query = query.filter(ScanSchedule.organization_id == organization_id)
    else:
        if not current_user.organization_id:
            return []
        query = query.filter(ScanSchedule.organization_id == current_user.organization_id)
    
    if scan_type:
        query = query.filter(ScanSchedule.scan_type == scan_type)
    if is_enabled is not None:
        query = query.filter(ScanSchedule.is_enabled == is_enabled)
    
    schedules = query.order_by(ScanSchedule.created_at.desc()).offset(skip).limit(limit).all()
    return schedules


@router.get("/summary", response_model=ScanScheduleSummary)
def get_schedules_summary(
    organization_id: Optional[int] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get summary statistics for scan schedules."""
    query = db.query(ScanSchedule)
    
    if organization_id:
        if not check_org_access(current_user, organization_id):
            raise HTTPException(status_code=403, detail="Access denied")
        query = query.filter(ScanSchedule.organization_id == organization_id)
    elif current_user.organization_id:
        query = query.filter(ScanSchedule.organization_id == current_user.organization_id)
    
    schedules = query.all()
    
    enabled = [s for s in schedules if s.is_enabled]
    
    # Group by type
    by_type = {}
    for s in schedules:
        by_type[s.scan_type] = by_type.get(s.scan_type, 0) + 1
    
    # Group by frequency
    by_freq = {}
    for s in schedules:
        by_freq[s.frequency.value] = by_freq.get(s.frequency.value, 0) + 1
    
    # Get upcoming scans (next 24 hours)
    now = datetime.now(timezone.utc)
    upcoming = []
    for s in enabled:
        if s.next_run_at and s.next_run_at > now:
            upcoming.append({
                "id": s.id,
                "name": s.name,
                "scan_type": s.scan_type,
                "next_run_at": s.next_run_at.isoformat(),
            })
    
    upcoming.sort(key=lambda x: x["next_run_at"])
    
    return {
        "total_schedules": len(schedules),
        "enabled_schedules": len(enabled),
        "disabled_schedules": len(schedules) - len(enabled),
        "schedules_by_type": by_type,
        "schedules_by_frequency": by_freq,
        "upcoming_scans": upcoming[:10],
    }


@router.post("/", response_model=ScanScheduleResponse, status_code=status.HTTP_201_CREATED)
def create_scan_schedule(
    schedule_data: ScanScheduleCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Create a new scan schedule for continuous monitoring."""
    if not check_org_access(current_user, schedule_data.organization_id):
        raise HTTPException(status_code=403, detail="Access denied to this organization")
    
    # Validate scan type
    if schedule_data.scan_type not in CONTINUOUS_SCAN_TYPES:
        valid_types = list(CONTINUOUS_SCAN_TYPES.keys())
        raise HTTPException(
            status_code=400,
            detail=f"Invalid scan type. Valid types: {valid_types}"
        )

    enforce_rules_of_engagement(db, schedule_data.organization_id, schedule_data.targets or [], schedule_data.scan_type)
    validate_agent_run_config(db, schedule_data.organization_id, schedule_data.scan_type,
                              config_for_new_schedule(schedule_data.scan_type, schedule_data.config))
    
    schedule = ScanSchedule(
        name=schedule_data.name,
        description=schedule_data.description,
        organization_id=schedule_data.organization_id,
        scan_type=schedule_data.scan_type,
        targets=schedule_data.targets,
        label_ids=schedule_data.label_ids,
        match_all_labels=schedule_data.match_all_labels,
        config=config_for_new_schedule(schedule_data.scan_type, schedule_data.config),
        frequency=schedule_data.frequency,
        run_at_hour=schedule_data.run_at_hour,
        run_on_day=schedule_data.run_on_day,
        cron_expression=schedule_data.cron_expression,
        timezone=schedule_data.timezone,
        is_enabled=schedule_data.is_enabled,
        notify_on_completion=schedule_data.notify_on_completion,
        notify_on_findings=schedule_data.notify_on_findings,
        notification_emails=schedule_data.notification_emails,
        created_by=current_user.username,
    )
    
    # Calculate next run time
    try:
        schedule.next_run_at = schedule.calculate_next_run()
    except (ValueError, ImportError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    from app.services.schedule_scope import clear_after_update

    clear_after_update(schedule)  # m3: the targets passed the scope check above
    
    db.add(schedule)
    db.commit()
    db.refresh(schedule)
    
    return schedule


@router.get("/{schedule_id}", response_model=ScanScheduleResponse)
def get_scan_schedule(
    schedule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get a single scan schedule by ID."""
    schedule = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    if not check_org_access(current_user, schedule.organization_id):
        raise HTTPException(status_code=403, detail="Access denied")
    
    return schedule


@router.put("/{schedule_id}", response_model=ScanScheduleResponse)
def update_scan_schedule(
    schedule_id: int,
    schedule_data: ScanScheduleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Update a scan schedule."""
    schedule = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    if not check_org_access(current_user, schedule.organization_id):
        raise HTTPException(status_code=403, detail="Access denied")
    
    # Update fields
    update_data = schedule_data.model_dump(exclude_unset=True)
    effective_scan_type = update_data.get("scan_type", schedule.scan_type)
    if effective_scan_type not in CONTINUOUS_SCAN_TYPES:
        raise HTTPException(status_code=400, detail=f"Invalid scan type '{effective_scan_type}'")
    effective_targets = update_data.get("targets", schedule.targets) or []
    enforce_rules_of_engagement(db, schedule.organization_id, effective_targets, effective_scan_type)
    validate_agent_run_config(db, schedule.organization_id, effective_scan_type,
                              update_data.get("config", schedule.config))
    effective_frequency = update_data.get("frequency", schedule.frequency)
    effective_day = update_data.get("run_on_day", schedule.run_on_day)
    effective_cron = update_data.get("cron_expression", schedule.cron_expression)
    if effective_frequency == ScheduleFrequency.WEEKLY and effective_day is not None and effective_day > 6:
        raise HTTPException(status_code=400, detail="Weekly run_on_day must be between 0 and 6")
    if effective_frequency == ScheduleFrequency.MONTHLY and effective_day == 0:
        raise HTTPException(status_code=400, detail="Monthly run_on_day must be between 1 and 31")
    if effective_frequency == ScheduleFrequency.CUSTOM and not effective_cron:
        raise HTTPException(status_code=400, detail="Custom schedules require a cron_expression")
    for field, value in update_data.items():
        setattr(schedule, field, value)
    if "targets" in update_data or schedule.targets:
        from app.services.schedule_scope import clear_after_update

        clear_after_update(schedule)  # m3: the static targets passed the scope check
    
    # Recalculate next run if frequency changed
    if any(f in update_data for f in ['frequency', 'run_at_hour', 'run_on_day', 'timezone', 'cron_expression']):
        try:
            schedule.next_run_at = schedule.calculate_next_run()
        except (ValueError, ImportError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    
    db.commit()
    db.refresh(schedule)
    
    return schedule


@router.delete("/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan_schedule(
    schedule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Delete a scan schedule."""
    schedule = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    if not check_org_access(current_user, schedule.organization_id):
        raise HTTPException(status_code=403, detail="Access denied")
    
    db.delete(schedule)
    db.commit()


@router.post("/{schedule_id}/toggle", response_model=ScanScheduleResponse)
def toggle_schedule(
    schedule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Enable or disable a scan schedule."""
    schedule = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    if not check_org_access(current_user, schedule.organization_id):
        raise HTTPException(status_code=403, detail="Access denied")
    
    schedule.is_enabled = not schedule.is_enabled
    
    if schedule.is_enabled:
        schedule.next_run_at = schedule.calculate_next_run()
        schedule.consecutive_failures = 0
        schedule.last_error = None
    
    db.commit()
    db.refresh(schedule)
    
    return schedule


@router.post("/{schedule_id}/trigger", response_model=dict)
def trigger_scheduled_scan(
    schedule_id: int,
    request: Optional[ManualTriggerRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Manually trigger a scheduled scan immediately."""
    schedule = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    if not check_org_access(current_user, schedule.organization_id):
        raise HTTPException(status_code=403, detail="Access denied")
    
    # Build targets from various sources
    targets = []
    
    # 1. Check for override targets from manual trigger
    if request and request.override_targets:
        targets = request.override_targets
    
    # 2. Check for explicit targets on the schedule
    elif schedule.targets:
        targets = schedule.targets
    
    # 3. Check for label-based targeting
    elif schedule.label_ids:
        query = db.query(Asset).filter(
            Asset.organization_id == schedule.organization_id,
            Asset.in_scope == True
        )
        
        if schedule.match_all_labels:
            for label_id in schedule.label_ids:
                query = query.filter(Asset.labels.any(Label.id == label_id))
        else:
            query = query.filter(Asset.labels.any(Label.id.in_(schedule.label_ids)))
        
        assets = query.distinct().all()
        targets = [a.value for a in assets]
    
    # 4. If no explicit targets, use ALL in-scope assets and netblocks for the organization
    else:
        # Domain-oriented scans (subdomain enumeration, domain discovery) only
        # make sense against domain assets — skip IPs / netblocks.
        domain_scoped = schedule.scan_type in ("subdomain_enum", "discovery", "full_discovery")
        if domain_scoped:
            asset_type_filter = [AssetType.DOMAIN, AssetType.SUBDOMAIN]
        else:
            asset_type_filter = [
                AssetType.DOMAIN,
                AssetType.SUBDOMAIN,
                AssetType.IP_ADDRESS,
                AssetType.IP_RANGE,
            ]

        assets = db.query(Asset).filter(
            Asset.organization_id == schedule.organization_id,
            Asset.in_scope == True,
            Asset.asset_type.in_(asset_type_filter)
        ).all()

        # Get all in-scope netblocks (CIDR ranges from WhoisXML, etc.) — not for
        # domain-oriented scans.
        netblocks = [] if domain_scoped else db.query(Netblock).filter(
            Netblock.organization_id == schedule.organization_id,
            Netblock.in_scope == True
        ).all()
        
        # Collect targets
        asset_targets = [a.value for a in assets]
        
        # Add CIDR notations from netblocks
        netblock_targets = []
        for nb in netblocks:
            if nb.cidr_notation:
                # Handle multiple CIDRs (semicolon or comma-separated)
                for sep in [';', ',']:
                    if sep in nb.cidr_notation:
                        cidrs = [c.strip() for c in nb.cidr_notation.split(sep) if c.strip()]
                        netblock_targets.extend(cidrs)
                        break
                else:
                    netblock_targets.append(nb.cidr_notation.strip())
        
        # Combine and deduplicate
        targets = list(set(asset_targets + netblock_targets))
    
    # Filter out IPv6 targets for scan types that don't support them
    targets, ipv6_skipped = filter_ipv6_targets(targets, schedule.scan_type)
    
    if not targets:
        if ipv6_skipped > 0:
            raise HTTPException(
                status_code=400,
                detail=f"No valid targets after filtering {ipv6_skipped} IPv6 addresses (IPv6 not supported for {schedule.scan_type})"
            )
        raise HTTPException(
            status_code=400,
            detail="No targets found for this schedule. Run discovery first to populate assets and netblocks."
        )
    
    try:
        scan_type = resolve_scan_type(schedule.scan_type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    enforce_rules_of_engagement(db, schedule.organization_id, targets, scan_type.value)
    
    # Build config — merge profile defaults so ICS NSE/ports survive thin configs
    profile_defaults = CONTINUOUS_SCAN_TYPES.get(schedule.scan_type, {}).get("default_config", {})
    config = {
        **profile_defaults,
        **(schedule.config or {}),
        **(request.override_config if request and request.override_config else {}),
        "triggered_by_schedule": schedule.id,
        "schedule_name": schedule.name,
        "schedule_scan_type": schedule.scan_type,
    }
    
    # For critical_ports scans, use masscan for speed on CIDR blocks
    if schedule.scan_type == "critical_ports":
        config["ports"] = ",".join(str(p) for p in ALL_CRITICAL_PORTS)
        config["generate_findings"] = True
        config["scanner"] = config.get("scanner", "masscan")  # Masscan is faster for CIDR blocks
        config["rate"] = config.get("rate", 10000)  # 10k packets/sec default

    ics_port_types = {
        "ics_ot_ports", "ics_plc_scan", "ics_scada_scan",
        "ics_building_automation", "ics_full_discovery",
    }
    if schedule.scan_type in ics_port_types:
        config["generate_findings"] = True
        if schedule.scan_type in ("ics_ot_ports", "ics_full_discovery"):
            config["ports"] = config.get("ports") or ",".join(str(p) for p in ALL_ICS_OT_PORTS)
        if schedule.scan_type == "ics_ot_ports":
            config["scanner"] = config.get("scanner", "masscan")
            config["rate"] = config.get("rate", 5000)
        elif schedule.scan_type == "ics_full_discovery":
            config["scanner"] = config.get("scanner", "nmap")
            config["rate"] = config.get("rate", 500)
            config["run_nuclei"] = config.get("run_nuclei", True)
            if not config.get("nuclei_tags") and not config.get("tags"):
                config["nuclei_tags"] = ["ics", "scada"]
    
    # Calculate target statistics (total IPs from CIDRs, etc.)
    target_stats = calculate_target_stats(targets)
    target_stats["ipv6_skipped"] = ipv6_skipped
    config["target_stats"] = target_stats
    
    scan = Scan(
        name=f"{schedule.name} - Manual Trigger",
        scan_type=scan_type,
        organization_id=schedule.organization_id,
        targets=targets,
        config=config,
        started_by=current_user.username,
        status=ScanStatus.PENDING,
        # Pre-populate results with target stats for immediate display
        results={
            "targets_original": target_stats["targets_original"],
            "targets_expanded": target_stats["targets_expanded"],
            "cidr_count": target_stats["cidr_count"],
            "host_count": target_stats["host_count"],
            "ipv6_skipped": ipv6_skipped,
        }
    )
    
    db.add(scan)
    
    # Update schedule
    schedule.last_run_at = datetime.now(timezone.utc)
    schedule.run_count += 1
    
    db.commit()
    db.refresh(scan)
    
    # Build message with IPv6 info if any were skipped
    message = f"Scan '{scan.name}' created with {target_stats['targets_expanded']:,} IPs from {target_stats['targets_original']} targets"
    if ipv6_skipped > 0:
        message += f" ({ipv6_skipped} IPv6 targets skipped)"
    
    return {
        "success": True,
        "scan_id": scan.id,
        "targets_count": target_stats["targets_original"],
        "total_ips": target_stats["targets_expanded"],
        "cidr_count": target_stats["cidr_count"],
        "host_count": target_stats["host_count"],
        "ipv6_skipped": ipv6_skipped,
        "message": message,
    }


@router.get("/{schedule_id}/history")
def get_schedule_history(
    schedule_id: int,
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get scan history for a schedule."""
    schedule = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    if not check_org_access(current_user, schedule.organization_id):
        raise HTTPException(status_code=403, detail="Access denied")
    
    # Get scans triggered by this schedule
    # Use PostgreSQL JSONB ->> operator for text extraction
    from sqlalchemy import cast, String
    scans = db.query(Scan).filter(
        Scan.organization_id == schedule.organization_id,
        cast(Scan.config["triggered_by_schedule"], String) == str(schedule_id)
    ).order_by(Scan.created_at.desc()).limit(limit).all()
    
    return {
        "schedule_id": schedule_id,
        "schedule_name": schedule.name,
        "total_runs": schedule.run_count,
        "scans": [
            {
                "id": s.id,
                "name": s.name,
                "status": s.status.value,
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "completed_at": s.completed_at.isoformat() if s.completed_at else None,
                "assets_discovered": s.assets_discovered,
                "vulnerabilities_found": s.vulnerabilities_found,
            }
            for s in scans
        ]
    }


@router.get("/{schedule_id}/autonomy-work")
def get_schedule_autonomy_work(
    schedule_id: int,
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Show bounded progress and outcome counts without prompts or raw evidence."""
    from app.models.agent_autonomy_work import AgentAutonomyWork, AgentRunSnapshot

    schedule = db.get(ScanSchedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    if not check_org_access(current_user, schedule.organization_id):
        raise HTTPException(status_code=403, detail="Access denied")
    rows = db.query(AgentAutonomyWork).filter(
        AgentAutonomyWork.schedule_id == schedule_id,
        AgentAutonomyWork.organization_id == schedule.organization_id,
    ).order_by(AgentAutonomyWork.created_at.desc()).limit(limit).all()
    items = []
    for row in rows:
        snapshot = db.get(AgentRunSnapshot, row.session_id)
        if snapshot is not None and snapshot.organization_id != row.organization_id:
            snapshot = None  # sec2: another organization's snapshot under the same id
        brain = ((snapshot.payload or {}).get("engagement_brain") or {}) if snapshot else {}
        hypotheses = brain.get("hypotheses") or []
        receipts = {
            str(receipt.get("candidate_id") or ""): receipt
            for receipt in (brain.get("verification_receipts") or {}).values()
            if isinstance(receipt, dict)
        }
        verified = sum(
            1 for candidate in (brain.get("candidates") or [])
            if isinstance(candidate, dict) and candidate.get("status") == "confirmed"
            and (receipt := receipts.get(str(candidate.get("id") or "")))
            and receipt.get("verdict") == "confirmed"
            and receipt.get("run_id") == candidate.get("verifier_run_id")
            and receipt.get("revision") == candidate.get("revision")
            and receipt.get("nonce") == candidate.get("nonce")
            and receipt.get("nonce_observed") is True
            and bool(receipt.get("evidence_ids"))
        )
        items.append({
            "id": row.id,
            "target": row.target,
            "session_id": row.session_id,
            "status": row.status,
            "turns": row.turns,
            "max_turns": row.max_turns,
            "spent_usd": row.spent_usd,
            "price_limit_usd": row.price_limit_usd,
            "recon_leads": len(brain.get("recon_observations") or []),
            "open_hypotheses": sum(
                1 for hyp in hypotheses if isinstance(hyp, dict)
                and hyp.get("status") in {"open", "in_progress"}
            ),
            "verified_candidates": verified,
            "stop_reason": row.stop_reason,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        })
    return {"schedule_id": schedule_id, "work": items}


@router.get("/{schedule_id}/autonomy-work/{work_id}/timeline")
def get_schedule_autonomy_timeline(
    schedule_id: int,
    work_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """One redacted observation-to-verdict view for an authorized operator."""
    from app.models.agent_autonomy_work import AgentAutonomyWork, AgentRunSnapshot
    from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger
    from app.services.agent.autonomy_timeline import build_timeline

    schedule = db.get(ScanSchedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    if not check_org_access(current_user, schedule.organization_id):
        raise HTTPException(status_code=403, detail="Access denied")
    work = db.get(AgentAutonomyWork, work_id)
    if not work or work.schedule_id != schedule_id or work.organization_id != schedule.organization_id:
        raise HTTPException(status_code=404, detail="Work item not found")
    saved = db.get(AgentRunSnapshot, work.session_id)
    snapshot = saved.payload if saved and saved.organization_id == work.organization_id else {}
    runs = db.query(AgentRunLedger).filter(
        AgentRunLedger.session_id == work.session_id,
        AgentRunLedger.organization_id == work.organization_id,
    ).order_by(AgentRunLedger.started_at).limit(20).all()
    run_ids = [run.id for run in runs]
    actions = db.query(AgentActionReceipt).filter(
        AgentActionReceipt.run_id.in_(run_ids),
    ).order_by(AgentActionReceipt.id).limit(1000).all() if run_ids else []
    coverage = db.query(AgentHypothesisCoverage).filter(
        AgentHypothesisCoverage.run_id.in_(run_ids),
    ).limit(500).all() if run_ids else []
    return build_timeline(work, snapshot, runs, actions, coverage)


# ---------------------------------------------------------------- E65 rerun


class RerunBody(BaseModel):
    acknowledge_reconciliation: bool = False
    extra_turns: int = Field(1, ge=1, le=4)


def _schedule_for_rerun(db: Session, schedule_id: int, user: User) -> ScanSchedule:
    schedule = db.get(ScanSchedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    if not check_org_access(user, schedule.organization_id):
        raise HTTPException(status_code=403, detail="Access denied")
    return schedule


@router.post("/{schedule_id}/autonomy-work/{work_id}/rerun")
def rerun_autonomy_work(
    schedule_id: int,
    work_id: str,
    body: Optional[RerunBody] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Queue one blocked scheduled-assessment work item again (E65)."""
    from app.models.agent_autonomy_work import AgentAutonomyWork
    from app.services import platform_audit
    from app.services.agent.durable_hunt import RerunRefused, rerun_blocked

    schedule = _schedule_for_rerun(db, schedule_id, current_user)
    work = db.get(AgentAutonomyWork, work_id)
    if not work or work.schedule_id != schedule_id or work.organization_id != schedule.organization_id:
        raise HTTPException(status_code=404, detail="Work item not found")
    body = body or RerunBody()
    ack, extra = body.acknowledge_reconciliation, body.extra_turns
    try:
        out = rerun_blocked(db, work, acknowledge_reconciliation=ack, extra_turns=extra)
    except RerunRefused as exc:
        db.rollback()
        platform_audit.record("agent.autonomy.rerun_refused", user=current_user,
                              organization_id=schedule.organization_id, target=work.target,
                              outcome="denied",
                              detail={"schedule_id": schedule_id, "work_id": work_id, "reason": str(exc)})
        raise HTTPException(status_code=409, detail=str(exc))
    platform_audit.record("agent.autonomy.rerun", user=current_user,
                          organization_id=schedule.organization_id, target=work.target,
                          detail={"schedule_id": schedule_id, "work_id": work_id,
                                  "acknowledged_reconciliation": ack, **out["previous"]})
    return out


@router.post("/{schedule_id}/autonomy-work/rerun-blocked")
def rerun_blocked_autonomy_work(
    schedule_id: int,
    body: Optional[RerunBody] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Queue every blocked work item of a schedule again (one per target).
    Items blocked for reconciliation are skipped unless acknowledged."""
    from app.models.agent_autonomy_work import AgentAutonomyWork
    from app.services import platform_audit
    from app.services.agent.durable_hunt import RerunRefused, rerun_blocked

    schedule = _schedule_for_rerun(db, schedule_id, current_user)
    body = body or RerunBody()
    ack, extra = body.acknowledge_reconciliation, body.extra_turns
    rows = db.query(AgentAutonomyWork).filter(
        AgentAutonomyWork.schedule_id == schedule_id,
        AgentAutonomyWork.organization_id == schedule.organization_id,
        AgentAutonomyWork.status == "blocked",
    ).order_by(AgentAutonomyWork.updated_at.desc()).limit(100).all()
    rerun, skipped = [], []
    for row in rows:
        try:
            out = rerun_blocked(db, row, acknowledge_reconciliation=ack, extra_turns=extra)
        except RerunRefused as exc:
            db.rollback()
            skipped.append({"id": row.id, "target": row.target, "reason": str(exc)})
            continue
        rerun.append(out)
    platform_audit.record("agent.autonomy.rerun_blocked", user=current_user,
                          organization_id=schedule.organization_id, target=f"schedule {schedule_id}",
                          detail={"schedule_id": schedule_id, "rerun": [r["id"] for r in rerun],
                                  "skipped": len(skipped), "acknowledged_reconciliation": ack})
    return {"rerun": rerun, "skipped": skipped}
