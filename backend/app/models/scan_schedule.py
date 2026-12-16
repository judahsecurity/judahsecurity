"""Scan Schedule model for continuous monitoring."""

import enum
import calendar
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Enum, ForeignKey, Text, JSON
from sqlalchemy.orm import relationship

from app.db.database import Base


class ScheduleFrequency(str, enum.Enum):
    """Frequency for scheduled scans."""
    EVERY_15_MINUTES = "every_15_minutes"
    EVERY_30_MINUTES = "every_30_minutes"
    HOURLY = "hourly"
    EVERY_2_HOURS = "every_2_hours"
    EVERY_4_HOURS = "every_4_hours"
    EVERY_6_HOURS = "every_6_hours"
    EVERY_12_HOURS = "every_12_hours"
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    CUSTOM = "custom"


class ScanSchedule(Base):
    """Model for scheduling automated scans."""
    
    __tablename__ = "scan_schedules"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    
    # Organization
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    organization = relationship("Organization", backref="scan_schedules")
    
    # Scan configuration
    scan_type = Column(String(50), nullable=False)  # nuclei, port_scan, discovery, masscan
    targets = Column(JSON, default=list)  # Static list of targets
    label_ids = Column(JSON, default=list)  # Labels to use for dynamic targeting
    match_all_labels = Column(Boolean, default=False)
    config = Column(JSON, default=dict)  # Additional scan configuration
    
    # Schedule settings
    frequency = Column(Enum(ScheduleFrequency), default=ScheduleFrequency.DAILY)
    cron_expression = Column(String(100), nullable=True)  # For custom schedules
    run_at_hour = Column(Integer, default=2)  # Hour of day (0-23) for daily/weekly/monthly
    run_on_day = Column(Integer, nullable=True)  # Day of week (0-6) for weekly, day of month (1-31) for monthly
    timezone = Column(String(50), default="UTC")
    
    # State
    is_enabled = Column(Boolean, default=True, index=True)
    last_run_at = Column(DateTime, nullable=True)
    next_run_at = Column(DateTime, nullable=True)
    last_scan_id = Column(Integer, ForeignKey("scans.id"), nullable=True)
    run_count = Column(Integer, default=0)
    
    # Error tracking
    consecutive_failures = Column(Integer, default=0)
    last_error = Column(Text, nullable=True)
    
    # m3: organization-scope check of the targets (schedule_scope.py):
    # ok | partial (some skipped at the last fire) | failed_scope (all refused
    # at the last fire) | flagged (startup check found out-of-scope targets).
    scope_status = Column(String(32), nullable=True)
    scope_refusals = Column(JSON, default=list)  # [{"target", "reason"}]
    scope_checked_at = Column(DateTime, nullable=True)

    # Notifications
    notify_on_completion = Column(Boolean, default=False)
    notify_on_findings = Column(Boolean, default=True)
    notification_emails = Column(JSON, default=list)
    
    # Timestamps
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))
    created_by = Column(String(100), nullable=True)
    
    def __repr__(self):
        return f"<ScanSchedule(id={self.id}, name='{self.name}', freq={self.frequency.value})>"
    
    def calculate_next_run(self, now: datetime | None = None):
        """Calculate the next UTC run time using the schedule's local timezone."""
        from datetime import timedelta
        now_utc = now or datetime.now(timezone.utc)
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        try:
            schedule_tz = ZoneInfo(self.timezone or "UTC")
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"Unknown schedule timezone '{self.timezone}'") from exc
        local_now = now_utc.astimezone(schedule_tz)
        
        if self.frequency == ScheduleFrequency.EVERY_15_MINUTES:
            # Next 15-minute mark
            minutes = (local_now.minute // 15 + 1) * 15
            if minutes >= 60:
                next_run = local_now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
            else:
                next_run = local_now.replace(minute=minutes, second=0, microsecond=0)
        elif self.frequency == ScheduleFrequency.EVERY_30_MINUTES:
            # Next 30-minute mark
            if local_now.minute < 30:
                next_run = local_now.replace(minute=30, second=0, microsecond=0)
            else:
                next_run = local_now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
        elif self.frequency == ScheduleFrequency.HOURLY:
            next_run = local_now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
        elif self.frequency == ScheduleFrequency.EVERY_2_HOURS:
            next_hour = ((local_now.hour // 2) + 1) * 2
            if next_hour >= 24:
                next_run = local_now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
            else:
                next_run = local_now.replace(hour=next_hour, minute=0, second=0, microsecond=0)
        elif self.frequency == ScheduleFrequency.EVERY_4_HOURS:
            next_hour = ((local_now.hour // 4) + 1) * 4
            if next_hour >= 24:
                next_run = local_now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
            else:
                next_run = local_now.replace(hour=next_hour, minute=0, second=0, microsecond=0)
        elif self.frequency == ScheduleFrequency.EVERY_6_HOURS:
            next_hour = ((local_now.hour // 6) + 1) * 6
            if next_hour >= 24:
                next_run = local_now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
            else:
                next_run = local_now.replace(hour=next_hour, minute=0, second=0, microsecond=0)
        elif self.frequency == ScheduleFrequency.EVERY_12_HOURS:
            if local_now.hour < 12:
                next_run = local_now.replace(hour=12, minute=0, second=0, microsecond=0)
            else:
                next_run = local_now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
        elif self.frequency == ScheduleFrequency.DAILY:
            next_run = local_now.replace(hour=self.run_at_hour, minute=0, second=0, microsecond=0)
            if next_run <= local_now:
                next_run += timedelta(days=1)
        elif self.frequency == ScheduleFrequency.WEEKLY:
            run_on_day = self.run_on_day if self.run_on_day is not None else 0
            if not 0 <= run_on_day <= 6:
                raise ValueError("Weekly run_on_day must be between 0 and 6")
            days_ahead = (run_on_day - local_now.weekday()) % 7
            next_run = local_now.replace(hour=self.run_at_hour, minute=0, second=0, microsecond=0) + timedelta(days=days_ahead)
            if next_run <= local_now:
                next_run += timedelta(days=7)
        elif self.frequency == ScheduleFrequency.MONTHLY:
            requested_day = self.run_on_day or 1
            if not 1 <= requested_day <= 31:
                raise ValueError("Monthly run_on_day must be between 1 and 31")
            def monthly_candidate(year: int, month: int) -> datetime:
                day = min(requested_day, calendar.monthrange(year, month)[1])
                return local_now.replace(year=year, month=month, day=day, hour=self.run_at_hour, minute=0, second=0, microsecond=0)
            next_run = monthly_candidate(local_now.year, local_now.month)
            if next_run <= local_now:
                next_run = monthly_candidate(local_now.year + (local_now.month == 12), 1 if local_now.month == 12 else local_now.month + 1)
        else:
            if not self.cron_expression:
                raise ValueError("Custom schedules require a cron_expression")
            from croniter import croniter
            next_run = croniter(self.cron_expression, local_now).get_next(datetime)
        
        return next_run.astimezone(timezone.utc)


# Critical ports that should be monitored for exposure
CRITICAL_PORTS = {
    # Remote Access - High value targets
    "remote_access": [22, 23, 3389, 5900, 5901, 5902, 5903, 512, 513, 514],
    # Databases - Data exposure risk
    "databases": [3306, 5432, 1433, 1434, 1521, 27017, 27018, 6379, 9200, 9300, 5984, 11211],
    # File Sharing - Ransomware vectors
    "file_sharing": [21, 69, 445, 139, 2049],
    # Container/Orchestration - Host takeover
    "container": [2375, 2376, 6443, 10250],
    # Management
    "management": [161, 162, 389, 636, 88],
    # Email
    "email": [25, 110, 143],
    # Web (for service detection)
    "web": [80, 443, 8080, 8000, 8443, 8888, 3000],
}

# ICS/OT/SCADA ports for industrial control system monitoring
ICS_OT_PORTS = {
    # PLC Protocols - Direct control of industrial equipment
    "plc_protocols": [
        102,    # Siemens S7comm (ISO-TSAP) - Stuxnet targeted
        502,    # Modbus/TCP - Most common ICS protocol
        44818,  # EtherNet/IP (Rockwell/Allen-Bradley)
        2222,   # EtherNet/IP I/O implicit messaging
        9600,   # OMRON FINS
        5007,   # Mitsubishi MELSEC-Q
        18245, 18246,  # GE SRTP
        2455,   # Codesys
    ],
    # SCADA/Utilities - Critical infrastructure
    "scada_utilities": [
        20000,  # DNP3 - Used in power grids, water systems
        2404,   # IEC 60870-5-104 - Power grid telecontrol
        4000,   # Emerson ROC - Oil & gas pipelines
        4911,   # Niagara Fox/Tridium - Smart grid
    ],
    # Building Automation - HVAC, access control
    "building_automation": [
        47808,  # BACnet - Building automation
        1911, 1962,  # Niagara Fox - Building management
        789,    # Red Lion Crimson - HMI
    ],
    # Industrial Automation
    "industrial_automation": [
        4840,   # OPC UA - Industrial data exchange
        1089, 1090, 1091,  # Foundation Fieldbus HSE
        5094, 5095,  # HART-IP - Field devices
        34962, 34963, 34964,  # PROFINET
        2000,   # MMS (Manufacturing Message Specification)
    ],
    # HMI/SCADA Servers
    "hmi_scada_servers": [
        1433,   # Historian databases (SQL Server)
        4712,   # ABB TDC
        5450,   # OSIsoft PI
        11234,  # Inductive Automation Ignition
        8088,   # Ignition web interface
        62900,  # GE iFIX
        502,    # Modbus gateway (secondary)
    ],
    # Remote Access to OT
    "ot_remote_access": [
        5900, 5901,  # VNC to HMI
        3389,   # RDP to engineering workstations
        22,     # SSH to embedded devices
        23,     # Telnet (legacy ICS)
        4911,   # Niagara
    ],
}

# All ICS/OT ports flattened
ALL_ICS_OT_PORTS = sorted(set(
    port for ports in ICS_OT_PORTS.values() for port in ports
))

# Flatten all critical ports for quick scanning
ALL_CRITICAL_PORTS = sorted(set(
    port for ports in CRITICAL_PORTS.values() for port in ports
))


# Tool-specific scan types for continuous monitoring
CONTINUOUS_SCAN_TYPES = {
    "critical_ports": {
        "name": "Critical Port Monitoring",
        "description": "Monitor for exposed critical ports (databases, remote access, file sharing, containers) using high-speed masscan. Generates security findings for exposed services.",
        "default_config": {
            "ports": ",".join(str(p) for p in ALL_CRITICAL_PORTS),
            "scanner": "masscan",  # Masscan is faster for CIDR blocks
            "rate": 10000,  # 10k packets/sec - fast but safe for most networks
            "service_detection": True,
            "generate_findings": True,
            "alert_on_new": True,
        }
    },
    "masscan": {
        "name": "Masscan Port Scan",
        "description": "High-speed port scanning using masscan",
        "default_config": {
            "rate": 1000,  # packets per second
            "ports": "1-65535",
            "timeout": 5,
        }
    },
    "nuclei": {
        "name": "Nuclei Vulnerability Scan (All Severities)",
        "description": "Full template-based vulnerability scanning - all severity levels. Can take a long time for large targets.",
        "default_config": {
            "severity": ["critical", "high", "medium", "low", "info"],
            "rate_limit": 150,
            "timeout": 10,
        }
    },
    "nuclei_critical": {
        "name": "Nuclei - Critical Only",
        "description": "Fast scan for critical vulnerabilities only. Runs quickly, catches the most severe issues.",
        "default_config": {
            "severity": ["critical"],
            "rate_limit": 150,
            "timeout": 10,
        },
        "recommended_frequency": "daily",
    },
    "nuclei_high": {
        "name": "Nuclei - High Severity",
        "description": "Scan for high severity vulnerabilities. Runs faster than full scan.",
        "default_config": {
            "severity": ["high"],
            "rate_limit": 150,
            "timeout": 10,
        },
        "recommended_frequency": "daily",
    },
    "nuclei_critical_high": {
        "name": "Nuclei - Critical & High",
        "description": "Scan for critical and high severity vulnerabilities. Best balance of speed and coverage.",
        "default_config": {
            "severity": ["critical", "high"],
            "rate_limit": 150,
            "timeout": 10,
        },
        "recommended_frequency": "daily",
    },
    "nuclei_medium": {
        "name": "Nuclei - Medium Severity",
        "description": "Scan for medium severity vulnerabilities.",
        "default_config": {
            "severity": ["medium"],
            "rate_limit": 150,
            "timeout": 10,
        },
        "recommended_frequency": "weekly",
    },
    "nuclei_low_info": {
        "name": "Nuclei - Low & Info",
        "description": "Scan for low severity and informational findings. Slowest but most comprehensive.",
        "default_config": {
            "severity": ["low", "info"],
            "rate_limit": 150,
            "timeout": 10,
        },
        "recommended_frequency": "weekly",
    },
    "port_scan": {
        "name": "Port Service Scan",
        "description": "Detailed port and service enumeration",
        "default_config": {
            "ports": "top1000",
            "version_detection": True,
        }
    },
    "discovery": {
        "name": "Asset Discovery",
        "description": "Subdomain and asset discovery",
        "default_config": {
            "passive": True,
            "active": False,
            "dns_bruteforce": False,
        }
    },
    "screenshot": {
        "name": "Web Screenshot Capture",
        "description": "Capture screenshots of web assets for visual monitoring and change detection. Run daily to track website changes.",
        "default_config": {
            "timeout": 30,
            "viewport_width": 1920,
            "viewport_height": 1080,
            "threads": 5,
        },
        "recommended_frequency": "daily",
    },
    "subdomain_enum": {
        "name": "Subdomain Enumeration",
        "description": "Discover new subdomains using Subfinder. Run daily to find newly created subdomains and expand attack surface visibility.",
        "default_config": {
            "sources": ["all"],
            "recursive": False,
            "timeout": 300,
        },
        "recommended_frequency": "daily",
    },
    "technology": {
        "name": "Technology Detection",
        "description": "Detect web technologies and frameworks using Wappalyzer fingerprinting",
        "default_config": {}
    },
    "whatweb": {
        "name": "WhatWeb Technology Enrichment",
        "description": "Enrich technology detection using WhatWeb CLI (1800+ plugins: CMS, frameworks, servers, versions). Install: gem install whatweb or apt install whatweb. Complements Wappalyzer.",
        "default_config": {"source": "whatweb", "max_hosts": 200},
        "recommended_frequency": "weekly",
    },
    "http_probe": {
        "name": "HTTP Probe",
        "description": "Check which assets are live and responding to HTTP requests. Updates is_live status and discovers web services.",
        "default_config": {
            "timeout": 30,
            "follow_redirects": True,
        },
        "recommended_frequency": "daily",
    },
    "dns_resolution": {
        "name": "DNS Resolution",
        "description": "Resolve domains to IP addresses and enrich with geolocation data. Detects infrastructure changes.",
        "default_config": {
            "include_geo": True,
            "limit": 1000,
        },
        "recommended_frequency": "daily",
    },
    "login_portal": {
        "name": "Login Portal Detection",
        "description": "Detect login pages, admin panels, and authentication endpoints using waybackurls and pattern matching",
        "default_config": {
            "include_subdomains": True,
            "use_wayback": True,
        }
    },
    "full_discovery": {
        "name": "Full Asset Discovery",
        "description": "Complete discovery including subdomains, DNS, HTTP probing, and technology detection",
        "default_config": {
            "passive": True,
            "active": True,
            "dns_bruteforce": False,
        }
    },
    "full": {
        "name": "Full Scan (All)",
        "description": "Complete comprehensive scan: asset discovery, subdomain enumeration, port scanning, technology detection, and vulnerability scanning. Use for thorough assessment of new targets.",
        "default_config": {
            "passive": True,
            "active": True,
            "include_vuln_scan": True,
            "include_port_scan": True,
            "include_tech_detection": True,
        },
        "recommended_frequency": "weekly",
    },
    "web_scan": {
        "name": "Web Application Scan",
        "description": "Comprehensive web application vulnerability scanning using Nuclei. Focuses on web-specific vulnerabilities like XSS, SQLi, SSRF, and misconfigurations.",
        "default_config": {
            "severity": ["critical", "high", "medium"],
            "rate_limit": 150,
            "timeout": 10,
            "tags": ["web", "xss", "sqli", "ssrf", "lfi", "rfi", "rce"],
        },
        "recommended_frequency": "weekly",
    },
    "paramspider": {
        "name": "Parameter Discovery (ParamSpider)",
        "description": "Discover URL parameters from web archives for vulnerability testing. Finds XSS, SQLi, and other injection points. IPs/CIDRs are auto-skipped (archive mining is by hostname), and large surfaces are covered in rotating batches across runs.",
        "default_config": {
            "max_domains": 500,      # domains scanned per run (batch size); rotates across runs for full coverage
            "max_concurrent": 15,    # archive mining is I/O bound, so concurrency is the main speed lever
            "timeout": 120,          # per-domain timeout (seconds)
        },
        "recommended_frequency": "daily",
    },
    "waybackurls": {
        "name": "Historical URL Discovery (WaybackURLs)",
        "description": "Fetch historical URLs from Wayback Machine to find forgotten endpoints, old configs, and sensitive files.",
        "default_config": {
            "include_subdomains": True,
            "timeout_per_domain": 120,
            "max_concurrent": 3,
        },
        "recommended_frequency": "weekly",
    },
    "katana": {
        "name": "Deep Web Crawling (Katana)",
        "description": "Active deep crawling with JS parsing. Discovers endpoints, parameters, JS files, and forms. Stores all findings on assets.",
        "default_config": {
            "depth": 5,
            "js_crawl": True,
            "form_extraction": True,
            "rate_limit": 150,
            "concurrency": 10,
            "timeout": 600,
            "ai_secrets_scan": False,
        },
        "recommended_frequency": "weekly",
    },
    "js_recon": {
        "name": "JavaScript & Secret Assessment",
        "description": (
            "Analyze public JavaScript for credentials, reconstructed signing keys, "
            "hidden APIs, source maps, dependency-confusion candidates, and DOM sinks."
        ),
        "default_config": {
            "max_scripts": 500,
            "include_source_maps": True,
            "verify_secrets": False,
        },
        "recommended_frequency": "weekly",
    },
    "trufflehog_scan": {
        "name": "Repository Secrets (TruffleHog)",
        "description": (
            "Scan authorized Git repository history for verified credentials with "
            "redacted evidence. Targets may be Git URLs or GitHub owner/repository slugs."
        ),
        "default_config": {
            "only_verified": True,
            "include_unverified": False,
            "concurrency": 4,
            "timeout": 900,
        },
        "recommended_frequency": "weekly",
    },
    "cleanup": {
        "name": "System Cleanup",
        "description": "Clean up old scan files, temporary files, and orphaned data. Frees disk space and maintains system health.",
        "default_config": {
            "screenshots_retention_days": 90,
            "scan_files_retention_days": 30,
            "temp_files_retention_days": 1,
            "failed_scans_retention_days": 14,
            "dry_run": False,
        },
        "recommended_frequency": "weekly",
    },
    "tester_process": {
        "name": "Aegis tester-process hunt",
        "description": (
            "Run Joshua's observe → page assessment → fireteam loop on in-scope "
            "web targets (not Nuclei). Emails notification_emails when finished."
        ),
        "default_config": {
            "playbook_id": "tester_process",
            "mode": "agent",
            "max_targets": 3,
            "price_limit_usd": 8.0,
            "autonomous_followup": True,
            "max_turns": 3,
            "max_total_seconds": 3600,
        },
        "recommended_frequency": "weekly",
    },
    "agent_run": {
        "name": "Prowl agent run from a template",
        "description": (
            "Launch a Prowl agent run from a saved run template on each in-scope target "
            "(up to max_targets). The template is applied server-side exactly as for an "
            "interactive launch; scope, RoE and approval gates are unchanged."
        ),
        "default_config": {
            "run_template_id": None,
            "max_targets": 1,
        },
        "recommended_frequency": "weekly",
    },
    "geo_enrich": {
        "name": "Geolocation Enrichment",
        "description": "Enrich all assets with country, region, and lat/lon coordinates. Uses netblock country data (no API) and IP geolocation APIs. Essential for geographic risk analysis and compliance mapping.",
        "default_config": {
            "max_assets": 10000,
            "force": False,  # Don't re-enrich assets that already have geo data
        },
        "recommended_frequency": "weekly",
    },
    "tldfinder": {
        "name": "TLD/Domain Discovery (tldfinder)",
        "description": "Discover subdomains and domains using ProjectDiscovery tldfinder. Run against org root domain or keywords (e.g. Rockwell Automation). Improves coverage from multiple sources (Wayback, whoisxmlapi, etc.).",
        "default_config": {
            "discovery_mode": "domain",
            "max_time_minutes": 10,
        },
        "recommended_frequency": "weekly",
    },
    
    # ==================== ICS/OT/SCADA SCAN TYPES ====================
    "ics_ot_ports": {
        "name": "ICS/OT Port Monitoring",
        "description": "Monitor for exposed Industrial Control System and Operational Technology ports. Detects PLCs, SCADA systems, building automation, and industrial protocols. Critical for OT security and compliance (NERC CIP, IEC 62443).",
        "default_config": {
            "ports": ",".join(str(p) for p in ALL_ICS_OT_PORTS),
            "scanner": "masscan",
            "rate": 5000,  # Lower rate - OT devices can be fragile
            "service_detection": True,
            "generate_findings": True,
            "alert_on_new": True,
            "finding_category": "ics_ot",
        },
        "recommended_frequency": "daily",
        "tags": ["ics", "ot", "scada", "critical-infrastructure"],
    },
    "ics_plc_scan": {
        "name": "PLC Protocol Detection",
        "description": "Scan for exposed PLC (Programmable Logic Controller) protocols including Modbus, S7comm, EtherNet/IP, FINS, and MELSEC. These should NEVER be exposed to untrusted networks.",
        "default_config": {
            "ports": "102,502,2222,2455,5007,9600,18245,18246,44818",
            "scanner": "nmap",
            "rate": 1000,
            "service_detection": True,
            "nse_scripts": ["modbus-discover", "s7-info", "enip-info", "omron-info"],
            "run_logix_runtime_status": True,
            "logix_require_identity_evidence": True,
            "logix_max_hosts": 10,
            "generate_findings": True,
            "finding_category": "ics_plc",
        },
        "recommended_frequency": "daily",
        "tags": ["ics", "plc", "modbus", "s7", "ethernet-ip"],
    },
    "ics_scada_scan": {
        "name": "SCADA/Utility Protocol Scan",
        "description": "Scan for exposed SCADA and utility protocols like DNP3 and IEC 60870-5-104. Used in power grids, water systems, and oil & gas. Critical infrastructure exposure.",
        "default_config": {
            "ports": "2404,4000,4911,20000",
            "scanner": "nmap",
            "rate": 1000,
            "service_detection": True,
            # dnp3-info is not in stock nmap; iec-identify is official (when package is new enough)
            "nse_scripts": ["iec-identify"],
            "generate_findings": True,
            "finding_category": "ics_scada",
        },
        "recommended_frequency": "daily",
        "tags": ["ics", "scada", "dnp3", "iec104", "utilities", "critical-infrastructure"],
    },
    "ics_building_automation": {
        "name": "Building Automation Scan",
        "description": "Scan for exposed building automation protocols like BACnet, Niagara Fox, and KNX. Controls HVAC, lighting, and physical access systems.",
        "default_config": {
            "ports": "789,1911,1962,47808",
            "scanner": "nmap",
            "rate": 1000,
            "service_detection": True,
            "nse_scripts": ["bacnet-info", "fox-info"],
            "generate_findings": True,
            "finding_category": "ics_building",
        },
        "recommended_frequency": "weekly",
        "tags": ["ics", "bacnet", "building-automation", "hvac"],
    },
    "ics_hmi_screenshot": {
        "name": "ICS/OT Web Interface Screenshots",
        "description": (
            "Capture recurring screenshots of in-scope web-based HMI and SCADA "
            "interfaces selected from existing OT asset and service evidence. "
            "Does not authenticate, submit forms, or probe native control protocols."
        ),
        "default_config": {
            "ics_only": True,
            "capture_category": "ICS/OT",
            "require_owned": False,
            "max_hosts": 100,
            "timeout": 30,
            "web_ports": [80, 443, 8000, 8080, 8088, 8443, 8888, 10000],
        },
        "recommended_frequency": "daily",
        "tags": ["ics", "ot", "scada", "hmi", "screenshot"],
    },
    "logix_runtime_status": {
        "name": "Logix Runtime Status",
        "description": (
            "Read controller identity, firmware, project name, and keyswitch state "
            "from in-scope Allen-Bradley Logix controllers. Does not initialize "
            "tags, read tag values, change mode, or write to the controller."
        ),
        "default_config": {
            "scan_engine": "logix_runtime",
            "include_program_inventory": False,
            "require_owned": False,
            "max_hosts": 10,
            "socket_timeout": 5,
        },
        "recommended_frequency": "daily",
        "tags": ["ics", "ot", "plc", "logix", "runtime-status"],
    },
    "logix_program_inventory": {
        "name": "Logix Program Inventory (Opt-in)",
        "description": (
            "Upload names and schemas for programs, tasks, modules, and tags from "
            "in-scope Logix controllers. No tag values or project files are read. "
            "Use only during an approved OT maintenance window."
        ),
        "default_config": {
            "scan_engine": "logix_runtime",
            "include_program_inventory": True,
            "require_owned": True,
            "max_hosts": 3,
            "max_stored_tags": 500,
            "socket_timeout": 10,
        },
        "recommended_frequency": "monthly",
        "tags": ["ics", "ot", "plc", "logix", "program-inventory", "opt-in"],
    },
    "nuclei_ics": {
        "name": "Nuclei ICS/SCADA Vulnerabilities",
        "description": "Scan for ICS/SCADA specific vulnerabilities using Nuclei ICS templates. Detects vulnerable HMIs, exposed historians, default credentials on industrial devices, and known CVEs.",
        "default_config": {
            "tags": ["ics", "scada", "iot", "plc"],
            "severity": ["critical", "high", "medium"],
            "rate_limit": 50,  # Lower rate for OT devices
            "timeout": 15,
        },
        "recommended_frequency": "weekly",
        "tags": ["ics", "scada", "nuclei", "vulnerability"],
    },
    "ics_full_discovery": {
        "name": "Full ICS/OT Discovery",
        "description": "Comprehensive ICS/OT discovery combining port scanning, protocol detection, and vulnerability assessment. Use for initial OT network assessment or periodic audits.",
        "default_config": {
            "ports": ",".join(str(p) for p in ALL_ICS_OT_PORTS),
            "scanner": "nmap",
            "rate": 500,  # Very conservative for OT networks
            "service_detection": True,
            # Only stock nmap NSE scripts — community scripts (dnp3-info,
            # codesys-v2-discover, opcua-info) abort nmap if missing. Runtime
            # filtering in PortScannerService also skips anything not installed.
            "nse_scripts": [
                "modbus-discover", "s7-info", "enip-info", "bacnet-info",
                "fox-info", "omron-info", "iec-identify",
            ],
            "run_logix_runtime_status": True,
            "logix_require_identity_evidence": True,
            "logix_max_hosts": 10,
            "nuclei_tags": ["ics", "scada"],
            "generate_findings": True,
            "run_nuclei": True,
        },
        "recommended_frequency": "monthly",
        "tags": ["ics", "ot", "scada", "full-discovery", "assessment"],
    },
}


