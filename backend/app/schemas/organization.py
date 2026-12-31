"""Organization schemas for request/response validation."""

import ipaddress
import re
from datetime import datetime
from typing import List, Literal, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, field_validator, model_validator

from app.models.scan_schedule import ScheduleFrequency


class OrganizationBase(BaseModel):
    """Base organization schema."""
    name: str = Field(..., min_length=2, max_length=255)
    description: Optional[str] = None
    domain: Optional[str] = None
    industry: Optional[str] = None


class OrganizationCreate(OrganizationBase):
    """Schema for creating a new organization."""
    pass


class OrganizationUpdate(BaseModel):
    """Schema for updating an organization."""
    name: Optional[str] = Field(None, min_length=2, max_length=255)
    description: Optional[str] = None
    domain: Optional[str] = None
    industry: Optional[str] = None
    is_active: Optional[bool] = None
    # Discovery keyword settings
    commoncrawl_org_name: Optional[str] = None
    commoncrawl_keywords: Optional[List[str]] = None
    sni_keywords: Optional[List[str]] = None


class OrganizationResponse(OrganizationBase):
    """Schema for organization response."""
    id: int
    is_active: bool
    created_at: datetime
    updated_at: datetime
    
    # Discovery keyword settings
    commoncrawl_org_name: Optional[str] = None
    commoncrawl_keywords: Optional[List[str]] = None
    sni_keywords: Optional[List[str]] = None
    
    # Asset and vulnerability counts (computed)
    asset_count: int = 0
    vulnerability_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    
    class Config:
        from_attributes = True


class DiscoverySettingsUpdate(BaseModel):
    """Schema for updating discovery keyword settings."""
    commoncrawl_org_name: Optional[str] = None
    commoncrawl_keywords: Optional[List[str]] = None
    sni_keywords: Optional[List[str]] = None


class DiscoverySettingsResponse(BaseModel):
    """Schema for discovery settings response."""
    organization_id: int
    commoncrawl_org_name: Optional[str] = None
    commoncrawl_keywords: List[str] = []
    sni_keywords: List[str] = []
    
    class Config:
        from_attributes = True



















# ---------------------------------------------------------------------------
# Guided setup ("new organization" wizard)
# ---------------------------------------------------------------------------

# Port scan types the setup wizard may schedule. They all target every
# in-scope domain, IP and netblock of the organization when no explicit
# targets are given, so newly discovered assets are picked up automatically.
ONBOARD_PORT_SCAN_TYPES = ("critical_ports", "port_scan", "masscan")

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$"
)


def normalize_domain(raw: str) -> str:
    """Turn 'https://WWW.Example.com/path' into 'www.example.com' or raise."""
    value = (raw or "").strip().lower()
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    value = value.rsplit("@", 1)[-1].split(":", 1)[0].rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if not _DOMAIN_RE.match(value):
        raise ValueError(f"'{raw}' is not a valid domain name")
    return value


def normalize_ip_entry(raw: str) -> str:
    """Return a canonical IP ('1.2.3.4') or CIDR ('10.0.0.0/24'), or raise."""
    value = (raw or "").strip()
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            if net.num_addresses == 1:
                return str(net.network_address)
            return str(net)
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError(f"'{raw}' is not a valid IP address or CIDR range") from None


def _dedupe(values: List[str]) -> List[str]:
    return list(dict.fromkeys(values))


class OnboardPortSchedule(BaseModel):
    """Recurring port discovery scan created with the organization."""
    scan_type: Literal["critical_ports", "port_scan", "masscan"] = "critical_ports"
    frequency: ScheduleFrequency = ScheduleFrequency.DAILY
    run_at_hour: int = Field(default=2, ge=0, le=23)
    run_on_day: Optional[int] = Field(default=None, ge=0, le=31)
    timezone: str = "UTC"

    @field_validator("frequency")
    @classmethod
    def no_custom(cls, value: ScheduleFrequency) -> ScheduleFrequency:
        if value == ScheduleFrequency.CUSTOM:
            raise ValueError("Custom cron schedules can be set up on the Schedules page")
        return value

    @field_validator("timezone")
    @classmethod
    def valid_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"Unknown timezone '{value}'") from exc
        return value

    @model_validator(mode="after")
    def valid_day(self):
        if self.frequency == ScheduleFrequency.WEEKLY and self.run_on_day is not None and self.run_on_day > 6:
            raise ValueError("Weekly run_on_day must be between 0 (Monday) and 6 (Sunday)")
        if self.frequency == ScheduleFrequency.MONTHLY and self.run_on_day == 0:
            raise ValueError("Monthly run_on_day must be between 1 and 31")
        return self


class OrganizationOnboard(BaseModel):
    """Everything the setup wizard collects, applied in one transaction."""
    name: str = Field(..., min_length=2, max_length=255)
    description: Optional[str] = None
    industry: Optional[str] = Field(None, max_length=100)
    domains: List[str] = Field(default_factory=list, max_length=200)
    ip_ranges: List[str] = Field(default_factory=list, max_length=1000)
    search_terms: List[str] = Field(default_factory=list, max_length=100)
    run_initial_discovery: bool = True
    port_schedule: Optional[OnboardPortSchedule] = None
    authorization_confirmed: bool = Field(
        False, description="The customer authorized testing of every domain and IP listed; required when any is given"
    )
    authorization_reference: Optional[str] = Field(
        None, max_length=500, description="Contract, ticket or contact that evidences the authorization"
    )

    @model_validator(mode="after")
    def require_authorization(self):
        if (self.domains or self.ip_ranges) and not self.authorization_confirmed:
            raise ValueError("Confirm that the customer authorized scanning of these domains and IP addresses")
        return self

    @field_validator("name")
    @classmethod
    def strip_name(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2:
            raise ValueError("Organization name must be at least 2 characters")
        return value

    @field_validator("domains")
    @classmethod
    def clean_domains(cls, values: List[str]) -> List[str]:
        return _dedupe([normalize_domain(v) for v in values if v and v.strip()])

    @field_validator("ip_ranges")
    @classmethod
    def clean_ips(cls, values: List[str]) -> List[str]:
        return _dedupe([normalize_ip_entry(v) for v in values if v and v.strip()])

    @field_validator("search_terms")
    @classmethod
    def clean_terms(cls, values: List[str]) -> List[str]:
        cleaned = []
        for v in values:
            term = (v or "").strip()
            if not term:
                continue
            if len(term) > 100:
                raise ValueError(f"Search term '{term[:30]}…' is longer than 100 characters")
            cleaned.append(term)
        # Case-insensitive de-duplication, keeping the first spelling given.
        seen, out = set(), []
        for term in cleaned:
            if term.lower() not in seen:
                seen.add(term.lower())
                out.append(term)
        return out


class OrganizationOnboardResult(BaseModel):
    """What the setup wizard created."""
    organization: OrganizationResponse
    domains_added: List[str] = []
    ips_added: List[str] = []
    netblocks_added: List[str] = []
    search_terms: List[str] = []
    schedule_id: Optional[int] = None
    scans_queued: List[int] = []
