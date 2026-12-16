"""API routes for M&A / Acquisitions management."""

from typing import List, Optional
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from pydantic import BaseModel, Field

from app.db.database import get_db
from app.models.acquisition import Acquisition, AcquisitionStatus, AcquisitionType
from app.models.organization import Organization
from app.models.asset import Asset
from app.models.api_config import APIConfig
from app.models.user import User
from app.api.deps import get_current_active_user, require_analyst


router = APIRouter(prefix="/acquisitions", tags=["Acquisitions"])


# Pydantic schemas
class AcquisitionCreate(BaseModel):
    """Schema for creating an acquisition."""
    organization_id: int
    target_name: str = Field(..., min_length=1, max_length=255)
    target_domain: Optional[str] = None
    target_domains: List[str] = []
    target_description: Optional[str] = None
    target_industry: Optional[str] = None
    target_country: Optional[str] = None
    target_city: Optional[str] = None
    target_founded_year: Optional[int] = None
    target_employees: Optional[int] = None
    acquisition_type: AcquisitionType = AcquisitionType.ACQUISITION
    status: AcquisitionStatus = AcquisitionStatus.COMPLETED
    announced_date: Optional[datetime] = None
    closed_date: Optional[datetime] = None
    deal_value: Optional[float] = None
    deal_currency: str = "USD"
    website_url: Optional[str] = None
    linkedin_url: Optional[str] = None
    integration_notes: Optional[str] = None


class AcquisitionUpdate(BaseModel):
    """Schema for updating an acquisition."""
    target_name: Optional[str] = None
    target_domain: Optional[str] = None
    target_domains: Optional[List[str]] = None
    target_description: Optional[str] = None
    target_industry: Optional[str] = None
    target_country: Optional[str] = None
    status: Optional[AcquisitionStatus] = None
    is_integrated: Optional[bool] = None
    integration_notes: Optional[str] = None


class AcquisitionResponse(BaseModel):
    """Response schema for an acquisition."""
    id: int
    organization_id: int
    target_name: str
    target_domain: Optional[str]
    target_domains: List[str]
    target_description: Optional[str]
    target_industry: Optional[str]
    target_country: Optional[str]
    target_city: Optional[str]
    target_founded_year: Optional[int]
    target_employees: Optional[int]
    acquisition_type: str
    status: str
    announced_date: Optional[datetime]
    closed_date: Optional[datetime]
    deal_value: Optional[float]
    deal_currency: str
    is_integrated: bool
    integration_notes: Optional[str]
    domains_discovered: int
    domains_in_scope: int
    tracxn_id: Optional[str]
    website_url: Optional[str]
    linkedin_url: Optional[str]
    source: str
    created_at: datetime
    updated_at: datetime
    
    class Config:
        from_attributes = True


@router.get("/", response_model=List[AcquisitionResponse])
def list_acquisitions(
    organization_id: Optional[int] = None,
    status: Optional[AcquisitionStatus] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """List acquisitions for an organization."""
    query = db.query(Acquisition)
    
    if organization_id:
        query = query.filter(Acquisition.organization_id == organization_id)
    
    if status:
        query = query.filter(Acquisition.status == status)
    
    acquisitions = query.order_by(Acquisition.announced_date.desc()).offset(skip).limit(limit).all()
    
    # Convert to response format
    return [
        AcquisitionResponse(
            id=a.id,
            organization_id=a.organization_id,
            target_name=a.target_name,
            target_domain=a.target_domain,
            target_domains=a.target_domains or [],
            target_description=a.target_description,
            target_industry=a.target_industry,
            target_country=a.target_country,
            target_city=a.target_city,
            target_founded_year=a.target_founded_year,
            target_employees=a.target_employees,
            acquisition_type=a.acquisition_type.value if a.acquisition_type else "unknown",
            status=a.status.value if a.status else "unknown",
            announced_date=a.announced_date,
            closed_date=a.closed_date,
            deal_value=a.deal_value,
            deal_currency=a.deal_currency or "USD",
            is_integrated=a.is_integrated or False,
            integration_notes=a.integration_notes,
            domains_discovered=a.domains_discovered or 0,
            domains_in_scope=a.domains_in_scope or 0,
            tracxn_id=a.tracxn_id,
            website_url=a.website_url,
            linkedin_url=a.linkedin_url,
            source=a.source or "manual",
            created_at=a.created_at,
            updated_at=a.updated_at,
        )
        for a in acquisitions
    ]


@router.get("/summary")
def get_acquisitions_summary(
    organization_id: int = 1,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """Get summary statistics for acquisitions."""
    acquisitions = db.query(Acquisition).filter(
        Acquisition.organization_id == organization_id
    ).all()
    
    total_domains = sum(a.domains_discovered or 0 for a in acquisitions)
    in_scope_domains = sum(a.domains_in_scope or 0 for a in acquisitions)
    
    return {
        "total_acquisitions": len(acquisitions),
        "completed": len([a for a in acquisitions if a.status == AcquisitionStatus.COMPLETED]),
        "pending": len([a for a in acquisitions if a.status == AcquisitionStatus.PENDING]),
        "integrated": len([a for a in acquisitions if a.is_integrated]),
        "total_domains_discovered": total_domains,
        "total_domains_in_scope": in_scope_domains,
    }


@router.get("/{acquisition_id}")
def get_acquisition(
    acquisition_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """Get a single acquisition by ID."""
    acquisition = db.query(Acquisition).filter(Acquisition.id == acquisition_id).first()
    
    if not acquisition:
        raise HTTPException(status_code=404, detail="Acquisition not found")
    
    return acquisition.to_dict()


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_acquisition(
    data: AcquisitionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst)
):
    """Create a new acquisition record."""
    # Verify organization exists
    org = db.query(Organization).filter(Organization.id == data.organization_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    
    # Check for duplicate
    existing = db.query(Acquisition).filter(
        Acquisition.organization_id == data.organization_id,
        Acquisition.target_name == data.target_name
    ).first()
    
    if existing:
        raise HTTPException(
            status_code=400,
            detail=f"Acquisition '{data.target_name}' already exists"
        )
    
    acquisition = Acquisition(
        organization_id=data.organization_id,
        target_name=data.target_name,
        target_domain=data.target_domain,
        target_domains=data.target_domains or [],
        target_description=data.target_description,
        target_industry=data.target_industry,
        target_country=data.target_country,
        target_city=data.target_city,
        target_founded_year=data.target_founded_year,
        target_employees=data.target_employees,
        acquisition_type=data.acquisition_type,
        status=data.status,
        announced_date=data.announced_date,
        closed_date=data.closed_date,
        deal_value=data.deal_value,
        deal_currency=data.deal_currency,
        website_url=data.website_url,
        linkedin_url=data.linkedin_url,
        integration_notes=data.integration_notes,
        source="manual",
        domains_discovered=len(data.target_domains) if data.target_domains else 0,
    )
    
    db.add(acquisition)
    db.commit()
    db.refresh(acquisition)
    
    return acquisition.to_dict()


@router.put("/{acquisition_id}")
def update_acquisition(
    acquisition_id: int,
    data: AcquisitionUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst)
):
    """Update an acquisition record."""
    acquisition = db.query(Acquisition).filter(Acquisition.id == acquisition_id).first()
    
    if not acquisition:
        raise HTTPException(status_code=404, detail="Acquisition not found")
    
    update_data = data.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(acquisition, field, value)
    
    if data.target_domains is not None:
        acquisition.domains_discovered = len(data.target_domains)
    
    db.commit()
    db.refresh(acquisition)
    
    return acquisition.to_dict()


@router.delete("/{acquisition_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_acquisition(
    acquisition_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst)
):
    """Delete an acquisition record."""
    acquisition = db.query(Acquisition).filter(Acquisition.id == acquisition_id).first()
    
    if not acquisition:
        raise HTTPException(status_code=404, detail="Acquisition not found")
    
    db.delete(acquisition)
    db.commit()


@router.post("/{acquisition_id}/add-domain")
def add_domain_to_acquisition(
    acquisition_id: int,
    domain: str = Query(..., description="Domain to add"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst)
):
    """Add a domain to an acquisition's domain list."""
    acquisition = db.query(Acquisition).filter(Acquisition.id == acquisition_id).first()
    
    if not acquisition:
        raise HTTPException(status_code=404, detail="Acquisition not found")
    
    acquisition.add_domain(domain)
    db.commit()
    db.refresh(acquisition)
    
    return {
        "message": f"Domain '{domain}' added to acquisition",
        "domains": acquisition.target_domains,
        "domains_discovered": acquisition.domains_discovered
    }


@router.post("/import-from-tracxn")
async def import_from_tracxn(
    organization_id: int = 1,
    organization_name: str = Query(..., description="Acquirer name to search"),
    limit: int = 20,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst)
):
    """
    Import acquisitions from Tracxn API.
    
    Requires Tracxn API key to be configured in settings.
    """
    from app.services.tracxn_service import fetch_acquisitions_for_org
    
    # Get Tracxn API key
    tracxn_config = db.query(APIConfig).filter(
        APIConfig.organization_id == organization_id,
        APIConfig.service_name == "tracxn"
    ).first()
    
    api_key = tracxn_config.get_api_key() if tracxn_config else None
    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="Tracxn API key not configured. Add it in Settings > External Discovery."
        )
    
    # Fetch acquisitions from Tracxn
    result = await fetch_acquisitions_for_org(
        org_name=organization_name,
        api_key=api_key,
        limit=limit
    )
    
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    
    imported = 0
    skipped = 0
    acquisitions_data = result.get("acquisitions", [])
    
    for acq_data in acquisitions_data:
        # Check if already exists
        existing = None
        if acq_data.get("tracxn_id"):
            existing = db.query(Acquisition).filter(
                Acquisition.tracxn_id == acq_data["tracxn_id"]
            ).first()
        
        if not existing:
            existing = db.query(Acquisition).filter(
                Acquisition.organization_id == organization_id,
                Acquisition.target_name == acq_data.get("target_name")
            ).first()
        
        if existing:
            skipped += 1
            continue
        
        # Create new acquisition
        acquisition = Acquisition(
            organization_id=organization_id,
            target_name=acq_data.get("target_name"),
            target_domain=acq_data.get("target_domain"),
            target_domains=[acq_data["target_domain"]] if acq_data.get("target_domain") else [],
            target_description=acq_data.get("target_description"),
            target_industry=acq_data.get("target_industry"),
            target_country=acq_data.get("target_country"),
            target_city=acq_data.get("target_city"),
            target_founded_year=acq_data.get("target_founded_year"),
            target_employees=acq_data.get("target_employees"),
            acquisition_type=AcquisitionType.ACQUISITION,
            status=AcquisitionStatus.COMPLETED,
            announced_date=acq_data.get("announced_date"),
            closed_date=acq_data.get("closed_date"),
            deal_value=acq_data.get("deal_value"),
            deal_currency=acq_data.get("deal_currency", "USD"),
            tracxn_id=acq_data.get("tracxn_id"),
            website_url=acq_data.get("website_url"),
            linkedin_url=acq_data.get("linkedin_url"),
            source="tracxn",
            metadata_={"raw": acq_data.get("raw_data", {})},
            domains_discovered=1 if acq_data.get("target_domain") else 0,
        )
        
        db.add(acquisition)
        imported += 1
    
    db.commit()
    
    return {
        "message": f"Import complete",
        "organization": organization_name,
        "total_found": len(acquisitions_data),
        "imported": imported,
        "skipped": skipped,
    }


@router.post("/{acquisition_id}/discover-domains")
async def discover_domains_for_acquisition(
    acquisition_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst)
):
    """
    Discover domains related to an acquisition using Whoxy reverse WHOIS.
    
    Uses the target domain's registrant information to find related domains.
    """
    acquisition = db.query(Acquisition).filter(Acquisition.id == acquisition_id).first()
    
    if not acquisition:
        raise HTTPException(status_code=404, detail="Acquisition not found")
    
    if not acquisition.target_domain:
        raise HTTPException(
            status_code=400, 
            detail="Acquisition has no target domain set. Add a domain first."
        )
    
    # Get Whoxy API key
    whoxy_config = db.query(APIConfig).filter(
        APIConfig.organization_id == acquisition.organization_id,
        APIConfig.service_name == "whoxy"
    ).first()
    
    whoxy_api_key = whoxy_config.get_api_key() if whoxy_config else None
    if not whoxy_api_key:
        raise HTTPException(
            status_code=400,
            detail="Whoxy API key not configured. Add it in Settings > External Discovery."
        )
    
    from app.services.whoxy_service import WhoxyService
    
    service = WhoxyService(whoxy_api_key)
    
    # First get WHOIS data for the target domain
    whois_data = await service.get_domain_whois(acquisition.target_domain)
    
    if "error" in whois_data:
        return {
            "message": "Could not fetch WHOIS data",
            "error": whois_data.get("error"),
            "domains_found": 0
        }
    
    # Extract registrant email for reverse lookup
    registrant_email = whois_data.get("registrant_email")
    
    if not registrant_email:
        return {
            "message": "No registrant email found in WHOIS data",
            "domains_found": 0
        }
    
    # Do reverse WHOIS by email
    reverse_result = await service.reverse_whois_by_email(registrant_email)
    
    domains_found = reverse_result.get("domains", [])
    
    # Add domains to acquisition
    for domain_data in domains_found:
        domain_name = domain_data.get("domain_name") or domain_data.get("domain")
        if domain_name:
            acquisition.add_domain(domain_name)
    
    # Also create assets for discovered domains
    assets_created = 0
    for domain_data in domains_found:
        domain_name = domain_data.get("domain_name") or domain_data.get("domain")
        if not domain_name:
            continue
        
        # Check if asset already exists
        existing = db.query(Asset).filter(
            Asset.organization_id == acquisition.organization_id,
            Asset.value == domain_name
        ).first()
        
        if not existing:
            from app.models.asset import AssetType, AssetStatus
            
            asset = Asset(
                organization_id=acquisition.organization_id,
                name=domain_name,
                value=domain_name,
                asset_type=AssetType.DOMAIN,
                status=AssetStatus.DISCOVERED,
                discovery_source=f"acquisition:{acquisition.target_name}",
                association_reason=f"M&A: {acquisition.target_name}",
                in_scope=True,
                metadata_={
                    "acquisition_id": acquisition.id,
                    "acquisition_name": acquisition.target_name,
                    "whoxy_data": domain_data
                }
            )
            db.add(asset)
            assets_created += 1
    
    acquisition.domains_in_scope = assets_created
    db.commit()
    db.refresh(acquisition)
    
    return {
        "message": f"Domain discovery complete for {acquisition.target_name}",
        "registrant_email": registrant_email,
        "domains_found": len(domains_found),
        "domains_total": acquisition.domains_discovered,
        "assets_created": assets_created,
        "target_domains": acquisition.target_domains
    }


@router.get("/{acquisition_id}/assets")
def get_acquisition_assets(
    acquisition_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """Get all assets linked to an acquisition."""
    acquisition = db.query(Acquisition).filter(Acquisition.id == acquisition_id).first()
    
    if not acquisition:
        raise HTTPException(status_code=404, detail="Acquisition not found")
    
    # Find assets by acquisition metadata or by domain matching
    assets = db.query(Asset).filter(
        Asset.organization_id == acquisition.organization_id,
        Asset.value.in_(acquisition.target_domains or [])
    ).all()
    
    return {
        "acquisition_id": acquisition_id,
        "acquisition_name": acquisition.target_name,
        "total_assets": len(assets),
        "assets": [
            {
                "id": a.id,
                "name": a.name,
                "value": a.value,
                "asset_type": a.asset_type.value if a.asset_type else None,
                "in_scope": a.in_scope,
                "is_live": a.is_live,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in assets
        ]
    }


# ─────────────────────────────────────────────────────────────────────────────
# SEC 10-K / 10-Q review: find acquisitions disclosed in periodic reports
# ─────────────────────────────────────────────────────────────────────────────

class SecFilingScanRequest(BaseModel):
    """Scan a registrant's recent periodic reports for M&A disclosures."""
    organization_id: int = 1
    company: str = Field(..., min_length=1, max_length=255, description="Ticker, CIK or company name")
    forms: List[str] = Field(default_factory=lambda: ["10-K", "10-Q"])
    lookback_years: int = Field(3, ge=1, le=10)
    max_filings: int = Field(8, ge=1, le=24)
    use_llm: bool = True


class SecCandidateAccept(BaseModel):
    target_name: Optional[str] = Field(None, max_length=255)
    target_domain: Optional[str] = Field(None, max_length=255)


def _parse_iso_date(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value[:10])
    except ValueError:
        return None


def _enum_or(enum_cls, value: Optional[str], default):
    try:
        return enum_cls(value) if value else default
    except ValueError:
        return default


@router.get("/sec-filings/companies")
async def search_sec_companies(
    query: str = Query(..., min_length=1, description="Ticker, CIK or company name"),
    limit: int = Query(10, ge=1, le=25),
    current_user: User = Depends(get_current_active_user),
):
    """Look up SEC registrants (CIK) by ticker, CIK or name."""
    from app.services.sec_edgar_service import EdgarClient, SecEdgarError

    try:
        async with EdgarClient() as edgar:
            matches = await edgar.search_companies(query, limit=limit)
    except SecEdgarError as e:
        raise HTTPException(status_code=502, detail=str(e))
    return [{"cik": c.cik, "name": c.name, "ticker": c.ticker} for c in matches]


@router.post("/sec-filings/scan")
async def scan_sec_filings(
    data: SecFilingScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """
    Review a company's recent 10-K / 10-Q filings on SEC EDGAR for acquisitions,
    mergers and divestitures, and queue each deal for analyst review.

    Deals that match an acquisition already in the inventory are marked
    ``tracked``; new ones are ``pending`` until accepted or dismissed.
    """
    from app.models.acquisition_filing_candidate import (
        AcquisitionFilingCandidate,
        CandidateReviewStatus,
    )
    from app.services.sec_edgar_service import (
        SecEdgarError,
        normalize_company_name,
        review_company_filings,
    )

    org = db.query(Organization).filter(Organization.id == data.organization_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    try:
        result = await review_company_filings(
            data.company,
            forms=data.forms,
            lookback_years=data.lookback_years,
            max_filings=data.max_filings,
            use_llm=data.use_llm,
        )
    except SecEdgarError as e:
        raise HTTPException(status_code=502, detail=str(e))

    tracked_by_name = {
        normalize_company_name(a.target_name): a.id
        for a in db.query(Acquisition).filter(Acquisition.organization_id == data.organization_id).all()
    }
    existing = {
        c.normalized_name: c
        for c in db.query(AcquisitionFilingCandidate).filter(
            AcquisitionFilingCandidate.organization_id == data.organization_id
        ).all()
    }

    now = datetime.utcnow()
    counts = {"new": 0, "tracked": 0, "updated": 0}
    touched: List[AcquisitionFilingCandidate] = []
    for cand in result.candidates:
        key = normalize_company_name(cand.target_name)[:255]
        if not key:
            continue
        acq_id = tracked_by_name.get(key)
        row = existing.get(key)
        if row is None:
            row = AcquisitionFilingCandidate(
                organization_id=data.organization_id,
                normalized_name=key,
                first_seen_at=now,
                filings=[],
                review_status=CandidateReviewStatus.PENDING,
            )
            db.add(row)
            existing[key] = row
            counts["new" if acq_id is None else "tracked"] += 1
        else:
            counts["updated"] += 1

        # Refresh deal facts with the latest extraction; keep analyst decisions.
        row.target_name = row.target_name or cand.target_name[:255]
        row.target_domain = row.target_domain or cand.target_domain
        row.acquisition_type = cand.acquisition_type
        row.deal_status = cand.status
        row.announced_date = _parse_iso_date(cand.announced_date) or row.announced_date
        row.closed_date = _parse_iso_date(cand.closed_date) or row.closed_date
        row.deal_value = cand.deal_value if cand.deal_value is not None else row.deal_value
        row.deal_currency = cand.deal_currency or "USD"
        if cand.confidence >= (row.confidence or 0) or not row.evidence:
            row.evidence = cand.evidence
            row.confidence = cand.confidence
            row.extraction_method = cand.extraction_method
        seen_acc = {f.get("accession_number") for f in (row.filings or [])}
        row.filings = (row.filings or []) + [f for f in cand.filings if f.get("accession_number") not in seen_acc]
        row.filer_cik = result.company.cik
        row.filer_name = result.company.name
        row.last_seen_at = now
        if acq_id is not None and row.review_status == CandidateReviewStatus.PENDING:
            row.review_status = CandidateReviewStatus.TRACKED
            row.acquisition_id = acq_id
        touched.append(row)

    db.commit()

    return {
        "company": {"cik": result.company.cik, "name": result.company.name, "ticker": result.company.ticker},
        "extraction_method": result.extraction_method,
        "filings_reviewed": result.filings_reviewed,
        "candidates_found": len(result.candidates),
        "new_candidates": counts["new"],
        "already_tracked": counts["tracked"],
        "updated_candidates": counts["updated"],
        "errors": result.errors,
        "candidates": [c.to_dict() for c in touched],
    }


@router.get("/sec-filings/candidates")
def list_sec_filing_candidates(
    organization_id: int = 1,
    review_status: Optional[str] = Query(None, description="pending | tracked | accepted | dismissed"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """List acquisitions found in SEC filings, newest-first."""
    from app.models.acquisition_filing_candidate import AcquisitionFilingCandidate

    q = db.query(AcquisitionFilingCandidate).filter(AcquisitionFilingCandidate.organization_id == organization_id)
    if review_status:
        q = q.filter(AcquisitionFilingCandidate.review_status == review_status)
    rows = q.order_by(
        AcquisitionFilingCandidate.last_seen_at.desc(),
        AcquisitionFilingCandidate.confidence.desc(),
    ).all()
    return [r.to_dict() for r in rows]


def _get_candidate(db: Session, candidate_id: int):
    from app.models.acquisition_filing_candidate import AcquisitionFilingCandidate

    row = db.query(AcquisitionFilingCandidate).filter(AcquisitionFilingCandidate.id == candidate_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Candidate not found")
    return row


@router.post("/sec-filings/candidates/{candidate_id}/accept")
def accept_sec_filing_candidate(
    candidate_id: int,
    data: Optional[SecCandidateAccept] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Add a filing-sourced deal to the M&A inventory (or link it to an existing one)."""
    from app.models.acquisition_filing_candidate import CandidateReviewStatus
    from app.services.sec_edgar_service import normalize_company_name

    row = _get_candidate(db, candidate_id)
    data = data or SecCandidateAccept()
    name = (data.target_name or row.target_name).strip()
    domain = (data.target_domain or row.target_domain or "").strip().lower() or None
    key = normalize_company_name(name)

    acquisition = next(
        (
            a for a in db.query(Acquisition).filter(Acquisition.organization_id == row.organization_id).all()
            if normalize_company_name(a.target_name) == key
        ),
        None,
    )
    created = acquisition is None
    if created:
        acquisition = Acquisition(
            organization_id=row.organization_id,
            target_name=name[:255],
            target_domain=domain,
            target_domains=[domain] if domain else [],
            domains_discovered=1 if domain else 0,
            acquisition_type=_enum_or(AcquisitionType, row.acquisition_type, AcquisitionType.ACQUISITION),
            status=_enum_or(AcquisitionStatus, row.deal_status, AcquisitionStatus.UNKNOWN),
            announced_date=row.announced_date,
            closed_date=row.closed_date,
            deal_value=row.deal_value,
            deal_currency=row.deal_currency or "USD",
            source="sec_edgar",
            integration_notes=f"Disclosed in {row.filer_name or 'SEC'} filings. Evidence: {row.evidence or ''}"[:4000],
            metadata_={
                "sec_filings": row.filings or [],
                "filer_cik": row.filer_cik,
                "filer_name": row.filer_name,
                "extraction_method": row.extraction_method,
                "confidence": row.confidence,
                "candidate_id": row.id,
            },
        )
        db.add(acquisition)
        db.flush()
    elif domain and not acquisition.target_domain:
        acquisition.target_domain = domain
        acquisition.add_domain(domain)

    row.target_name = name[:255]
    row.target_domain = domain
    row.review_status = CandidateReviewStatus.ACCEPTED
    row.acquisition_id = acquisition.id
    row.reviewed_by = current_user.username
    row.reviewed_at = datetime.utcnow()
    db.commit()
    db.refresh(acquisition)

    return {"created": created, "acquisition": acquisition.to_dict(), "candidate": row.to_dict()}


@router.post("/sec-filings/candidates/{candidate_id}/dismiss")
def dismiss_sec_filing_candidate(
    candidate_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Reject a candidate; later scans keep it dismissed."""
    from app.models.acquisition_filing_candidate import CandidateReviewStatus

    row = _get_candidate(db, candidate_id)
    row.review_status = CandidateReviewStatus.DISMISSED
    row.reviewed_by = current_user.username
    row.reviewed_at = datetime.utcnow()
    db.commit()
    return row.to_dict()


@router.post("/sec-filings/candidates/{candidate_id}/reopen")
def reopen_sec_filing_candidate(
    candidate_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Put a dismissed candidate back in the review queue."""
    from app.models.acquisition_filing_candidate import CandidateReviewStatus

    row = _get_candidate(db, candidate_id)
    row.review_status = (
        CandidateReviewStatus.TRACKED if row.acquisition_id else CandidateReviewStatus.PENDING
    )
    row.reviewed_by = None
    row.reviewed_at = None
    db.commit()
    return row.to_dict()
