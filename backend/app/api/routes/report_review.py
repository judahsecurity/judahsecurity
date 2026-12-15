"""Pre-submission report review endpoint (P56).

``POST /vulnerabilities/{id}/report-review`` runs an independent reviewer model
over a finding's report draft against the program's rules/scope text and the
finding's bound evidence, and returns blocking issues. The reviewer must first
pass a falsification battery; if it fails, the review is marked unreliable.

Analyst-triggered. **No submission happens here.** The latest review is stored
on the finding's metadata so the UI panel can show it.
"""

from __future__ import annotations

import logging
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_analyst
from app.db.database import get_db
from app.models.asset import Asset
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.services import report_review

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/vulnerabilities", tags=["Report review"])


class ReportReviewRequest(BaseModel):
    # Program eligibility rules / scope text the report is judged against.
    program_rules: str = Field("", max_length=20000)
    # Override the auto-assembled draft (e.g. the analyst's edited markdown).
    draft: Optional[str] = Field(None, max_length=60000)
    # Reviewer model: an org LLM profile id, else the org's report-task model.
    reviewer_profile_id: Optional[int] = None
    # The model that wrote the draft, to refuse self-review.
    subject_model: Optional[str] = Field(None, max_length=256)
    allow_self_review: bool = False
    # Skip the falsification battery (faster, but the review is informational).
    run_battery: bool = True


def _finding(db: Session, user: User, vuln_id: int) -> Vulnerability:
    from app.api.routes.vulnerabilities import _review_finding

    return _review_finding(db, user, vuln_id)


def _finding_org(db: Session, vuln: Vulnerability) -> Optional[int]:
    asset = db.query(Asset).filter(Asset.id == vuln.asset_id).first()
    return asset.organization_id if asset else None


def _linked_program_rules(db: Session, vuln: Vulnerability) -> str:
    """Program title/scope hints from a linked HackerOne report, if any."""
    try:
        from app.models.hackerone_integration import HackerOneReportLink

        link = db.query(HackerOneReportLink).filter(
            HackerOneReportLink.vulnerability_id == vuln.id,
            HackerOneReportLink.is_associated.is_(True),
        ).first()
    except Exception:
        return ""
    if link is None:
        return ""
    bits = []
    if link.hackerone_program:
        bits.append(f"Program: {link.hackerone_program}")
    if link.hackerone_title:
        bits.append(f"Linked report: {link.hackerone_title}")
    return "\n".join(bits)


def _reviewer_fn(db: Session, org_id: int, profile_id: Optional[int]):
    """Return (review_fn, reviewer_model_name)."""
    from langchain_core.messages import HumanMessage

    if profile_id:
        from app.models.llm_profile import LLMProfile
        from app.services.agent.llm_profiles import build_profile_chat_model, detach

        row = db.query(LLMProfile).filter(LLMProfile.id == profile_id,
                                          LLMProfile.organization_id == org_id).first()
        if row is None:
            raise HTTPException(status_code=404, detail="Reviewer LLM profile not found")
        profile = detach(row)
        model_name = f"profile:{row.id}:{row.model}"

        def review_fn(prompt: str) -> str:
            llm = build_profile_chat_model(profile, temperature=0, max_tokens=1200,
                                           timeout=90, max_retries=0, use_cache=False)
            out = llm.invoke([HumanMessage(content=prompt)])
            return out.content if isinstance(out.content, str) else str(out.content)

        return review_fn, model_name

    from app.services.agent.model_router import LLMTask, get_llm_for_task

    def review_fn(prompt: str) -> str:
        llm = get_llm_for_task(db, org_id, LLMTask.REPORT, temperature=0, max_tokens=1200,
                               timeout=90)
        out = llm.invoke([HumanMessage(content=prompt)])
        return out.content if isinstance(out.content, str) else str(out.content)

    return review_fn, None


@router.post("/{vuln_id}/report-review")
def run_report_review(vuln_id: int, body: ReportReviewRequest, request: Request,
                      db: Session = Depends(get_db),
                      current_user: User = Depends(require_analyst)):
    from app.services.finding_evidence_view import evidence_view
    from app.services.platform_audit import record as audit

    vuln = _finding(db, current_user, vuln_id)
    org_id = _finding_org(db, vuln)
    if org_id is None:
        raise HTTPException(status_code=404, detail="Finding has no organization")

    asset = db.query(Asset).filter(Asset.id == vuln.asset_id).first()
    # A reporter-agent draft (f5) is reviewed when the analyst sent no draft
    # and has not discarded it; its model then counts as the subject model.
    stored_draft = (vuln.metadata_ or {}).get("report_draft") if isinstance(vuln.metadata_, dict) else None
    if not isinstance(stored_draft, dict) or stored_draft.get("status") == "discarded":
        stored_draft = None
    draft = (body.draft or "").strip() or (
        str(stored_draft.get("markdown") or "").strip() if stored_draft else "") or \
        report_review.build_draft_from_finding(vuln, asset.value if asset else None)
    if stored_draft and not (body.draft or "").strip() and not body.subject_model:
        body.subject_model = str(stored_draft.get("model") or "") or None
    if not draft:
        raise HTTPException(status_code=422, detail="The finding has no content to review")
    rules = body.program_rules.strip()
    linked = _linked_program_rules(db, vuln)
    if linked:
        rules = f"{linked}\n\n{rules}".strip()
    evidence = report_review.evidence_summary_text(evidence_view(vuln))

    review_fn, reviewer_model = _reviewer_fn(db, org_id, body.reviewer_profile_id)
    try:
        result = report_review.review_report(
            review_fn=review_fn, draft=draft, rules=rules, evidence_summary=evidence,
            run_battery=body.run_battery, reviewer_model=reviewer_model,
            subject_model=(body.subject_model or None), allow_self_review=body.allow_self_review,
        )
    except Exception as exc:
        logger.warning("report review failed for finding %s", vuln_id, exc_info=True)
        raise HTTPException(status_code=502, detail=f"Report review failed ({type(exc).__name__})")

    stored = {
        "status": result.get("status"),
        "reliable": result.get("reliable"),
        "verdict": result.get("verdict"),
        "blocking_count": len(result.get("blocking_issues") or []),
        "at": time.time(),
        "by": getattr(current_user, "email", None) or getattr(current_user, "username", None),
    }
    meta = dict(vuln.metadata_ or {})
    meta["report_review"] = {**stored, "result": result}
    vuln.metadata_ = meta
    db.commit()
    audit("finding.report_review", user=current_user, organization_id=org_id,
          target=f"finding:{vuln_id}", request=request,
          outcome="success" if result.get("status") == "submit_ready" else "failure",
          detail={k: stored[k] for k in ("status", "reliable", "verdict", "blocking_count")})
    return {"finding_id": vuln_id, "review": result, "draft": draft,
            "evidence_summary": evidence}


@router.get("/{vuln_id}/report-review")
def get_report_review(vuln_id: int, db: Session = Depends(get_db),
                      current_user: User = Depends(require_analyst)):
    """The latest stored review for this finding, if any."""
    vuln = _finding(db, current_user, vuln_id)
    meta = vuln.metadata_ if isinstance(vuln.metadata_, dict) else {}
    return {"finding_id": vuln_id, "report_review": meta.get("report_review")}
