"""SEC 10-K / 10-Q M&A review: passage extraction, deal parsing, and the API flow."""

import asyncio
import json
from datetime import date
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.services import sec_edgar_service as svc


FILER = "Acme Industrial Corp"

TENK_HTML = """
<html><head><title>10-K</title></head><body>
<div style="display:none"><ix:header>hidden xbrl facts Globex acquired</ix:header></div>
<p>PART I. Item 1. Business</p>
<p>We may pursue acquisitions in the future, and any acquisition could disrupt our business and
expose us to risks related to integrating acquired companies.</p>
<p>Note 3. Acquisitions</p>
<p>On March 3, 2025, we completed the acquisition of all of the outstanding shares of Initech Software, Inc.,
a provider of industrial cybersecurity monitoring, for total cash consideration of $1.2 billion, net of cash acquired.</p>
<p>On July 15, 2024, the Company acquired Hooli Robotics LLC for $85.5 million. The purchase price allocation is
preliminary and goodwill of $40.1 million was recorded.</p>
<p>Acquisition-related costs are expensed as incurred and were not material.</p>
<p>Note 14. Subsequent Events</p>
<p>On November 2, 2025, we entered into a definitive agreement to acquire Vandelay Industries for approximately
$310 million. The transaction is expected to close in the first quarter of 2026, subject to customary closing conditions.</p>
<p>Note 15. Divestitures</p>
<p>During 2024 we sold our Legacy Valves business to a private buyer for $12,500,000.</p>
</body></html>
"""

TENQ_HTML = """
<html><body>
<p>Note 2. Business Combinations</p>
<p>As previously disclosed, on March 3, 2025 we completed the acquisition of Initech Software, Inc. for $1.2 billion.
Initech's results are included in our Automation segment.</p>
</body></html>
"""


# ── Unit: helpers ────────────────────────────────────────────────────────────

def test_normalize_company_name_strips_suffixes_and_punctuation():
    assert svc.normalize_company_name("Initech Software, Inc.") == "initech software"
    assert svc.normalize_company_name("The Hooli Robotics LLC") == "hooli robotics"
    assert svc.normalize_company_name("Smith & Wesson Holdings Corp") == "smith and wesson"
    assert svc.normalize_company_name("Initech Software Inc") == svc.normalize_company_name("INITECH SOFTWARE, INC.")


def test_html_to_text_drops_hidden_xbrl_and_keeps_paragraphs():
    text = svc.html_to_text(TENK_HTML)
    assert "hidden xbrl facts" not in text
    assert "Note 3. Acquisitions" in text.split("\n")


def test_extract_passages_keeps_deals_and_drops_boilerplate():
    passages = svc.extract_mna_passages(svc.html_to_text(TENK_HTML))
    joined = "\n".join(passages)
    assert "Initech Software" in joined
    assert "Hooli Robotics" in joined
    assert "Vandelay Industries" in joined
    assert "We may pursue acquisitions" not in joined
    assert "expensed as incurred" not in joined


def test_heuristic_extract_finds_targets_values_and_status():
    passages = svc.extract_mna_passages(svc.html_to_text(TENK_HTML))
    cands = {svc.normalize_company_name(c.target_name): c for c in svc.heuristic_extract(passages, FILER)}

    initech = cands["initech software"]
    assert initech.status == "completed"
    assert initech.deal_value == 1200.0
    assert initech.closed_date == "2025-03-03"

    hooli = cands["hooli robotics"]
    assert hooli.deal_value == 85.5
    assert hooli.closed_date == "2024-07-15"

    vandelay = cands["vandelay industries"]
    assert vandelay.status == "pending"
    assert vandelay.announced_date == "2025-11-02"
    assert vandelay.deal_value == 310.0

    legacy = cands["legacy valves"]
    assert legacy.acquisition_type == "divestiture"
    assert legacy.deal_value == 12.5

    # The filer and generic nouns never become targets.
    assert "acme industrial" not in cands
    assert not any(k in ("company", "business", "shares") for k in cands)


def test_parse_llm_deals_validates_and_normalizes():
    raw = """```json
    {"deals": [
      {"target_name": "Initech Software, Inc.", "acquisition_type": "acquisition", "status": "completed",
       "announced_date": null, "closed_date": "2025-03", "deal_value": "1200", "deal_currency": "usd",
       "target_domain": "https://www.initech.example/about", "evidence": "completed the acquisition", "confidence": 1.4},
      {"target_name": "Acme Industrial Corp", "acquisition_type": "merger"},
      {"target_name": "Odd Co", "acquisition_type": "weird", "status": "maybe", "deal_value": "n/a"}
    ]}
    ```"""
    deals = svc.parse_llm_deals(raw, FILER)
    assert [d.target_name for d in deals] == ["Initech Software, Inc.", "Odd Co"]
    initech = deals[0]
    assert initech.closed_date == "2025-03-01"
    assert initech.deal_value == 1200.0
    assert initech.deal_currency == "USD"
    assert initech.target_domain == "www.initech.example"
    assert initech.confidence == 1.0
    assert initech.extraction_method == "llm"
    odd = deals[1]
    assert (odd.acquisition_type, odd.status, odd.deal_value) == ("acquisition", "unknown", None)


def test_parse_llm_deals_rejects_non_json():
    with pytest.raises(ValueError):
        svc.parse_llm_deals("I could not find any deals.")


def test_select_filings_filters_form_and_date():
    subs = {"filings": {"recent": {
        "form": ["8-K", "10-Q", "10-K", "10-Q", "10-K"],
        "accessionNumber": ["a-1", "a-2", "a-3", "a-4", "a-5"],
        "filingDate": ["2025-11-01", "2025-08-01", "2025-02-20", "2024-11-01", "2019-02-20"],
        "reportDate": ["", "2025-06-30", "2024-12-31", "2024-09-30", "2018-12-31"],
        "primaryDocument": ["x.htm", "q.htm", "k.htm", "q2.htm", "old.htm"],
    }}}
    out = svc.select_filings(subs, 123, ["10-K", "10-Q"], date(2024, 1, 1), 2)
    assert [f.accession_number for f in out] == ["a-2", "a-3"]
    assert out[0].url == "https://www.sec.gov/Archives/edgar/data/123/a2/q.htm"


def test_rank_company_matches_prefers_ticker_then_exact_name():
    cos = [
        svc.Company(cik=1, name="Acme Industrial Holdings Corp", ticker="AIHC"),
        svc.Company(cik=2, name="Acme Industrial Corp", ticker="ACME"),
        svc.Company(cik=3, name="Not Acme", ticker="ACMI"),
    ]
    assert svc.rank_company_matches(cos, "acme", 3)[0].cik == 2
    assert svc.rank_company_matches(cos, "Acme Industrial Corp.", 1)[0].cik == 2
    assert svc.rank_company_matches(cos, "aihc", 1)[0].cik == 1


def test_merge_candidates_combines_filings():
    a = svc.DealCandidate("Initech Software, Inc.", status="pending", confidence=0.6,
                          filings=[{"accession_number": "1"}])
    b = svc.DealCandidate("Initech Software Inc", status="completed", deal_value=1200, confidence=0.5,
                          filings=[{"accession_number": "2"}])
    merged = svc.merge_candidates([a, b])
    assert len(merged) == 1
    m = merged[0]
    assert m.status == "completed" and m.deal_value == 1200
    assert {f["accession_number"] for f in m.filings} == {"1", "2"}


# ── Mock EDGAR ───────────────────────────────────────────────────────────────

def _edgar_transport():
    today = date.today()
    submissions = {
        "name": FILER,
        "tickers": ["ACME"],
        "filings": {"recent": {
            "form": ["10-Q", "10-K"],
            "accessionNumber": ["0000123456-25-000010", "0000123456-25-000002"],
            "filingDate": [today.replace(day=1).isoformat(), (today.replace(day=1)).isoformat()],
            "reportDate": ["2025-09-30", "2024-12-31"],
            "primaryDocument": ["acme-10q.htm", "acme-10k.htm"],
        }},
    }
    tickers = {"0": {"cik_str": 123456, "ticker": "ACME", "title": FILER}}
    seen_agents = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_agents.append(request.headers.get("user-agent"))
        url = str(request.url)
        if url == svc.SEC_TICKERS_URL:
            return httpx.Response(200, json=tickers)
        if url == svc.SEC_SUBMISSIONS_URL.format(cik=123456):
            return httpx.Response(200, json=submissions)
        if url.endswith("acme-10k.htm"):
            return httpx.Response(200, text=TENK_HTML)
        if url.endswith("acme-10q.htm"):
            return httpx.Response(200, text=TENQ_HTML)
        return httpx.Response(404)

    return httpx.MockTransport(handler), seen_agents


def test_review_company_filings_heuristic_end_to_end(monkeypatch):
    monkeypatch.setattr(svc, "_MIN_REQUEST_INTERVAL", 0)
    monkeypatch.setattr(svc.settings, "SEC_EDGAR_USER_AGENT", "Test Org secops@test.example", raising=False)
    transport, agents = _edgar_transport()

    async def run():
        async with httpx.AsyncClient(transport=transport, headers={"User-Agent": svc._user_agent()}) as c:
            return await svc.review_company_filings("acme", use_llm=False, client=c)

    result = asyncio.run(run())
    assert result.company.cik == 123456
    assert result.extraction_method == "heuristic"
    assert len(result.filings_reviewed) == 2
    by_name = {svc.normalize_company_name(c.target_name): c for c in result.candidates}
    initech = by_name["initech software"]
    # Seen in both the 10-K and the 10-Q.
    assert len(initech.filings) == 2
    assert agents and all(a == "Test Org secops@test.example" for a in agents)


def test_review_falls_back_to_heuristics_when_llm_fails(monkeypatch):
    monkeypatch.setattr(svc, "_MIN_REQUEST_INTERVAL", 0)
    monkeypatch.setattr(svc, "llm_available", lambda: True)

    async def boom(*a, **k):
        raise RuntimeError("provider down")

    monkeypatch.setattr(svc, "llm_extract", boom)
    transport, _ = _edgar_transport()

    async def run():
        async with httpx.AsyncClient(transport=transport) as c:
            return await svc.review_company_filings("ACME", use_llm=True, client=c)

    result = asyncio.run(run())
    assert any("LLM extraction failed" in e for e in result.errors)
    assert all(f["extraction_method"] == "heuristic" for f in result.filings_reviewed)
    assert any("Initech" in c.target_name for c in result.candidates)


def test_unknown_company_raises():
    transport, _ = _edgar_transport()

    async def run():
        async with httpx.AsyncClient(transport=transport) as c:
            async with svc.EdgarClient(c) as e:
                await e.resolve_company("zzzz nothing")

    with pytest.raises(svc.SecEdgarError):
        asyncio.run(run())


# ── API flow ─────────────────────────────────────────────────────────────────

@pytest.fixture
def api_env(monkeypatch):
    from app.api.routes import acquisitions as routes
    from app.api.deps import get_current_active_user
    from app.db.database import Base, get_db
    from app.models.acquisition import Acquisition
    from app.models.acquisition_filing_candidate import AcquisitionFilingCandidate
    from app.models.organization import Organization

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(
        bind=engine,
        tables=[Organization.__table__, Acquisition.__table__, AcquisitionFilingCandidate.__table__],
    )
    Session = sessionmaker(bind=engine)
    with Session() as s:
        s.add(Organization(id=1, name="Acme"))
        s.add(Acquisition(organization_id=1, target_name="Hooli Robotics", source="manual"))
        s.commit()

    def test_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    user = SimpleNamespace(id=1, username="analyst", role="analyst", is_active=True)
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_active_user] = lambda: user
    app.dependency_overrides[routes.require_analyst] = lambda: user

    transport, _ = _edgar_transport()
    real_client = httpx.AsyncClient
    monkeypatch.setattr(svc, "_MIN_REQUEST_INTERVAL", 0)
    monkeypatch.setattr(svc.httpx, "AsyncClient", lambda *a, **k: real_client(transport=transport))
    return SimpleNamespace(client=TestClient(app), Session=Session, Acquisition=Acquisition)


def test_scan_accept_dismiss_flow(api_env):
    c = api_env.client
    r = c.post("/acquisitions/sec-filings/scan", json={"company": "ACME", "use_llm": False})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["company"]["cik"] == 123456
    assert body["already_tracked"] == 1  # Hooli Robotics is in the inventory
    assert body["new_candidates"] >= 3

    cands = {x["target_name"]: x for x in c.get("/acquisitions/sec-filings/candidates").json()}
    hooli = next(v for k, v in cands.items() if k.startswith("Hooli"))
    assert hooli["review_status"] == "tracked" and hooli["acquisition_id"]

    pending = c.get("/acquisitions/sec-filings/candidates", params={"review_status": "pending"}).json()
    initech = next(x for x in pending if x["target_name"].startswith("Initech"))
    legacy = next(x for x in pending if x["target_name"].startswith("Legacy"))

    r = c.post(f"/acquisitions/sec-filings/candidates/{initech['id']}/accept",
               json={"target_domain": "Initech.example"})
    assert r.status_code == 200, r.text
    acq = r.json()["acquisition"]
    assert r.json()["created"] is True
    assert acq["source"] == "sec_edgar"
    assert acq["deal_value"] == 1200.0
    assert acq["target_domains"] == ["initech.example"]
    assert len(acq["metadata_"]["sec_filings"]) == 2

    r = c.post(f"/acquisitions/sec-filings/candidates/{legacy['id']}/dismiss")
    assert r.json()["review_status"] == "dismissed"

    # A rescan keeps analyst decisions and does not duplicate rows.
    r = c.post("/acquisitions/sec-filings/scan", json={"company": "ACME", "use_llm": False})
    assert r.json()["new_candidates"] == 0
    after = {x["id"]: x for x in c.get("/acquisitions/sec-filings/candidates").json()}
    assert after[initech["id"]]["review_status"] == "accepted"
    assert after[legacy["id"]]["review_status"] == "dismissed"
    assert len(after) == len(cands)

    r = c.post(f"/acquisitions/sec-filings/candidates/{legacy['id']}/reopen")
    assert r.json()["review_status"] == "pending"


def test_scan_unknown_company_is_502(api_env):
    r = api_env.client.post("/acquisitions/sec-filings/scan", json={"company": "zzzz nothing"})
    assert r.status_code == 502
    assert "No SEC registrant" in r.json()["detail"]
