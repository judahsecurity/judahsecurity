"""SEC EDGAR 10-K / 10-Q review for M&A discovery.

Public companies disclose acquisitions in their periodic reports (the
"Acquisitions" / "Business Combinations" notes of a 10-K or 10-Q, plus
subsequent-event notes). This service pulls those filings from EDGAR, cuts out
the passages that talk about acquisitions, mergers and divestitures, and turns
them into candidate acquisitions an analyst can review and accept into the
platform's M&A inventory.

Extraction runs in two tiers:

* ``llm``       — the configured platform LLM reads the passages and returns
                  structured deals (best precision).
* ``heuristic`` — regular expressions over the same passages. Always
                  available, noisier; used when no LLM is configured or the
                  LLM call fails.

EDGAR fair-access rules: requests must carry a User-Agent that identifies the
operator with a contact address (set ``SEC_EDGAR_USER_AGENT``), and must stay
under 10 requests/second.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from dataclasses import dataclass, field, asdict
from datetime import date, datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Sequence

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)

SEC_TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
SEC_SUBMISSIONS_URL = "https://data.sec.gov/submissions/CIK{cik:010d}.json"
SEC_ARCHIVE_URL = "https://www.sec.gov/Archives/edgar/data/{cik}/{acc_nodash}/{doc}"
SEC_FILING_INDEX_URL = "https://www.sec.gov/Archives/edgar/data/{cik}/{acc_nodash}/{acc}-index.htm"

DEFAULT_FORMS = ("10-K", "10-Q")
SUPPORTED_FORMS = {"10-K", "10-K/A", "10-Q", "10-Q/A", "20-F", "40-F"}

# Passage extraction budget per filing (characters sent to the extractor).
MAX_PASSAGE_CHARS = 30_000
_MIN_REQUEST_INTERVAL = 0.15  # seconds; keeps us well under 10 req/s


class SecEdgarError(Exception):
    """Raised for EDGAR lookup / fetch failures surfaced to the API."""


def _user_agent() -> str:
    ua = (getattr(settings, "SEC_EDGAR_USER_AGENT", "") or "").strip()
    return ua or "JudahSecurity-ASM/1.0 (M&A filing review; set SEC_EDGAR_USER_AGENT)"


# ─────────────────────────────────────────────────────────────────────────────
# Data shapes
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class Company:
    cik: int
    name: str
    ticker: Optional[str] = None


@dataclass
class Filing:
    form: str
    accession_number: str
    filing_date: Optional[str]
    report_date: Optional[str]
    primary_document: str
    cik: int

    @property
    def url(self) -> str:
        return SEC_ARCHIVE_URL.format(
            cik=self.cik,
            acc_nodash=self.accession_number.replace("-", ""),
            doc=self.primary_document,
        )

    @property
    def index_url(self) -> str:
        return SEC_FILING_INDEX_URL.format(
            cik=self.cik,
            acc_nodash=self.accession_number.replace("-", ""),
            acc=self.accession_number,
        )


@dataclass
class DealCandidate:
    target_name: str
    acquisition_type: str = "acquisition"  # acquisition | merger | asset_purchase | divestiture | spinoff
    status: str = "completed"  # announced | pending | completed | unknown
    announced_date: Optional[str] = None  # ISO date
    closed_date: Optional[str] = None
    deal_value: Optional[float] = None  # millions
    deal_currency: str = "USD"
    target_domain: Optional[str] = None
    evidence: str = ""
    confidence: float = 0.5
    extraction_method: str = "heuristic"
    filings: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ─────────────────────────────────────────────────────────────────────────────
# Name helpers
# ─────────────────────────────────────────────────────────────────────────────

_CORP_SUFFIX_RE = re.compile(
    r"[,\s]+(?:inc|incorporated|corp|corporation|co|company|llc|l\.l\.c|ltd|limited|plc|"
    r"gmbh|ag|sa|s\.a|sas|bv|b\.v|nv|n\.v|lp|l\.p|llp|holdings?|group|pte|pty|srl|s\.r\.l|ab|oy|as|kk)\.?$",
    re.IGNORECASE,
)


def normalize_company_name(name: str) -> str:
    """Lower-cased, punctuation- and corporate-suffix-free key for de-duplication."""
    n = (name or "").strip().strip("\"'“”‘’()").lower()
    n = n.replace("&", " and ")
    prev = None
    while prev != n:
        prev = n
        n = _CORP_SUFFIX_RE.sub("", n).strip()
    n = re.sub(r"^the\s+", "", n)
    n = re.sub(r"[^a-z0-9]+", " ", n)
    return re.sub(r"\s+", " ", n).strip()


# ─────────────────────────────────────────────────────────────────────────────
# HTTP client
# ─────────────────────────────────────────────────────────────────────────────


class EdgarClient:
    """Small throttled EDGAR client. Use as an async context manager."""

    def __init__(self, client: Optional[httpx.AsyncClient] = None):
        self._external_client = client
        self._client: Optional[httpx.AsyncClient] = client
        self._last_request = 0.0
        self._lock = asyncio.Lock()

    async def __aenter__(self) -> "EdgarClient":
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(45.0, connect=15.0),
                headers={"User-Agent": _user_agent(), "Accept-Encoding": "gzip, deflate"},
                follow_redirects=True,
            )
        return self

    async def __aexit__(self, *exc) -> None:
        if self._client is not None and self._external_client is None:
            await self._client.aclose()
        self._client = None if self._external_client is None else self._client

    async def _get(self, url: str) -> httpx.Response:
        assert self._client is not None, "use EdgarClient as an async context manager"
        async with self._lock:
            wait = _MIN_REQUEST_INTERVAL - (time.monotonic() - self._last_request)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request = time.monotonic()
        try:
            resp = await self._client.get(url)
        except httpx.HTTPError as e:
            raise SecEdgarError(f"EDGAR request failed: {e}") from e
        if resp.status_code == 403:
            raise SecEdgarError(
                "EDGAR refused the request (403). Set SEC_EDGAR_USER_AGENT to "
                "'<Company> <contact email>' as SEC fair-access rules require."
            )
        if resp.status_code == 404:
            raise SecEdgarError(f"EDGAR resource not found: {url}")
        if resp.status_code >= 400:
            raise SecEdgarError(f"EDGAR returned HTTP {resp.status_code} for {url}")
        return resp

    async def get_json(self, url: str) -> Any:
        resp = await self._get(url)
        try:
            return resp.json()
        except ValueError as e:
            raise SecEdgarError(f"EDGAR returned invalid JSON for {url}") from e

    async def get_text(self, url: str) -> str:
        return (await self._get(url)).text

    # ── Company resolution ────────────────────────────────────────────────

    async def search_companies(self, query: str, limit: int = 10) -> List[Company]:
        """Match a ticker, CIK or company name against EDGAR's ticker list."""
        q = (query or "").strip()
        if not q:
            return []
        if q.isdigit():
            data = await self.get_json(SEC_SUBMISSIONS_URL.format(cik=int(q)))
            tickers = data.get("tickers") or []
            return [Company(cik=int(q), name=data.get("name") or q, ticker=tickers[0] if tickers else None)]

        data = await self.get_json(SEC_TICKERS_URL)
        rows = data.values() if isinstance(data, dict) else data
        return rank_company_matches(
            [Company(cik=int(r["cik_str"]), name=r.get("title", ""), ticker=r.get("ticker")) for r in rows],
            q,
            limit,
        )

    async def resolve_company(self, query: str) -> Company:
        matches = await self.search_companies(query, limit=1)
        if not matches:
            raise SecEdgarError(
                f"No SEC registrant matched '{query}'. Try the ticker symbol or CIK number."
            )
        return matches[0]

    # ── Filings ───────────────────────────────────────────────────────────

    async def list_filings(
        self,
        cik: int,
        forms: Sequence[str] = DEFAULT_FORMS,
        since: Optional[date] = None,
        max_filings: int = 8,
    ) -> List[Filing]:
        data = await self.get_json(SEC_SUBMISSIONS_URL.format(cik=cik))
        return select_filings(data, cik, forms, since, max_filings)

    async def fetch_filing_text(self, filing: Filing) -> str:
        html = await self.get_text(filing.url)
        return html_to_text(html)


def rank_company_matches(companies: Iterable[Company], query: str, limit: int) -> List[Company]:
    q = query.strip()
    q_upper, q_norm = q.upper(), normalize_company_name(q)
    scored: List[tuple] = []
    seen: set = set()
    for c in companies:
        if c.cik in seen:
            continue
        name_norm = normalize_company_name(c.name)
        if c.ticker and c.ticker.upper() == q_upper:
            score = 0
        elif name_norm == q_norm:
            score = 1
        elif q_norm and name_norm.startswith(q_norm):
            score = 2
        elif q_norm and q_norm in name_norm:
            score = 3
        else:
            continue
        seen.add(c.cik)
        scored.append((score, len(c.name), c))
    scored.sort(key=lambda t: (t[0], t[1]))
    return [c for _, _, c in scored[:limit]]


def select_filings(
    submissions: Dict[str, Any],
    cik: int,
    forms: Sequence[str],
    since: Optional[date],
    max_filings: int,
) -> List[Filing]:
    """Pick the newest matching periodic reports from a submissions JSON."""
    wanted = {f.upper() for f in forms}
    recent = (submissions.get("filings") or {}).get("recent") or {}
    form_list = recent.get("form") or []
    out: List[Filing] = []
    for i, form in enumerate(form_list):
        if (form or "").upper() not in wanted:
            continue
        filing_date = _idx(recent, "filingDate", i)
        if since and filing_date:
            try:
                if date.fromisoformat(filing_date) < since:
                    continue
            except ValueError:
                pass
        doc = _idx(recent, "primaryDocument", i)
        acc = _idx(recent, "accessionNumber", i)
        if not doc or not acc:
            continue
        out.append(
            Filing(
                form=form,
                accession_number=acc,
                filing_date=filing_date,
                report_date=_idx(recent, "reportDate", i),
                primary_document=doc,
                cik=cik,
            )
        )
    out.sort(key=lambda f: f.filing_date or "", reverse=True)
    return out[:max_filings]


def _idx(d: Dict[str, List[Any]], key: str, i: int) -> Optional[str]:
    vals = d.get(key) or []
    return vals[i] if i < len(vals) and vals[i] not in ("", None) else None


# ─────────────────────────────────────────────────────────────────────────────
# Filing text → M&A passages
# ─────────────────────────────────────────────────────────────────────────────


def html_to_text(html: str) -> str:
    """Flatten a filing's HTML (incl. inline XBRL) into paragraph text."""
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "lxml") if _has_lxml() else BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "head"]):
        tag.decompose()
    # Inline XBRL hidden header holds machine facts, not prose.
    for tag in soup.find_all(re.compile(r"^ix:header$", re.I)):
        tag.decompose()
    for tag in soup.find_all(style=re.compile(r"display\s*:\s*none", re.I)):
        tag.decompose()
    # Source newlines inside a <p> are just wrapping; only block tags end a paragraph.
    marker = "\u27e6\u00b6\u27e7"  # non-whitespace, so \s+ below leaves it alone
    for br in soup.find_all("br"):
        br.replace_with(marker)
    for block in soup.find_all(["p", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table"]):
        block.insert_after(marker)
    text = soup.get_text(" ")
    text = re.sub(r"\s+", " ", text.replace("\xa0", " "))
    text = re.sub(rf"\s*(?:{marker}\s*)+", "\n", text)
    return text.strip()


def _has_lxml() -> bool:
    try:
        import lxml  # noqa: F401
        return True
    except ImportError:
        return False


_MNA_KEYWORDS = re.compile(
    r"\b(acquir(?:e|ed|es|ing)|acquisitions?|merger|merged|business combinations?|"
    r"purchase price allocation|definitive agreement|tender offer|divest(?:ed|iture|itures)?|"
    r"spin-?off|sold (?:its|our|the) .{0,40}business)\b",
    re.IGNORECASE,
)
_MNA_HEADING = re.compile(
    r"^(?:note\s+\d+[.:\-–—\s]*)?(?:\d+\.\s*)?(acquisitions?|business combinations?|"
    r"acquisitions? and divestitures?|mergers? and acquisitions?|divestitures?|subsequent events?)\b.{0,60}$",
    re.IGNORECASE,
)
# Boilerplate that mentions acquisitions but never describes a deal.
_BOILERPLATE = re.compile(
    r"(we may (?:not )?(?:be able to )?(?:acquire|make acquisitions|pursue)|future acquisitions|"
    r"acquisitions may|any acquisition|potential acquisitions|risks? (?:related|associated) to acquisitions|"
    r"acquisition-related costs? (?:are|were) expensed as incurred|goodwill is tested|"
    r"recently issued accounting|ASU \d{4}-\d{2}|forward-looking statements)",
    re.IGNORECASE,
)


def extract_mna_passages(text: str, max_chars: int = MAX_PASSAGE_CHARS) -> List[str]:
    """Return the paragraphs of a filing that describe M&A activity.

    Paragraphs under an "Acquisitions"/"Business Combinations"/"Subsequent
    events" heading are kept first, then any other paragraph that names a deal.
    Generic risk-factor language is dropped.
    """
    paragraphs = [p.strip() for p in text.split("\n") if p.strip()]
    primary: List[str] = []
    secondary: List[str] = []
    in_section = 0  # paragraphs remaining in a heading-led section
    for p in paragraphs:
        if len(p) < 120 and _MNA_HEADING.match(p):
            in_section = 12
            continue
        if in_section:
            in_section -= 1
        if len(p) < 60:
            continue
        has_kw = bool(_MNA_KEYWORDS.search(p))
        if not has_kw and not in_section:
            continue
        if _BOILERPLATE.search(p) and not _looks_like_deal(p):
            continue
        if not _looks_like_deal(p) and not in_section:
            continue
        (primary if in_section else secondary).append(p[:4000])

    out: List[str] = []
    seen: set = set()
    total = 0
    for p in primary + secondary:
        key = p[:200]
        if key in seen:
            continue
        seen.add(key)
        if total + len(p) > max_chars:
            break
        out.append(p)
        total += len(p)
    return out


_DEAL_SIGNAL = re.compile(
    r"(completed|consummated|closed|announced|entered into)\b.{0,80}\b(acquisition|merger|agreement)|"
    r"\b(we|the company|company|subsidiary)\s+(acquired|completed the acquisition|sold|divested)\b|"
    r"\bacquisition of [A-Z]|\bmerger (?:agreement )?with [A-Z]|\bpurchase price\b|\$\s?[\d,.]+\s*(?:million|billion)",
    re.IGNORECASE,
)


def _looks_like_deal(p: str) -> bool:
    return bool(_DEAL_SIGNAL.search(p))


# ─────────────────────────────────────────────────────────────────────────────
# Heuristic extraction
# ─────────────────────────────────────────────────────────────────────────────

_NAME_TOKEN = r"(?:[A-Z][A-Za-z0-9'’\-\.]*|[0-9][A-Za-z0-9\-]*[A-Za-z][A-Za-z0-9\-]*)"
_NAME_JOIN = r"(?:\s+(?:&|and|of|de|du|la|für|the)\s+|\s+|-)"
_NAME = (
    rf"(?P<name>{_NAME_TOKEN}(?:{_NAME_JOIN}{_NAME_TOKEN}){{0,7}}"
    r"(?:,?\s+(?:Inc|Corp|Corporation|LLC|L\.L\.C|Ltd|Limited|plc|PLC|GmbH|AG|S\.A|SAS|B\.V|N\.V|L\.P|LP|Co)\.?)?)"
)
_OUTSTANDING = (
    r"(?:(?:all|substantially all|\d{1,3}%|a majority|the remaining \d{1,3}%)\s+of\s+the\s+"
    r"(?:issued\s+and\s+)?(?:outstanding\s+)?(?:shares|equity(?: interests)?|stock|capital stock|"
    r"membership interests|ownership interests|share capital|assets)"
    r"(?:\s+(?:of|in)\s+the\s+capital\s+stock)?\s+(?:of|in)\s+)"
)
_HEURISTIC_PATTERNS = [
    # "completed the acquisition of X", "closed its acquisition of X"
    (re.compile(rf"\b(?:completed|consummated|closed|finalized)\s+(?:the|its|our|an?)\s+acquisition\s+of\s+{_OUTSTANDING}?(?:the\s+)?{_NAME}"), "acquisition", "completed", 0.7),
    # "we acquired X", "the Company acquired all of the outstanding shares of X"
    (re.compile(rf"\b(?:[Ww]e|[Cc]ompany|[Ss]ubsidiary|[Ii]t)\s+(?:also\s+)?acquired\s+{_OUTSTANDING}?(?:the\s+)?{_NAME}"), "acquisition", "completed", 0.65),
    # "agreement to acquire X", "agreed to acquire X"
    (re.compile(rf"\b(?:agreement|agreed|plans?|intends?)\s+to\s+acquire\s+{_OUTSTANDING}?(?:the\s+)?{_NAME}"), "acquisition", "pending", 0.6),
    # "merger with X" / "merged with X"
    (re.compile(rf"\b(?:merger|merged)\s+(?:agreement\s+)?with\s+(?:the\s+)?{_NAME}"), "merger", "completed", 0.55),
    # "acquisition of X" (weakest)
    (re.compile(rf"\bacquisition\s+of\s+{_OUTSTANDING}?(?:the\s+)?{_NAME}"), "acquisition", "completed", 0.45),
    # divestitures: "sold X", "divestiture of X"
    (re.compile(rf"\b(?:completed the sale of|divestiture of|divested|sold)\s+(?:our|its|the)?\s*{_NAME}"), "divestiture", "completed", 0.4),
]

_NAME_STOPWORDS = {
    "the", "company", "companies", "business", "businesses", "certain", "assets", "shares", "this",
    "these", "such", "each", "a", "an", "its", "our", "we", "acquisition", "acquisitions", "merger",
    "agreement", "note", "notes", "goodwill", "intangible", "purchase", "price", "december", "january",
    "february", "march", "april", "may", "june", "july", "august", "september", "october", "november",
    "fiscal", "year", "quarter", "board", "directors", "series", "class", "common", "stock", "preferred",
    "term", "loan", "credit", "facility", "united", "states", "u.s", "us", "consolidated", "condensed",
    "financial", "statements", "item", "part", "form", "sec", "securities", "exchange", "act",
}
_LEADING_NOISE = re.compile(r"^(?:Inc|Corp|LLC|Ltd|On|In|During|As|Upon|Following|Effective)\b\.?\s*")


def _clean_name(raw: str, filer_norm: str) -> Optional[str]:
    name = raw.strip().strip(",.;:'\"“”’")
    name = _LEADING_NOISE.sub("", name).strip()
    # Drop a trailing lowercase connector left by the greedy pattern.
    name = re.sub(r"(?:\s+(?:and|of|the|&|de|la))+$", "", name).strip(" ,.-")
    if not name or len(name) < 3 or len(name) > 120:
        return None
    norm = normalize_company_name(name)
    if not norm or norm in _NAME_STOPWORDS:
        return None
    words = norm.split()
    if all(w in _NAME_STOPWORDS for w in words):
        return None
    if filer_norm and (norm == filer_norm or norm in filer_norm.split() and len(words) == 1):
        return None
    if re.fullmatch(r"[\d\s]+", norm):
        return None
    return name


_MONEY = re.compile(r"\$\s?(?P<num>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)\s*(?P<unit>billion|million|thousand)?", re.I)
_DATE = re.compile(
    r"\b(?P<month>January|February|March|April|May|June|July|August|September|October|November|December)"
    r"\s+(?P<day>\d{1,2}),\s+(?P<year>(?:19|20)\d{2})\b"
)


def _parse_money(text: str) -> Optional[float]:
    """Largest dollar figure in the sentence, in millions."""
    best: Optional[float] = None
    for m in _MONEY.finditer(text):
        try:
            val = float(m.group("num").replace(",", ""))
        except ValueError:
            continue
        unit = (m.group("unit") or "").lower()
        if unit == "billion":
            val *= 1000
        elif unit == "thousand":
            val /= 1000
        elif not unit:
            # Bare dollars (e.g. "$12,500,000"); tiny bare numbers are per-share prices.
            if val < 100_000:
                continue
            val /= 1_000_000
        if best is None or val > best:
            best = val
    return round(best, 3) if best is not None else None


def _parse_date(text: str) -> Optional[str]:
    m = _DATE.search(text)
    if not m:
        return None
    try:
        return datetime.strptime(f"{m.group('month')} {m.group('day')} {m.group('year')}", "%B %d %Y").date().isoformat()
    except ValueError:
        return None


_ABBREV = re.compile(
    r"(?:\b(?:Inc|Corp|Co|Ltd|L\.L\.C|LLC|N\.V|B\.V|S\.A|L\.P|No|Mr|Ms|Dr|St|U\.S|approx|vs|e\.g|i\.e)|\b[A-Z])\.$"
)


def _sentence_bounds(text: str) -> List[int]:
    """Offsets where sentences start, ignoring periods after corporate abbreviations."""
    starts = [0]
    for m in re.finditer(r"[.!?]\s+|\n", text):
        if m.group().startswith(".") and _ABBREV.search(text[max(0, m.start() - 8): m.start() + 1]):
            nxt = text[m.end(): m.end() + 1]
            if not nxt or not nxt.isupper():
                continue
            # "Inc. The ..." still ends a sentence; "Inc. a provider" / "Inc., ..." does not.
            prev_word = re.search(r"(\w+)\.$", text[max(0, m.start() - 8): m.start() + 1])
            if prev_word and len(prev_word.group(1)) == 1:
                continue
        starts.append(m.end())
    return starts


def _sentence_around(text: str, start: int, end: int) -> str:
    bounds = _sentence_bounds(text)
    left = max((b for b in bounds if b <= start), default=0)
    right = min((b for b in bounds if b >= end), default=len(text))
    return text[left:right].strip()


def heuristic_extract(passages: Sequence[str], filer_name: str = "") -> List[DealCandidate]:
    filer_norm = normalize_company_name(filer_name)
    found: Dict[str, DealCandidate] = {}
    for passage in passages:
        for pattern, kind, status, conf in _HEURISTIC_PATTERNS:
            for m in pattern.finditer(passage):
                name = _clean_name(m.group("name"), filer_norm)
                if not name:
                    continue
                key = normalize_company_name(name)
                sentence = _sentence_around(passage, m.start(), m.end())
                pending = re.search(r"\b(expected to close|subject to (?:customary )?(?:closing conditions|regulatory)|has not yet closed|pending)\b", sentence, re.I)
                st = "pending" if pending else status
                date_iso = _parse_date(sentence)
                cand = DealCandidate(
                    target_name=name,
                    acquisition_type=kind,
                    status=st,
                    announced_date=date_iso if st != "completed" else None,
                    closed_date=date_iso if st == "completed" else None,
                    deal_value=_parse_money(sentence),
                    evidence=sentence[:1200],
                    confidence=conf,
                    extraction_method="heuristic",
                )
                prev = found.get(key)
                if prev is None or cand.confidence > prev.confidence:
                    if prev is not None:
                        cand.deal_value = cand.deal_value or prev.deal_value
                        cand.closed_date = cand.closed_date or prev.closed_date
                    found[key] = cand
                else:
                    prev.deal_value = prev.deal_value or cand.deal_value
                    prev.closed_date = prev.closed_date or cand.closed_date
    return list(found.values())


# ─────────────────────────────────────────────────────────────────────────────
# LLM extraction
# ─────────────────────────────────────────────────────────────────────────────

LLM_SYSTEM_PROMPT = """You review excerpts of SEC periodic reports (10-K, 10-Q) for an attack-surface-management team.
They need every company, business or brand the filer acquired, merged with, agreed to acquire, or divested,
so the acquired company's internet-facing assets can be brought into (or removed from) security monitoring.

Rules:
- Only report specific, named counterparties actually described in the excerpts. Never invent deals.
- Skip generic statements ("we may pursue acquisitions"), accounting policy text, and the filer itself.
- Asset purchases of a named business or product line count; purchases of generic equipment or real estate do not.
- deal_value is in millions of the stated currency (e.g. $1.2 billion -> 1200). Use null when not stated.
- Dates as YYYY-MM-DD (use the 1st of the month when only month/year is given); null when not stated.
- status: "completed" if closed, "pending" if signed but not closed, "announced" if only announced, else "unknown".
- acquisition_type: one of acquisition, merger, asset_purchase, divestiture, spinoff.
- target_domain: only if the excerpt names the target's website/domain; otherwise null.
- evidence: a short verbatim quote (max ~300 characters) from the excerpt supporting the deal.
- confidence: 0.0-1.0, how sure you are this is a real, specific deal.

Return ONLY a JSON object: {"deals": [{"target_name": str, "acquisition_type": str, "status": str,
"announced_date": str|null, "closed_date": str|null, "deal_value": number|null, "deal_currency": str,
"target_domain": str|null, "evidence": str, "confidence": number}]}"""


def build_llm_prompt(filer_name: str, filing: Filing, passages: Sequence[str]) -> str:
    joined = "\n\n---\n\n".join(passages)
    return (
        f"Filer: {filer_name}\nForm: {filing.form}  Filed: {filing.filing_date}  Period: {filing.report_date}\n\n"
        f"Excerpts:\n\n{joined}"
    )


_VALID_TYPES = {"acquisition", "merger", "asset_purchase", "divestiture", "spinoff"}
_VALID_STATUS = {"announced", "pending", "completed", "unknown"}


def parse_llm_deals(raw: str, filer_name: str = "") -> List[DealCandidate]:
    text = (raw or "").strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("LLM response contained no JSON object")
    data = json.loads(text[start: end + 1])
    deals = data.get("deals") if isinstance(data, dict) else None
    if not isinstance(deals, list):
        raise ValueError("LLM response missing 'deals' list")

    filer_norm = normalize_company_name(filer_name)
    out: List[DealCandidate] = []
    for d in deals:
        if not isinstance(d, dict):
            continue
        name = str(d.get("target_name") or "").strip()
        if not name or normalize_company_name(name) in ("", filer_norm):
            continue
        kind = str(d.get("acquisition_type") or "acquisition").lower()
        st = str(d.get("status") or "unknown").lower()
        try:
            value = float(d["deal_value"]) if d.get("deal_value") not in (None, "") else None
        except (TypeError, ValueError):
            value = None
        try:
            conf = max(0.0, min(1.0, float(d.get("confidence", 0.7))))
        except (TypeError, ValueError):
            conf = 0.7
        domain = (d.get("target_domain") or None)
        if domain:
            domain = re.sub(r"^https?://", "", str(domain).strip().lower()).split("/")[0] or None
        out.append(
            DealCandidate(
                target_name=name[:255],
                acquisition_type=kind if kind in _VALID_TYPES else "acquisition",
                status=st if st in _VALID_STATUS else "unknown",
                announced_date=_iso_or_none(d.get("announced_date")),
                closed_date=_iso_or_none(d.get("closed_date")),
                deal_value=value,
                deal_currency=str(d.get("deal_currency") or "USD")[:10].upper(),
                target_domain=domain,
                evidence=str(d.get("evidence") or "")[:1200],
                confidence=conf,
                extraction_method="llm",
            )
        )
    return out


def _iso_or_none(v: Any) -> Optional[str]:
    if not v:
        return None
    s = str(v).strip()[:10]
    try:
        return date.fromisoformat(s).isoformat()
    except ValueError:
        try:
            return date.fromisoformat(s[:7] + "-01").isoformat()
        except ValueError:
            return None


def llm_available() -> bool:
    provider = (getattr(settings, "AI_PROVIDER", "") or "").lower()
    if provider == "anthropic":
        return bool(getattr(settings, "ANTHROPIC_API_KEY", None))
    return bool(getattr(settings, "OPENAI_API_KEY", None))


async def llm_extract(filer_name: str, filing: Filing, passages: Sequence[str]) -> List[DealCandidate]:
    from app.services.custom_template_ai import call_llm

    raw = await call_llm(LLM_SYSTEM_PROMPT, build_llm_prompt(filer_name, filing, passages), max_tokens=4096)
    if isinstance(raw, list):  # some providers return content blocks
        raw = "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in raw)
    return parse_llm_deals(str(raw), filer_name)


# ─────────────────────────────────────────────────────────────────────────────
# Orchestration
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class FilingReviewResult:
    company: Company
    filings_reviewed: List[Dict[str, Any]]
    candidates: List[DealCandidate]
    errors: List[str]
    extraction_method: str


def merge_candidates(cands: Iterable[DealCandidate]) -> List[DealCandidate]:
    """Collapse the same target seen across several filings into one candidate."""
    merged: Dict[str, DealCandidate] = {}
    for c in cands:
        key = normalize_company_name(c.target_name)
        if not key:
            continue
        cur = merged.get(key)
        if cur is None:
            merged[key] = c
            continue
        # Keep the strongest evidence; fill blanks from the rest.
        primary, other = (c, cur) if c.confidence > cur.confidence else (cur, c)
        primary.filings = _dedupe_filings(primary.filings + other.filings)
        for attr in ("announced_date", "closed_date", "deal_value", "target_domain"):
            if getattr(primary, attr) in (None, "") and getattr(other, attr) not in (None, ""):
                setattr(primary, attr, getattr(other, attr))
        # A deal reported completed in any later filing is completed.
        if "completed" in (primary.status, other.status):
            primary.status = "completed"
        primary.confidence = min(1.0, max(primary.confidence, other.confidence) + 0.05)
        merged[key] = primary
    return sorted(merged.values(), key=lambda c: (-c.confidence, c.target_name.lower()))


def _dedupe_filings(filings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for f in filings:
        if f.get("accession_number") in seen:
            continue
        seen.add(f.get("accession_number"))
        out.append(f)
    return out


async def review_company_filings(
    company_query: str,
    forms: Sequence[str] = DEFAULT_FORMS,
    lookback_years: int = 3,
    max_filings: int = 8,
    use_llm: bool = True,
    client: Optional[httpx.AsyncClient] = None,
) -> FilingReviewResult:
    """Resolve a registrant, pull its recent 10-K/10-Q filings and extract M&A deals."""
    forms = [f.upper() for f in forms if f.upper() in SUPPORTED_FORMS] or list(DEFAULT_FORMS)
    since = date.today() - timedelta(days=365 * max(1, lookback_years))
    method = "llm" if (use_llm and llm_available()) else "heuristic"

    errors: List[str] = []
    all_cands: List[DealCandidate] = []
    reviewed: List[Dict[str, Any]] = []

    async with EdgarClient(client) as edgar:
        company = await edgar.resolve_company(company_query)
        filings = await edgar.list_filings(company.cik, forms, since, max_filings)
        if not filings:
            raise SecEdgarError(
                f"No {'/'.join(forms)} filings for {company.name} (CIK {company.cik}) in the last {lookback_years} year(s)."
            )

        for filing in filings:
            ref = {
                "form": filing.form,
                "accession_number": filing.accession_number,
                "filing_date": filing.filing_date,
                "report_date": filing.report_date,
                "url": filing.url,
                "index_url": filing.index_url,
            }
            try:
                text = await edgar.fetch_filing_text(filing)
            except SecEdgarError as e:
                errors.append(f"{filing.form} {filing.accession_number}: {e}")
                continue
            passages = extract_mna_passages(text)
            ref["passages"] = len(passages)
            cands: List[DealCandidate] = []
            filing_method = method
            if passages and method == "llm":
                try:
                    cands = await llm_extract(company.name, filing, passages)
                except Exception as e:  # noqa: BLE001 — fall back, never fail the scan on the LLM
                    logger.warning("SEC filing LLM extraction failed for %s: %s", filing.accession_number, e)
                    errors.append(f"{filing.form} {filing.accession_number}: LLM extraction failed, used heuristics ({e})")
                    filing_method = "heuristic"
            if passages and filing_method == "heuristic":
                cands = heuristic_extract(passages, company.name)
            ref["extraction_method"] = filing_method
            ref["candidates"] = len(cands)
            reviewed.append(ref)
            for c in cands:
                c.filings = [{k: ref[k] for k in ("form", "accession_number", "filing_date", "report_date", "url")}]
            all_cands.extend(cands)

    return FilingReviewResult(
        company=company,
        filings_reviewed=reviewed,
        candidates=merge_candidates(all_cands),
        errors=errors,
        extraction_method=method,
    )
