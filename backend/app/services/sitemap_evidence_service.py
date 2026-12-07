"""Evidence files for sitemap rows: captured page loads, login analysis, web secrets.

A capture is one page load in the interchange shape browser capture tools
export::

    {"requests": [
        {"requested_url": "https://partners.example.com",
         "resolved_url": "https://partners.example.com/login",
         "method": "GET", "headers": {...}, "body": "",
         "was_intercepted": false, "was_modified": false, "notes": "",
         "last_seen": "2026-11-23T08:11:56Z",
         "response": {"status_code": 302, "headers": {"location": ["/login"]},
                      "body": "<html>...", ...}},
        ...every XHR, beacon and redirect hop the page made...
    ]}

Importing a capture:
  1. normalises and redacts it (credential headers, secret values),
  2. folds every request URL into the asset's sitemap / REST / external rows,
  3. analyses the page's HTML for login, sign-up, reset and SSO forms,
  4. runs web-secret rules over first-party bodies and files findings,
  5. stores the capture as a ``SitemapEvidence`` row on the page's entry.

Screenshots feed the same pipeline with a one-request capture built from the
saved HTML source, so every screenshotted page gets evidence too.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.sitemap_entry import SitemapEntry, SitemapEvidence
from app.services.login_page_analysis import analyze_page_html, login_summary
from app.services.secret_safety import redact_secret, secret_fingerprint

logger = logging.getLogger(__name__)

MAX_REQUESTS = 300
MAX_BODY_CHARS = 1_500_000
MAX_PAYLOAD_CHARS = 12_000_000
SNIPPET_RADIUS = 160
EVIDENCE_DETECTOR = "sitemap_evidence"

_TEXT_TYPES = re.compile(
    r"text/|json|javascript|ecmascript|xml|html|x-www-form-urlencoded|graphql", re.I
)
_SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token", "api-key",
}

# Web-secret rules. ``public`` marks values that are designed to ship to
# browsers (CAPTCHA site keys, publishable keys): they are reported for
# inventory but not redacted, matching how the page itself exposes them.
SECRET_RULES: List[Dict[str, Any]] = [
    {"id": "judah.recaptcha.1", "name": "reCAPTCHA Site Key", "severity": "info", "public": True,
     "rx": re.compile(r"(?<![0-9A-Za-z_-])(6L[0-9A-Za-z_-]{38})(?![0-9A-Za-z_-])")},
    {"id": "judah.google_api_key.1", "name": "Google API Key", "severity": "medium", "public": False,
     "rx": re.compile(r"(?<![0-9A-Za-z_-])(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])")},
    {"id": "judah.aws_access_key.1", "name": "AWS Access Key ID", "severity": "high", "public": False,
     "rx": re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")},
    {"id": "judah.github_token.1", "name": "GitHub Token", "severity": "critical", "public": False,
     "rx": re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b")},
    {"id": "judah.slack_token.1", "name": "Slack Token", "severity": "high", "public": False,
     "rx": re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})")},
    {"id": "judah.slack_webhook.1", "name": "Slack Webhook URL", "severity": "high", "public": False,
     "rx": re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,})")},
    {"id": "judah.stripe_secret.1", "name": "Stripe Secret Key", "severity": "critical", "public": False,
     "rx": re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b")},
    {"id": "judah.stripe_publishable.1", "name": "Stripe Publishable Key", "severity": "info", "public": True,
     "rx": re.compile(r"\b(pk_live_[0-9A-Za-z]{20,})\b")},
    {"id": "judah.sendgrid.1", "name": "SendGrid API Key", "severity": "high", "public": False,
     "rx": re.compile(r"\b(SG\.[\w-]{22}\.[\w-]{43})\b")},
    {"id": "judah.private_key.1", "name": "Private Key", "severity": "critical", "public": False,
     "rx": re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)")},
    {"id": "judah.jwt.1", "name": "JSON Web Token", "severity": "medium", "public": False,
     "rx": re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")},
    {"id": "judah.generic_assignment.1", "name": "Hardcoded Credential", "severity": "medium", "public": False,
     "rx": re.compile(
         r"""(?i)["']?(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key)["']?\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{16,200})["']"""
     )},
]


# ── normalisation ─────────────────────────────────────────────────────────


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return bool(value)


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _headers(raw: Any) -> Dict[str, List[str]]:
    """Header map with lower-case names and list values; credentials redacted."""
    out: Dict[str, List[str]] = {}
    items: Iterable[Tuple[Any, Any]]
    if isinstance(raw, dict):
        items = raw.items()
    elif isinstance(raw, list):
        items = [
            (h.get("name"), h.get("value")) for h in raw if isinstance(h, dict)
        ]
    else:
        return out
    for name, value in items:
        if not name:
            continue
        key = str(name).strip().lower()[:128]
        values = value if isinstance(value, list) else [value]
        clean = [str(v)[:4096] for v in values if v is not None]
        if key in _SENSITIVE_HEADERS:
            clean = [redact_secret(v) for v in clean]
        out.setdefault(key, []).extend(clean)
    return out


def _content_type(headers: Dict[str, List[str]]) -> str:
    return (headers.get("content-type") or [""])[0].lower()


def _body(raw: Any, headers: Dict[str, List[str]]) -> Tuple[str, Optional[str]]:
    """Return (body, note). Binary bodies are dropped with a note."""
    if raw in (None, ""):
        return "", None
    text = raw if isinstance(raw, str) else json.dumps(raw)
    ctype = _content_type(headers)
    if ctype and not _TEXT_TYPES.search(ctype):
        return "", f"[{ctype} body omitted, {len(text)} chars]"
    if len(text) > MAX_BODY_CHARS:
        return text[:MAX_BODY_CHARS], f"[body truncated from {len(text)} chars]"
    return text, None


def normalize_capture(doc: Any) -> List[Dict[str, Any]]:
    """Coerce an uploaded capture into the canonical ``requests`` list."""
    if isinstance(doc, dict):
        reqs = doc.get("requests")
        if reqs is None and doc.get("requested_url"):
            reqs = [doc]
    elif isinstance(doc, list):
        reqs = doc
    else:
        reqs = None
    if not isinstance(reqs, list):
        raise ValueError("capture must be {\"requests\": [...]} or a list of requests")

    out: List[Dict[str, Any]] = []
    budget = MAX_PAYLOAD_CHARS
    for r in reqs[:MAX_REQUESTS]:
        if not isinstance(r, dict):
            continue
        url = str(r.get("requested_url") or r.get("url") or "").strip()
        if not url:
            continue
        req_headers = _headers(r.get("headers"))
        req_body, req_note = _body(r.get("body"), req_headers)
        resp_in = r.get("response") if isinstance(r.get("response"), dict) else {}
        resp_headers = _headers(resp_in.get("headers"))
        resp_body, resp_note = _body(resp_in.get("body"), resp_headers)
        if len(resp_body) > budget:
            resp_body, resp_note = "", f"[body omitted: capture size limit reached ({len(resp_body)} chars)]"
        budget -= len(resp_body) + len(req_body)
        response: Dict[str, Any] = {}
        if resp_in:
            response = {
                "status_code": _as_int(resp_in.get("status_code") or resp_in.get("status")),
                "headers": resp_headers,
                "body": resp_body,
                "was_intercepted": _as_bool(resp_in.get("was_intercepted")),
                "was_modified": _as_bool(resp_in.get("was_modified")),
                "notes": resp_note or str(resp_in.get("notes") or "")[:500],
            }
        out.append({
            "requested_url": url[:4096],
            "resolved_url": str(r.get("resolved_url") or url)[:4096],
            "method": str(r.get("method") or "GET").upper()[:16],
            "headers": req_headers,
            "body": req_body,
            "was_intercepted": _as_bool(r.get("was_intercepted")),
            "was_modified": _as_bool(r.get("was_modified")),
            "response": response,
            "notes": req_note or str(r.get("notes") or "")[:500],
            "last_seen": str(r.get("last_seen") or "")[:40] or None,
        })
    return out


# ── analysis ──────────────────────────────────────────────────────────────


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _apex(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _canon(url: str) -> str:
    """Compare URLs the way sitemap rows group them.

    Scheme, fragment, trailing slash and query *values* are ignored; query
    parameter *names* are kept, so ``index.php?title=Main_Page`` and
    ``index.php?title=Special:UserLogin&returnto=X`` stay distinct, matching
    the ``title=EXPR`` / ``title=EXPR&returnto=EXPR`` templates on the rows.
    """
    from urllib.parse import parse_qsl

    try:
        p = urlparse(url)
    except ValueError:
        return url
    base = f"{(p.hostname or '').lower()}{(p.path or '/').rstrip('/') or '/'}"
    names = sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)})
    return f"{base}?{'&'.join(names)}" if names else base


def primary_request(requests: List[Dict[str, Any]], page_url: str) -> Optional[Dict[str, Any]]:
    """The request whose HTML response is the page itself."""
    target = _canon(page_url)
    html = [
        r for r in requests
        if "html" in _content_type((r.get("response") or {}).get("headers") or {})
        or str((r.get("response") or {}).get("body") or "").lstrip()[:15].lower().startswith(("<!doctype", "<html"))
    ]
    for r in html:
        if _canon(r["resolved_url"]) == target or _canon(r["requested_url"]) == target:
            return r
    return html[0] if html else (requests[0] if requests else None)


def _snippet(text: str, start: int, end: int, value: str, public: bool) -> Tuple[str, int]:
    lo = max(0, start - SNIPPET_RADIUS)
    hi = min(len(text), end + SNIPPET_RADIUS)
    chunk = text[lo:hi]
    if not public:
        chunk = chunk.replace(value, redact_secret(value))
    line = text.count("\n", 0, start) + 1
    return chunk.strip("\n"), line


def scan_secrets(requests: List[Dict[str, Any]], page_url: str) -> List[Dict[str, Any]]:
    """Run web-secret rules over first-party response bodies."""
    page_apex = _apex(_host(page_url))
    found: Dict[str, Dict[str, Any]] = {}
    for r in requests:
        url = r.get("resolved_url") or r.get("requested_url") or ""
        if _apex(_host(url)) != page_apex:
            continue
        body = str((r.get("response") or {}).get("body") or "")
        if not body:
            continue
        for rule in SECRET_RULES:
            for m in rule["rx"].finditer(body):
                value = m.group(1)
                fp = secret_fingerprint(value)
                key = f"{rule['id']}|{fp}"
                if key in found:
                    continue
                snippet, line = _snippet(body, m.start(1), m.end(1), value, rule["public"])
                found[key] = {
                    "rule_id": rule["id"],
                    "rule_name": rule["name"],
                    "severity": rule["severity"],
                    "public": rule["public"],
                    "fingerprint": fp,
                    "finding": value if rule["public"] else redact_secret(value),
                    "source_url": url,
                    "line": line,
                    "snippet": snippet[: SNIPPET_RADIUS * 2 + 400],
                    "_raw": value,
                }
                if len(found) >= 50:
                    return list(found.values())
    return list(found.values())


def _redact_values(requests: List[Dict[str, Any]], secrets: List[Dict[str, Any]]) -> None:
    """Strip non-public secret values out of every stored body."""
    values = [s["_raw"] for s in secrets if not s["public"] and s.get("_raw")]
    if not values:
        return
    for r in requests:
        for holder in (r, r.get("response") or {}):
            body = holder.get("body")
            if not body:
                continue
            for v in values:
                if v in body:
                    body = body.replace(v, redact_secret(v))
            holder["body"] = body


def _is_html(r: Dict[str, Any]) -> bool:
    resp = r.get("response") or {}
    body = str(resp.get("body") or "")
    return bool(body) and (
        "html" in _content_type(resp.get("headers") or {})
        or body.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
    )


def analyze_capture(requests: List[Dict[str, Any]], page_url: str) -> Dict[str, Any]:
    """Login analysis for every first-party HTML page plus capture-level facts.

    One capture can hold several page loads (a crawl of a wiki records each
    article and its ``Special:UserLogin`` page), so each HTML response is
    analysed and keyed by its canonical URL in ``pages``.
    """
    primary = primary_request(requests, page_url)
    page_apex = _apex(_host(page_url))
    pages: Dict[str, Dict[str, Any]] = {}
    for r in requests:
        url = r.get("resolved_url") or r["requested_url"]
        if _apex(_host(url)) != page_apex or not _is_html(r):
            continue
        key = _canon(url)
        if key in pages:
            continue
        result = analyze_page_html(str(r["response"]["body"]), url)
        result["url"] = url
        pages[key] = result
        if len(pages) >= 60:
            break
    login = None
    if primary:
        login = pages.get(_canon(primary.get("resolved_url") or page_url))
    hosts = sorted({h for h in (_host(r["requested_url"]) for r in requests) if h})
    page_apex = _apex(_host(page_url))
    calls = [
        {
            "method": r["method"],
            "url": r["requested_url"][:512],
            "status": (r.get("response") or {}).get("status_code"),
        }
        for r in requests
        if r["method"] not in ("GET", "HEAD", "OPTIONS")
        or "json" in _content_type((r.get("response") or {}).get("headers") or {})
    ][:100]
    redirects = [
        {"from": r["requested_url"], "to": r["resolved_url"],
         "status": (r.get("response") or {}).get("status_code")}
        for r in requests if r["requested_url"] != r["resolved_url"]
    ][:20]
    return {
        "primary_url": (primary or {}).get("resolved_url"),
        "login": login,
        "pages": {k: v for k, v in pages.items() if v.get("has_login")},
        "hosts": hosts,
        "third_party_hosts": [h for h in hosts if _apex(h) != page_apex],
        "api_calls": calls,
        "redirects": redirects,
    }


# ── persistence ───────────────────────────────────────────────────────────


def _entry_for_url(db: Session, asset: Asset, url: str) -> Optional[SitemapEntry]:
    from app.services.sitemap_service import _record_from_parsed, parse_discovered_url

    host = _host(url)
    parsed = parse_discovered_url(url, default_host=host)
    if not parsed:
        return None
    for method in ("GET", ""):
        rec = _record_from_parsed(parsed, asset_host=host, source="evidence", method=method)
        if not rec:
            continue
        ent = (
            db.query(SitemapEntry)
            .filter(SitemapEntry.asset_id == asset.id, SitemapEntry.path_key == rec["path_key"])
            .first()
        )
        if ent:
            return ent
    target = _canon(url)
    for ent in (
        db.query(SitemapEntry)
        .filter(SitemapEntry.asset_id == asset.id, SitemapEntry.host == host)
        .limit(5000)
    ):
        if _canon(ent.url) == target:
            return ent
    return None


def _persist_secret_findings(
    db: Session, asset: Asset, page_url: str, evidence_id: int, secrets: List[Dict[str, Any]]
) -> int:
    from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus

    sev = {
        "critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
        "low": Severity.LOW, "info": Severity.INFO,
    }
    now = datetime.utcnow()
    created = 0
    for s in secrets:
        material = f"{asset.id}|{s['rule_id']}|{s['fingerprint']}"
        template_id = f"web-secret-{hashlib.sha256(material.encode()).hexdigest()[:16]}"
        meta = {k: v for k, v in s.items() if not k.startswith("_")}
        meta.update({"page_url": page_url, "evidence_id": evidence_id, "kind": "web_secret"})
        existing = (
            db.query(Vulnerability)
            .filter(Vulnerability.asset_id == asset.id, Vulnerability.template_id == template_id)
            .first()
        )
        if existing:
            existing.last_detected = now
            existing.metadata_ = meta
            existing.evidence = json.dumps(meta)[:5000]
            continue
        db.add(Vulnerability(
            title=f"Web Secret: {s['rule_name']}"[:500],
            description=(
                f"Detection rule `{s['rule_id']}` matched in the response for "
                f"`{s['source_url']}` while loading `{page_url}`."
                + (
                    " This value is designed to be public; it is recorded for inventory."
                    if s["public"] else
                    " The value is redacted here; correlate with fingerprint "
                    f"`{s['fingerprint']}` and rotate it after validation."
                )
            )[:4000],
            severity=sev.get(s["severity"], Severity.MEDIUM),
            asset_id=asset.id,
            detected_by=EVIDENCE_DETECTOR,
            template_id=template_id,
            matcher_name=s["rule_id"],
            status=VulnerabilityStatus.OPEN,
            evidence=json.dumps(meta)[:5000],
            tags=["web-secret", "public" if s["public"] else "redacted"],
            metadata_=meta,
            remediation=(
                "Confirm the key is restricted to its intended origin and scope."
                if s["public"] else
                "Rotate the credential and remove it from content served to browsers."
            ),
            first_detected=now,
            last_detected=now,
        ))
        created += 1
    return created


def store_capture(
    db: Session,
    asset: Asset,
    doc: Any,
    *,
    page_url: Optional[str] = None,
    source: str = "import",
    screenshot_id: Optional[int] = None,
    persist_findings: bool = True,
) -> Dict[str, Any]:
    """Normalise, analyse and store one capture against ``asset``. Caller commits."""
    from app.services.sitemap_service import ingest_urls_for_asset

    requests = normalize_capture(doc)
    if not requests:
        raise ValueError("capture contains no requests")
    page_url = page_url or requests[0]["requested_url"]
    page_host = _host(page_url)

    secrets = scan_secrets(requests, page_url)
    _redact_values(requests, secrets)
    analysis = analyze_capture(requests, page_url)
    analysis["secrets"] = [{k: v for k, v in s.items() if not k.startswith("_")} for s in secrets]

    # Fold every request into the sitemap. First-party writes and JSON
    # responses are REST endpoints; other hosts stay external.
    # The page's own XHR / beacon calls are REST endpoints even when they hit a
    # third party (analytics collectors, CMS embeds): they are part of what the
    # application talks to. Everything else on another host stays external.
    from app.models.sitemap_entry import KIND_API

    pages_and_links: List[Dict[str, Any]] = []
    own_api: List[Dict[str, Any]] = []
    third_party_api: List[Dict[str, Any]] = []
    for r in requests:
        if not r["requested_url"].startswith("http"):
            continue
        resp = r.get("response") or {}
        item = {"url": r["requested_url"], "method": r["method"], "status": resp.get("status_code")}
        ctype = _content_type(resp.get("headers") or {})
        is_api = (r["method"] not in ("GET", "HEAD") or "json" in ctype) and not _is_html(r)
        if not is_api:
            pages_and_links.append(item)
        elif _host(r["requested_url"]) == page_host:
            own_api.append(item)
        else:
            third_party_api.append(item)
    ingest_urls_for_asset(db, asset.organization_id, asset, pages_and_links,
                          source=source, asset_host_override=page_host)
    if own_api:
        ingest_urls_for_asset(db, asset.organization_id, asset, own_api,
                              source=source, force_api=True, asset_host_override=page_host)
    if third_party_api:
        ingest_urls_for_asset(db, asset.organization_id, asset, third_party_api,
                              source=source, force_kind=KIND_API, asset_host_override=page_host)
    db.flush()

    entry = _entry_for_url(db, asset, page_url)
    primary = primary_request(requests, page_url)
    status = ((primary or {}).get("response") or {}).get("status_code")

    payload = {"requests": requests}
    raw = json.dumps(payload, sort_keys=True)
    content_hash = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()
    ev = (
        db.query(SitemapEvidence)
        .filter(SitemapEvidence.asset_id == asset.id, SitemapEvidence.content_hash == content_hash)
        .first()
    )
    now = datetime.utcnow()
    if ev is None:
        ev = SitemapEvidence(
            organization_id=asset.organization_id,
            asset_id=asset.id,
            entry_id=entry.id if entry else None,
            screenshot_id=screenshot_id,
            page_url=page_url[:2048],
            content_hash=content_hash,
            source=source,
            request_count=len(requests),
            content_length=len(str(((primary or {}).get("response") or {}).get("body") or "")),
            http_status=status,
            payload=payload,
            analysis=analysis,
            captured_at=now,
        )
        db.add(ev)
        db.flush()
        is_new = True
    else:
        ev.captured_at = now
        ev.analysis = analysis
        if entry and not ev.entry_id:
            ev.entry_id = entry.id
        is_new = False

    if entry:
        login = analysis.get("login") or {}
        entry.has_login = bool(entry.has_login or login.get("has_login"))
        entry.has_sso = bool(entry.has_sso or login.get("has_sso"))
        entry.has_secrets = bool(entry.has_secrets or secrets)
        if status and not entry.http_status:
            entry.http_status = status
        if login.get("title") and not entry.response_title:
            entry.response_title = str(login["title"])[:512]
        extra = dict(entry.extra or {})
        summary = login_summary(login)
        if summary:
            extra["login_page"] = summary
        if secrets:
            extra["secret_rules"] = sorted(
                set(extra.get("secret_rules") or []) | {s["rule_name"] for s in secrets}
            )
        ids = list(extra.get("evidence_ids") or [])
        if ev.id not in ids:
            ids.append(ev.id)
        extra["evidence_ids"] = ids[-25:]
        extra["evidence_count"] = len(extra["evidence_ids"])
        entry.extra = extra

    # Other login pages inside the same capture (e.g. a wiki's UserLogin).
    login_pages = 0
    for key, page in (analysis.get("pages") or {}).items():
        target = entry if entry and _canon(entry.url) == key else _entry_for_url(db, asset, page["url"])
        if target is None:
            continue
        login_pages += 1
        target.has_login = True
        target.has_sso = bool(target.has_sso or page.get("has_sso"))
        extra = dict(target.extra or {})
        extra["login_page"] = login_summary(page)
        ids = list(extra.get("evidence_ids") or [])
        if ev.id not in ids:
            ids.append(ev.id)
            extra["evidence_ids"] = ids[-25:]
        if target is not entry:
            extra["evidence_count"] = len(extra["evidence_ids"])
        target.extra = extra

    created = 0
    if persist_findings and secrets:
        created = _persist_secret_findings(db, asset, page_url, ev.id, secrets)

    return {
        "evidence_id": ev.id,
        "entry_id": entry.id if entry else None,
        "asset_id": asset.id,
        "page_url": page_url,
        "request_count": len(requests),
        "duplicate": not is_new,
        "login_page": login_summary(analysis.get("login")),
        "login_pages": login_pages,
        "secrets": len(secrets),
        "findings_created": created,
    }


def import_capture(
    db: Session,
    organization_id: int,
    doc: Any,
    *,
    asset_id: Optional[int] = None,
    page_url: Optional[str] = None,
    source: str = "import",
) -> Dict[str, Any]:
    """Resolve the asset for a capture and store it. Caller commits."""
    from app.services.sitemap_service import find_asset_for_host

    requests = normalize_capture(doc)
    if not requests:
        raise ValueError("capture contains no requests")
    page_url = page_url or requests[0]["requested_url"]
    if asset_id is not None:
        asset = (
            db.query(Asset)
            .filter(Asset.id == asset_id, Asset.organization_id == organization_id)
            .first()
        )
    else:
        asset = find_asset_for_host(db, organization_id, _host(page_url))
    if asset is None:
        raise LookupError(f"no asset in this organization matches {_host(page_url) or page_url}")
    return store_capture(db, asset, {"requests": requests}, page_url=page_url, source=source)


def capture_from_screenshot(screenshot: Any) -> Optional[Dict[str, Any]]:
    """One-request capture from a screenshot's saved HTML source."""
    from app.services.screenshot_storage import resolve_stored_path

    # source_path is stored relative to SCREENSHOTS_DIR, like file_path.
    path = resolve_stored_path(getattr(screenshot, "source_path", None))
    if not path:
        return None
    try:
        with open(path, "rb") as fh:
            html = fh.read(MAX_BODY_CHARS).decode("utf-8", errors="replace")
    except OSError:
        return None
    headers = getattr(screenshot, "response_headers", None) or {}
    if not any(str(k).lower() == "content-type" for k in headers):
        headers = {**headers, "content-type": "text/html"}
    captured = getattr(screenshot, "captured_at", None)
    return {"requests": [{
        "requested_url": screenshot.url,
        "resolved_url": screenshot.url,
        "method": "GET",
        "headers": {},
        "body": "",
        "response": {
            "status_code": getattr(screenshot, "http_status", None),
            "headers": headers,
            "body": html,
        },
        "notes": "rendered DOM saved with screenshot",
        "last_seen": captured.isoformat() + "Z" if captured else None,
    }]}


def record_screenshot_evidence(db: Session, asset: Asset, screenshot: Any) -> Optional[Dict[str, Any]]:
    """Best-effort: attach a screenshot's HTML as evidence. Caller commits."""
    doc = capture_from_screenshot(screenshot)
    if not doc:
        return None
    try:
        with db.begin_nested():
            return store_capture(
                db, asset, doc, page_url=screenshot.url, source="screenshot",
                screenshot_id=screenshot.id,
            )
    except Exception as exc:  # never block screenshot ingestion
        logger.debug("screenshot evidence skipped for %s: %s", getattr(screenshot, "url", "?"), exc)
        return None


# ── read side ─────────────────────────────────────────────────────────────


def _screenshot_for(db: Session, asset: Asset, entry: SitemapEntry) -> Optional[Dict[str, Any]]:
    from app.models.screenshot import Screenshot, ScreenshotStatus

    shot = None
    if entry.screenshot_id:
        shot = db.query(Screenshot).filter(Screenshot.id == entry.screenshot_id).first()
    if shot is None:
        target = _canon(entry.url)
        for cand in (
            db.query(Screenshot)
            .filter(Screenshot.asset_id == asset.id, Screenshot.status == ScreenshotStatus.SUCCESS)
            .order_by(Screenshot.captured_at.desc())
            .limit(200)
        ):
            if _canon(cand.url) == target:
                shot = cand
                break
    if shot is None or not shot.file_path:
        return None
    return {
        "id": shot.id,
        "url": shot.url,
        "page_title": shot.page_title,
        "http_status": shot.http_status,
        "captured_at": shot.captured_at.isoformat() if shot.captured_at else None,
    }


def _secret_findings_for(db: Session, asset: Asset, entry: SitemapEntry) -> List[Dict[str, Any]]:
    from app.models.vulnerability import Vulnerability

    target = _canon(entry.url)
    rows = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.asset_id == asset.id,
            Vulnerability.detected_by.in_([EVIDENCE_DETECTOR, "js_secret_scan", "jsluice", "js_recon"]),
        )
        .order_by(Vulnerability.last_detected.desc())
        .limit(500)
        .all()
    )
    out = []
    for v in rows:
        meta = v.metadata_ or {}
        urls = {meta.get("page_url"), meta.get("source_url")}
        if not any(u and _canon(str(u)) == target for u in urls):
            continue
        out.append({
            "id": v.id,
            "title": v.title,
            "severity": getattr(v.severity, "value", str(v.severity)),
            "status": getattr(v.status, "value", str(v.status)),
            "rule_id": meta.get("rule_id") or v.matcher_name or meta.get("kind"),
            "rule_name": meta.get("rule_name") or meta.get("kind"),
            "finding": meta.get("finding") or meta.get("fingerprint"),
            "fingerprint": meta.get("fingerprint"),
            "public": bool(meta.get("public")),
            "source_url": meta.get("source_url"),
            "line": meta.get("line"),
            "snippet": meta.get("snippet"),
            "evidence_id": meta.get("evidence_id"),
            "first_seen": v.first_detected.isoformat() if v.first_detected else None,
            "last_seen": v.last_detected.isoformat() if v.last_detected else None,
        })
    return out


def entry_detail(db: Session, asset: Asset, entry: SitemapEntry) -> Dict[str, Any]:
    from sqlalchemy import or_

    ids = [int(i) for i in ((entry.extra or {}).get("evidence_ids") or []) if str(i).isdigit()]
    clause = SitemapEvidence.entry_id == entry.id
    if ids:
        clause = or_(clause, SitemapEvidence.id.in_(ids))
    evidence = (
        db.query(SitemapEvidence)
        .filter(SitemapEvidence.asset_id == asset.id, clause)
        .order_by(SitemapEvidence.captured_at.desc())
        .limit(25)
        .all()
    )
    key = _canon(entry.url)
    login = None
    analysis: Dict[str, Any] = {}
    for ev in evidence:
        a = ev.analysis or {}
        if ev.entry_id == entry.id and not analysis:
            analysis = a
        page = (a.get("pages") or {}).get(key)
        if page:
            login = page
            break
        if ev.entry_id == entry.id and (a.get("login") or {}).get("has_login"):
            login = a["login"]
            break
    if login is None and analysis:
        login = analysis.get("login")
    return {
        "entry": entry.to_dict(),
        "screenshot": _screenshot_for(db, asset, entry),
        "login": login,
        "secrets": _secret_findings_for(db, asset, entry),
        "evidence": [ev.to_summary() for ev in evidence],
        "redirects": analysis.get("redirects") or [],
        "api_calls": analysis.get("api_calls") or [],
        "third_party_hosts": analysis.get("third_party_hosts") or [],
    }
