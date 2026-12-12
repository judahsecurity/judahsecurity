"""Deterministic security hygiene checks, once per target.

AntiFox reports these because its model notices them and calls report_finding.
Prowl makes them structural, the same way exposure_check.py does, so they
never depend on the model or on time left in the run:

* ``missing_hsts``          the HTTPS site sends no Strict-Transport-Security
                            (or max-age=0)
* ``cookie_httponly``       a cookie is set without HttpOnly
* ``password_autocomplete`` a password field without autocomplete="off"
                            (or new-password)
* ``request_url_override``  the server honours X-Original-URL / X-Rewrite-URL:
                            GET / with the header pointing at a missing path
                            answers like that missing path
* ``url_override_access_bypass``  the impact of that override: a restricted
                            path (401/403, or a redirect to a login page)
                            answers 2xx through GET / with the header naming it

Requests go through the normal tool path (scope, method policy, request
ceiling, evidence store): about six GETs. Each issue is submitted as a
candidate citing the recorded exchanges. The independent verifier confirms by
running the same check again with fresh requests (``hygiene_recheck``), and
the proof check recomputes the result from those recorded responses. Cookie
values are never stored: exchanges record each cookie's name and flags only.
"""

from __future__ import annotations

import logging
import re
import secrets
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urljoin, urlsplit

from app.services.agent.independent_verify import (  # noqa: E402
    submission_error, submit_execution_owned,
)

logger = logging.getLogger(__name__)

HYGIENE_CLASSES = ("missing_hsts", "cookie_httponly", "password_autocomplete",
                   "request_url_override", "url_override_access_bypass")
OVERRIDE_HEADERS = ("X-Original-URL", "X-Rewrite-URL")
MAX_LOGIN_PAGES = 3
# Restricted paths tried through an honoured override header (at most
# MAX_BYPASS_PATHS, each one direct GET plus one overridden GET).
RESTRICTED_PATHS = ("/admin", "/administrator", "/manage", "/management",
                    "/internal", "/console")
MAX_BYPASS_PATHS = 4
_RESTRICTED_HINT = re.compile(r"(?i)/(?:admin|administrator|manage|management|internal|console)\b")
_LOGIN_PATH = re.compile(r"(?i)login|sign-?in|log-?on|auth|account")
_PASSWORD_INPUT = re.compile(r"<input\b[^>]*\btype\s*=\s*['\"]?password['\"]?[^>]*>", re.IGNORECASE)
_AUTOCOMPLETE = re.compile(r"\bautocomplete\s*=\s*['\"]?([\w-]+)", re.IGNORECASE)
_FORM = re.compile(r"<form\b[^>]*>", re.IGNORECASE)

TITLES = {
    "missing_hsts": "Strict transport security not enforced",
    "cookie_httponly": "Cookie without the HttpOnly flag",
    "password_autocomplete": "Password field with autocomplete enabled",
    "request_url_override": "Request URL override honoured",
    "url_override_access_bypass": "Access control bypass via request URL override",
}
# What a check shows, so a report does not claim more (an override that
# changes routing is not, by itself, an access-control bypass).
LIMITS = {
    "request_url_override": (
        " This shows the application routes on the header value. It does not by itself "
        "show an access-control bypass: that needs a path a front end restricts (for "
        "example /admin) served through the header to a user who cannot reach it directly."),
}
SEVERITY = {"missing_hsts": "low", "cookie_httponly": "low", "password_autocomplete": "low",
            "request_url_override": "medium", "url_override_access_bypass": "high"}


# -- value-free cookie flags (recorded with every exchange) ----------------------

def cookie_flags(set_cookie_values: Iterable[str]) -> List[Dict[str, Any]]:
    """[{name, httponly, secure, samesite}] from Set-Cookie headers; never the value."""
    rows = []
    for raw in list(set_cookie_values or [])[:30]:
        parts = [p.strip() for p in str(raw or "").split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()[:80]
        attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "")
                 for p in parts[1:] if p}
        rows.append({"name": name, "httponly": "httponly" in attrs, "secure": "secure" in attrs,
                     "samesite": attrs.get("samesite", "")[:20]})
    return rows


# -- evaluating recorded exchanges -----------------------------------------------

def _response(record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    payload = (record or {}).get("payload") if isinstance(record, dict) else None
    response = (payload or {}).get("response") if isinstance(payload, dict) else None
    return response if isinstance(response, dict) else {}


def _request(record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    payload = (record or {}).get("payload") if isinstance(record, dict) else None
    request = (payload or {}).get("request") if isinstance(payload, dict) else None
    return request if isinstance(request, dict) else {}


def _header(response: Dict[str, Any], name: str) -> str:
    for key, value in (response.get("headers") or {}).items():
        if str(key).lower() == name.lower():
            return str(value)
    return ""


def hsts_missing(record: Dict[str, Any]) -> Optional[str]:
    """Evidence text when an HTTPS response lacks effective HSTS, else None."""
    response = _response(record)
    url = str(_request(record).get("url") or response.get("url") or "")
    status = int(response.get("status") or 0)
    if not url.startswith("https://") or not (200 <= status < 400):
        return None
    value = _header(response, "strict-transport-security")
    if not value:
        return "no Strict-Transport-Security header"
    match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    if not match or int(match.group(1)) == 0:
        return f"Strict-Transport-Security has no effective max-age ({value[:80]})"
    return None


def cookies_without_httponly(record: Dict[str, Any]) -> List[str]:
    return [c["name"] for c in (_response(record).get("jar_flags") or [])
            if isinstance(c, dict) and c.get("name") and not c.get("httponly")]


def password_fields_with_autocomplete(record: Dict[str, Any]) -> List[str]:
    """Password inputs autocomplete may fill: no autocomplete, or not off/new-password
    on the input or its form."""
    body = str(_response(record).get("body") or "")
    found = []
    for match in _PASSWORD_INPUT.finditer(body):
        tag = match.group(0)
        value = (_AUTOCOMPLETE.search(tag).group(1).lower() if _AUTOCOMPLETE.search(tag) else "")
        if not value:
            forms = list(_FORM.finditer(body[:match.start()]))
            form_value = _AUTOCOMPLETE.search(forms[-1].group(0)) if forms else None
            value = form_value.group(1).lower() if form_value else ""
        if value not in ("off", "new-password"):
            name = re.search(r"\bname\s*=\s*['\"]?([\w\[\].-]+)", tag, re.IGNORECASE)
            found.append(name.group(1) if name else "password")
    return found[:5]


def override_honoured(baseline: Dict[str, Any], missing: Dict[str, Any],
                      overridden: Dict[str, Any]) -> Optional[str]:
    """GET / normally answers A; the missing path answers B != A; GET / with the
    override header naming the missing path answers B too."""
    a, b, c = (int(_response(r).get("status") or 0) for r in (baseline, missing, overridden))
    if not (a and b and c) or a == b or c != b:
        return None
    header = next((h for h in OVERRIDE_HEADERS
                   if any(str(k).lower() == h.lower() for k in (_request(overridden).get("headers") or {}))),
                  "override header")
    return f"GET / -> {a}; the missing path -> {b}; GET / with {header} naming it -> {c}"


def _restricted(record: Dict[str, Any]) -> Optional[str]:
    """How a direct request was refused, or None when it was not."""
    response = _response(record)
    status = int(response.get("status") or 0)
    if status in (401, 403):
        return str(status)
    if status in (301, 302, 303, 307, 308) and _LOGIN_PATH.search(_header(response, "location")):
        return f"{status} to a login page"
    return None


def access_bypass_shown(direct: Dict[str, Any], overridden: Dict[str, Any]) -> Optional[str]:
    """The path is refused when requested directly, and GET / with an override
    header naming that same path answers 2xx."""
    refused = _restricted(direct)
    path = urlsplit(str(_request(direct).get("url") or "")).path
    request = _request(overridden)
    status = int(_response(overridden).get("status") or 0)
    named = next((h for h in OVERRIDE_HEADERS for k, v in (request.get("headers") or {}).items()
                  if str(k).lower() == h.lower() and str(v) == path), "")
    if (not refused or not path or not named or not 200 <= status < 300
            or (urlsplit(str(request.get("url") or "")).path or "/") != "/"):
        return None
    return f"GET {path} -> {refused}; GET / with {named}: {path} -> {status}"


def restricted_paths(capability_map: Any, origin: str) -> List[str]:
    """Admin-looking paths from the map first, then the common ones."""
    cmap = capability_map if isinstance(capability_map, dict) else {}
    seen: List[str] = []
    for raw in [*(cmap.get("pages_visited") or []), *(cmap.get("endpoints") or [])][:400]:
        url = str(raw.get("url") or raw.get("path") or "") if isinstance(raw, dict) else str(raw)
        path = urlsplit(url).path if "://" in url else url.split("?", 1)[0]
        if ((("://" not in url) or _origin(url) == origin) and path.startswith("/")
                and _RESTRICTED_HINT.search(path) and path not in seen):
            seen.append(path)
    for path in RESTRICTED_PATHS:
        if path not in seen:
            seen.append(path)
    return seen[:MAX_BYPASS_PATHS]


def evaluate(check: str, records: List[Dict[str, Any]]) -> Optional[str]:
    """Re-derive one check's result from recorded exchanges (used by the proof check)."""
    if check == "missing_hsts" and records:
        return hsts_missing(records[0])
    if check == "cookie_httponly":
        names = sorted({n for r in records for n in cookies_without_httponly(r)})
        return f"cookies set without HttpOnly: {', '.join(names)}" if names else None
    if check == "password_autocomplete":
        fields = [f for r in records for f in password_fields_with_autocomplete(r)]
        return f"password field(s) without autocomplete=off: {', '.join(fields)}" if fields else None
    if check == "request_url_override" and len(records) >= 3:
        return override_honoured(records[0], records[1], records[2])
    if check == "url_override_access_bypass" and len(records) >= 2:
        return access_bypass_shown(records[0], records[1])
    return None


# -- running the checks ----------------------------------------------------------

def _origin(target: str) -> str:
    parts = urlsplit(str(target or ""))
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def login_pages(capability_map: Any, origin: str) -> List[str]:
    """Pages with a password form (or login-looking paths) from the map."""
    cmap = capability_map if isinstance(capability_map, dict) else {}
    pages: List[str] = []
    for form in cmap.get("forms") or []:
        if not isinstance(form, dict):
            continue
        inputs = " ".join(str(i) for i in form.get("inputs") or [])
        page = str(form.get("page") or "")
        if page and (re.search(r"(?i)pass|pwd", inputs) or _LOGIN_PATH.search(page)):
            pages.append(page)
    for page in cmap.get("pages_visited") or []:
        if _LOGIN_PATH.search(urlsplit(str(page)).path or ""):
            pages.append(str(page))
    out = []
    for page in pages:
        url = page if "://" in page else urljoin(origin + "/", page.lstrip("/"))
        if _origin(url) == origin and url not in out:
            out.append(url)
    return out[:MAX_LOGIN_PAGES]


async def _get(manager: Any, url: str, headers: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
    from app.services.agent.evidence_store import evidence_store

    result = await manager._http_exchange(
        "GET", url, headers=headers or None, use_auth_session=False, follow_redirects=False,
        timeout=15, max_response_bytes=512 * 1024, map_traffic=False)
    evidence_id = str(result.get("evidence_id") or "")
    if not evidence_id:
        return None
    try:
        record = evidence_store(manager).records[evidence_id]
    except Exception:
        return None
    return {"evidence_id": evidence_id, "record": record}


async def run_checks(manager: Any, target: str, capability_map: Any = None,
                     only: Iterable[str] = ()) -> Dict[str, Dict[str, Any]]:
    """check -> {"issue": text or None, "evidence_ids": [...]} for each check run."""
    origin = _origin(target)
    wanted = set(only or HYGIENE_CLASSES)
    results: Dict[str, Dict[str, Any]] = {}
    if not origin:
        return results
    root = await _get(manager, origin + "/")
    if root is None:
        return results
    if "missing_hsts" in wanted:
        results["missing_hsts"] = {"issue": hsts_missing(root["record"]),
                                   "evidence_ids": [root["evidence_id"]]}
    pages = [root]
    if wanted & {"cookie_httponly", "password_autocomplete"}:
        for url in login_pages(capability_map, origin):
            fetched = await _get(manager, url)
            if fetched:
                pages.append(fetched)
    if "cookie_httponly" in wanted:
        hits = [p for p in pages if cookies_without_httponly(p["record"])]
        results["cookie_httponly"] = {
            "issue": evaluate("cookie_httponly", [p["record"] for p in hits]),
            "evidence_ids": [p["evidence_id"] for p in hits]}
    if "password_autocomplete" in wanted:
        hits = [p for p in pages if password_fields_with_autocomplete(p["record"])]
        results["password_autocomplete"] = {
            "issue": evaluate("password_autocomplete", [p["record"] for p in hits]),
            "evidence_ids": [p["evidence_id"] for p in hits]}
    honoured_header = ""
    if wanted & {"request_url_override", "url_override_access_bypass"}:
        nonce = "/prowl-missing-" + secrets.token_hex(5)
        missing = await _get(manager, origin + nonce)
        issue, ids = None, []
        if missing:
            for header in OVERRIDE_HEADERS:
                overridden = await _get(manager, origin + "/", {header: nonce})
                if overridden is None:
                    continue
                issue = override_honoured(root["record"], missing["record"], overridden["record"])
                ids = [root["evidence_id"], missing["evidence_id"], overridden["evidence_id"]]
                if issue:
                    honoured_header = header
                    break
        if "request_url_override" in wanted:
            results["request_url_override"] = {"issue": issue, "evidence_ids": ids}
    if "url_override_access_bypass" in wanted:
        # Impact of an honoured override: a path refused directly but served
        # through the header. Without it the finding is routing, not a bypass.
        bypass, bypass_ids = None, []
        for path in (restricted_paths(capability_map, origin) if honoured_header else []):
            direct = await _get(manager, origin + path)
            if direct is None or not _restricted(direct["record"]):
                continue
            overridden = await _get(manager, origin + "/", {honoured_header: path})
            if overridden is None:
                continue
            bypass = access_bypass_shown(direct["record"], overridden["record"])
            if bypass:
                bypass_ids = [direct["evidence_id"], overridden["evidence_id"]]
                break
        results["url_override_access_bypass"] = {"issue": bypass, "evidence_ids": bypass_ids}
    return results


async def run_hygiene_checks(manager: Any, target: str, capability_map: Any = None) -> Dict[str, Any]:
    """Run every check once and submit a candidate for each issue."""
    origin = _origin(target)
    try:
        results = await run_checks(manager, target, capability_map)
    except Exception as exc:  # scope, budget, network: never break the pipeline
        return {"success": False, "error": f"{type(exc).__name__}: {str(exc)[:120]}", "issues": []}
    issues = []
    for check, row in results.items():
        if not row.get("issue") or not row.get("evidence_ids"):
            continue
        try:
            response = await submit_execution_owned(
            manager, 
                title=f"{TITLES[check]} on {urlsplit(origin).netloc}",
                description=f"{TITLES[check]}: {row['issue']}." + LIMITS.get(check, ""),
                severity=SEVERITY[check],
                target=origin + "/", evidence=row["issue"], specialist="hygiene_check",
                evidence_ids=row["evidence_ids"], vulnerability_class=check)
            error = submission_error(response)
            if error:
                logger.warning("hygiene candidate %s refused: %s", check, error)
                continue
            # The candidate's test_type names the check for the verifier.
            _tag_candidate(manager, check, origin)
            issues.append({"check": check, "issue": row["issue"], "evidence_ids": row["evidence_ids"]})
        except Exception:
            logger.exception("hygiene candidate submission failed for %s", check)
    return {"success": True, "origin": origin, "checked": sorted(results), "issues": issues}


def _tag_candidate(manager: Any, check: str, origin: str) -> None:
    brain = getattr(manager, "_engagement_brain", None)
    if not isinstance(brain, dict):
        return
    for raw in brain.get("candidates") or []:
        if (isinstance(raw, dict) and raw.get("vulnerability_class") == check
                and str(raw.get("target") or "").startswith(origin)):
            raw["test_type"] = check


def format_result(result: Dict[str, Any]) -> str:
    if not result.get("success"):
        return f"Hygiene checks did not run: {result.get('error')}"
    lines = [f"Hygiene checks on {result.get('origin')}: {', '.join(result.get('checked') or [])}; "
             f"{len(result.get('issues') or [])} issue(s)."]
    for row in result.get("issues") or []:
        lines.append(f"- {TITLES.get(row['check'], row['check'])}: {row['issue']} "
                     f"(evidence {', '.join(row['evidence_ids'][:3])})")
    return "\n".join(lines)
