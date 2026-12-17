"""Classify a captured page as a login / sign-up / reset / SSO surface from its HTML.

The sitemap's path regexes only see URLs. A page like
``/thinmanager/videotraining/register`` is an account-creation form whose path
says nothing about auth. This module reads the HTML saved with a screenshot and
returns the form layout so the sitemap row can carry real evidence: which
fields exist, where the form posts, whether a CAPTCHA protects it, and which
identity providers it links to.

Nothing here makes network calls. Field *values* are never kept, only names,
types, labels and placeholders.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

MAX_HTML_BYTES = 2_000_000
MAX_FORMS = 8
MAX_FIELDS = 40

_PASSWORD_HINT = re.compile(r"pass(word|wd|code)?|pwd|pin\b", re.I)
_CONFIRM_HINT = re.compile(r"confirm|re-?enter|repeat|again|verify|_2$|2$", re.I)
_EMAIL_HINT = re.compile(r"e-?mail", re.I)
_USER_HINT = re.compile(r"user(name)?|login|account|uid|logon", re.I)
_NAME_HINT = re.compile(r"first.?name|last.?name|full.?name|given|surname|family", re.I)
_RESET_HINT = re.compile(r"forgot|reset|recover|lost.?password", re.I)
_REGISTER_HINT = re.compile(r"register|sign.?up|create.?account|join|enrol", re.I)
_LOGIN_HINT = re.compile(r"log.?in|sign.?in|logon|authenticate", re.I)
_MFA_HINT = re.compile(r"\b(otp|totp|mfa|2fa|one.?time|verification.?code|authenticator)\b", re.I)

_SSO_PROVIDERS = [
    ("Microsoft Entra ID", re.compile(r"login\.microsoftonline\.com|login\.live\.com|sign in with microsoft", re.I)),
    ("Google", re.compile(r"accounts\.google\.com|sign in with google|gsi/client", re.I)),
    ("Okta", re.compile(r"\.okta(preview)?\.com|okta-sign-in", re.I)),
    ("Auth0", re.compile(r"\.auth0\.com", re.I)),
    ("OneLogin", re.compile(r"\.onelogin\.com", re.I)),
    ("Ping Identity", re.compile(r"pingidentity|pingone\.com|/as/authorization\.oauth2", re.I)),
    ("ADFS", re.compile(r"/adfs/(ls|oauth2)", re.I)),
    ("SAML", re.compile(r"SAMLRequest|/saml2?/", re.I)),
    ("Apple", re.compile(r"appleid\.apple\.com", re.I)),
    ("GitHub", re.compile(r"github\.com/login/oauth", re.I)),
    ("Salesforce", re.compile(r"login\.salesforce\.com", re.I)),
    ("Keycloak", re.compile(r"/realms/[^/\"']+/protocol/openid-connect", re.I)),
    ("Amazon Cognito", re.compile(r"\.amazoncognito\.com", re.I)),
]

_CAPTCHA_PROVIDERS = [
    ("reCAPTCHA", re.compile(r"google\.com/recaptcha|recaptcha\.net|g-recaptcha", re.I)),
    ("hCaptcha", re.compile(r"hcaptcha\.com|h-captcha", re.I)),
    ("Cloudflare Turnstile", re.compile(r"challenges\.cloudflare\.com/turnstile|cf-turnstile", re.I)),
]
_SITEKEY_RE = re.compile(
    r"(?:data-sitekey\s*=\s*[\"']|[?&]k=|[?&]render=)([0-9A-Za-z_-]{20,60})", re.I
)


def _clean(text: Any, limit: int = 120) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()[:limit]


def _label_for(soup, field) -> str:
    fid = field.get("id")
    if fid:
        lab = soup.find("label", attrs={"for": fid})
        if lab:
            return _clean(lab.get_text(" "))
    parent = field.find_parent("label")
    if parent:
        return _clean(parent.get_text(" "))
    aria = field.get("aria-label")
    if aria:
        return _clean(aria)
    # Bootstrap-style: <label>Email</label><input> as siblings in one group.
    prev = field.find_previous_sibling("label")
    if prev:
        return _clean(prev.get_text(" "))
    return ""


def _field_role(name: str, ftype: str, label: str, placeholder: str) -> str:
    blob = " ".join([name, label, placeholder])
    if ftype == "password" or (_PASSWORD_HINT.search(blob) and ftype in ("text", "")):
        return "password_confirm" if _CONFIRM_HINT.search(blob) else "password"
    if ftype == "email" or _EMAIL_HINT.search(blob):
        return "email_confirm" if _CONFIRM_HINT.search(blob) else "email"
    if _MFA_HINT.search(blob):
        return "otp"
    if _NAME_HINT.search(blob):
        return "name"
    if _USER_HINT.search(blob):
        return "username"
    if ftype in ("checkbox", "radio"):
        return "choice"
    if ftype == "hidden":
        return "hidden"
    return "other"


def _classify_form(fields: List[Dict[str, Any]], context: str) -> str:
    roles = [f["role"] for f in fields]
    pw = roles.count("password")
    pw_confirm = roles.count("password_confirm")
    has_identity = any(r in ("email", "username") for r in roles)
    if "otp" in roles and not pw:
        return "mfa"
    if pw and (pw_confirm or pw >= 2 or "email_confirm" in roles or "name" in roles):
        return "registration"
    if pw:
        return "login"
    if _RESET_HINT.search(context) and has_identity:
        return "password_reset"
    if _REGISTER_HINT.search(context) and has_identity:
        return "registration"
    return "other"


def analyze_page_html(html: str, base_url: str = "") -> Dict[str, Any]:
    """Return form, CAPTCHA and SSO evidence for one HTML document."""
    out: Dict[str, Any] = {
        "page_type": None,
        "has_login": False,
        "has_sso": False,
        "forms": [],
        "captcha": None,
        "sso_providers": [],
    }
    if not html:
        return out
    html = html[:MAX_HTML_BYTES]
    try:
        from bs4 import BeautifulSoup
    except Exception:  # pragma: no cover - bs4 is a hard dependency
        return out
    soup = BeautifulSoup(html, "html.parser")
    page_title = _clean(soup.title.get_text(" ") if soup.title else "")
    h1 = soup.find(["h1", "h2"])
    heading = _clean(h1.get_text(" ") if h1 else "")

    containers = soup.find_all("form")[:MAX_FORMS]
    # SPA pages often render inputs without a <form>; treat the body as one form
    # when it holds a password field.
    if not containers and soup.find("input", attrs={"type": re.compile("password", re.I)}):
        containers = [soup.body or soup]

    page_types: List[str] = []
    for form in containers:
        fields: List[Dict[str, Any]] = []
        for el in form.find_all(["input", "select", "textarea"])[: MAX_FIELDS * 2]:
            ftype = (el.get("type") or ("select" if el.name == "select" else el.name if el.name == "textarea" else "text")).lower()
            if ftype in ("submit", "button", "image", "reset"):
                continue
            name = _clean(el.get("name") or el.get("id") or "", 80)
            if ftype == "hidden" and re.search(r"csrf|token|__requestverification|authenticity", name, re.I):
                fields.append({"name": name, "type": "hidden", "label": "", "placeholder": "",
                               "required": False, "role": "csrf"})
                continue
            if ftype == "hidden":
                continue
            label = _label_for(soup, el)
            placeholder = _clean(el.get("placeholder"))
            fields.append({
                "name": name,
                "type": ftype,
                "label": label,
                "placeholder": placeholder,
                "required": el.has_attr("required"),
                "role": _field_role(name, ftype, label, placeholder),
            })
            if len(fields) >= MAX_FIELDS:
                break
        if not fields:
            continue
        submit = form.find(["button", "input"], attrs={"type": re.compile("submit", re.I)}) or form.find("button")
        submit_text = _clean((submit.get("value") if submit and submit.name == "input" else submit.get_text(" ")) if submit else "")
        action_raw = form.get("action") if form.name == "form" else None
        action = urljoin(base_url, action_raw) if (action_raw and base_url) else (action_raw or base_url or "")
        context = " ".join([page_title, heading, submit_text, str(action_raw or ""), base_url])
        purpose = _classify_form(fields, context)
        if purpose == "other" and not any(f["role"] in ("password", "otp") for f in fields):
            # Search boxes, newsletter sign-ups, contact forms: keep out of the login view.
            if not (_LOGIN_HINT.search(submit_text) or _REGISTER_HINT.search(submit_text)):
                continue
            purpose = "registration" if _REGISTER_HINT.search(submit_text) else "login"
        method = (form.get("method") or "GET").upper() if form.name == "form" else "POST"
        parsed_action = urlparse(action) if action else None
        out["forms"].append({
            "purpose": purpose,
            "action": action[:2048],
            "method": method,
            "submit_text": submit_text,
            "cross_origin_action": bool(
                parsed_action and parsed_action.netloc and base_url
                and parsed_action.netloc.lower() != urlparse(base_url).netloc.lower()
            ),
            "insecure_action": bool(parsed_action and parsed_action.scheme == "http"),
            "has_csrf_token": any(f["role"] == "csrf" for f in fields),
            "fields": [f for f in fields if f["role"] != "csrf"],
        })
        page_types.append(purpose)

    for name, rx in _CAPTCHA_PROVIDERS:
        if rx.search(html):
            key = _SITEKEY_RE.search(html)
            out["captcha"] = {"provider": name, "site_key": key.group(1) if key else None}
            break

    providers: List[str] = []
    for name, rx in _SSO_PROVIDERS:
        if rx.search(html):
            providers.append(name)
    out["sso_providers"] = providers
    out["has_sso"] = bool(providers)

    for preferred in ("login", "mfa", "registration", "password_reset"):
        if preferred in page_types:
            out["page_type"] = preferred
            break
    if out["page_type"] is None and providers:
        out["page_type"] = "sso"
    out["has_login"] = out["page_type"] in ("login", "mfa", "registration", "password_reset", "sso")
    out["title"] = page_title or heading or None
    return out


def analyze_page_file(path: Optional[str], base_url: str = "") -> Optional[Dict[str, Any]]:
    """Read a saved HTML source file and analyze it. None when unreadable."""
    if not path:
        return None
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_HTML_BYTES)
    except OSError:
        return None
    return analyze_page_html(raw.decode("utf-8", errors="replace"), base_url)


def login_summary(analysis: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Compact version stored on sitemap_entries.extra (no per-field detail)."""
    if not analysis or not analysis.get("has_login"):
        return None
    forms = analysis.get("forms") or []
    return {
        "page_type": analysis.get("page_type"),
        "form_count": len(forms),
        "field_count": sum(len(f.get("fields") or []) for f in forms),
        "captcha": (analysis.get("captcha") or {}).get("provider"),
        "sso_providers": analysis.get("sso_providers") or [],
        "insecure_action": any(f.get("insecure_action") for f in forms),
        "cross_origin_action": any(f.get("cross_origin_action") for f in forms),
    }
