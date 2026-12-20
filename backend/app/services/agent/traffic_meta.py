"""Credential and token shape of one exchange, taken before redaction (q2).

The evidence store redacts an exchange before it is kept: Cookie,
Set-Cookie and Authorization become ``[redacted]``. After that the passive
analyzers can no longer tell a renewed session cookie from a new login, see
which cookies lack HttpOnly, read a JWT's ``alg`` or notice that the response
carried an API key. This module looks once, at record time, and keeps only
what those analyzers need:

* keyed hashes (``hmac`` with the session's fingerprint key, 10 hex) of
  session-like credential values: cookies, the Authorization header, API key
  headers, a JWT ``sub`` claim and the account name sent to a login form;
* Set-Cookie names and flags (Secure, HttpOnly, SameSite, Partitioned) with a
  keyed hash of each value;
* JWT header facts (alg, kid/jku/x5u present, unsigned, a signature that
  verifies with a short list of well-known placeholder secrets, no expiry);
* the kinds (never the values) of secret-shaped strings in the response body.

No credential, token or secret value is stored. The hash key is derived from
the server secret and the evidence namespace (``traffic_analyzers``), so the
hashes mean nothing outside this run. Everything is bounded; any error yields
an empty result and the exchange is recorded as before.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

MAX_COOKIES = 12
MAX_JWTS = 4
MAX_CREDS = 8
BODY_SCAN = 64 * 1024

_SESSION_NAME = re.compile(
    r"(?i)sess|sid$|^sid|auth|token|jwt|login|remember|identity|connect\.sid|^_?session|"
    r"phpsessid|jsessionid|asp\.net|aspxauth|laravel|access|refresh")
# Analytics, preferences and anti-CSRF cookies (double-submit tokens must be
# readable by script, so a missing HttpOnly there is not a finding).
_NOT_SESSION = re.compile(r"(?i)^(?:_ga|_gid|_gat|_fbp|_hj|ajs_|amplitude|mp_|optimizely|"
                          r"_pk_|__utm|cookieconsent|consent|lang|locale|theme|tz)|csrf|xsrf")
_JWT_TEXT = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")
_LOGIN_PATH = re.compile(r"(?i)(?:^|/)(?:log-?in|sign-?in|signon|auth(?:enticate)?|session[s]?|"
                         r"token|oauth/token|connect/token|j_security_check)(?:/|$|\.)")
_LOGOUT_PATH = re.compile(r"(?i)(?:^|/)(?:log-?out|sign-?out|logoff|session/end)(?:/|$|\.)")
_ACCOUNT_FIELDS = ("username", "user", "email", "login", "user_name", "userName", "account",
                   "identifier", "mail", "j_username", "loginId", "login_id")
# Placeholder HMAC secrets that ship in tutorials, samples and framework
# defaults. A token signed with one of them can be forged by anyone.
_PLACEHOLDER_SECRETS = (
    "secret", "secretkey", "secret-key", "secret_key", "your-256-bit-secret", "your_secret_key",
    "changeme", "change-me", "changeit", "password", "123456", "12345678", "default", "test",
    "testing", "key", "jwt", "jwtsecret", "jwt_secret", "jwt-secret", "mysecret", "supersecret",
    "s3cr3t", "admin", "token", "private", "development", "dev", "example", "qwerty",
)
_SECRET_KINDS = frozenset({"private_key", "aws_key", "github_token", "stripe_key", "slack_token",
                           "google_api_key", "openai_key", "anthropic_key"})


def _key(namespace: str) -> bytes:
    from app.services.agent.traffic_analyzers import _fingerprint_key

    return _fingerprint_key(namespace)


def keyed(value: str, namespace: str, prefix: str = "") -> str:
    digest = hmac.new(_key(namespace), f"{prefix}|{value}".encode("utf-8", "replace"),
                      hashlib.sha256).hexdigest()
    return digest[:10]


def _b64(part: str) -> bytes:
    pad = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part + pad)


def _jwt_parts(token: str) -> Optional[Tuple[Dict[str, Any], Dict[str, Any], str]]:
    pieces = token.split(".")
    if len(pieces) != 3 or len(token) > 8192:
        return None
    try:
        header = json.loads(_b64(pieces[0]))
        claims = json.loads(_b64(pieces[1]))
    except (ValueError, TypeError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None
    return header, claims, pieces[2]


def _placeholder_signed(token: str, alg: str) -> bool:
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg)
    if digest is None:
        return False
    head, _sep, signature = token.rpartition(".")
    try:
        wanted = _b64(signature)
    except (ValueError, TypeError):
        return False
    for secret in _PLACEHOLDER_SECRETS:
        if hmac.compare_digest(hmac.new(secret.encode(), head.encode(), digest).digest(), wanted):
            return True
    return False


def jwt_facts(token: str, where: str, namespace: str) -> Optional[Dict[str, Any]]:
    parts = _jwt_parts(token)
    if parts is None:
        return None
    header, claims, signature = parts
    alg = str(header.get("alg") or "")[:16]
    unsigned = alg.lower() == "none" or not signature
    row: Dict[str, Any] = {"where": where, "alg": alg or "missing", "unsigned": unsigned}
    for name in ("kid", "jku", "x5u", "jwk"):
        if header.get(name):
            row[name] = True
    if not unsigned and _placeholder_signed(token, alg.upper()):
        row["placeholder_secret"] = True
    if "exp" not in claims:
        row["no_exp"] = True
    subject = claims.get("sub") or claims.get("user_id") or claims.get("uid") or claims.get("email")
    if isinstance(subject, (str, int)) and str(subject):
        row["sub"] = keyed(str(subject), namespace, "sub")
    return row


def _headers(value: Any) -> List[Tuple[str, str]]:
    if isinstance(value, dict):
        out = []
        for name, item in value.items():
            if isinstance(item, (list, tuple)):
                out.extend((str(name).lower(), str(v)) for v in item)
            else:
                out.append((str(name).lower(), str(item if item is not None else "")))
        return out
    if isinstance(value, list):
        return [(str(item[0]).lower(), str(item[1])) for item in value[:200]
                if isinstance(item, (list, tuple)) and len(item) == 2]
    return []


def _cookie_pairs(header: str) -> List[Tuple[str, str]]:
    out = []
    for chunk in header.split(";")[:60]:
        name, sep, value = chunk.strip().partition("=")
        if sep and name:
            out.append((name.strip()[:64], value.strip()))
    return out


def session_cookie(name: str, value: str) -> bool:
    if not value or _NOT_SESSION.search(name):
        return False
    return bool(_SESSION_NAME.search(name)) or len(value) >= 24


def _split_set_cookie(value: str) -> List[str]:
    """Several Set-Cookie headers joined into one string (comma or newline)."""
    parts = re.split(r"\n|,(?=\s*[A-Za-z0-9_.\-]{1,64}=)", value)
    return [p.strip() for p in parts if p.strip()][:MAX_COOKIES]


def set_cookie_facts(raw: str, namespace: str) -> Optional[Dict[str, Any]]:
    first, *attrs = raw.split(";")
    name, sep, value = first.strip().partition("=")
    if not sep or not name.strip():
        return None
    name = name.strip()[:64]
    value = value.strip().strip('"')
    # Browsers trim whitespace around an attribute name ("SameSite = None").
    flags = {a.split("=", 1)[0].strip().lower(): (a.split("=", 1)[1].strip() if "=" in a else "")
             for a in attrs[:20]}
    cleared = (not value or flags.get("max-age") in ("0", "-1")
               or bool(re.search(r"19[0-9]{2}|1970", flags.get("expires", ""))))
    return {
        "name": name,
        "session": session_cookie(name, value),
        "secure": "secure" in flags,
        "httponly": "httponly" in flags,
        "samesite": flags.get("samesite", "")[:10].lower(),
        # w1: CHIPS. A partitioned cookie is keyed to the top-level site that
        # set it, so a cross-site page never gets it sent (cswsh_samesite.py).
        **({"partitioned": True} if "partitioned" in flags else {}),
        "cleared": cleared,
        **({"h": keyed(f"{name}={value}", namespace, "cookie")} if value else {}),
    }


def _login_account(request: Dict[str, Any], namespace: str) -> str:
    body = request.get("body")
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    if isinstance(body, dict):
        data = body
    else:
        text = str(body or "")[:16384]
        data = None
        if text.strip().startswith("{"):
            try:
                data = json.loads(text)
            except ValueError:
                data = None
        if not isinstance(data, dict):
            try:
                data = dict(parse_qsl(text, keep_blank_values=True))
            except ValueError:
                data = {}
    if not isinstance(data, dict):
        return ""
    lowered = {str(k).lower(): v for k, v in data.items()}
    for name in _ACCOUNT_FIELDS:
        value = lowered.get(name.lower())
        if isinstance(value, (str, int)) and str(value).strip():
            return keyed(str(value).strip().lower(), namespace, "account")
    return ""


def secret_kinds(text: str) -> List[str]:
    from app.services.agent.content_shield import redact_sensitive

    if not text:
        return []
    _clean, counts = redact_sensitive(text[:BODY_SCAN])
    return sorted(kind for kind in counts if kind in _SECRET_KINDS)


def compute(payload: Any, namespace: str = "") -> Dict[str, Any]:
    """Pre-redaction facts of one ``http_exchange`` payload; {} when nothing applies."""
    if not isinstance(payload, dict):
        return {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    meta: Dict[str, Any] = {}
    creds: List[str] = []
    jwts: List[Dict[str, Any]] = []
    subject = ""

    def _add_jwt(token: str, where: str) -> None:
        nonlocal subject
        if len(jwts) >= MAX_JWTS:
            return
        facts = jwt_facts(token, where, namespace)
        if facts is None:
            return
        jwts.append(facts)
        if where.startswith("request") and facts.get("sub") and not subject:
            subject = facts["sub"]

    for name, value in _headers(request.get("headers")):
        value = value.strip()
        if not value or value.lower() in ("[redacted]", "[secret]"):
            continue
        if name in ("authorization", "proxy-authorization"):
            creds.append("a:" + keyed(value, namespace, "auth"))
            token = value.split(None, 1)[-1]
            if _JWT_TEXT.fullmatch(token):
                _add_jwt(token, "request_auth")
        elif name == "cookie":
            for cname, cvalue in _cookie_pairs(value):
                # Hashed as set_cookie_facts hashes it (quotes stripped), or a
                # quoted session cookie never matched its own Set-Cookie (w1).
                cvalue = cvalue.strip('"')
                if session_cookie(cname, cvalue):
                    creds.append("c:" + keyed(f"{cname}={cvalue}", namespace, "cookie"))
                if _JWT_TEXT.fullmatch(cvalue):
                    _add_jwt(cvalue, "request_cookie")
        elif name in ("x-api-key", "api-key", "x-auth-token", "x-access-token"):
            creds.append("k:" + keyed(value, namespace, "key"))
            if _JWT_TEXT.fullmatch(value):
                _add_jwt(value, "request_auth")
    if creds:
        meta["creds"] = sorted(set(creds))[:MAX_CREDS]

    cookies = []
    for name, value in _headers(response.get("headers")):
        if name != "set-cookie" or not value or value.lower() in ("[redacted]", "[secret]"):
            continue
        for raw in _split_set_cookie(value):
            facts = set_cookie_facts(raw, namespace)
            if facts is None:
                continue
            cookies.append(facts)
            cvalue = raw.split(";", 1)[0].partition("=")[2].strip().strip('"')
            if _JWT_TEXT.fullmatch(cvalue):
                _add_jwt(cvalue, "set_cookie")
    if cookies:
        meta["set_cookies"] = cookies[:MAX_COOKIES]

    body = response.get("body")
    if not isinstance(body, str):
        body = response.get("body_preview") if isinstance(response.get("body_preview"), str) else ""
    body = body[:BODY_SCAN]
    for match in _JWT_TEXT.finditer(body):
        if len(jwts) >= MAX_JWTS:
            break
        _add_jwt(match.group(0), "response_body")
    if jwts:
        meta["jwt"] = jwts
    if subject:
        meta["subject"] = subject
    kinds = secret_kinds(body)
    if kinds:
        meta["secret_kinds"] = kinds

    method = str(request.get("method") or "GET").upper()
    try:
        path = urlsplit(str(request.get("url") or "")).path or "/"
    except ValueError:
        path = "/"
    if method == "POST" and _LOGIN_PATH.search(path):
        meta["login"] = True
        account = _login_account(request, namespace)
        if account:
            meta["login_account"] = account
    if _LOGOUT_PATH.search(path):
        meta["logout"] = True
    return meta


def safe_compute(payload: Any, namespace: str = "") -> Dict[str, Any]:
    try:
        return compute(payload, namespace)
    except Exception:  # pragma: no cover - never blocks recording
        return {}


def iter_jwts(meta: Any) -> Iterable[Dict[str, Any]]:
    if isinstance(meta, dict):
        for row in meta.get("jwt") or []:
            if isinstance(row, dict):
                yield row


__all__ = ["compute", "iter_jwts", "jwt_facts", "keyed", "safe_compute", "session_cookie",
           "set_cookie_facts"]
