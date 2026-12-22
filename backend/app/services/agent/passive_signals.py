"""Passive traffic signals: leads from exchanges already recorded, zero requests.

Every request Prowl sends is recorded in the evidence store. Reading those
records again finds leads a tester would spot by eye, without sending anything:

* ``cors_credentialed``    the response reflects a foreign (or ``null``) Origin
                           with ``Access-Control-Allow-Credentials: true``
* ``jwt_weak_header``      a JWT the target issued (response side only: Prowl's
                           own probes send forged tokens) whose header says
                           ``alg: none``, or carries a ``jku``/``x5u`` key URL
                           or a path-like ``kid``
* ``secret_in_response``   a high-confidence credential format in a response
                           (cloud key, Git or Slack token, live Stripe key,
                           private key)
* ``error_disclosure``     a stack trace or a database error in a response
* ``reflected_parameter``  a query parameter value echoed unencoded into HTML

The store redacts payloads before saving them, which removes JWTs and known
secret formats. So ``raw_markers`` runs on the payload *before* redaction and
keeps only the marker kind and a 12-character hash; no token or secret value
is ever stored. The other three signals read the stored (redacted) record.

A signal is a lead, never a finding: each becomes an open hypothesis through
``add_hypothesis`` (so a lead that restates a killed idea is not re-added),
and it needs the normal proof and independent verification to be filed.
Idea from ARTEX's ``traffic_signals`` and ``agent/passive_signals.go``
(github.com/BaaRai/ARTEX); independent implementation. ARTEX's source-map and
cookie-flag signals are covered here by ``js_intelligence`` and
``hygiene_checks``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional
from urllib.parse import parse_qsl, urlsplit

logger = logging.getLogger(__name__)

MAX_SCAN_CHARS = 256 * 1024
MAX_RECORDS_PER_PASS = 400
MAX_LEADS_PER_PASS = 20

_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_SECRETS = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,128}\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
)
_ERRORS = (
    ("sql_error", re.compile(
        r"You have an error in your SQL syntax|SQLSTATE\[\w+\]|PG::\w*Error|"
        r"sqlite3\.OperationalError|\bORA-\d{5}\b|Unclosed quotation mark after the character string|"
        r"SQLServerException|MySQLSyntaxErrorException", re.I)),
    ("python_traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("java_stack", re.compile(r"\bat [a-z][\w$]*(?:\.[\w$]+)+\([\w$]+\.java:\d+\)")),
    ("dotnet_error", re.compile(r"Server Error in '/' Application|\bSystem\.[A-Z]\w+(?:\.\w+)*Exception\b")),
    ("php_error", re.compile(r"(?:Fatal error|Parse error|Warning)</b>:.{0,300}? on line <b>\d+|PHP (?:Fatal error|Warning):", re.I)),
    ("node_stack", re.compile(r"\bat [\w.<>]+ \((?:/|[A-Z]:\\)[^)]+\.js:\d+:\d+\)")),
    ("ruby_stack", re.compile(r"\.rb:\d+:in `")),
)

# signal -> (class word used in the title, specialist, priority)
_ROUTES = {
    "cors_credentialed": ("CORS", "injection", "medium"),
    "jwt_weak_header": ("JWT", "auth_logic", "medium"),
    "secret_in_response": ("exposed secret", "js_secrets", "medium"),
    "error_disclosure": ("error disclosure", "injection", "low"),
    "reflected_parameter": ("XSS", "xss", "low"),
    # Cross-record signals from blind_diff.differential_leads.
    "boolean_differential": ("SQL injection", "sqli", "medium"),
    "timing_differential": ("blind injection", "sqli", "medium"),
    "quote_error_differential": ("SQL injection", "sqli", "low"),
    # Cross-record leads from traffic_intel.traffic_leads.
    "access_gap": ("access control", "api_authz", "medium"),
    "cross_identity_object": ("BOLA", "api_authz", "high"),
    "ai_surface": ("AI surface", "agent_tools", "medium"),
}


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def _lower_headers(headers: Any) -> Dict[str, str]:
    if not isinstance(headers, Mapping):
        return {}
    out: Dict[str, str] = {}
    for key, value in headers.items():
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(v) for v in value)
        out[str(key).lower()] = str(value)
    return out


def _body(part: Mapping[str, Any]) -> str:
    body = part.get("body")
    if body is None:
        body = part.get("body_preview")
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    if not isinstance(body, str):
        body = "" if body is None else json.dumps(body, default=str)
    return body[:MAX_SCAN_CHARS]


def _jwt_header(token: str) -> Optional[Dict[str, Any]]:
    head = token.split(".", 1)[0]
    try:
        raw = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def raw_markers(payload: Any) -> List[Dict[str, str]]:
    """Markers that redaction would erase, computed on the raw payload.

    Returns kinds and hashes only, never a token or secret value.
    """
    if not isinstance(payload, Mapping) or not isinstance(payload.get("response"), Mapping):
        return []
    response = payload["response"]
    out: List[Dict[str, str]] = []
    seen = set()

    def add(signal: str, detail: str, where: str, value: str) -> None:
        key = (signal, detail, _hash(value))
        if key not in seen:
            seen.add(key)
            out.append({"signal": signal, "detail": detail, "where": where, "hash": key[2]})

    # Response side only: tokens in requests may be Prowl's own forgeries
    # (jwt_probe sends alg=none and jku tokens on purpose).
    response_text = " ".join([_body(response), *_lower_headers(response.get("headers")).values()])
    for where, text in (("response", response_text),):
        for token in _JWT.findall(text)[:20]:
            header = _jwt_header(token)
            if not header:
                continue
            alg = str(header.get("alg") or "").strip().lower()
            if alg == "none":
                add("jwt_weak_header", "alg=none", where, token)
            for key in ("jku", "x5u"):
                if header.get(key):
                    add("jwt_weak_header", f"{key} key URL", where, token)
            kid = str(header.get("kid") or "")
            if kid and re.search(r"\.\.|/|\\|'|\"|;|\|", kid):
                add("jwt_weak_header", "path-like kid", where, token)
    for name, pattern in _SECRETS:
        for match in pattern.findall(response_text)[:5]:
            add("secret_in_response", name, "response", match)
    return out


def _origin(url: str) -> str:
    parts = urlsplit(url or "")
    return f"{parts.scheme}://{parts.netloc}".lower() if parts.scheme and parts.netloc else ""


def record_signals(record: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Leads from one stored record (redacted payload plus its raw markers)."""
    payload = record.get("payload")
    if not isinstance(payload, Mapping) or not isinstance(payload.get("response"), Mapping):
        return []
    request = payload.get("request") if isinstance(payload.get("request"), Mapping) else {}
    response = payload["response"]
    url = str(request.get("url") or record.get("target") or "")
    method = str(request.get("method") or "GET").upper()
    base = {"url": url, "method": method, "evidence_id": str(record.get("id") or ""),
            "identity": str(record.get("identity") or "anonymous"), "parameter": ""}
    leads: List[Dict[str, Any]] = []

    for marker in record.get("passive") or []:
        if isinstance(marker, Mapping) and marker.get("signal") in _ROUTES:
            leads.append({**base, "signal": marker["signal"],
                          "detail": f"{marker.get('detail')} in {marker.get('where')} "
                                    f"(hash {marker.get('hash')})"})

    req_headers = _lower_headers(request.get("headers"))
    resp_headers = _lower_headers(response.get("headers"))
    acao = resp_headers.get("access-control-allow-origin", "").strip()
    credentialed = resp_headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    sent_origin = req_headers.get("origin", "").strip().lower()
    if credentialed and acao:
        if acao.lower() == "null":
            leads.append({**base, "signal": "cors_credentialed",
                          "detail": "Access-Control-Allow-Origin: null with credentials"})
        elif sent_origin and acao.lower() == sent_origin and sent_origin != _origin(url):
            leads.append({**base, "signal": "cors_credentialed",
                          "detail": "foreign Origin reflected with credentials"})

    body = _body(response)
    for family, pattern in _ERRORS:
        if pattern.search(body):
            leads.append({**base, "signal": "error_disclosure", "detail": family,
                          "specialist": "sqli" if family == "sql_error" else ""})
            break

    content_type = resp_headers.get("content-type", "").lower()
    # Attack traffic (a test_type on the record) reflects its own payloads; the
    # specialist sending it already owns that lead.
    if "html" in content_type and body and not record.get("test_type"):
        for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=False):
            value = value.strip()
            if (len(value) >= 6 and not value.isdigit() and "[redacted]" not in value
                    and re.search(r"[A-Za-z]", value) and value in body):
                leads.append({**base, "signal": "reflected_parameter", "parameter": name,
                              "detail": f"query parameter {name} echoed unencoded into HTML"})
                break
    return leads


def _lead_hypothesis(lead: Mapping[str, Any], target: str):
    from app.services.agent.engagement_brain import Hypothesis, _hyp_id

    word, specialist, priority = _ROUTES[lead["signal"]]
    parts = urlsplit(lead["url"])
    where = f"{lead['method']} {parts.path or '/'}"
    param = lead.get("parameter") or ""
    hid = _hyp_id(target, "passive", lead["signal"], parts.netloc, parts.path or "/",
                  param, str(lead.get("detail", "")).split(" (hash")[0])
    titles = {
        "cors_credentialed": f"CORS: {lead['detail']} on {where}",
        "jwt_weak_header": f"JWT {lead['detail'].split(' in ')[0]} seen on {where}",
        "secret_in_response": f"Response from {where} exposes a {lead['detail'].split(' in ')[0]}",
        "error_disclosure": f"Error disclosure ({lead['detail']}) on {where}",
        "reflected_parameter": f"Reflected parameter {param} on {where} may allow XSS",
        "boolean_differential": f"Boolean differential on {param} at {where} suggests injection",
        "timing_differential": f"Delay payload on {param} at {where} slowed the response",
        "quote_error_differential": f"A quote in {param} at {where} causes a server error",
        "access_gap": f"Access gap on {where}: {lead['detail']}"[:200],
        "cross_identity_object": f"Cross-identity object use on {where}: {lead['detail']}"[:200],
        "ai_surface": f"AI surface on {where}: {lead['detail']}"[:200],
    }
    return Hypothesis(
        id=hid,
        title=titles[lead["signal"]],
        assumption=f"Passive signal from recorded traffic (no request sent): {lead['detail']}.",
        test=("Reproduce the observation with a fresh request, then prove impact with the "
              f"class-specific validator for {word}; the passive record alone is not proof."),
        pass_criteria="Impact demonstrated with the class's own proof kind and verified.",
        kill_criteria="A fresh request does not show the signal, or impact cannot be shown.",
        specialist=lead.get("specialist") or specialist,
        priority=priority,
        target=lead["url"],
        evidence=f"evidence_id={lead['evidence_id']}; {lead['detail']}",
        source="passive_signal",
        identity=lead.get("identity") or "",
        parameter=param,
    )


def queue_passive_leads(brain: Any, records: Iterable[Mapping[str, Any]],
                        scanned: set) -> List[Any]:
    """Turn signals in unscanned records into open hypotheses; returns those added.

    ``scanned`` holds record ids already read and is updated in place.
    """
    from app.services.agent.engagement_brain import add_hypothesis, count_gate_event

    existing = {h.id for h in brain.hypotheses}
    added: List[Any] = []
    read = 0
    for record in records:
        rid = str(record.get("id") or "")
        if not rid or rid in scanned:
            continue
        if read >= MAX_RECORDS_PER_PASS or len(added) >= MAX_LEADS_PER_PASS:
            break
        scanned.add(rid)
        read += 1
        try:
            leads = record_signals(record)
        except Exception:
            logger.debug("passive signals failed for %s", rid, exc_info=True)
            continue
        for lead in leads:
            hyp = _lead_hypothesis(lead, brain.target)
            if hyp.id in existing:
                continue
            existing.add(hyp.id)
            if add_hypothesis(brain, hyp):
                added.append(hyp)
    count_gate_event(brain, "passive_leads_queued", len(added))
    return added


def queue_differential_leads(brain: Any, records: Iterable[Mapping[str, Any]]) -> List[Any]:
    """Cross-record blind differential leads (blind_diff) as open hypotheses.

    Reads all records each pass (a pair can complete at any time); the
    hypothesis id makes a repeat a no-op.
    """
    from app.services.agent.blind_diff import differential_leads
    from app.services.agent.engagement_brain import add_hypothesis, count_gate_event
    from app.services.agent.traffic_intel import traffic_leads

    existing = {h.id for h in brain.hypotheses}
    added: List[Any] = []
    records = list(records)
    try:
        leads = differential_leads(records)
    except Exception:
        logger.debug("blind differential pass failed", exc_info=True)
        leads = []
    try:
        leads += traffic_leads(records)
    except Exception:
        logger.debug("traffic intelligence pass failed", exc_info=True)
    for lead in leads:
        hyp = _lead_hypothesis(lead, brain.target)
        if hyp.id in existing:
            continue
        existing.add(hyp.id)
        if add_hypothesis(brain, hyp):
            added.append(hyp)
    count_gate_event(brain, "differential_leads_queued", len(added))
    return added


__all__ = ["raw_markers", "record_signals", "queue_passive_leads", "queue_differential_leads"]
