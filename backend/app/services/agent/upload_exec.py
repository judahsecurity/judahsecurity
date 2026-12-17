"""Upload-to-execution proof with an arithmetic-only canary (n1, audit G8).

Off unless the operator grants it for the run (``assessment_policy.
upload_exec_allowed``). With the grant, the file-upload specialist may upload
one small server-script file for the language it fingerprinted (PHP, JSP,
classic ASP, ASP.NET, or SSI) whose only behaviour is to print a marker and
the result of an expression over two numbers chosen for this test.

What the canary can never do is fixed here, not by the model:

* the model supplies no file content, only the language and the extension
  from a fixed allowlist; the bytes come from :func:`render_canary`;
* the rendered source must match the language's exact template
  (:func:`canary_is_safe`): two integer literals, one operator, a marker; no
  shell, file, network, include, eval or request input;
* the expected output (``marker:result``) is computed here and never appears
  in the uploaded bytes, so only server-side execution can produce it.

Proof needs both halves:

1. the uploaded file's URL returns ``marker:result``; and
2. a control: the same source uploaded under a non-executable ``.txt`` name
   comes back as source (the marker is there, the result is not).

Every uploaded file (canary and control) is written to the run's cleanup
ledger with its URL, filename and time. When the operator gives a delete
route, each is deleted through the app (a DELETE still needs a person's
approval of its exact path) and the deletion is checked with a GET. What
could not be removed is reported as residual.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

TEST_TYPE = "upload_execution"
VULN_CLASS = "upload_execution"
PROBE_KIND = "upload_exec_probe"
PROOF_KIND = "upload_exec"
LEDGER_EVENT = "upload_canary"
LEDGER_CLEANUP_EVENT = "upload_canary_cleanup"

SPECIALIST_GUIDANCE = (
    "OPERATOR GRANT (this run only): upload-to-execution testing is authorized. Use "
    "test_upload_execution for it and nothing else. Give upload_url (the observed upload "
    "form's action), file_field, the language you fingerprinted (php|jsp|asp|aspx|ssi; one "
    "extension from its allowlist at a time), any other form fields in extra_fields, and "
    "retrieval_url_template / delete_url_template with {filename} when the app's URL "
    "pattern is known. The tool writes the canary itself: it only prints the result of "
    "an expression over two numbers drawn for the test, and the tool uploads a .txt "
    "control. Never write, upload or request any other server-script file; no shell, file, "
    "network or eval code. Report every file listed as not cleaned up. Submit only a "
    "receipt with proof_confirmed: true, as vulnerability_class upload_execution."
)

# Extensions per server-side language. The double extensions cover handlers
# configured by substring (Apache AddHandler) rather than by suffix.
LANGUAGES: Dict[str, Dict[str, Any]] = {
    "php": {"extensions": (".php", ".phtml", ".php5", ".php7", ".pht", ".phar",
                           ".php.jpg", ".php.png", ".php.gif")},
    "jsp": {"extensions": (".jsp", ".jspf")},
    "asp": {"extensions": (".asp", ".cer", ".asa")},
    "aspx": {"extensions": (".aspx", ".ashx", ".asmx")},
    "ssi": {"extensions": (".shtml", ".shtm", ".stm")},
}
CONTROL_EXTENSION = ".txt"
CONTENT_TYPES = ("application/octet-stream", "text/plain", "image/png", "image/jpeg",
                 "image/gif", "application/x-php", "text/x-php", "text/html")
MAX_EXTRA_FIELDS = 8
MAX_BODY_SCAN = 256 * 1024
EXCERPT_CHARS = 240

# Operands: four digits each, so every product fits a 32-bit int (JSP, C#)
# and a VBScript Long.
_MIN_OPERAND, _MAX_OPERAND = 1000, 9999

# Defence in depth on top of the exact template match.
_FORBIDDEN = re.compile(
    r"(?i)system|exec|passthru|popen|proc_|shell|eval|assert|include|require|"
    r"file|fopen|fsockopen|curl|socket|http|_get|_post|_request|_cookie|_server|"
    r"request\.|getparameter|runtime|processbuilder|createobject|wscript|"
    r"server\.|process|reflection|class\.forname|unserialize|base64|`|\$\{|"
    r"#exec|#include|#config|cmd"
)

_MARKER = r"prowlux[0-9a-f]{8,32}"
_TEMPLATES = {
    "php": re.compile(
        r'<\?php echo "(' + _MARKER + r'):" \. \((\d{4}) \* (\d{4})\); \?>\n'),
    "jsp": re.compile(
        r'<%= "(' + _MARKER + r'):" \+ \((\d{4}) \* (\d{4})\) %>\n'),
    "asp": re.compile(
        r'<% Response\.Write\("(' + _MARKER + r'):" & \(CLng\((\d{4})\) \* CLng\((\d{4})\)\)\) %>\n'),
    "aspx": re.compile(
        r'<%@ Page Language="C#" %><%= "(' + _MARKER + r'):" \+ \((\d{4}) \* (\d{4})\) %>\n'),
    "ssi": re.compile(
        r'<!--#set var="prowl_a" value="(\d{4})" --><!--#set var="prowl_b" value="(\d{4})" -->'
        r'(' + _MARKER + r'):<!--#echo var="prowl_a" --><!--#echo var="prowl_b" -->\n'),
}


def render_canary(language: str, a: int, b: int, marker: str) -> str:
    """The canary source for ``language``: prints ``marker:`` and the result."""
    if language == "php":
        return f'<?php echo "{marker}:" . ({a} * {b}); ?>\n'
    if language == "jsp":
        return f'<%= "{marker}:" + ({a} * {b}) %>\n'
    if language == "asp":
        return f'<% Response.Write("{marker}:" & (CLng({a}) * CLng({b}))) %>\n'
    if language == "aspx":
        return f'<%@ Page Language="C#" %><%= "{marker}:" + ({a} * {b}) %>\n'
    if language == "ssi":
        # SSI has no arithmetic: the server joins two variables, so the
        # joined digits exist only in the processed output.
        return (f'<!--#set var="prowl_a" value="{a}" --><!--#set var="prowl_b" value="{b}" -->'
                f'{marker}:<!--#echo var="prowl_a" --><!--#echo var="prowl_b" -->\n')
    raise ValueError(f"Unsupported canary language: {language}")


def expected_output(language: str, a: int, b: int) -> str:
    """What only server-side execution prints after ``marker:``."""
    if language == "ssi":
        return f"{a}{b}"
    if language in _TEMPLATES:
        return str(a * b)
    raise ValueError(f"Unsupported canary language: {language}")


def canary_is_safe(language: str, source: str) -> bool:
    """The exact arithmetic-only template, two literals and a marker, nothing else."""
    pattern = _TEMPLATES.get(language)
    if pattern is None or not isinstance(source, str) or len(source) > 400:
        return False
    match = pattern.fullmatch(source)
    if not match:
        return False
    # Strip what the template allows; nothing dangerous may remain.
    return not _FORBIDDEN.search(source.replace("Response.Write", "").replace("prowlux", ""))


def parse_canary(language: str, source: str) -> Optional[Dict[str, Any]]:
    """Marker and operands of a safe canary, or None."""
    if not canary_is_safe(language, source):
        return None
    match = _TEMPLATES[language].fullmatch(source)
    groups = match.groups()
    if language == "ssi":
        a, b, marker = groups
    else:
        marker, a, b = groups
    return {"marker": marker, "a": int(a), "b": int(b)}


def new_canary(language: str, nonce: str) -> Dict[str, Any]:
    """Fresh operands and source whose bytes never hold the expected output."""
    if language not in LANGUAGES:
        raise ValueError(f"Unsupported canary language: {language}")
    if not re.fullmatch(r"[0-9a-f]{8,32}", nonce or ""):
        raise ValueError("A hex nonce is required")
    marker = "prowlux" + nonce
    for _ in range(32):
        a = _MIN_OPERAND + secrets.randbelow(_MAX_OPERAND - _MIN_OPERAND + 1)
        b = _MIN_OPERAND + secrets.randbelow(_MAX_OPERAND - _MIN_OPERAND + 1)
        source = render_canary(language, a, b, marker)
        expected = expected_output(language, a, b)
        if expected not in source and canary_is_safe(language, source):
            return {"language": language, "marker": marker, "a": a, "b": b,
                    "expected": expected, "source": source}
    raise ValueError("Could not draw operands whose result is absent from the source")


def _excerpt(body: str, needle: str) -> str:
    at = body.find(needle)
    if at < 0:
        return body[:EXCERPT_CHARS]
    start = max(0, at - 40)
    return body[start:start + EXCERPT_CHARS]


def find_object_url(upload_url: str, filename: str, body: str, headers: Dict[str, Any]) -> str:
    """The stored object's URL from the upload response, same origin only."""
    candidates: List[str] = []
    for key, value in (headers or {}).items():
        if str(key).lower() in ("location", "content-location") and filename in str(value):
            candidates.append(str(value))
    pattern = re.compile(r"[^\s\"'<>()\[\]{},]*" + re.escape(filename))
    candidates.extend(match.group(0) for match in pattern.finditer((body or "")[:MAX_BODY_SCAN]))
    base = urlsplit(upload_url)
    for raw in candidates:
        raw = raw.replace("\\/", "/").lstrip("=:")
        if not raw or raw == filename:
            continue
        url = urljoin(upload_url, raw)
        parts = urlsplit(url)
        if parts.scheme in ("http", "https") and parts.netloc == base.netloc:
            return url.split("#", 1)[0]
    return ""


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, (pa.hostname or "").lower(), pa.port) == (
        pb.scheme, (pb.hostname or "").lower(), pb.port)


def receipt_valid(payload: Any) -> bool:
    """Recompute the proof from a stored receipt; never trust its own verdict."""
    if not isinstance(payload, dict):
        return False
    language = payload.get("language")
    extension = payload.get("extension")
    if language not in LANGUAGES or extension not in LANGUAGES[language]["extensions"]:
        return False
    source = payload.get("canary_source")
    parsed = parse_canary(language, source)
    if not parsed or parsed["marker"] != payload.get("marker"):
        return False
    if [parsed["a"], parsed["b"]] != payload.get("operands"):
        return False
    expected = expected_output(language, parsed["a"], parsed["b"])
    if payload.get("expected") != expected or expected in source:
        return False
    if hashlib.sha256(source.encode()).hexdigest() != payload.get("canary_sha256"):
        return False
    proof_text = f"{parsed['marker']}:{expected}"
    retrieval = payload.get("retrieval") or {}
    control = payload.get("control") or {}
    if (not isinstance(retrieval.get("status"), int) or not 200 <= retrieval["status"] < 300
            or proof_text not in str(retrieval.get("excerpt") or "")):
        return False
    if (control.get("extension") != CONTROL_EXTENSION
            or not isinstance(control.get("status"), int) or not 200 <= control["status"] < 300
            or parsed["marker"] + ":" not in str(control.get("excerpt") or "")
            or expected in str(control.get("excerpt") or "")):
        return False
    return bool(retrieval.get("url")) and _same_origin(str(retrieval["url"]),
                                                       str(payload.get("upload_url") or ""))


def pair_valid(first: Any, second: Any) -> bool:
    """Hunter and verifier receipts: both valid, same upload, fresh operands."""
    if not receipt_valid(first) or not receipt_valid(second):
        return False
    same = ("upload_url", "language", "extension", "file_field")
    if any(first.get(key) != second.get(key) for key in same):
        return False
    return (first.get("nonce") != second.get("nonce")
            and first.get("operands") != second.get("operands"))


async def probe_upload_exec(
    upload_url: str, *, language: str, extension: str, file_field: str,
    content_type: str = "application/octet-stream",
    extra_fields: Optional[Dict[str, str]] = None,
    retrieval_url_template: str = "", delete_url_template: str = "",
    cookie: str = "", nonce: str,
    delete_allowed: Optional[Callable[[str], Awaitable[bool]]] = None,
    client_options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Upload the canary and a .txt control, fetch both, then clean up."""
    import httpx

    if language not in LANGUAGES:
        raise ValueError(f"language must be one of {sorted(LANGUAGES)}")
    if extension not in LANGUAGES[language]["extensions"]:
        raise ValueError(f"extension for {language} must be one of "
                         f"{list(LANGUAGES[language]['extensions'])}")
    if content_type not in CONTENT_TYPES:
        raise ValueError(f"content_type must be one of {list(CONTENT_TYPES)}")
    if not re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,64}", file_field or ""):
        raise ValueError("file_field must be the form's file input name")
    extra = dict(extra_fields or {})
    if len(extra) > MAX_EXTRA_FIELDS or any(
            not isinstance(k, str) or not isinstance(v, (str, int)) or len(str(v)) > 512
            for k, v in extra.items()):
        raise ValueError("extra_fields: at most 8 short string form values")
    for template in (retrieval_url_template, delete_url_template):
        if template and ("{filename}" not in template
                         or not _same_origin(template.replace("{filename}", "x"), upload_url)):
            raise ValueError("URL templates must be same-origin and contain {filename}")

    canary = new_canary(language, nonce)
    source = canary["source"]
    data = source.encode()
    proof_text = f"{canary['marker']}:{canary['expected']}"
    filename = f"prowl-ux-{nonce}{extension}"
    control_name = f"prowl-ux-{nonce}-control{CONTROL_EXTENSION}"
    headers = {"Accept": "*/*"}
    if cookie:
        headers["Cookie"] = cookie
    options = dict(client_options or {})
    if not options:
        from app.services.agent.assessment_proxy import (
            assessment_httpx_options, pin_assessment_options,
        )

        options = pin_assessment_options(assessment_httpx_options())

    uploads: List[Dict[str, Any]] = []
    requests_sent = 0

    async with httpx.AsyncClient(timeout=30, follow_redirects=False, **options) as client:
        async def _upload(name: str, ctype: str) -> Dict[str, Any]:
            nonlocal requests_sent
            requests_sent += 1
            row = {"filename": name, "uploaded_at": time.time(), "status": 0, "url": ""}
            try:
                response = await client.post(
                    upload_url, headers=headers, data={k: str(v) for k, v in extra.items()},
                    files={file_field: (name, data, ctype)})
            except httpx.HTTPError as exc:
                row["error"] = type(exc).__name__
                return row
            row["status"] = response.status_code
            body = response.text[:MAX_BODY_SCAN]
            if retrieval_url_template:
                row["url"] = retrieval_url_template.replace("{filename}", name)
            else:
                row["url"] = find_object_url(upload_url, name, body, dict(response.headers))
            return row

        async def _fetch(url: str) -> Dict[str, Any]:
            nonlocal requests_sent
            requests_sent += 1
            try:
                response = await client.get(url, headers=headers)
            except httpx.HTTPError as exc:
                return {"url": url, "status": 0, "error": type(exc).__name__, "body": ""}
            return {"url": url, "status": response.status_code,
                    "body": response.text[:MAX_BODY_SCAN]}

        main = await _upload(filename, content_type)
        uploads.append(main)
        retrieval: Dict[str, Any] = {"url": main["url"], "status": 0, "executed": False,
                                     "source_seen": False, "excerpt": ""}
        control: Dict[str, Any] = {"extension": CONTROL_EXTENSION, "filename": control_name,
                                   "status": 0, "executed": False, "source_seen": False,
                                   "excerpt": ""}
        if 200 <= main["status"] < 400 and main["url"]:
            got = await _fetch(main["url"])
            body = got["body"]
            retrieval.update(status=got["status"], executed=proof_text in body,
                             source_seen=canary["marker"] + ":" in body and proof_text not in body,
                             excerpt=_excerpt(body, canary["marker"]))
            if retrieval["executed"]:
                ctl = await _upload(control_name, "text/plain")
                uploads.append(ctl)
                if not ctl["url"] and main["url"]:
                    ctl["url"] = main["url"].replace(filename, control_name)
                control.update(upload_status=ctl["status"], url=ctl["url"])
                if 200 <= ctl["status"] < 400 and ctl["url"] and _same_origin(ctl["url"], upload_url):
                    got = await _fetch(ctl["url"])
                    body = got["body"]
                    control.update(status=got["status"], executed=proof_text in body,
                                   source_seen=canary["marker"] + ":" in body,
                                   excerpt=_excerpt(body, canary["marker"]))

        # Cleanup: every upload the server accepted, through the app's own route.
        cleanup: List[Dict[str, Any]] = []
        for row in uploads:
            if not 200 <= int(row.get("status") or 0) < 400:
                continue
            entry = {"filename": row["filename"], "url": row["url"], "deleted": False,
                     "verified": False}
            if not delete_url_template:
                entry["reason"] = "no_delete_route"
            else:
                target = delete_url_template.replace("{filename}", row["filename"])
                entry["delete_url"] = target
                allowed = bool(delete_allowed and await delete_allowed(target))
                if not allowed:
                    entry["reason"] = "delete_not_approved"
                else:
                    requests_sent += 1
                    try:
                        response = await client.delete(target, headers=headers)
                        entry["status"] = response.status_code
                        entry["deleted"] = 200 <= response.status_code < 300
                    except httpx.HTTPError as exc:
                        entry["reason"] = type(exc).__name__
                    if entry["deleted"] and row["url"]:
                        check = await _fetch(row["url"])
                        entry["verified"] = check["status"] in (404, 410)
                    if not entry["deleted"]:
                        entry.setdefault("reason", "delete_failed")
            cleanup.append(entry)

    residual = [{"filename": e["filename"], "url": e["url"],
                 "reason": e.get("reason") or ("not_verified" if not e["verified"] else "")}
                for e in cleanup if not (e["deleted"] and e["verified"])]
    payload = {
        "operation": PROBE_KIND, "test_type": TEST_TYPE,
        "upload_url": upload_url, "upload_path": urlsplit(upload_url).path or "/",
        "language": language, "extension": extension, "file_field": file_field,
        "content_type": content_type, "extra_field_names": sorted(extra)[:MAX_EXTRA_FIELDS],
        "retrieval_url_template": retrieval_url_template,
        "delete_url_template": delete_url_template,
        "nonce": nonce, "marker": canary["marker"], "operands": [canary["a"], canary["b"]],
        "operator": "concat" if language == "ssi" else "multiply",
        "expected": canary["expected"], "canary_source": source,
        "canary_sha256": hashlib.sha256(data).hexdigest(),
        "expected_in_upload": canary["expected"] in source,
        "filename": filename,
        "upload": {"status": main["status"], "url": main["url"],
                   **({"error": main["error"]} if main.get("error") else {})},
        "retrieval": {k: v for k, v in retrieval.items() if k != "body"},
        "control": control,
        "uploads": [{"filename": u["filename"], "url": u["url"], "status": u["status"],
                     "uploaded_at": u["uploaded_at"]} for u in uploads],
        "cleanup": cleanup, "residual": residual,
        "cleanup_confirmed": bool(cleanup) and not residual,
        "requests_sent": requests_sent,
    }
    payload["proof_confirmed"] = receipt_valid(payload)
    return payload


# -- run cleanup ledger ---------------------------------------------------------

def ledger_record(run_id: Optional[str], payload: Dict[str, Any], evidence_id: str) -> int:
    """One ledger row per uploaded file, plus its cleanup result. Never raises."""
    import logging
    import uuid

    from app.services.agent.action_ledger import active_run_id, append_action
    from app.services.agent.write_ledger import current_write_run

    run = run_id or current_write_run.get() or active_run_id.get()
    count = 0
    cleanup = {row["filename"]: row for row in payload.get("cleanup") or []}
    for upload in payload.get("uploads") or []:
        if not 200 <= int(upload.get("status") or 0) < 400:
            continue
        name = upload["filename"]
        at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(upload.get("uploaded_at") or time.time()))
        url = upload.get("url") or "(stored URL unknown)"
        try:
            append_action(run, f"ux-{uuid.uuid4().hex[:16]}", LEDGER_EVENT, "test_upload_execution",
                          target=str(upload.get("url") or payload.get("upload_url") or ""),
                          phase="exploitation",
                          detail=f"uploaded {name} at {at} -> {url}",
                          evidence_ids=[evidence_id] if evidence_id else [])
            row = cleanup.get(name) or {}
            outcome = ("deleted and verified" if row.get("deleted") and row.get("verified")
                       else "deleted, not verified" if row.get("deleted")
                       else f"RESIDUAL ({row.get('reason') or 'not cleaned'})")
            append_action(run, f"ux-{uuid.uuid4().hex[:16]}", LEDGER_CLEANUP_EVENT,
                          "test_upload_execution",
                          target=str(upload.get("url") or payload.get("upload_url") or ""),
                          phase="exploitation", detail=f"{name}: {outcome}",
                          evidence_ids=[evidence_id] if evidence_id else [])
            count += 1
        except Exception:
            logging.getLogger(__name__).debug("upload canary ledger write failed", exc_info=True)
    return count


def list_upload_canaries(session_id: str, organization_id: int) -> List[Dict[str, Any]]:
    """Uploaded canaries across the session's runs, with their latest cleanup state."""
    from app.db.database import SessionLocal
    from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger

    with SessionLocal() as db:
        run_ids = [r.id for r in db.query(AgentRunLedger).filter(
            AgentRunLedger.session_id == session_id,
            AgentRunLedger.organization_id == int(organization_id)).all()]
        if not run_ids:
            return []
        rows = db.query(AgentActionReceipt).filter(
            AgentActionReceipt.run_id.in_(run_ids),
            AgentActionReceipt.event.in_((LEDGER_EVENT, LEDGER_CLEANUP_EVENT)),
        ).order_by(AgentActionReceipt.created_at, AgentActionReceipt.id).all()
    out: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        detail = str(row.detail or "")
        if row.event == LEDGER_EVENT:
            match = re.match(r"uploaded (\S+) at (\S+) -> (.*)$", detail)
            if not match:
                continue
            out[match.group(1)] = {"filename": match.group(1), "uploaded_at": match.group(2),
                                   "url": match.group(3), "cleanup": "pending",
                                   "residual": True,
                                   "evidence_ids": list(row.evidence_ids or [])}
        else:
            name, _, outcome = detail.partition(": ")
            if name in out:
                out[name]["cleanup"] = outcome
                out[name]["residual"] = not outcome.startswith("deleted and verified")
    return list(out.values())


# -- tool and verifier ----------------------------------------------------------

def upload_exec_allowed(manager: Any) -> bool:
    """The run's operator grant (assessment_policy.upload_exec_allowed)."""
    return bool(getattr(manager, "_upload_exec_allowed", False))


def refusal() -> Dict[str, Any]:
    return {"success": False, "error": "upload_exec_not_authorized",
            "output": ("Upload-to-execution testing is off for this run. It needs the "
                       "operator's upload_exec_allowed grant in the run's assessment policy. "
                       "Never upload a server-script file any other way.")}


async def _delete_gate(manager: Any, url: str) -> bool:
    from app.services.agent.write_ledger import approved_deletes, ensure_delete_approved

    path = urlsplit(url).path or "/"
    if path in approved_deletes(manager):
        return True
    return await ensure_delete_approved(
        manager, url, reason="Remove the upload-execution canary Prowl uploaded")


async def _run_probe(manager: Any, params: Dict[str, Any], *, identity: str) -> Dict[str, Any]:
    import asyncio

    from app.services.agent.assessment_scope import assert_method_allowed, assert_url_in_scope
    from app.services.agent.scoped_assessment.http_observe import _cookie_header

    upload_url = str(params["upload_url"])
    assert_url_in_scope(manager, upload_url)
    for key in ("retrieval_url_template", "delete_url_template"):
        if params.get(key):
            assert_url_in_scope(manager, str(params[key]).replace("{filename}", "x"))
    # The upload is a write: it goes through the run's existing write rules.
    assert_method_allowed(manager, upload_url, "POST")
    cookie = ""
    if identity != "anonymous":
        state = await asyncio.to_thread(manager._scoped_state, identity, upload_url)
        cookie = _cookie_header(state, upload_url)
    return await probe_upload_exec(
        upload_url, language=params["language"], extension=params["extension"],
        file_field=params["file_field"], content_type=params["content_type"],
        extra_fields=params.get("extra_fields") or {},
        retrieval_url_template=params.get("retrieval_url_template") or "",
        delete_url_template=params.get("delete_url_template") or "",
        cookie=cookie, nonce=secrets.token_hex(8),
        delete_allowed=lambda url: _delete_gate(manager, url),
    )


async def run_tool(manager: Any, *, upload_url: str = "", language: str = "",
                   extension: str = "", file_field: str = "file",
                   content_type: str = "application/octet-stream",
                   extra_fields: Optional[Dict[str, str]] = None,
                   retrieval_url_template: str = "", delete_url_template: str = "",
                   identity: str = "anonymous", hypothesis_id: str = "",
                   **_: Any) -> Dict[str, Any]:
    """The ``test_upload_execution`` tool body."""
    import asyncio

    from app.services.agent.evidence_store import evidence_store

    if not upload_exec_allowed(manager):
        return refusal()
    language = str(language or "").strip().lower()
    extension = str(extension or "").strip().lower()
    if language in LANGUAGES and not extension:
        extension = LANGUAGES[language]["extensions"][0]
    params = {"upload_url": str(upload_url or "").strip(), "language": language,
              "extension": extension, "file_field": str(file_field or "file"),
              "content_type": str(content_type or "application/octet-stream"),
              "extra_fields": dict(extra_fields or {}) if isinstance(extra_fields, dict) else {},
              "retrieval_url_template": str(retrieval_url_template or ""),
              "delete_url_template": str(delete_url_template or "")}
    identity = str(identity or "anonymous")
    try:
        payload = await _run_probe(manager, params, identity=identity)
    except (ValueError, OSError) as exc:
        return {"success": False, "error": "upload_exec_refused", "output": str(exc)[:300]}
    store = evidence_store(manager)
    artifact_id = store.record(PROBE_KIND, payload, target=params["upload_url"],
                               identity=identity, hypothesis_id=str(hypothesis_id or ""),
                               test_type=TEST_TYPE, success=bool(payload["proof_confirmed"]))
    # Form values (CSRF tokens and the like) stay session-local for the verifier.
    saved = dict(getattr(manager, "_upload_exec_params", None) or {})
    saved[artifact_id] = {**params, "identity": identity}
    manager._upload_exec_params = dict(list(saved.items())[-20:])
    await asyncio.to_thread(ledger_record, None, payload, artifact_id)
    residual = payload["residual"]
    lines = [f"Upload-execution canary ({language}, {extension}) -> evidence {artifact_id}",
             f"upload status {payload['upload']['status']}, object URL "
             f"{payload['upload']['url'] or 'not found (give retrieval_url_template)'}",
             f"executed: {payload['retrieval']['executed']}; control (.txt) served as source: "
             f"{payload['control']['source_seen']}; proof_confirmed: {payload['proof_confirmed']}"]
    if residual:
        lines.append("NOT CLEANED UP (report these to the analyst): " + "; ".join(
            f"{row['filename']} at {row['url'] or '?'} ({row['reason']})" for row in residual))
    if payload["proof_confirmed"]:
        lines.append(
            "Submit with submit_finding_candidate(vulnerability_class='upload_execution', "
            f"target='{params['upload_url']}', severity='critical', evidence_ids=['{artifact_id}']). "
            "The verifier repeats the upload with fresh numbers.")
    return {"success": True, "evidence_id": artifact_id,
            "proof_confirmed": payload["proof_confirmed"],
            "executed": payload["retrieval"]["executed"],
            "control": {k: payload["control"].get(k) for k in ("status", "source_seen", "executed")},
            "uploaded": payload["uploads"], "cleanup": payload["cleanup"],
            "residual_canaries": residual, "output": "\n".join(lines)}


async def verify_candidate(tools_manager: Any, cand: Any, run: Any) -> Optional[Dict[str, Any]]:
    """Repeat the hunter's upload with fresh operands in the verifier run."""
    import logging

    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.independent_verify import apply_verdict
    from app.services.agent.proof_policy import validate_proof

    store = evidence_store(tools_manager)
    hunter = next(((eid, store.records[eid]) for eid in (cand.evidence_ids or [])
                   if eid in store.records and store.records[eid].get("kind") == PROBE_KIND),
                  None)
    if cand.vulnerability_class != VULN_CLASS and hunter is None:
        return None
    failure = "An upload-execution receipt with a confirmed canary is required"
    if not upload_exec_allowed(tools_manager):
        failure = "Upload-execution testing is not authorized for this run"
    elif hunter and hunter[1].get("payload", {}).get("proof_confirmed") is True:
        hunter_id, receipt = hunter
        params = (getattr(tools_manager, "_upload_exec_params", None) or {}).get(hunter_id)
        if not params:
            failure = "The hunter's upload parameters are not available in this session"
        elif receipt.get("target") != cand.target:
            failure = "The candidate target must be the receipt's upload URL"
        else:
            try:
                payload = await _run_probe(tools_manager, params,
                                           identity=str(params.get("identity") or "anonymous"))
                artifact_id = store.record(
                    PROBE_KIND, payload, target=cand.target,
                    identity=str(params.get("identity") or "anonymous"),
                    test_type=TEST_TYPE, success=bool(payload["proof_confirmed"]))
                import asyncio

                await asyncio.to_thread(ledger_record, None, payload, artifact_id)
                if payload["proof_confirmed"]:
                    proof = {"kind": PROOF_KIND, "hunter_artifact_id": hunter_id,
                             "artifact_id": artifact_id}
                    valid, why = validate_proof(store, cand, proof, [artifact_id])
                    fresh, fresh_why = store.validate(
                        [artifact_id], candidate_id=cand.id, revision=cand.revision,
                        run_id=run.id, target=cand.target)
                    if valid and fresh:
                        verified = apply_verdict(
                            tools_manager, candidate_id=cand.id, verdict="confirmed",
                            evidence="A fresh canary upload computed new operands server-side; "
                                     "the .txt control came back as source.",
                            evidence_ids=[artifact_id], proof=proof)
                        if verified and verified.status == "confirmed":
                            return {"candidate_id": cand.id, "title": cand.title,
                                    "status": "confirmed", "verifier_summary":
                                    "Fresh upload-execution canary matched the hunter receipt",
                                    "key_findings": [], "tool_calls": 1, "error": None}
                    failure = why or fresh_why or "Upload-execution proof policy rejected the replay"
                else:
                    failure = "The fresh canary upload did not execute"
            except Exception:
                logging.getLogger(__name__).exception("Upload-execution verifier replay failed")
                failure = "Upload-execution verifier replay failed"
    apply_verdict(tools_manager, candidate_id=cand.id, verdict="inconclusive",
                  evidence=failure, summary=failure)
    return {"candidate_id": cand.id, "title": cand.title, "status": "inconclusive",
            "verifier_summary": failure, "key_findings": [], "tool_calls": 1, "error": None}
