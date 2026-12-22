"""Bridge between the /agent page and David, the Rust agent service.

The backend keeps everything that belongs to Judah: the user, the
organization, the session, and the findings. David only runs the engagement.

Flow for one run:

1. ``start`` issues a random per-run callback token, records which user and
   organization the session belongs to, and asks the David service to start
   a run whose id is the page's session id.
2. David posts its events to ``/api/v1/agent/david/callback/{session_id}``
   with that token. ``handle_events`` checks the token, forwards page events
   to the session's WebSocket, ingests ``findings`` events under the session's
   organization (never one David names), and resolves the run on ``done``.
3. ``wait`` returns the ``done`` payload to the WebSocket handler, which saves
   the answer and sends the page its ``response``.

Runs are held in memory, like the agent page's other run state: the backend
runs as one process. If it restarts, David's next post is rejected with 404 and
David stops the run.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)

# Events the page renders directly.
PAGE_EVENTS = {"thinking", "tool_start", "tool_complete", "cost", "steered", "approval_request"}
MAX_EVENTS_PER_POST = 200
MAX_SCOPE_HOSTS = 50


class DavidError(Exception):
    """The David service refused or could not be reached."""


MAX_IDENTITIES = 10


_LOGIN_TEXT = ("url", "username", "password", "kind", "username_field", "password_field",
               "submit", "token_path", "token_header", "token_scheme", "check_url", "check_marker")


def _clean_login(name: str, login: Any) -> Dict[str, Any]:
    """A test account's username/password login. Values are secrets: never
    stored or logged here, and never put in an error message."""
    if not isinstance(login, dict):
        raise DavidError(f"identity {name}: login must be an object")
    unknown = set(login) - set(_LOGIN_TEXT) - {"extra"}
    if unknown:
        raise DavidError(f"identity {name}: unknown login fields {sorted(unknown)}")
    out: Dict[str, Any] = {}
    for key in _LOGIN_TEXT:
        value = login.get(key)
        if value is None or value == "":
            continue
        if not isinstance(value, str) or len(value) > 2000:
            raise DavidError(f"identity {name}: login {key} must be text")
        if value.strip().startswith("env:"):
            raise DavidError(f"identity {name}: env: references are not allowed here")
        out[key] = value
    for key in ("url", "username", "password"):
        if not out.get(key, "").strip():
            raise DavidError(f"identity {name}: login needs {key}")
    if out.get("kind", "form") not in ("form", "json", "browser"):
        raise DavidError(f"identity {name}: login kind must be form, json or browser")
    for key in ("url", "check_url"):
        if key in out and not out[key].startswith(("http://", "https://")):
            raise DavidError(f"identity {name}: login {key} must be an http(s) URL")
    extra = login.get("extra") or {}
    if not isinstance(extra, dict) or len(extra) > 10 or not all(
            isinstance(k, str) and isinstance(v, str) and not v.strip().startswith("env:")
            for k, v in extra.items()):
        raise DavidError(f"identity {name}: login extra must be up to 10 text fields")
    if extra:
        out["extra"] = dict(extra)
    return out


def clean_identities(raw: Any) -> List[Dict[str, Any]]:
    """Validates test accounts sent from the page for David.

    Values are session material (tokens, cookies). They are passed to David
    and never stored or logged here. ``env:`` references are refused: they
    would make David read its own environment.
    """
    if raw in (None, []):
        return []
    if not isinstance(raw, list) or len(raw) > MAX_IDENTITIES:
        raise DavidError(f"identities must be a list of at most {MAX_IDENTITIES} accounts")
    out = []
    for item in raw:
        if not isinstance(item, dict):
            raise DavidError("each identity must be an object")
        name = str(item.get("name") or "").strip().lower()
        if not name or len(name) > 32 or name == "anonymous":
            raise DavidError("each identity needs a name (not 'anonymous')")
        clean = {"name": name}
        for key in ("headers", "cookies"):
            values = item.get(key) or {}
            if not isinstance(values, dict) or len(values) > 20:
                raise DavidError(f"identity {name}: {key} must be a small object")
            for k, v in values.items():
                if not isinstance(k, str) or not isinstance(v, str) or not v.strip():
                    raise DavidError(f"identity {name}: {key} values must be text")
                if v.strip().startswith("env:"):
                    raise DavidError(f"identity {name}: env: references are not allowed here")
            clean[key] = {k: v for k, v in values.items()}
        login = item.get("login")
        if login is not None:
            clean["login"] = _clean_login(name, login)
        if not clean["headers"] and not clean["cookies"] and "login" not in clean:
            raise DavidError(f"identity {name} has no headers, cookies or login")
        notes = item.get("notes") or ""
        markers = item.get("markers") or []
        if not isinstance(notes, str) or not isinstance(markers, list) or not all(isinstance(m, str) for m in markers):
            raise DavidError(f"identity {name}: notes must be text and markers a list of text")
        clean["notes"] = notes[:500]
        clean["markers"] = [m for m in markers if m.strip()][:10]
        out.append(clean)
    return out


@dataclass
class DavidRun:
    session_id: str
    organization_id: int
    user_id: int
    token: str
    started_at: float = field(default_factory=time.time)
    done: Optional[Dict[str, Any]] = None
    finished: asyncio.Event = field(default_factory=asyncio.Event)
    findings_ingested: int = 0


_runs: Dict[str, DavidRun] = {}


def enabled() -> bool:
    return bool(settings.DAVID_SERVICE_URL and settings.DAVID_SERVICE_TOKEN)


def is_active(session_id: str) -> bool:
    run = _runs.get(session_id)
    return run is not None and not run.finished.is_set()


def target_host(target: str) -> str:
    """The host of a target given as a host or a URL, lowercased."""
    t = (target or "").strip()
    if not t:
        return ""
    if "://" not in t:
        t = "http://" + t
    try:
        host = urlparse(t).hostname or ""
    except ValueError:
        return ""
    return host.strip(".").lower()


def _service_url(path: str) -> str:
    return settings.DAVID_SERVICE_URL.rstrip("/") + path


def _headers() -> Dict[str, str]:
    return {"Authorization": f"Bearer {settings.DAVID_SERVICE_TOKEN}"}


async def start(
    *,
    session_id: str,
    organization_id: int,
    user_id: int,
    authorized_by: str,
    target: str,
    goal: str,
    scope: Optional[List[str]] = None,
    writes: str = "deny",
    identities: Any = None,
    client: Optional[httpx.AsyncClient] = None,
) -> DavidRun:
    if not enabled():
        raise DavidError("David is not configured on this server (DAVID_SERVICE_URL)")
    if is_active(session_id):
        raise DavidError("A David run is already in progress for this session")
    host = target_host(target)
    if not host:
        raise DavidError("David needs a target host")
    hosts = [h for h in (target_host(s) for s in (scope or [])) if h][:MAX_SCOPE_HOSTS]
    if writes not in ("deny", "ask", "allow"):
        raise DavidError("writes must be 'deny', 'ask' or 'allow'")
    accounts = clean_identities(identities)

    run = DavidRun(
        session_id=session_id,
        organization_id=organization_id,
        user_id=user_id,
        token=secrets.token_urlsafe(32),
    )
    _runs[session_id] = run
    body = {
        "run_id": session_id,
        "target": host,
        "scope": sorted(set([host] + hosts)),
        "goal": goal,
        "authorized_by": authorized_by,
        "writes": writes,
        "callback_token": run.token,
    }
    if accounts:
        body["identities"] = accounts
    own_client = client is None
    c = client or httpx.AsyncClient(timeout=30)
    try:
        resp = await c.post(_service_url("/v1/runs"), json=body, headers=_headers())
    except httpx.HTTPError as exc:
        _runs.pop(session_id, None)
        raise DavidError(f"David service unreachable: {exc}") from exc
    finally:
        if own_client:
            await c.aclose()
    if resp.status_code != 202:
        _runs.pop(session_id, None)
        try:
            detail = resp.json().get("error") or resp.text
        except Exception:
            detail = resp.text
        raise DavidError(f"David refused the run ({resp.status_code}): {detail}")
    return run


async def wait(session_id: str, timeout_s: float) -> Dict[str, Any]:
    run = _runs.get(session_id)
    if run is None:
        raise DavidError("No David run for this session")
    try:
        await asyncio.wait_for(run.finished.wait(), timeout=timeout_s)
    except asyncio.TimeoutError:
        await stop(session_id)
        raise DavidError(f"David run timed out after {int(timeout_s)}s and was stopped")
    finally:
        if run.finished.is_set():
            _runs.pop(session_id, None)
    return run.done or {}


async def _post(path: str, json: Optional[dict] = None) -> bool:
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(_service_url(path), json=json, headers=_headers())
        return r.status_code in (200, 202)
    except httpx.HTTPError as exc:
        logger.warning("David service call %s failed: %s", path, exc)
        return False


async def stop(session_id: str) -> bool:
    if not enabled():
        return False
    return await _post(f"/v1/runs/{session_id}/stop")


async def answer_approval(session_id: str, approval_id: str, allow: bool, user_id: int) -> bool:
    """The page's answer to one of David's write approval requests.

    Only the user who started the run may answer. False when there is no such
    run, another user answers, or David no longer waits for that approval.
    """
    run = _runs.get(session_id)
    if run is None or run.user_id != user_id:
        return False
    if not isinstance(approval_id, str) or not approval_id or len(approval_id) > 32 \
            or not approval_id.replace("-", "").isalnum():
        return False
    return await _post(
        f"/v1/runs/{session_id}/approvals/{approval_id}",
        {"allow": bool(allow), "by": f"Judah user {user_id}"},
    )


async def steer(session_id: str, message: str) -> bool:
    if not is_active(session_id):
        return False
    return await _post(f"/v1/runs/{session_id}/steer", {"message": message})


def _ingest_findings(run: DavidRun, findings: List[dict]) -> int:
    """Files findings under the run's organization. Returns how many were taken."""
    from app.db.database import SessionLocal
    from app.schemas.ingestion import AgentType, IngestionBatchRequest
    from app.schemas.unified_results import UnifiedFinding
    from app.services.ingestion_service import process_ingestion_batch

    parsed = []
    for f in findings[:500]:
        try:
            parsed.append(UnifiedFinding.model_validate(f))
        except Exception as exc:
            logger.warning("David finding rejected: %s", exc)
    if not parsed:
        return 0
    request = IngestionBatchRequest(
        agent_id="david",
        agent_type=AgentType.DAVID,
        scan_context=f"david:{run.session_id}",
        findings=parsed,
        metadata={"session_id": run.session_id, "user_id": run.user_id},
    )
    db = SessionLocal()
    try:
        process_ingestion_batch(db, request, run.organization_id)
    finally:
        db.close()
    return len(parsed)


class CallbackRejected(Exception):
    """Unknown session or wrong token."""


async def handle_events(session_id: str, token: str, events: List[dict], send) -> int:
    """Processes one callback post. ``send(session_id, msg)`` delivers a
    message to the page. Raises ``CallbackRejected`` for an unknown session or
    a wrong token. Returns how many events were accepted."""
    run = _runs.get(session_id)
    if run is None or not token or not hmac.compare_digest(run.token, token):
        raise CallbackRejected()
    accepted = 0
    for ev in events[:MAX_EVENTS_PER_POST]:
        if not isinstance(ev, dict):
            continue
        kind = ev.get("type")
        if kind in PAGE_EVENTS:
            await send(session_id, ev)
        elif kind == "findings":
            findings = ev.get("findings") or []
            if isinstance(findings, list):
                n = await asyncio.to_thread(_ingest_findings, run, findings)
                run.findings_ingested += n
        elif kind == "done":
            run.done = ev
            run.finished.set()
        else:
            continue
        accepted += 1
    return accepted


def response_payload(done: Dict[str, Any]) -> Dict[str, Any]:
    """The page's ``response`` message for a finished David run."""
    return {
        "type": "response",
        "answer": done.get("answer") or "",
        "current_phase": "complete" if done.get("task_complete") else "stopped" if done.get("stopped") else "finished",
        "iteration_count": 0,
        "task_complete": bool(done.get("task_complete")),
        "todo_list": [],
        "execution_trace_summary": None,
        "awaiting_approval": False,
        "approval_request": None,
        "awaiting_question": False,
        "question_request": None,
        "warning": None,
        "engagement_replay": [],
        "token_usage": done.get("token_usage"),
        "cost_usd": done.get("cost_usd"),
        "price_limit_usd": None,
    }


RETEST_TIMEOUT_S = 900


def retest_available() -> bool:
    return enabled()


def retest_finding_body(finding: Dict[str, Any], proof: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The finding as David's retest expects it, from the validator payload."""
    title = str(finding.get("title") or "Untitled finding")
    if title.startswith("[CONFIRMED] "):
        title = title[len("[CONFIRMED] "):]
    body: Dict[str, Any] = {
        "id": finding.get("id"),
        "title": title,
        "target": str(finding.get("target") or finding.get("asset") or ""),
    }
    for key in ("description", "steps_to_reproduce", "proof_of_concept", "evidence", "cwe_id"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            body[key] = value
    if isinstance(proof, dict) and proof.get("url"):
        body["david_proof"] = {
            "method": str(proof.get("method") or "GET"),
            "url": str(proof["url"]),
            "request_raw": proof.get("request_raw") if isinstance(proof.get("request_raw"), str) else None,
            "quotes": [q for q in proof.get("quotes") or [] if isinstance(q, str)],
        }
        if isinstance(proof.get("vuln_type"), str):
            body["vuln_type"] = proof["vuln_type"]
        # The proof's URL is the most exact target there is.
        if not body["target"] or "://" not in body["target"]:
            body["target"] = str(proof["url"])
    return body


async def retest(
    *,
    validation_id: int,
    finding: Dict[str, Any],
    proof: Optional[Dict[str, Any]],
    authorized_by: str,
    client: Optional[httpx.AsyncClient] = None,
) -> Dict[str, Any]:
    """Asks David to retest one finding; returns a validator verdict dict.

    David replays its recorded proof when it can and otherwise retests from
    the write-up; the answer is in the validator's format
    (confirmed / needs_more_evidence, with a ``retest`` block).
    """
    if not enabled():
        raise DavidError("the David service is not configured")
    body = {
        "retest_id": f"validation-{validation_id}",
        "finding": retest_finding_body(finding, proof),
        "authorized_by": authorized_by,
        "writes": "deny",
        "timeout_secs": RETEST_TIMEOUT_S,
    }
    c = client or httpx.AsyncClient(timeout=RETEST_TIMEOUT_S + 60)
    try:
        resp = await c.post(_service_url("/v1/retests"), json=body, headers=_headers())
    except httpx.HTTPError as exc:
        raise DavidError(f"David is not reachable: {exc}") from exc
    finally:
        if client is None:
            await c.aclose()
    if resp.status_code != 200:
        raise DavidError(f"David refused the retest ({resp.status_code}): {resp.text[:300]}")
    verdict = resp.json()
    if not isinstance(verdict, dict) or "verdict" not in verdict:
        raise DavidError("David answered without a verdict")
    return verdict
