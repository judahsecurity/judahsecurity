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

The backend holds the runs it is waiting for in memory: it runs as one process.
David saves each run's progress on its own volume, so either side can restart:

- David restarts: ``wait`` notices that the run was interrupted and resumes it.
- The backend restarts: David's next post is rejected with 404 and David stops
  the run. The page then offers to resume it (``resume``).

A resumed run keeps the target, scope, write policy and budget David saved.
Who owns the session is still decided here, from the conversation record.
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
# How often ``wait`` asks David whether the run is still in progress, and how
# many times in one ``wait`` it resumes a run that David's restart cut off.
STATUS_POLL_S = 15.0
MAX_AUTO_RESUMES = 3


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
    # Test accounts, with session secrets: only in memory while the run lasts,
    # to give them back to David if it restarts. Never logged or stored.
    identities: List[Dict[str, Any]] = field(default_factory=list, repr=False)
    # One heavy analysis (Ghidra, bbot) at a time per run; see david_tools.
    engine_busy: bool = False
    # Hosts each analysed APK names, by upload: the ones that may become assets.
    apk_hosts: Dict[str, set] = field(default_factory=dict, repr=False)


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
    noise: str = "balanced",
    password_checks: bool = False,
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
    if noise not in ("quiet", "balanced", "aggressive"):
        raise DavidError("noise must be 'quiet', 'balanced' or 'aggressive'")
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
        "noise": noise,
        "password_checks": bool(password_checks),
        "callback_token": run.token,
    }
    if accounts:
        body["identities"] = accounts
        run.identities = accounts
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


async def status(session_id: str) -> Optional[Dict[str, Any]]:
    """What David says about a run, in progress or saved. ``None`` if David
    does not know it or cannot be reached."""
    if not enabled():
        return None
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get(_service_url(f"/v1/runs/{session_id}"), headers=_headers())
        body = r.json() if r.status_code == 200 else None
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("David status for %s failed: %s", session_id, exc)
        return None
    return body if isinstance(body, dict) else None


async def resumable(session_id: str) -> Optional[List[str]]:
    """The names of the test accounts needed to resume this session's run (often
    none), or ``None`` if it cannot be resumed, such as while in progress."""
    s = await status(session_id)
    if not s or s.get("resumable") is not True:
        return None
    names = s.get("identities") or []
    return [str(n) for n in names] if isinstance(names, list) else []


async def retestable(session_id: str) -> Optional[List[str]]:
    """The names of the test accounts a retest of this session's findings may
    need, or ``None`` if there is nothing to retest (no saved run, no findings,
    or the run is still in progress)."""
    if is_active(session_id):
        return None
    s = await status(session_id)
    if not s or s.get("retestable") is not True:
        return None
    names = s.get("identities") or []
    return [str(n) for n in names] if isinstance(names, list) else []


async def retest(
    *,
    session_id: str,
    organization_id: int,
    user_id: int,
    requested_by: str,
    identities: Any = None,
    findings: Any = None,
) -> Dict[str, Any]:
    """Has David retest the findings of this session's saved run, with the
    run's own scope and write policy, and files the results under the
    organization: each finding's retest lands in its retest history. The
    caller has checked that the session belongs to this user and organization.
    Returns David's verdicts and how many findings were filed."""
    if not enabled():
        raise DavidError("David is not configured on this server (DAVID_SERVICE_URL)")
    if is_active(session_id):
        raise DavidError("the run is still in progress; retest its findings once it ends")
    body: Dict[str, Any] = {"by": requested_by}
    accounts = clean_identities(identities)
    if accounts:
        body["identities"] = accounts
    if findings:
        if not isinstance(findings, list) or not all(
            isinstance(f, str) and f.strip() for f in findings
        ):
            raise DavidError("findings must be a list of finding ids such as n4")
        body["findings"] = [f.strip() for f in findings][:200]
    try:
        async with httpx.AsyncClient(timeout=600) as c:
            r = await c.post(
                _service_url(f"/v1/runs/{session_id}/retest"), json=body, headers=_headers()
            )
    except httpx.HTTPError as exc:
        raise DavidError(f"David service unreachable: {exc}") from exc
    try:
        reply = r.json()
    except ValueError:
        reply = {}
    if r.status_code != 200 or not isinstance(reply, dict):
        detail = reply.get("error") if isinstance(reply, dict) else None
        raise DavidError(f"David did not retest the findings ({r.status_code}): {detail or r.text}")
    results = [x for x in reply.get("results") or [] if isinstance(x, dict)]
    found = [f for f in reply.get("findings") or [] if isinstance(f, dict)]
    holder = DavidRun(
        session_id=session_id,
        organization_id=organization_id,
        user_id=user_id,
        token="",
    )
    filed = await asyncio.to_thread(_ingest_findings, holder, found) if found else 0
    return {"results": results[:200], "filed": filed}


async def resume(
    *,
    session_id: str,
    organization_id: int,
    user_id: int,
    resumed_by: str,
    identities: Any = None,
) -> DavidRun:
    """Asks David to go on with a saved run. The caller has checked that the
    session belongs to this user and organization, and that it is not waiting
    for the run already. David itself refuses to resume a run in progress."""
    if not enabled():
        raise DavidError("David is not configured on this server (DAVID_SERVICE_URL)")
    accounts = clean_identities(identities)
    # Left behind if the run was stopped but David never reported its end.
    previous = _runs.get(session_id)
    run = DavidRun(
        session_id=session_id,
        organization_id=organization_id,
        user_id=user_id,
        token=secrets.token_urlsafe(32),
        identities=accounts,
    )
    _runs[session_id] = run
    try:
        await _request_resume(run, resumed_by)
    except BaseException:
        if previous is not None:
            _runs[session_id] = previous
        else:
            _runs.pop(session_id, None)
        raise
    return run


async def _request_resume(run: DavidRun, resumed_by: str) -> None:
    body: Dict[str, Any] = {"resumed_by": resumed_by, "callback_token": run.token}
    if run.identities:
        body["identities"] = run.identities
    try:
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.post(
                _service_url(f"/v1/runs/{run.session_id}/resume"), json=body, headers=_headers()
            )
    except httpx.HTTPError as exc:
        raise DavidError(f"David service unreachable: {exc}") from exc
    if r.status_code != 202:
        try:
            detail = r.json().get("error") or r.text
        except Exception:
            detail = r.text
        raise DavidError(f"David did not resume the run ({r.status_code}): {detail}")


async def _recover(run: DavidRun, resumes: int) -> int:
    """One check on a run nothing has been heard to finish. Takes over the
    answer of a run that ended while the backend could not be reached, and
    resumes one that David's restart cut off. Returns the resumes so far."""
    s = await status(run.session_id)
    if s is None or run.finished.is_set():
        return resumes
    if isinstance(s.get("done"), dict):
        run.done = s["done"]
        run.finished.set()
    elif s.get("status") == "interrupted":
        if resumes >= MAX_AUTO_RESUMES:
            raise DavidError(
                f"David was interrupted {resumes + 1} times during this run. "
                "Its progress is saved: resume it from the page."
            )
        resumes += 1
        await _request_resume(run, "Judah, after David restarted during the run")
        logger.info("David run %s resumed after a restart (%s)", run.session_id, resumes)
    elif s.get("status") in ("stopped", "failed", "finished"):
        raise DavidError("David's run ended without an answer. Its files are in its run directory.")
    return resumes


async def wait(session_id: str, timeout_s: float) -> Dict[str, Any]:
    run = _runs.get(session_id)
    if run is None:
        raise DavidError("No David run for this session")
    deadline = time.monotonic() + timeout_s
    resumes = 0
    try:
        while not run.finished.is_set():
            left = deadline - time.monotonic()
            if left <= 0:
                await stop(session_id)
                raise DavidError(
                    f"David run timed out after {int(timeout_s)}s and was stopped. "
                    "Its progress is saved: resume it from the page."
                )
            try:
                await asyncio.wait_for(run.finished.wait(), timeout=min(left, STATUS_POLL_S))
            except asyncio.TimeoutError:
                try:
                    resumes = await _recover(run, resumes)
                except DavidError:
                    _runs.pop(session_id, None)
                    raise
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


def authenticate(session_id: str, token: str) -> DavidRun:
    """The run this callback token belongs to. Raises ``CallbackRejected`` for
    an unknown session or a wrong token, without saying which."""
    run = _runs.get(session_id)
    if run is None or not token or not hmac.compare_digest(run.token.encode(), token.encode()):
        raise CallbackRejected()
    return run


async def handle_events(session_id: str, token: str, events: List[dict], send) -> int:
    """Processes one callback post. ``send(session_id, msg)`` delivers a
    message to the page. Raises ``CallbackRejected`` for an unknown session or
    a wrong token. Returns how many events were accepted."""
    run = authenticate(session_id, token)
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
