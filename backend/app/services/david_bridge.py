"""Bridge between the /agent page and David, the Rust agent service.

The backend keeps everything that belongs to Judah: the user, the
organization, the session, and the findings. David only runs the engagement.

Flow for one run:

1. ``start`` issues a random per-run callback token, records which user and
   organization the session belongs to, and asks the David service to start
   a run whose id is the page's session id.
2. David posts its events to ``/api/v1/agent/david/callback/{session_id}``
   with that token. ``handle_events`` checks the token, forwards page events
   to the session's WebSocket, files ``memory`` events in the asset graph of the
   session's organization, ingests ``findings`` events under the session's
   organization (never one David names), and resolves the run on ``done``,
   which also carries what the run discovered, for the inventory.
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
from app.services import david_memory

logger = logging.getLogger(__name__)

# Events the page renders directly.
PAGE_EVENTS = {"thinking", "tool_start", "tool_complete", "cost", "steered", "david_takeover"}
BROWSER_ACTIONS = {"status", "open", "act", "close", "decline"}
MAX_BROWSER_INPUTS = 200
MAX_EVENTS_PER_POST = 200
MAX_SCOPE_HOSTS = 50
# State-changing requests: none, only the ones listed, or all.
WRITE_POLICIES = ("deny", "listed", "allow")
MAX_PERMITTED_WRITES = 50
# How often ``wait`` asks David whether the run is still in progress, and how
# many times in one ``wait`` it resumes a run that David's restart cut off.
STATUS_POLL_S = 15.0
MAX_AUTO_RESUMES = 3
# How long a run that was told to stop has to send its report.
STOP_REPORT_S = 60.0


class DavidError(Exception):
    """The David service refused or could not be reached."""


MAX_IDENTITIES = 10


def _clean_login(name: str, raw: Any) -> Dict[str, str]:
    if not isinstance(raw, dict):
        raise DavidError(f"identity {name}: login must be an object")
    login = {}
    for key in ("username", "password", "url"):
        value = raw.get(key)
        # Without a password a person signs the account in, by hand.
        if value in (None, "") and (key == "url" or (key == "password" and raw.get("url"))):
            continue
        if not isinstance(value, str) or not value.strip() or len(value) > (2000 if key == "url" else 200):
            raise DavidError(f"identity {name}: login needs a username, and a password or a url")
        if value.strip().startswith("env:"):
            raise DavidError(f"identity {name}: env: references are not allowed here")
        # A password may begin or end with a space.
        login[key] = value if key == "password" else value.strip()
    if not login.get("url", "https://").lower().startswith(("http://", "https://")):
        raise DavidError(f"identity {name}: the login page must be an http or https URL")
    return login


def clean_identities(raw: Any) -> List[Dict[str, Any]]:
    """Validates test accounts sent from the page for David.

    Values are session material (tokens, cookies) or a user name and password
    that David signs in with. They are passed to David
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
        for key in ("headers", "cookies", "local_storage", "client_secrets"):
            values = item.get(key) or {}
            if not isinstance(values, dict) or len(values) > 20:
                raise DavidError(f"identity {name}: {key} must be a small object")
            for k, v in values.items():
                if not isinstance(k, str) or not isinstance(v, str) or not v.strip():
                    raise DavidError(f"identity {name}: {key} values must be text")
                if v.strip().startswith("env:"):
                    raise DavidError(f"identity {name}: env: references are not allowed here")
            # An older David does not know the last two: named only when given.
            if values or key in ("headers", "cookies"):
                clean[key] = {k: v for k, v in values.items()}
        # Named only when given, as above.
        if item.get("login"):
            clean["login"] = _clean_login(name, item["login"])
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
    # The hosts the run may touch, as sent to David.
    scope: List[str] = field(default_factory=list)
    # Test accounts, with session secrets: only in memory while the run lasts,
    # to give them back to David if it restarts. Never logged or stored.
    identities: List[Dict[str, Any]] = field(default_factory=list, repr=False)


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


def clean_writes(writes: Any, permitted: Any) -> tuple[str, List[str]]:
    """The write policy and, for "listed", the requests it permits.

    David reads the rules and refuses unclear ones; here only the shape is
    checked, and that a list is never sent with a policy that ignores it.
    """
    writes = writes or "deny"
    if writes not in WRITE_POLICIES:
        raise DavidError("writes must be 'deny', 'listed' or 'allow'")
    permitted = [] if permitted is None else permitted
    if not isinstance(permitted, list) or not all(isinstance(r, str) for r in permitted):
        raise DavidError("permitted_writes must be a list such as [\"POST /login\"]")
    rules = [r.strip() for r in permitted if r.strip()]
    if len(rules) > MAX_PERMITTED_WRITES or any(len(r) > 512 for r in rules):
        raise DavidError(f"at most {MAX_PERMITTED_WRITES} permitted writes of 512 characters can be given")
    if writes == "listed" and not rules:
        raise DavidError("List at least one permitted request, such as POST /login")
    if writes != "listed" and rules:
        raise DavidError("permitted_writes needs writes set to 'listed'")
    return writes, rules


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
    permitted_writes: Any = None,
    identities: Any = None,
    inventory: Optional[Dict[str, Any]] = None,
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
    writes, rules = clean_writes(writes, permitted_writes)
    accounts = clean_identities(identities)

    run = DavidRun(
        session_id=session_id,
        organization_id=organization_id,
        user_id=user_id,
        token=secrets.token_urlsafe(32),
    )
    run.scope = sorted(set([host] + hosts))
    _runs[session_id] = run
    body = {
        "run_id": session_id,
        "target": host,
        "scope": run.scope,
        "goal": goal,
        "authorized_by": authorized_by,
        "writes": writes,
        "callback_token": run.token,
    }
    if rules:
        body["permitted_writes"] = rules
    if accounts:
        body["identities"] = accounts
        run.identities = accounts
    if inventory and inventory.get("hosts"):
        body["inventory"] = {"hosts": inventory["hosts"]}
    # What earlier runs, David's or the platform agent's, learned of the hosts.
    # Only for a pentest: a black-box run knows the target and scope alone.
    if inventory is not None:
        memory = await asyncio.to_thread(david_memory.load, organization_id,
                                         list(dict.fromkeys([host] + hosts)))
        if memory:
            body["memory"] = memory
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
    # Only David has kept the scope. Without it nothing goes to the inventory.
    saved = await status(session_id)
    if saved and isinstance(saved.get("scope"), list):
        run.scope = [s for s in saved["scope"] if isinstance(s, str)]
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


async def _finish(run: DavidRun, done: Dict[str, Any]) -> None:
    """Takes the run's end once, saving what it discovered to the inventory."""
    if run.done is not None:
        return
    run.done = done = dict(done)
    try:
        found = done.pop("discoveries", None)
        if found and run.scope:
            from app.services import david_discoveries

            line = await asyncio.to_thread(david_discoveries.store, run.organization_id, run.scope, found)
            if line:
                done["answer"] = f"{done.get('answer') or ''}\n\n{line}".strip()
    finally:
        run.finished.set()


async def _recover(run: DavidRun, resumes: int) -> int:
    """One check on a run nothing has been heard to finish. Takes over the
    answer of a run that ended while the backend could not be reached, and
    resumes one that David's restart cut off. Returns the resumes so far."""
    s = await status(run.session_id)
    if s is None or run.finished.is_set():
        return resumes
    if isinstance(s.get("done"), dict):
        await _finish(run, s["done"])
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


async def stopped_report(session_id: str, wait_s: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """The report of a run that was just told to stop: its findings, and what
    became of every case so far. ``None`` if David does not send one in time."""
    run = _runs.get(session_id)
    if run is None:
        return None
    deadline = time.monotonic() + (STOP_REPORT_S if wait_s is None else wait_s)
    while not run.finished.is_set():
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        try:
            await asyncio.wait_for(run.finished.wait(), timeout=min(left, STATUS_POLL_S))
        except asyncio.TimeoutError:
            # The event may have been lost; David keeps the report as well.
            s = await status(session_id)
            if s and isinstance(s.get("done"), dict) and not run.finished.is_set():
                run.done = s["done"]
                run.finished.set()
    if _runs.get(session_id) is run:
        _runs.pop(session_id, None)
    return run.done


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
                done = await stopped_report(session_id)
                if done is not None:
                    note = (
                        f"**Time limit reached after {int(timeout_s)} s. This report is partial:** "
                        "progress is saved, and the run can be resumed from the page.\n\n"
                    )
                    return {**done, "answer": note + str(done.get("answer") or "")}
                raise DavidError(
                    f"David run timed out after {int(timeout_s)}s and was stopped, but sent no "
                    "report. Its progress is saved: resume it from the page."
                )
            try:
                await asyncio.wait_for(run.finished.wait(), timeout=min(left, STATUS_POLL_S))
            except asyncio.TimeoutError:
                try:
                    resumes = await _recover(run, resumes)
                except DavidError:
                    _runs.pop(session_id, None)
                    raise
    except asyncio.CancelledError:
        # Stopped: the report may be here already, and ``stopped_report``
        # takes it from the run.
        raise
    except BaseException:
        if run.finished.is_set():
            _runs.pop(session_id, None)
        raise
    _runs.pop(session_id, None)
    return run.done or {}


async def _post(path: str, json: Optional[dict] = None) -> bool:
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(_service_url(path), json=json, headers=_headers())
        return r.status_code == 202
    except httpx.HTTPError as exc:
        logger.warning("David service call %s failed: %s", path, exc)
        return False


async def stop(session_id: str) -> bool:
    if not enabled():
        return False
    return await _post(f"/v1/runs/{session_id}/stop")


async def steer(session_id: str, message: str) -> bool:
    if not is_active(session_id):
        return False
    return await _post(f"/v1/runs/{session_id}/steer", {"message": message})


async def browser(session_id: str, user_id: int, by: str, request: Dict[str, Any]) -> Dict[str, Any]:
    """Passes on what a person does to sign a test account in by hand, and
    returns David's answer with a picture of the page. Only for the user who
    started the run. What is typed here can be a password: it is not logged."""
    run = _runs.get(session_id)
    if run is None or run.finished.is_set() or run.user_id != user_id:
        raise DavidError("No David run of yours is in progress for this session")
    action = request.get("action")
    if action not in BROWSER_ACTIONS:
        raise DavidError("unknown browser action")
    body: Dict[str, Any] = {"action": action}
    if action in ("open", "decline"):
        body["identity"] = str(request.get("identity") or "")
    if action == "open":
        body["by"] = by
        if request.get("url"):
            body["url"] = str(request["url"])[:2000]
    elif action == "act":
        inputs = request.get("inputs") or []
        if not isinstance(inputs, list) or len(inputs) > MAX_BROWSER_INPUTS:
            raise DavidError("too many inputs at once")
        body["inputs"] = inputs
    elif action == "close":
        body["keep"] = request.get("keep") is True
    try:
        async with httpx.AsyncClient(timeout=45) as c:
            r = await c.post(_service_url(f"/v1/runs/{session_id}/browser"), json=body, headers=_headers())
        answer = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    except (httpx.HTTPError, ValueError) as exc:
        raise DavidError(f"David service unreachable: {type(exc).__name__}") from exc
    if r.status_code != 200 or not isinstance(answer, dict):
        detail = answer.get("error") if isinstance(answer, dict) else None
        raise DavidError(str(detail or f"David did not do this ({r.status_code})"))
    return answer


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
        elif kind == "memory":
            await asyncio.to_thread(david_memory.save, run.organization_id, session_id, ev.get("hosts"))
        elif kind == "done":
            await _finish(run, ev)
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
