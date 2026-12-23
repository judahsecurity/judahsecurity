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
from app.services import david_panels

logger = logging.getLogger(__name__)

# Events the page renders directly.
PAGE_EVENTS = {"thinking", "tool_start", "tool_complete", "cost", "steered",
               "approval_request", "approval_done"}
MAX_EVENTS_PER_POST = 200
WRITES = ("deny", "ask", "allow")
WRITES_ERROR = "writes must be 'deny', 'ask' or 'allow'"
MAX_SCOPE_HOSTS = 50
# How often ``wait`` asks David whether the run is still in progress, and how
# many times in one ``wait`` it resumes a run that David's restart cut off.
STATUS_POLL_S = 15.0
MAX_AUTO_RESUMES = 3


class DavidError(Exception):
    """The David service refused or could not be reached."""


MAX_IDENTITIES = 10


_LOGIN_TEXT = ("url", "username", "password", "mode", "totp_secret", "username_field",
               "password_field", "totp_field", "check_url", "check_text")


def _clean_login(name: str, raw: Any) -> Dict[str, Any]:
    """How David logs an account in. David checks the meaning of each value."""
    if not isinstance(raw, dict) or set(raw) - {*_LOGIN_TEXT, "fields", "post_paths"}:
        raise DavidError(f"identity {name}: login must be an object with only known fields")
    out: Dict[str, Any] = {}
    for key in _LOGIN_TEXT:
        value = raw.get(key)
        if value in (None, ""):
            continue
        if not isinstance(value, str) or len(value) > 2000:
            raise DavidError(f"identity {name}: login {key} must be text")
        out[key] = value
    fields, paths = raw.get("fields") or {}, raw.get("post_paths") or []
    if not isinstance(fields, dict) or len(fields) > 20 or not all(isinstance(v, str) for v in fields.values()):
        raise DavidError(f"identity {name}: login fields must be a small object of text")
    if not isinstance(paths, list) or len(paths) > 10 or not all(isinstance(p, str) for p in paths):
        raise DavidError(f"identity {name}: login post_paths must be a short list of text")
    if any(v.strip().startswith("env:") for v in [*out.values(), *fields.values()]):
        raise DavidError(f"identity {name}: env: references are not allowed here")
    for key in ("url", "username", "password"):
        if key not in out:
            raise DavidError(f"identity {name}: login needs a {key}")
    if out.get("mode", "auto") not in ("auto", "form", "json", "browser"):
        raise DavidError(f"identity {name}: login mode must be auto, form, json or browser")
    return {**out, **({"fields": fields} if fields else {}), **({"post_paths": paths} if paths else {})}


def clean_identities(raw: Any) -> List[Dict[str, Any]]:
    """Validates test accounts sent from the page for David.

    Values are session material (tokens, cookies) or a login (username and
    password). They are passed to David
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
        if item.get("login"):
            clean["login"] = _clean_login(name, item["login"])
        elif not clean["headers"] and not clean["cookies"]:
            raise DavidError(f"identity {name} has no login, headers or cookies")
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
    # The run's record in the ledger behind the page's "Work performed".
    ledger_id: Optional[str] = None
    # Test accounts, with session secrets: only in memory while the run lasts,
    # to give them back to David if it restarts. Never logged or stored.
    identities: List[Dict[str, Any]] = field(default_factory=list, repr=False)
    # Not a run but a retest of a saved run's findings.
    retest: bool = False
    # David's question about a state-changing request, while it is open.
    approval: Optional[Dict[str, Any]] = None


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


async def _ready_proxy() -> None:
    """Caido forwards nothing until a project is selected, and forgets it when
    it restarts. Without that every request of the run would fail."""
    if not settings.DAVID_PROXY_URL:
        return
    from app.services.agent import assessment_proxy_bootstrap as caido

    api = caido.proxy_api_url()
    if not api:
        logger.warning("DAVID_PROXY_URL without AEGIS_ASSESSMENT_PROXY_API_URL: "
                       "a project must be selected in Caido by hand")
        return
    try:
        await caido.ensure_project(api)
    except Exception as exc:
        raise DavidError(f"The traffic proxy for David (Caido) is not ready: {exc}") from exc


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
    ledger_id: Optional[str] = None,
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
    if writes not in WRITES:
        raise DavidError(WRITES_ERROR)
    accounts = clean_identities(identities)
    await _ready_proxy()

    run = DavidRun(
        session_id=session_id,
        organization_id=organization_id,
        user_id=user_id,
        token=secrets.token_urlsafe(32),
        ledger_id=ledger_id,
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


async def saved(session_id: str) -> Optional[Dict[str, Any]]:
    """What the page can do with this session's saved run: resume it, retest
    its findings, and the names of the test accounts either needs."""
    s = await status(session_id)
    if not s or s.get("status") not in ("interrupted", "stopped", "failed", "finished"):
        return None
    names = s.get("identities")
    findings = s.get("findings")
    return {
        "resumable": s.get("resumable") is True,
        "findings": findings if isinstance(findings, int) else 0,
        "accounts": [str(n) for n in names] if isinstance(names, list) else [],
    }


async def resume(
    *,
    session_id: str,
    organization_id: int,
    user_id: int,
    resumed_by: str,
    identities: Any = None,
    ledger_id: Optional[str] = None,
    retest: bool = False,
) -> DavidRun:
    """Asks David to go on with a saved run, or with ``retest`` to check its
    findings again. The caller has checked that the
    session belongs to this user and organization, and that it is not waiting
    for the run already. David itself refuses to resume a run in progress."""
    if not enabled():
        raise DavidError("David is not configured on this server (DAVID_SERVICE_URL)")
    accounts = clean_identities(identities)
    await _ready_proxy()
    # Left behind if the run was stopped but David never reported its end.
    previous = _runs.get(session_id)
    run = DavidRun(
        session_id=session_id,
        organization_id=organization_id,
        user_id=user_id,
        token=secrets.token_urlsafe(32),
        identities=accounts,
        ledger_id=ledger_id,
        retest=retest,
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
    action, by = ("retest", "retested_by") if run.retest else ("resume", "resumed_by")
    body: Dict[str, Any] = {by: resumed_by, "callback_token": run.token}
    if run.identities:
        body["identities"] = run.identities
    try:
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.post(
                _service_url(f"/v1/runs/{run.session_id}/{action}"), json=body, headers=_headers()
            )
    except httpx.HTTPError as exc:
        raise DavidError(f"David service unreachable: {exc}") from exc
    if r.status_code != 202:
        try:
            detail = r.json().get("error") or r.text
        except Exception:
            detail = r.text
        raise DavidError(f"David did not {action} the run ({r.status_code}): {detail}")


async def _recover(run: DavidRun, resumes: int) -> int:
    """One check on a run nothing has been heard to finish. Takes over the
    answer of a run that ended while the backend could not be reached, and
    resumes one that David's restart cut off. Returns the resumes so far."""
    s = await status(run.session_id)
    if s is None or run.finished.is_set():
        return resumes
    if run.retest:
        # The answer David has saved is the run's, not the retest's.
        if s.get("status") != "retesting":
            raise DavidError("David's retest ended without an answer. Start it again.")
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


async def approve(session_id: str, user_id: int, organization_id: int,
                  approval: Any, allow: bool, everything: bool, by: str) -> bool:
    """Passes on the operator's answer to David's question. Only the user who
    owns the run may answer, and only the question that is open."""
    run = _runs.get(session_id)
    if run is None or (run.user_id, run.organization_id) != (user_id, organization_id):
        return False
    if not run.approval or run.approval.get("approval") != approval:
        return False
    return await _post(f"/v1/runs/{session_id}/approve", {
        "approval": approval, "allow": allow, "all": everything, "by": by,
    })


def open_approval(session_id: str, user_id: int) -> Optional[Dict[str, Any]]:
    """The question a page that connects in the middle of a run must show."""
    run = _runs.get(session_id)
    return run.approval if run is not None and run.user_id == user_id else None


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
    try:
        david_panels.record_findings(run.ledger_id, parsed)
    except Exception:
        logger.warning("No receipts for David's findings", exc_info=True)
    return len(parsed)


class CallbackRejected(Exception):
    """Unknown session or wrong token."""


async def _panel(write, *args) -> Any:
    """Writes to the page's panels. A failure there never fails the run: David
    would take it for a refused callback."""
    try:
        return await asyncio.to_thread(write, *args)
    except Exception:
        logger.warning("David panel update failed", exc_info=True)
        return None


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
        if kind == "approval_request":
            run.approval = ev
        elif kind == "approval_done":
            run.approval = None
        if kind in PAGE_EVENTS:
            await send(session_id, ev)
            if kind in ("tool_start", "tool_complete"):
                await _panel(david_panels.record_call, run.ledger_id, ev)
        elif kind == "graph":
            graph = await _panel(david_panels.save_graph, run.ledger_id,
                                 run.organization_id, session_id, ev)
            if graph:
                await send(session_id, {"type": "attack_scenario_update",
                                        "chain": david_panels.chain(graph, session_id)})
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


def response_payload(done: Dict[str, Any], replay: Optional[List[dict]] = None) -> Dict[str, Any]:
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
        "engagement_replay": replay or [],
        "token_usage": david_panels.usage_totals(done.get("token_usage")),
        "cost_usd": done.get("cost_usd"),
        "price_limit_usd": None,
    }
