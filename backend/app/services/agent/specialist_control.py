"""Addressable running specialists: list, steer, kill, ask_operator (E8, E9, T43).

Every fireteam specialist registers a :class:`SpecialistHandle` for as long as
it runs. The operator can then, per specialist and without stopping the run:

* **steer**: queue a message. ``fireteam_service`` drains the queue before each
  model turn and again before each tool batch; a steer that arrives between
  the model's choice and the tools holds that batch so the specialist
  re-plans with the message in view.
* **kill**: cancel just that specialist. Its report comes back with
  ``rewrite_hint`` ``operator_killed`` (no tool in flight: the task-graph node
  is blocked, lease released) or ``operator_killed_inflight`` (a tool was in
  flight: the node is quarantined with ``recovery_required``, exactly like an
  expired lease, so an unknown side effect is never replayed).
* **message a waiting specialist**: when a specialist is paused on
  ``ask_operator``, a message answers its question and it resumes.

State is in-memory and process-local, like the specialists themselves. With
a shared coordination backend (G1) the operator calls (list, steer, kill,
answer) are sent to the process that owns the session's run when that is not
this process; the specialist side never leaves its process.
"""

from __future__ import annotations

import asyncio
import contextvars
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

MAX_STEERS = 10
MAX_MESSAGE = 4000

STATUS_RUNNING = "running"
STATUS_WAITING = "waiting_operator"
STATUS_KILLING = "killing"


@dataclass
class SpecialistHandle:
    id: str
    session_id: str
    organization_id: Optional[int]
    specialist: str
    role: str = ""
    lease_id: str = ""
    coverage_cell_id: str = ""
    hypothesis_ids: List[str] = field(default_factory=list)
    target: str = ""
    goal: str = ""  # the directive's goal line (task brief, f3 E28)
    started_at: float = field(default_factory=time.time)
    tool_count: int = 0
    status: str = STATUS_RUNNING
    tool_inflight: bool = False
    steers: List[Dict[str, Any]] = field(default_factory=list)
    killed: bool = False
    kill_reason: str = ""
    killed_by: str = ""
    task: Optional[asyncio.Task] = None
    question: Optional[Dict[str, Any]] = None
    report: Any = None
    _answer: Optional[asyncio.Future] = None
    _loop: Optional[asyncio.AbstractEventLoop] = None

    def view(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "session_id": self.session_id,
            "specialist": self.specialist,
            "role": self.role,
            "lease_id": self.lease_id,
            "coverage_cell_id": self.coverage_cell_id,
            "hypothesis_ids": list(self.hypothesis_ids),
            "target": self.target,
            "goal": self.goal,
            "started_at": self.started_at,
            "running_seconds": round(max(0.0, time.time() - self.started_at), 1),
            "tool_count": self.tool_count,
            "status": self.status,
            "tool_inflight": self.tool_inflight,
            "pending_steers": len(self.steers),
            "question": dict(self.question) if self.question else None,
        }


_handles: Dict[str, SpecialistHandle] = {}
_status_sinks: Dict[str, Callable[[Dict[str, Any]], Awaitable[None]]] = {}
current_handle: contextvars.ContextVar[Optional[SpecialistHandle]] = contextvars.ContextVar(
    "current_specialist_handle", default=None)


def ask_operator_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_SPECIALIST_ASK_OPERATOR", False))


def ask_timeout_seconds() -> float:
    from app.core.config import settings

    return float(max(5, int(getattr(settings, "AGENT_SPECIALIST_ASK_TIMEOUT_SECONDS", 600) or 600)))


# ------------------------------------------------------------------ registry


def register(*, session_id: Optional[str], organization_id: Optional[int], specialist: str,
             role: str = "", directive: Any = None, target: str = "",
             task: Optional[asyncio.Task] = None) -> SpecialistHandle:
    handle = SpecialistHandle(
        id=uuid.uuid4().hex[:12],
        session_id=str(session_id or ""),
        organization_id=organization_id,
        specialist=specialist,
        role=role,
        lease_id=str(getattr(directive, "lease_id", "") or ""),
        coverage_cell_id=str(getattr(directive, "coverage_cell_id", "") or ""),
        hypothesis_ids=[str(h) for h in (getattr(directive, "hypothesis_ids", None) or [])][:10],
        target=target,
        goal=str(getattr(directive, "goal", "") or "")[:240],
        task=task,
    )
    try:
        handle._loop = asyncio.get_running_loop()
    except RuntimeError:
        handle._loop = None
    _handles[handle.id] = handle
    return handle


def unregister(handle: Optional[SpecialistHandle]) -> None:
    if handle is None:
        return
    _handles.pop(handle.id, None)
    if handle._answer is not None and not handle._answer.done():
        handle._answer.cancel()


def _local_list(session_id: str) -> List[Dict[str, Any]]:
    return [h.view() for h in _handles.values() if h.session_id == str(session_id)]


def list_specialists(session_id: str) -> List[Dict[str, Any]]:
    owner = _remote_owner(session_id)
    if owner:
        try:
            return list(_request(owner, "spec.list", {"session_id": str(session_id)}) or [])
        except LookupError:
            return []
        except Exception:
            logger.warning("specialist list from %s failed", owner, exc_info=True)
            return []
    return _local_list(session_id)


def get(session_id: str, handle_id: str) -> Optional[SpecialistHandle]:
    handle = _handles.get(str(handle_id))
    if handle is None or handle.session_id != str(session_id):
        return None
    return handle


def pending_questions(session_id: str) -> List[Dict[str, Any]]:
    owner = _remote_owner(session_id)
    if owner:
        try:
            return list(_request(owner, "spec.questions", {"session_id": str(session_id)}) or [])
        except Exception:
            logger.warning("specialist questions from %s failed", owner, exc_info=True)
            return []
    return _local_questions(session_id)


def _local_questions(session_id: str) -> List[Dict[str, Any]]:
    return [
        {"specialist_id": h.id, "specialist": h.specialist, **(h.question or {})}
        for h in _handles.values()
        if h.session_id == str(session_id) and h.question and h.status == STATUS_WAITING
    ]


def set_status_sink(session_id: str, sink: Optional[Callable[[Dict[str, Any]], Awaitable[None]]]) -> None:
    if not session_id:
        return
    if sink is None:
        _status_sinks.pop(session_id, None)
    else:
        _status_sinks[session_id] = sink


async def _emit(handle: SpecialistHandle, payload: Dict[str, Any]) -> None:
    sink = _status_sinks.get(handle.session_id)
    if sink is None:
        return
    try:
        await sink({"specialist_id": handle.id, "specialist": handle.specialist, **payload})
    except Exception:
        logger.debug("specialist status emit failed", exc_info=True)


# ------------------------------------------------------------------ operator actions


def _clean(message: str) -> str:
    text = (message or "").strip()
    if not text:
        raise ValueError("message must not be empty")
    if len(text) > MAX_MESSAGE:
        raise ValueError(f"message must be at most {MAX_MESSAGE} characters")
    return text


def _resolve_answer(handle: SpecialistHandle, text: str, by: str) -> bool:
    future = handle._answer
    if future is None or future.done():
        return False
    payload = {"answer": text, "by": by}

    def _set() -> None:
        if not future.done():
            future.set_result(payload)

    loop = handle._loop
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if loop is not None and running is not loop:
        loop.call_soon_threadsafe(_set)
    else:
        _set()
    return True


def steer(session_id: str, handle_id: str, message: str, *, by: str = "") -> Dict[str, Any]:
    """Queue a message for one specialist, or answer it if it is waiting.

    Returns ``{"delivered": "answer"|"queued"}``. Raises LookupError for an
    unknown specialist and ValueError for a bad message.
    """
    text = _clean(message)
    handle = get(session_id, handle_id)
    if handle is None:
        owner = _remote_owner(session_id)
        if owner:
            return _request(owner, "spec.steer", {"session_id": str(session_id),
                                                  "handle_id": str(handle_id),
                                                  "message": text, "by": by})
        raise LookupError("specialist not running")
    if handle.status == STATUS_WAITING and _resolve_answer(handle, text, by):
        return {"delivered": "answer", "specialist": handle.view()}
    if len(handle.steers) >= MAX_STEERS:
        raise ValueError(f"at most {MAX_STEERS} undelivered messages per specialist")
    handle.steers.append({"message": text, "by": by, "at": time.time()})
    return {"delivered": "queued", "specialist": handle.view()}


def answer(session_id: str, handle_id: str, question_id: str, message: str, *, by: str = "") -> bool:
    text = _clean(message)
    handle = get(session_id, handle_id)
    if handle is None:
        owner = _remote_owner(session_id)
        if owner:
            return bool(_request(owner, "spec.answer", {
                "session_id": str(session_id), "handle_id": str(handle_id),
                "question_id": question_id or "", "message": text, "by": by}))
    if handle is None or not handle.question:
        raise LookupError("no pending question for this specialist")
    if question_id and handle.question.get("question_id") != question_id:
        raise LookupError("question is no longer pending")
    return _resolve_answer(handle, text, by)


def kill(session_id: str, handle_id: str, *, reason: str = "", by: str = "") -> Dict[str, Any]:
    handle = get(session_id, handle_id)
    if handle is None:
        owner = _remote_owner(session_id)
        if owner:
            return _request(owner, "spec.kill", {"session_id": str(session_id),
                                                 "handle_id": str(handle_id),
                                                 "reason": reason or "", "by": by})
        raise LookupError("specialist not running")
    handle.killed = True
    handle.kill_reason = (reason or "stopped by operator").strip()[:300]
    handle.killed_by = by
    handle.status = STATUS_KILLING
    task = handle.task
    cancelled = False
    if task is not None and not task.done():
        loop = handle._loop
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if loop is not None and running is not loop:
            loop.call_soon_threadsafe(task.cancel)
        else:
            task.cancel()
        cancelled = True
    return {"killed": True, "cancelled": cancelled, "tool_inflight": handle.tool_inflight,
            "specialist": handle.view()}


# ------------------------------------------------------------------ specialist side


def drain_steers(handle: Optional[SpecialistHandle]) -> List[str]:
    if handle is None or not handle.steers:
        return []
    notes = [s["message"] for s in handle.steers]
    handle.steers.clear()
    return notes


def steer_message(specialist: str, notes: List[str], *, held_tools: List[str] = ()) -> str:
    body = "\n".join(f"- {n}" for n in notes)
    text = (f"OPERATOR MESSAGE to you ({specialist}), highest priority this turn:\n{body}\n")
    if held_tools:
        text += ("The tool calls you just chose (" + ", ".join(held_tools[:6])
                 + ") were NOT run. Re-plan with this message in view, then reply with JSON.")
    else:
        text += "Take it into account in your next step."
    return text


async def ask(handle: Optional[SpecialistHandle], question: str, *, screenshot_ref: str = "",
              timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Pause the specialist until the operator answers. ``None`` on timeout."""
    if handle is None:
        return None
    loop = asyncio.get_running_loop()
    handle._loop = loop
    handle._answer = loop.create_future()
    wait = float(timeout if timeout is not None else ask_timeout_seconds())
    # P10: a question asked while the shared browser needs a human (a pending
    # challenge or an operator hold) carries ``browser_hold`` so the UI offers
    # "Take over"; it waits at least the lock timeout, and keeps waiting while
    # the operator holds the browser.
    hold = _browser_hold(handle.session_id)
    if hold is not None:
        from app.services.agent import shared_browser

        wait = max(wait, shared_browser.lock_timeout_seconds())
    handle.question = {
        "question_id": uuid.uuid4().hex[:12],
        "question": str(question or "").strip()[:2000],
        "screenshot_ref": str(screenshot_ref or "").strip()[:500],
        "asked_at": time.time(),
        "timeout_seconds": wait,
    }
    if hold is not None:
        handle.question["browser_hold"] = hold
    handle.status = STATUS_WAITING
    await _emit(handle, {"type": "specialist_question", **handle.question})
    try:
        deadline = loop.time() + wait
        while True:
            try:
                return await asyncio.wait_for(asyncio.shield(handle._answer),
                                              timeout=max(0.01, deadline - loop.time()))
            except asyncio.TimeoutError:
                if hold is not None and _operator_holding(handle.session_id):
                    deadline = loop.time() + _HOLD_POLL_SECONDS
                    continue
                return None
    finally:
        if handle._answer is not None and not handle._answer.done():
            handle._answer.cancel()
        handle._answer = None
        handle.question = None
        if handle.status == STATUS_WAITING:
            handle.status = STATUS_RUNNING


# ------------------------------------------------------------------ shared browser (P10)

_HOLD_POLL_SECONDS = 30.0


def _browser_hold(session_id: str) -> Optional[Dict[str, Any]]:
    if not session_id:
        return None
    try:
        from app.services.agent import shared_browser

        if not shared_browser.enabled():
            return None
        return shared_browser.question_hold(session_id)
    except Exception:
        logger.debug("browser hold lookup failed", exc_info=True)
        return None


def _operator_holding(session_id: str) -> bool:
    try:
        from app.services.agent import shared_browser

        return shared_browser.operator_active(session_id)
    except Exception:
        return False


def answer_browser_holds(session_id: str, message: str, *, by: str = "") -> int:
    """Answer every waiting question in the session that was asked while the
    shared browser needed a human. Called on hand-back."""
    text = _clean(message)
    answered = 0
    for handle in list(_handles.values()):
        if (handle.session_id == str(session_id) and handle.status == STATUS_WAITING
                and handle.question and handle.question.get("browser_hold")
                and _resolve_answer(handle, text, by)):
            answered += 1
    return answered


# ------------------------------------------------------------------ cross-process (G1)


def _remote_owner(session_id: Optional[str]) -> Optional[str]:
    try:
        from app.services import coordination

        return coordination.remote_owner("run", str(session_id or ""))
    except Exception:
        return None


def _request(process_id: str, op: str, payload: Dict[str, Any]) -> Any:
    """Blocking request to the owning process (operator routes run in a worker
    thread). Remote LookupError/ValueError are raised as such."""
    from app.services import coordination

    try:
        return coordination.get().request(process_id, op, payload)
    except coordination.RemoteError as exc:
        exc.reraise()
    except coordination.CoordinationError as exc:
        raise LookupError(f"the process running this session did not answer ({exc})") from None


def _register_handlers() -> None:
    from app.services.coordination import handler

    # Sync handlers: they run on a coordination thread, exactly like the
    # operator routes (sync FastAPI handlers) that call steer/kill/answer
    # locally; those already hop onto the specialist's loop thread-safely.
    @handler("spec.list")
    def _on_list(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        return _local_list(str(payload.get("session_id") or ""))

    @handler("spec.questions")
    def _on_questions(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        return _local_questions(str(payload.get("session_id") or ""))

    def _local_handle(payload: Dict[str, Any]) -> SpecialistHandle:
        handle = get(str(payload.get("session_id") or ""), str(payload.get("handle_id") or ""))
        if handle is None:
            raise LookupError("specialist not running")
        return handle

    @handler("spec.steer")
    def _on_steer(payload: Dict[str, Any]) -> Dict[str, Any]:
        _local_handle(payload)
        return steer(str(payload["session_id"]), str(payload["handle_id"]),
                     str(payload.get("message") or ""), by=str(payload.get("by") or ""))

    @handler("spec.kill")
    def _on_kill(payload: Dict[str, Any]) -> Dict[str, Any]:
        _local_handle(payload)
        return kill(str(payload["session_id"]), str(payload["handle_id"]),
                    reason=str(payload.get("reason") or ""), by=str(payload.get("by") or ""))

    @handler("spec.answer")
    def _on_answer(payload: Dict[str, Any]) -> bool:
        _local_handle(payload)
        return answer(str(payload["session_id"]), str(payload["handle_id"]),
                      str(payload.get("question_id") or ""), str(payload.get("message") or ""),
                      by=str(payload.get("by") or ""))


_register_handlers()
