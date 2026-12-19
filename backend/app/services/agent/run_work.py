"""Live run work control: rerun, delayed work and the run deadline (E65, E66, E68).

The fireteam's work items are the penetration task graph nodes
(``penetration_task_graph.py``) held in the run's engagement brain. This
module gives operators a handle on them while the run is live, and on the
saved snapshot once it has ended.

* **Read model.** Each think turn, the run publishes a view of its work
  items (state, attempts, reasons, delay), its live-budget admission and its
  deadline. The view is kept in this process and, with a shared coordination
  backend (G1), in the ``run_work`` read model, so any API process can list
  it. A run that is not live is read from its saved snapshot.
* **Commands.** A rerun or a schedule change is queued for the run's owner
  process (routed through G1 like a steer) and applied at the start of its
  next think turn, the same single-writer point as the candidate inbox and
  deepen requests. Nothing here edits a live brain from an API thread.
* **Rerun** (E65). Only ``blocked`` items (an explicit reason, or a
  quarantined in-flight tool) and ``exhausted`` items (attempts used up) can
  be rerun. The item gets a small fresh attempt allowance and goes back to
  ready. Quarantined items need the operator's acknowledgement that the
  in-flight effect was reconciled. The run's live budget (D2) must admit one
  more specialist, checked when the command is accepted and again when it is
  applied.
* **Delayed work** (E66). ``not_before`` on a node keeps it out of every claim
  until its due time; ready-wave selection filters before cutting the wave,
  so delayed items never starve other work. The delay is bounded by
  ``AGENT_MAX_WORK_DELAY_SECONDS``.
* **Run deadline** (E68). An optional wall-clock deadline per run
  (``AGENT_RUN_MAX_SECONDS``, or per run/template). The orchestrator checks it
  at turn boundaries and wraps up like the budget wrap-up. Operators can
  extend it, up to ``AGENT_RUN_MAX_EXTENSION_SECONDS`` in total.
"""

from __future__ import annotations

import copy
import logging
import math
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

READ_MODEL = "run_work"
MAX_RERUN_ALLOWANCE = 3        # attempts one rerun may grant
MAX_RERUNS_PER_ITEM = 5        # operator reruns per item over the run's life
MAX_PENDING_COMMANDS = 50

STATE_BLOCKED = "blocked"
STATE_EXHAUSTED = "exhausted"
STATE_WAITING_DEPENDENCY = "waiting_dependency"
STATE_DELAYED = "delayed"
STATE_READY = "ready"
STATE_RUNNING = "running"
STATE_RETRY = "retry"
STATE_PROVEN = "proven"
STATE_KILLED = "killed"
STATE_PENDING = "pending"
# v1: a proven claim the independent verifier has not ruled on yet.
STATE_AWAITING_VERIFICATION = "awaiting_verification"
RERUNNABLE = {STATE_BLOCKED, STATE_EXHAUSTED}

_lock = threading.RLock()
_views: Dict[str, Dict[str, Any]] = {}
_commands: Dict[str, List[Dict[str, Any]]] = {}


def now() -> float:
    """Wall clock (tests replace it)."""
    return time.time()


def _settings():
    from app.core.config import settings

    return settings


def _iso(ts: Optional[float]) -> str:
    if not ts:
        return ""
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- work items


def _authorization_blocked(brain: Dict[str, Any]) -> set:
    return {
        str(row.get("hypothesis_id"))
        for row in (brain.get("authorization_matrix") or [])
        if isinstance(row, dict) and row.get("status") == "blocked"
    }


def classify(node: Any, graph: Any, *, at: Optional[float] = None) -> str:
    from app.services.agent import penetration_task_graph as ptg

    status = node.status
    if ptg.ledger_status(status, bool(getattr(node, "awaiting_verification", False))) \
            == ptg.AWAITING_VERIFICATION:
        return STATE_AWAITING_VERIFICATION
    if status in (ptg.NODE_PROVEN, ptg.NODE_KILLED, ptg.NODE_RUNNING, ptg.NODE_PENDING):
        return status
    if status == ptg.NODE_BLOCKED:
        if node.recovery_required or node.blocked_reason:
            return STATE_BLOCKED
        return STATE_WAITING_DEPENDENCY
    if status == ptg.NODE_RETRY:
        return STATE_EXHAUSTED if node.attempts >= node.max_attempts else STATE_RETRY
    if status == ptg.NODE_READY and ptg.is_delayed(node, at):
        return STATE_DELAYED
    return STATE_READY


def work_items(brain: Optional[Dict[str, Any]], *, at: Optional[float] = None) -> List[Dict[str, Any]]:
    """Every task-graph node of a brain as an operator work item."""
    from app.services.agent.penetration_task_graph import graph_from_dict

    if not isinstance(brain, dict):
        return []
    graph = graph_from_dict(brain.get("task_graph") or {})
    authz = _authorization_blocked(brain)
    current = now() if at is None else float(at)
    items = []
    for node in graph.nodes.values():
        state = classify(node, graph, at=current)
        why_not = ""
        if state in RERUNNABLE and node.id in authz:
            why_not = "blocked by the authorization matrix; change the matrix instead"
        elif state in RERUNNABLE and node.reruns >= MAX_RERUNS_PER_ITEM:
            why_not = f"already rerun {node.reruns} times"
        items.append({
            "id": node.id,
            "title": node.title,
            "specialist": node.specialist,
            "priority": node.priority,
            "status": node.status,
            "state": state,
            "attempts": node.attempts,
            "max_attempts": node.max_attempts,
            "reruns": node.reruns,
            "blocked_reason": node.blocked_reason,
            "last_failure": node.last_failure,
            "recovery_required": bool(node.recovery_required),
            "not_before": float(node.not_before or 0.0),
            "waiting_until": _iso(node.not_before) if state == STATE_DELAYED else "",
            "rerunnable": state in RERUNNABLE and not why_not,
            "not_rerunnable_reason": why_not,
        })
    order = {STATE_BLOCKED: 0, STATE_EXHAUSTED: 1, STATE_RUNNING: 2, STATE_DELAYED: 3,
             STATE_READY: 4, STATE_RETRY: 5, STATE_WAITING_DEPENDENCY: 6}
    items.sort(key=lambda i: (order.get(i["state"], 9), i["title"], i["id"]))
    return items


def _budget_admission(manager: Any) -> Dict[str, Any]:
    try:
        from app.services.agent.run_budget import current_run_budget

        budget = current_run_budget(manager)
        if budget is None:
            return {"bounded": False, "admits": True, "reason": ""}
        ok, why = budget.admit_specialist()
        return {"bounded": True, "admits": bool(ok), "reason": why}
    except Exception:
        return {"bounded": False, "admits": True, "reason": ""}


def build_view(session_id: str, organization_id: Optional[int], brain: Optional[Dict[str, Any]],
               *, manager: Any = None, live: bool = True) -> Dict[str, Any]:
    items = work_items(brain)
    counts: Dict[str, int] = {}
    for item in items:
        counts[item["state"]] = counts.get(item["state"], 0) + 1
    return {
        "session_id": str(session_id),
        "organization_id": int(organization_id) if organization_id else None,
        "live": bool(live),
        "updated_at": now(),
        "items": items,
        "counts": counts,
        "budget": _budget_admission(manager) if live else {"bounded": False, "admits": True,
                                                           "reason": ""},
        "deadline": deadline_view(session_id) if live else None,
        "pending_commands": len(_commands.get(str(session_id), [])),
    }


def publish(session_id: Optional[str], organization_id: Optional[int],
            brain: Optional[Dict[str, Any]], *, manager: Any = None) -> Optional[Dict[str, Any]]:
    """Store this run's work view here and in the shared read model. Never raises."""
    if not session_id:
        return None
    try:
        view = build_view(str(session_id), organization_id, brain, manager=manager, live=True)
        with _lock:
            _views[str(session_id)] = view
        _mark_dirty(str(session_id))
        return view
    except Exception:
        logger.debug("run work publish failed", exc_info=True)
        return None


def forget(session_id: Optional[str]) -> None:
    """Drop the live view when the run ends (the snapshot takes over)."""
    if not session_id:
        return
    with _lock:
        _views.pop(str(session_id), None)
    _mark_dirty(str(session_id))


def local_view(session_id: str) -> Optional[Dict[str, Any]]:
    with _lock:
        view = _views.get(str(session_id))
        return copy.deepcopy(view) if view else None


def shared_view(session_id: str) -> Optional[Dict[str, Any]]:
    try:
        from app.services import coordination

        rows = coordination.get().read_model(READ_MODEL, str(session_id))
    except Exception:
        return None
    for row in rows:
        if isinstance(row.get("data"), dict):
            return dict(row["data"], source_process=row.get("process_id"))
    return None


def snapshot_view(session_id: str, organization_id: int) -> Optional[Dict[str, Any]]:
    from app.services.agent.run_snapshot import load_run_snapshot

    snap = load_run_snapshot(organization_id, session_id)
    brain = snap.get("engagement_brain") if isinstance(snap, dict) else None
    if not isinstance(brain, dict):
        return None
    return build_view(session_id, organization_id, brain, live=False)


def view_for(session_id: str, organization_id: int) -> Dict[str, Any]:
    """The newest view of a session's work: live here, live elsewhere, or saved."""
    for source, getter in (("local", lambda: local_view(session_id)),
                           ("shared", lambda: shared_view(session_id))):
        view = getter()
        if view is None:
            continue
        org = view.get("organization_id")
        if org is not None and int(org) != int(organization_id):
            raise LookupError("session not found")
        view["source"] = source
        return view
    view = snapshot_view(session_id, organization_id) or build_view(
        session_id, organization_id, None, live=False)
    view["source"] = "snapshot"
    return view


def _mark_dirty(session_id: str) -> None:
    try:
        from app.services import coordination

        coordination.get().mark_dirty(READ_MODEL, session_id)
    except Exception:
        pass


# ---------------------------------------------------------------- rerun / schedule (pure)


def rerun_allowance(requested: Optional[int] = None) -> int:
    default = int(getattr(_settings(), "AGENT_RERUN_ATTEMPTS", 1) or 1)
    value = default if requested is None else int(requested)
    return max(1, min(MAX_RERUN_ALLOWANCE, value))


def check_rerunnable(item: Optional[Dict[str, Any]], *, acknowledge_reconciliation: bool) -> None:
    """Raise LookupError/ValueError when an item from a view cannot be rerun."""
    if item is None:
        raise LookupError("work item not found")
    if item.get("state") not in RERUNNABLE:
        raise ValueError(f"work item is {item.get('state')}, not blocked or exhausted")
    if item.get("not_rerunnable_reason"):
        raise ValueError(str(item["not_rerunnable_reason"]))
    if item.get("recovery_required") and not acknowledge_reconciliation:
        raise PermissionError(
            "this item was interrupted with a tool in flight; check the run ledger and "
            "set acknowledge_reconciliation to confirm its effect was reconciled")


def rerun_in_brain(brain: Dict[str, Any], item_id: str, *, allowance: int = 1,
                   acknowledge_reconciliation: bool = False, by: str = "") -> Dict[str, Any]:
    """Re-queue one blocked/exhausted node of ``brain`` in place. Returns the item."""
    from app.services.agent import penetration_task_graph as ptg

    graph = ptg.graph_from_dict(brain.get("task_graph") or {})
    node = graph.nodes.get(str(item_id))
    item = next((i for i in work_items(brain) if i["id"] == str(item_id)), None)
    check_rerunnable(item, acknowledge_reconciliation=acknowledge_reconciliation)
    assert node is not None
    allowance = rerun_allowance(allowance)
    node.max_attempts = max(int(node.max_attempts), int(node.attempts)) + allowance
    previous = node.blocked_reason or node.last_failure
    node.blocked_reason = ""
    node.recovery_required = False
    node.status = ptg.NODE_READY
    node.reruns += 1
    node.not_before = 0.0
    note = f"Operator rerun{(' by ' + by) if by else ''}"
    node.last_failure = (f"{note}; was: {previous}" if previous else note)[:500]
    ptg.persist_graph(_BrainShim(brain), graph)
    # A dependency wait is fine; anything else must now be ready.
    return next(i for i in work_items(brain) if i["id"] == str(item_id))


def schedule_in_brain(brain: Dict[str, Any], item_id: str, not_before: float) -> Dict[str, Any]:
    """Set (or clear, with 0) one node's due time in place."""
    from app.services.agent import penetration_task_graph as ptg

    graph = ptg.graph_from_dict(brain.get("task_graph") or {})
    node = graph.nodes.get(str(item_id))
    if node is None:
        raise LookupError("work item not found")
    if node.status in (ptg.NODE_PROVEN, ptg.NODE_KILLED, ptg.NODE_RUNNING):
        raise ValueError(f"work item is {node.status}; only queued work can be delayed")
    node.not_before = float(not_before or 0.0)
    ptg.persist_graph(_BrainShim(brain), graph)
    return next(i for i in work_items(brain) if i["id"] == str(item_id))


class _BrainShim:
    """persist_graph writes ``brain.task_graph``; route that into a dict brain."""

    def __init__(self, brain: Dict[str, Any]):
        object.__setattr__(self, "_brain", brain)

    def __setattr__(self, name: str, value: Any) -> None:
        self._brain[name] = value


def max_delay_seconds() -> int:
    return max(1, int(getattr(_settings(), "AGENT_MAX_WORK_DELAY_SECONDS", 3600) or 3600))


def parse_not_before(value: Any, *, at: Optional[float] = None) -> float:
    """Due time (epoch seconds) from an RFC 3339 timestamp with a timezone, or a
    delay in seconds (number, or a string such as ``+300``). Fractional times
    round up so work never becomes claimable early. Bounded by the max delay.
    Empty / 0 clears the delay."""
    current = now() if at is None else float(at)
    if value is None or value == "" or value == 0:
        return 0.0
    due: float
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        due = current + float(value)
    else:
        text = str(value).strip()
        try:
            due = current + float(text.lstrip("+"))
        except ValueError:
            try:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                raise ValueError("not_before must be an RFC 3339 timestamp with a timezone "
                                 "or a delay in seconds") from None
            if parsed.tzinfo is None:
                raise ValueError("not_before must include a timezone")
            due = parsed.timestamp()
    due = float(math.ceil(due))
    if due <= current:
        return 0.0
    if due - current > max_delay_seconds():
        raise ValueError(f"not_before is more than {max_delay_seconds()} seconds away "
                         "(AGENT_MAX_WORK_DELAY_SECONDS)")
    return due


# ---------------------------------------------------------------- command queue


def _accept_command(session_id: str, command: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a command against this process's live view and queue it."""
    view = local_view(session_id)
    if view is None:
        raise LookupError("this run has not published its work yet; try again after its next turn")
    org = command.get("organization_id")
    if org is not None and view.get("organization_id") not in (None, int(org)):
        raise LookupError("session not found")
    item_id = str(command.get("item_id") or "")
    item = next((i for i in view["items"] if i["id"] == item_id), None)
    kind = command.get("kind")
    if kind == "rerun":
        check_rerunnable(item, acknowledge_reconciliation=bool(command.get("acknowledge_reconciliation")))
        budget = view.get("budget") or {}
        if not budget.get("admits", True):
            raise ValueError(f"the run's live budget cannot admit another specialist: "
                             f"{budget.get('reason') or 'exhausted'}")
    elif kind == "schedule":
        if item is None:
            raise LookupError("work item not found")
        if item["state"] in (STATE_PROVEN, STATE_KILLED, STATE_RUNNING):
            raise ValueError(f"work item is {item['state']}; only queued work can be delayed")
    elif kind == "matrix_cell":
        # s5: analyst identity-matrix action, checked against the live brain
        # here (the owner process) and again when the think turn applies it.
        from app.services.agent import identity_matrix_actions as matrix_actions

        brain = _live_brain(session_id, view.get("organization_id"))
        if brain is not None:
            matrix_actions.check_action(matrix_actions.find_cell(brain, item_id),
                                        str(command.get("action") or ""),
                                        str(command.get("reason") or ""))
        elif str(command.get("action") or "") not in matrix_actions.ACTIONS:
            raise ValueError("unknown action")
    else:
        raise ValueError("unknown command")
    with _lock:
        queue = _commands.setdefault(session_id, [])
        if any(c.get("kind") == kind and c.get("item_id") == item_id for c in queue):
            raise ValueError("a command for this item is already queued")
        if len(queue) >= MAX_PENDING_COMMANDS:
            raise ValueError("too many queued work commands for this run")
        queue.append(dict(command, queued_at=now()))
    return {"queued": True, "item": item}


def _live_brain(session_id: str, organization_id: Any) -> Optional[Dict[str, Any]]:
    """The run's in-process engagement brain (owner process only), or None."""
    if organization_id is None:
        return None
    try:
        from app.services.agent import traffic_workbench as tw

        bucket = tw.live_bucket(int(organization_id), session_id)
    except Exception:
        return None
    brain = bucket.get("_engagement_brain") if isinstance(bucket, dict) else None
    return brain if isinstance(brain, dict) else None


def queue_command(session_id: str, command: Dict[str, Any]) -> Dict[str, Any]:
    """Queue a rerun/schedule command for the run's owner process (G1-routed)."""
    owner = _remote_owner(session_id)
    if owner:
        from app.services import coordination

        try:
            return coordination.get().request(owner, "work.command",
                                              {"session_id": session_id, "command": command})
        except coordination.RemoteError as exc:
            exc.reraise()
        except coordination.CoordinationError as exc:
            raise LookupError(f"the process running this session did not answer ({exc})") from None
    return _accept_command(session_id, command)


def drain_commands(session_id: Optional[str]) -> List[Dict[str, Any]]:
    if not session_id:
        return []
    with _lock:
        return _commands.pop(str(session_id), [])


def apply_commands(session_id: Optional[str], brain: Optional[Dict[str, Any]], *,
                   manager: Any = None) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Apply queued commands to a copy of ``brain`` (the run's think turn).

    Returns ``(new_brain or None, results)``. Each result has ``kind``,
    ``item_id``, ``ok`` and ``message``. The live budget is checked again for
    each rerun, since it may have moved since the command was accepted.
    """
    commands = drain_commands(session_id)
    if not commands:
        return None, []
    working = copy.deepcopy(brain) if isinstance(brain, dict) else {}
    results: List[Dict[str, Any]] = []
    changed = False
    for cmd in commands:
        kind, item_id = cmd.get("kind"), str(cmd.get("item_id") or "")
        result = {"kind": kind, "item_id": item_id, "by": cmd.get("by", ""), "ok": False}
        try:
            if kind == "rerun":
                budget = _budget_admission(manager)
                if not budget["admits"]:
                    raise ValueError(f"live budget cannot admit another specialist: {budget['reason']}")
                item = rerun_in_brain(working, item_id, allowance=int(cmd.get("allowance") or 1),
                                      acknowledge_reconciliation=bool(cmd.get("acknowledge_reconciliation")),
                                      by=str(cmd.get("by") or ""))
                result.update(ok=True, message=f"re-queued '{item['title'][:120]}' "
                                               f"({item['specialist']}), state {item['state']}")
            elif kind == "matrix_cell":
                from app.services.agent import identity_matrix_actions as matrix_actions

                action = str(cmd.get("action") or "")
                cell = matrix_actions.apply_action(working, item_id, action,
                                                   reason=str(cmd.get("reason") or ""),
                                                   by=str(cmd.get("by") or ""))
                result.update(ok=True, action=action,
                              message=matrix_actions.result_message(cell, action))
            elif kind == "schedule":
                item = schedule_in_brain(working, item_id, float(cmd.get("not_before") or 0.0))
                result.update(ok=True, message=(
                    f"'{item['title'][:120]}' waits until {item['waiting_until']}"
                    if item["waiting_until"] else f"'{item['title'][:120]}' is claimable now"))
            else:
                raise ValueError("unknown command")
            changed = True
        except (LookupError, ValueError, PermissionError) as exc:
            result["message"] = str(exc)
        results.append(result)
    return (working if changed else None), results


def commands_note(results: List[Dict[str, Any]]) -> str:
    lines = ["OPERATOR WORK CONTROL (applied this turn):"]
    for r in results:
        mark = "ok" if r.get("ok") else "refused"
        lines.append(f"  - {r.get('kind')} {r.get('item_id')}: {mark}: {r.get('message', '')}")
    if any(r.get("ok") and r.get("kind") == "matrix_cell" and r.get("action") == "skip"
           for r in results):
        lines.append("Analyst-skipped identity-matrix cells are closed: do not test them.")
    if any(r.get("ok") and r.get("kind") == "matrix_cell" and r.get("action") in ("reopen", "requeue")
           for r in results):
        lines.append("Reopened or re-queued identity-matrix cells are open again: test them "
                     "(the matrix auto-replay picks up re-queued cells).")
    if any(r.get("ok") and r.get("kind") == "rerun" for r in results):
        lines.append("Re-queued items are ready: dispatch fireteam_dispatch(specialists='auto') "
                     "before concluding the run.")
    return "\n".join(lines)


# ---------------------------------------------------------------- run deadline (E68)


@dataclass
class Deadline:
    session_id: str
    organization_id: Optional[int]
    started_at: float
    base_seconds: int
    extended_seconds: int = 0
    extensions: List[Dict[str, Any]] = field(default_factory=list)
    # f4b: the clock stops while the run is paused.
    paused_seconds: float = 0.0
    paused_at: Optional[float] = None

    @property
    def deadline_at(self) -> float:
        held = self.paused_seconds + (max(0.0, now() - self.paused_at) if self.paused_at else 0.0)
        return self.started_at + self.base_seconds + self.extended_seconds + held

    def view(self) -> Dict[str, Any]:
        remaining = max(0.0, self.deadline_at - now())
        return {
            "paused": self.paused_at is not None,
            "paused_seconds": int(self.paused_seconds),
            "started_at": _iso(self.started_at),
            "deadline_at": _iso(self.deadline_at),
            "deadline_unix": int(self.deadline_at),
            "base_seconds": self.base_seconds,
            "extended_seconds": self.extended_seconds,
            "max_extension_seconds": max_extension_seconds(),
            "remaining_seconds": int(remaining),
            "expired": remaining <= 0,
        }


_deadlines: Dict[str, Deadline] = {}


def default_run_seconds() -> int:
    return max(0, int(getattr(_settings(), "AGENT_RUN_MAX_SECONDS", 0) or 0))


def max_extension_seconds() -> int:
    return max(0, int(getattr(_settings(), "AGENT_RUN_MAX_EXTENSION_SECONDS", 7200) or 0))


def arm_deadline(session_id: Optional[str], organization_id: Optional[int],
                 seconds: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Start the run's deadline (explicit seconds, else AGENT_RUN_MAX_SECONDS; 0 = none)."""
    if not session_id:
        return None
    total = int(seconds) if seconds is not None and int(seconds) > 0 else default_run_seconds()
    with _lock:
        if total <= 0:
            _deadlines.pop(str(session_id), None)
            return None
        _deadlines[str(session_id)] = Deadline(
            session_id=str(session_id), organization_id=organization_id,
            started_at=now(), base_seconds=total)
        view = _deadlines[str(session_id)].view()
    _mark_dirty(str(session_id))
    return view


def clear_deadline(session_id: Optional[str]) -> None:
    if session_id:
        with _lock:
            _deadlines.pop(str(session_id), None)


def deadline_view(session_id: Optional[str]) -> Optional[Dict[str, Any]]:
    with _lock:
        dl = _deadlines.get(str(session_id or ""))
        return dl.view() if dl else None


def pause_deadline(session_id: Optional[str]) -> Optional[int]:
    """Stop the run deadline's clock (f4b). Returns the seconds left, or None."""
    with _lock:
        dl = _deadlines.get(str(session_id or ""))
        if dl is None:
            return None
        if dl.paused_at is None:
            dl.paused_at = now()
        remaining = int(max(0.0, dl.deadline_at - now()))
    _mark_dirty(str(session_id))
    return remaining


def resume_deadline(session_id: Optional[str]) -> Optional[int]:
    """Restart the deadline's clock; the paused time is added to the deadline."""
    with _lock:
        dl = _deadlines.get(str(session_id or ""))
        if dl is None:
            return None
        if dl.paused_at is not None:
            dl.paused_seconds += max(0.0, now() - dl.paused_at)
            dl.paused_at = None
        remaining = int(max(0.0, dl.deadline_at - now()))
    _mark_dirty(str(session_id))
    return remaining


def deadline_reason(session_id: Optional[str]) -> Optional[str]:
    """Completion reason once the run's wall-clock deadline has passed."""
    with _lock:
        dl = _deadlines.get(str(session_id or ""))
        if dl is None or dl.paused_at is not None or now() < dl.deadline_at:
            return None
        total = dl.base_seconds + dl.extended_seconds
    return (f"Run deadline reached ({total}s wall clock); summarizing the findings gathered "
            "so far. Extend the deadline or start a follow-up run to continue.")


def _extend_local(session_id: str, seconds: int, by: str = "",
                  organization_id: Optional[int] = None) -> Dict[str, Any]:
    seconds = int(seconds)
    if seconds <= 0:
        raise ValueError("seconds must be positive")
    with _lock:
        dl = _deadlines.get(str(session_id))
        if dl is None:
            raise LookupError("this run has no deadline (it is unbounded or not running)")
        if organization_id is not None and dl.organization_id not in (None, int(organization_id)):
            raise LookupError("session not found")
        cap = max_extension_seconds()
        if dl.extended_seconds + seconds > cap:
            raise ValueError(f"total extension would exceed {cap}s "
                             f"({dl.extended_seconds}s already added)")
        hard = _hard_limit_seconds()
        if hard and dl.base_seconds + dl.extended_seconds + seconds > hard:
            raise ValueError(f"the run's hard request limit is {hard}s; it cannot be extended past it")
        dl.extended_seconds += seconds
        dl.extensions.append({"seconds": seconds, "by": by, "at": _iso(now())})
        view = dl.view()
    _mark_dirty(str(session_id))
    return dict(view, added_seconds=seconds)


def _hard_limit_seconds() -> int:
    s = _settings()
    turn = int(getattr(s, "AGENT_TURN_BUDGET_SECONDS", 0) or 0)
    request = max(int(getattr(s, "AGENT_REQUEST_TIMEOUT_SECONDS", 3600) or 3600), 3600)
    return min(turn, request) if turn > 0 else request


def extend_deadline(session_id: str, seconds: int, *, by: str = "",
                    organization_id: Optional[int] = None) -> Dict[str, Any]:
    """Add seconds to a live run's deadline (routed to its owner process)."""
    owner = _remote_owner(session_id)
    if owner:
        from app.services import coordination

        try:
            return coordination.get().request(owner, "work.extend", {
                "session_id": session_id, "seconds": int(seconds), "by": by,
                "organization_id": organization_id})
        except coordination.RemoteError as exc:
            exc.reraise()
        except coordination.CoordinationError as exc:
            raise LookupError(f"the process running this session did not answer ({exc})") from None
    return _extend_local(session_id, seconds, by, organization_id)


def _remove_local(session_id: str, by: str = "",
                  organization_id: Optional[int] = None) -> Dict[str, Any]:
    with _lock:
        dl = _deadlines.get(str(session_id))
        if dl is None:
            # Idempotent: an unbounded (or ended) run stays as it is.
            return {"removed": False, "deadline": None}
        if organization_id is not None and dl.organization_id not in (None, int(organization_id)):
            raise LookupError("session not found")
        if dl.paused_at is None and now() >= dl.deadline_at:
            raise ValueError("the run deadline was already reached; the run is wrapping up. "
                             "Start a follow-up run to continue")
        _deadlines.pop(str(session_id), None)
        removed = {"base_seconds": dl.base_seconds, "extended_seconds": dl.extended_seconds}
    _mark_dirty(str(session_id))
    return {"removed": True, "deadline": None, "previous": removed, "by": by,
            # The process-level request limit still bounds the run.
            "hard_limit_seconds": _hard_limit_seconds()}


def remove_deadline(session_id: str, *, by: str = "",
                    organization_id: Optional[int] = None) -> Dict[str, Any]:
    """Drop a live run's deadline (h1, idea from ARTEX 29edb025).

    Idempotent for a run without one; refused once the deadline has passed
    (the run is already wrapping up). Routed to the run's owner process."""
    owner = _remote_owner(session_id)
    if owner:
        from app.services import coordination

        try:
            return coordination.get().request(owner, "work.unbound", {
                "session_id": session_id, "by": by, "organization_id": organization_id})
        except coordination.RemoteError as exc:
            exc.reraise()
        except coordination.CoordinationError as exc:
            raise LookupError(f"the process running this session did not answer ({exc})") from None
    return _remove_local(session_id, by, organization_id)


# ---------------------------------------------------------------- G1 wiring


def _remote_owner(session_id: Optional[str]) -> Optional[str]:
    try:
        from app.services import coordination

        return coordination.remote_owner("run", str(session_id or ""))
    except Exception:
        return None


def _register() -> None:
    from app.services.coordination import handler, read_model

    def _published(key: Optional[str]) -> Optional[Dict[str, Any]]:
        if not key:
            return None
        view = local_view(key)
        if view is not None:
            view["deadline"] = deadline_view(key)
            view["pending_commands"] = len(_commands.get(key, []))
        return view

    read_model(READ_MODEL, ttl=3600.0)(_published)

    @handler("work.command")
    def _on_command(payload: Dict[str, Any]) -> Dict[str, Any]:
        return _accept_command(str(payload.get("session_id") or ""),
                               dict(payload.get("command") or {}))

    @handler("work.unbound")
    def _on_unbound(payload: Dict[str, Any]) -> Dict[str, Any]:
        org = payload.get("organization_id")
        return _remove_local(str(payload.get("session_id") or ""), str(payload.get("by") or ""),
                             int(org) if org is not None else None)

    @handler("work.extend")
    def _on_extend(payload: Dict[str, Any]) -> Dict[str, Any]:
        org = payload.get("organization_id")
        return _extend_local(str(payload.get("session_id") or ""), int(payload.get("seconds") or 0),
                             str(payload.get("by") or ""), int(org) if org is not None else None)


_register()


def purge_session_state(session_id: str) -> None:
    with _lock:
        _views.pop(str(session_id), None)
        _commands.pop(str(session_id), None)
        _deadlines.pop(str(session_id), None)


def _purge_hook(ctx) -> None:
    purge_session_state(ctx.session_id)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("run_work", _purge_hook)
