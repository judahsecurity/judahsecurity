"""Two-way chat bridge: operators drive David runs from Telegram or Slack.

The outbound side (pushing summaries) is ``chat_notifier``. This is the
inbound side: commands typed in a chat. Transports (``routes/chat_bridge.py``)
only verify the request came from the chat app and normalize it into an
:class:`Update`; every rule lives here:

* A chat is served only if an org lists it in ``bridge_chats``
  (``telegram:<chat id>`` / ``slack:<channel id>``). Any other chat gets one
  fixed refusal naming its ID, so an admin learns what to add.
* A person may act only if an org admin linked their chat account to a
  platform user in ``bridge_users``. They then act as that user: viewers can
  only read, analysts may act on their own runs and decide approvals for
  them, admins on every run in the org.
* Replies are fixed wording: statuses, counts, short IDs and tool names.
  Never evidence, requests, responses or tool arguments: the chat app keeps
  every message on its servers and on members' phones.
* Every action is written to the platform audit log with the chat identity.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

TRANSPORTS = ("telegram", "slack")
MAX_BRIDGE_CHATS = 10
MAX_BRIDGE_USERS = 50
STALE_SECONDS = 300
RUN_REF_LEN = 8
ANSWER_MAX = 1000

_CHAT_REF = re.compile(r"^(telegram:-?\d{1,20}|slack:[A-Z0-9]{6,20})$")
_USER_REF = re.compile(r"^(telegram:\d{1,20}|slack:[A-Z0-9]{6,20})$")

HELP = (
    "Judah bridge commands:\n"
    "/runs: your active David runs\n"
    "/status <run>: progress of one run\n"
    "/answer <run> [question #] <text>: answer a question David asked\n"
    "/approvals: tool calls waiting for approval\n"
    "/approve <#> and /deny <#>: decide one (number from /approvals)\n"
    "/pause <run>, /stop <run>\n"
    "<run> is the short run ID shown by /runs."
)


@dataclass(frozen=True)
class Update:
    """One inbound chat message, already verified and normalized by a transport."""

    transport: str          # telegram | slack
    chat_id: str            # Telegram chat ID / Slack channel ID
    user_id: str            # Telegram user ID / Slack user ID
    text: str
    sent_at: Optional[float] = None  # unix time, when the transport gives one

    @property
    def chat_ref(self) -> str:
        return f"{self.transport}:{self.chat_id}"

    @property
    def user_ref(self) -> str:
        return f"{self.transport}:{self.user_id}"


# --- configuration (validated by the org settings route) ---------------------


def valid_chat_refs(raw: Any) -> List[str]:
    items = raw if isinstance(raw, list) else [p for p in re.split(r"[\s,]+", str(raw or "")) if p]
    out: List[str] = []
    for item in items:
        value = str(item).strip()
        if _CHAT_REF.match(value) and value not in out:
            out.append(value)
    return out[:MAX_BRIDGE_CHATS]


def normalize_bridge_users(db: Session, organization_id: int, raw: Any) -> Tuple[List[Dict[str, Any]], str]:
    """Validate ``[{"chat_user": "telegram:123", "email": "a@b"}]`` against the org's users.

    Returns (entries with user_id, error). Accepts a text form too: one
    ``<chat user> <email>`` pair per line.
    """
    from app.models.user import User

    if isinstance(raw, str):
        pairs = [line.split() for line in raw.splitlines() if line.strip()]
        if any(len(p) != 2 for p in pairs):
            return [], "each line must be '<telegram:ID or slack:ID> <user email>'"
        raw = [{"chat_user": p[0], "email": p[1]} for p in pairs]
    if not isinstance(raw, list):
        return [], "bridge_users must be a list"
    out: List[Dict[str, Any]] = []
    seen = set()
    for item in raw[:MAX_BRIDGE_USERS + 1]:
        if not isinstance(item, dict):
            return [], "bridge_users entries must be objects"
        ref = str(item.get("chat_user") or "").strip()
        if not _USER_REF.match(ref):
            return [], f"{ref[:40]!r} is not a chat user (telegram:<numeric user ID> or slack:<member ID>)"
        if ref in seen:
            return [], f"{ref} is listed twice"
        seen.add(ref)
        q = db.query(User).filter(User.organization_id == organization_id)
        email = str(item.get("email") or "").strip()
        user = (q.filter(User.email == email).first() if email
                else q.filter(User.id == item.get("user_id")).first() if item.get("user_id") else None)
        if user is None:
            return [], f"no user {email or item.get('user_id')!r} in this organization"
        out.append({"chat_user": ref, "user_id": user.id, "email": user.email})
    if len(out) > MAX_BRIDGE_USERS:
        return [], f"at most {MAX_BRIDGE_USERS} linked chat users"
    return out, ""


def _org_for_chat(db: Session, chat_ref: str) -> Tuple[Optional[int], Dict[str, Any]]:
    """The single org that serves this chat, with its notifications config."""
    from app.models.project_settings import MODULE_NOTIFICATIONS, ProjectSettings

    rows = db.query(ProjectSettings).filter(ProjectSettings.module == MODULE_NOTIFICATIONS).all()
    hits = []
    for row in rows:
        org_id = int(getattr(row, "organization_id"))
        cfg = ProjectSettings.get_config(db, org_id, MODULE_NOTIFICATIONS)
        if cfg.get("bridge_enabled") and chat_ref in valid_chat_refs(cfg.get("bridge_chats")):
            hits.append((org_id, cfg))
    if len(hits) != 1:
        # Two orgs claiming one chat is a misconfiguration: serve neither.
        return None, {}
    return hits[0]


def _linked_user(db: Session, org_id: int, cfg: Dict[str, Any], user_ref: str) -> Any:
    from app.models.user import User

    for entry in cfg.get("bridge_users") or []:
        if isinstance(entry, dict) and entry.get("chat_user") == user_ref:
            user = db.query(User).filter(User.id == entry.get("user_id")).first()
            if user is not None and getattr(user, "organization_id") == org_id and getattr(user, "is_active", True):
                return user
    return None


# --- permissions ---------------------------------------------------------------


def _role(user: Any) -> str:
    return str(getattr(getattr(user, "role", None), "value", getattr(user, "role", "")) or "").lower()


def _can_act(user: Any, run: Any) -> bool:
    if getattr(user, "is_superuser", False) or _role(user) == "admin":
        return True
    return _role(user) == "analyst" and run.user_id == user.id


def _visible_runs(db: Session, org_id: int, user: Any, *, live_only: bool = True) -> List[Any]:
    from app.models.david_exploration import DavidRun

    q = db.query(DavidRun).filter(DavidRun.organization_id == org_id)
    if live_only:
        q = q.filter(DavidRun.status.in_(("running", "paused", "interrupted", "settling")))
    if not (getattr(user, "is_superuser", False) or _role(user) == "admin"):
        q = q.filter(DavidRun.user_id == user.id)
    return q.order_by(DavidRun.started_at.desc()).limit(20).all()


def _bare(run_id: str) -> str:
    """Run IDs are ``david_<hex>``; chat references use the hex part."""
    run_id = (run_id or "").strip().lower()
    return run_id.split("_", 1)[1] if run_id.startswith("david_") else run_id


def _find_run(db: Session, org_id: int, user: Any, ref: str) -> Tuple[Any, str]:
    ref = _bare(ref)
    if len(ref) < 4:
        return None, "give the run ID from /runs (at least 4 characters)"
    runs = [r for r in _visible_runs(db, org_id, user, live_only=False) if _bare(r.id).startswith(ref)]
    if not runs:
        return None, f"no run {ref!r} you can see"
    if len(runs) > 1:
        return None, f"{ref!r} matches several runs; give more characters"
    return runs[0], ""


def _short(run_id: str) -> str:
    return _bare(run_id)[:RUN_REF_LEN]


def _target(run: Any) -> str:
    return " ".join(str(run.objective or "").split())[:80] or "(no objective)"


# --- commands --------------------------------------------------------------------


def _open_questions(db: Session, run_id: str) -> List[Any]:
    from app.services.agent.david import graph_store as gs
    from app.services.agent.david import state as S

    return [n for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT, [S.INTENT_PAUSED])
            if (n.payload or {}).get("question") and not (n.payload or {}).get("operator_answer")]


def _cmd_runs(db: Session, org_id: int, user: Any, _args: str) -> str:
    runs = _visible_runs(db, org_id, user)
    if not runs:
        return "No active David runs."
    lines = [f"{_short(r.id)}  {r.status}  round {r.round_no}  {_target(r)}" for r in runs]
    return "Active David runs:\n" + "\n".join(lines)


def _cmd_status(db: Session, org_id: int, user: Any, args: str) -> str:
    from app.services.agent.david import graph_store as gs
    from app.services.agent.david import state as S

    run, why = _find_run(db, org_id, user, args.split()[0] if args.split() else "")
    if run is None:
        return why
    goals = gs.nodes_by_kind(db, run.id, S.KIND_GOAL)
    met = sum(1 for g in goals if g.state == S.GOAL_MET)
    findings = [f for f in gs.nodes_by_kind(db, run.id, S.KIND_FINDING, ["confirmed"])
                if (f.payload or {}).get("verified")]
    questions = _open_questions(db, run.id)
    waiting = _pending_for(org_id, user, db, run=run)
    text = (f"Run {_short(run.id)} on {_target(run)}: {run.status}, round {run.round_no}.\n"
            f"Goals met: {met}/{len(goals)}. Verified findings: {len(findings)}.")
    if questions:
        text += f"\nQuestions waiting: {len(questions)} (see the app or the notification; /answer to reply)."
    if waiting:
        text += f"\nApprovals waiting: {len(waiting)} (/approvals)."
    return text


def _cmd_answer(db: Session, org_id: int, user: Any, args: str) -> Tuple[str, Dict[str, Any]]:
    from app.services.agent.david import controls

    parts = args.split(None, 1)
    if len(parts) < 2:
        return "usage: /answer <run> [question #] <text>", {}
    run, why = _find_run(db, org_id, user, parts[0])
    if run is None:
        return why, {}
    if not _can_act(user, run):
        return "You can't act on this run.", {}
    rest = parts[1].strip()
    questions = _open_questions(db, run.id)
    if not questions:
        return "That run has no question waiting.", {}
    pick = re.match(r"^#?(\d{1,2})\s+(.+)$", rest, re.S)
    if pick and 1 <= int(pick.group(1)) <= len(questions) and len(questions) > 1:
        node, text = questions[int(pick.group(1)) - 1], pick.group(2)
    elif len(questions) == 1:
        node, text = questions[0], rest
    else:
        return (f"{len(questions)} questions are waiting; answer one with /answer {_short(run.id)} <#> <text> "
                "(numbered oldest first)."), {}
    result = controls.answer_intent(db, run.id, node.id, text[:ANSWER_MAX])
    if not result.ok:
        return f"Not sent: {result.message}", {}
    db.refresh(run)
    note = ("Answer sent; the run picks it up now." if run.status == "running"
            else "Answer saved. The run is not running: open it in the app and send \"continue\" to resume.")
    return note, {"run_id": run.id, "intent_id": node.id}


def _pending_for(org_id: int, user: Any, db: Session, run: Any = None) -> List[Any]:
    from app.models.david_exploration import DavidRun
    from app.services.agent.confirmation_service import get_store

    out = []
    for pc in sorted(get_store().list_pending(organization_id=org_id), key=lambda p: p.created_at):
        owner = (db.query(DavidRun).filter(DavidRun.organization_id == org_id,
                                           DavidRun.session_id == pc.session_id)
                 .order_by(DavidRun.started_at.desc()).first()) if pc.session_id else None
        if run is not None and (owner is None or owner.id != run.id):
            continue
        if owner is not None and not _can_act(user, owner):
            continue
        if owner is None and not (getattr(user, "is_superuser", False) or _role(user) == "admin"):
            continue  # not a David run: only admins see it here
        out.append((pc, owner))
    return out


def _cmd_approvals(db: Session, org_id: int, user: Any, _args: str) -> str:
    pending = _pending_for(org_id, user, db)
    if not pending:
        return "No approvals waiting."
    now = time.time()
    lines = []
    for i, (pc, owner) in enumerate(pending, 1):
        left = max(0, int(pc.created_at + pc.timeout_seconds - now))
        where = f"run {_short(owner.id)}" if owner is not None else "agent session"
        lines.append(f"#{i}  {pc.tool_name}  ({where}, {left // 60}m{left % 60:02d}s left)")
    return "Waiting for approval (tool arguments are in the app):\n" + "\n".join(lines)


def _cmd_decide(db: Session, org_id: int, user: Any, args: str, approved: bool) -> Tuple[str, Dict[str, Any]]:
    from app.services.agent.confirmation_service import get_store

    if _role(user) not in ("admin", "analyst") and not getattr(user, "is_superuser", False):
        return "Your role can't decide approvals.", {}
    m = re.match(r"^#?(\d{1,3})\s*(.*)$", args.strip(), re.S)
    if not m:
        return f"usage: /{'approve' if approved else 'deny'} <#> [reason] (numbers from /approvals)", {}
    pending = _pending_for(org_id, user, db)
    idx = int(m.group(1))
    if not 1 <= idx <= len(pending):
        return "No such approval; run /approvals again (the list changes as calls are decided).", {}
    pc, owner = pending[idx - 1]
    who = getattr(user, "email", "") or getattr(user, "username", "") or str(user.id)
    decided = get_store().decide(pc.token, approved=approved, decided_by=f"{who} (chat)",
                                 reason=m.group(2).strip()[:300])
    if decided is None:
        return "That approval is no longer pending.", {}
    verb = "Approved" if approved else "Denied"
    return (f"{verb}: {pc.tool_name}" + (f" in run {_short(owner.id)}." if owner is not None else "."),
            {"tool": pc.tool_name, "session_id": pc.session_id or "", "approved": approved})


def _cmd_run_control(db: Session, org_id: int, user: Any, args: str, action: str) -> Tuple[str, Dict[str, Any]]:
    from app.services.agent.david import controls

    run, why = _find_run(db, org_id, user, args.split()[0] if args.split() else "")
    if run is None:
        return why, {}
    if not _can_act(user, run):
        return "You can't act on this run.", {}
    fn = {"pause": controls.pause_run, "stop": controls.cancel_run}[action]
    result = fn(db, run.id)
    return (("Done: " if result.ok else "Not done: ") + result.message), {"run_id": run.id}


def handle(db: Session, update: Update) -> Optional[str]:
    """The reply for one update, or None to stay silent."""
    if update.transport not in TRANSPORTS:
        return None
    if update.sent_at is not None and time.time() - update.sent_at > STALE_SECONDS:
        return None  # replayed or delayed: never act on stale commands
    text = (update.text or "").strip()
    if not text or (update.transport == "telegram" and not text.startswith("/")):
        return None  # ordinary group chatter is not for the bot
    org_id, cfg = _org_for_chat(db, update.chat_ref)
    if org_id is None:
        return (f"This chat is not connected to Judah. An admin can add {update.chat_ref} "
                "under Settings -> Notifications -> Chat bridge.")
    user = _linked_user(db, org_id, cfg, update.user_ref)
    if user is None:
        return (f"Your chat account is not linked. An admin can link {update.user_ref} "
                "to your Judah user under Settings -> Notifications -> Chat bridge.")
    m = re.match(r"^/?([a-z]+)(?:@\w+)?\s*(.*)$", text, re.S | re.I)
    command, args = (m.group(1).lower(), m.group(2)) if m else ("", "")
    reply, detail = "", {}
    try:
        if command in ("help", "start"):
            reply = HELP
        elif command == "runs":
            reply = _cmd_runs(db, org_id, user, args)
        elif command == "status":
            reply = _cmd_status(db, org_id, user, args)
        elif command == "approvals":
            reply = _cmd_approvals(db, org_id, user, args)
        elif command == "answer":
            reply, detail = _cmd_answer(db, org_id, user, args)
        elif command in ("approve", "deny"):
            reply, detail = _cmd_decide(db, org_id, user, args, command == "approve")
        elif command in ("pause", "stop"):
            reply, detail = _cmd_run_control(db, org_id, user, args, command)
        else:
            return "Unknown command. Send /help."
    except Exception:
        logger.exception("chat bridge command failed")
        db.rollback()
        return "Something went wrong; nothing was changed. Try again or use the app."
    if detail:
        from app.services.platform_audit import record as audit

        audit(f"chat_bridge.{command}", user=user, organization_id=org_id, target=update.transport,
              detail={**detail, "chat": update.chat_ref, "chat_user": update.user_ref})
    return reply
