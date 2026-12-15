"""Inbound chat bridge: run Prowl from Telegram, decide approvals with buttons.

Each organization may connect a Telegram bot (token stored encrypted in
``chat_bridge_configs``; an empty token falls back to the platform
``TELEGRAM_BOT_TOKEN``). A long-polling worker (``getUpdates``, outbound HTTPS
only, no inbound port) reads the bot's updates. Organizations that share a
token (the platform bot) share one poller; each update is routed to the one
organization whose allowlist holds the chat.

Access
------
* Only allowlisted chats are served. A chat that is not listed gets one
  refusal naming its chat ID (so an admin can add it), then is ignored.
* In a group, the sender must also be an allowed user. A private chat is its
  own user. Button presses go through the same checks.
* Messages older than two minutes when they arrive are dropped, and the
  update cursor is saved before a batch is acted on, so nothing runs twice.

Commands
--------
``/runs``, ``/run <id>`` (select), ``/stop [id]``, ``/pause [id]``,
``/resume [id]``, ``/ask <question>``, ``/steer <text>``, ``/findings [id]``,
``/whoami``, ``/help``. ``/pause`` holds the run at its next step and
``/resume`` continues it (f4b, ``run_pause.py``). Free text that reads as a
question is answered through side questions (read-only, filtered like every
other reply); other free text goes to the selected run as a steer.

Approvals
---------
For each pending approval of a run a chat selected, the bridge sends a message
with Allow / Deny buttons. The buttons carry a random nonce; only its SHA-256
is stored, it expires with the approval (30 minutes at most) and it is spent
by the same UPDATE that checks chat, message and expiry, so a replayed,
forwarded or second press cannot act. The decision goes through the
confirmation store as ``decided_by="telegram:<user id>"``, kind ``human``; the
message is then edited to show the outcome and lose its buttons. Approvals
decided in the UI or expired are swept the same way.

Outbound text
-------------
Replies are fixed wording, titles, statuses and counts. Free-form text (a
run's stop reason, an approval's arguments) is sent only when the bridge's
``share_text`` is on, and always through ``filter_text``: fenced and indented
code is dropped, secrets are masked and the text is cut to 1500 characters.

The confirmation store is process-local, so approvals reach chats only from
the API process that runs the agent (the default single-process deployment).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

import httpx

logger = logging.getLogger(__name__)

EXCERPT_LIMIT = 1500
MAX_MESSAGE_AGE_SECONDS = 120
APPROVAL_MAX_SECONDS = 1800
MAX_REFUSED_CHATS = 1024
HELP_TEXT = (
    "Prowl chat commands:\n"
    "/runs - the ten most recent runs\n"
    "/run <id> - select the run this chat works on (no id: show it)\n"
    "/stop [id] - stop a run\n"
    "/pause [id] - hold a run at its next step (nothing is lost; the deadline clock stops)\n"
    "/resume [id] - continue a paused run\n"
    "/ask <question> - ask about the selected run without steering it\n"
    "/steer <text> - send an instruction to the selected run\n"
    "/findings [id] - finding counts and the most severe findings\n"
    "/whoami - this chat's ID and your user ID\n"
    "/help - this list\n"
    "Any other message: a question is answered from the run's state; anything else is sent "
    "to the selected run as a steer. The bot confirms which."
)
RESUME_TEXT = (
    "This run is not paused. A stopped run cannot be resumed: open it in Prowl and send a "
    "follow-up message there, which starts a run that continues the same session."
)
_INTERROGATIVE = {"what", "why", "how", "when", "where", "which", "who", "whose", "whom", "is",
                  "are", "was", "were", "did", "does", "has", "have", "status", "any"}
_IMPERATIVE = {"please", "pls", "focus", "stop", "try", "test", "skip", "check", "scan", "look",
               "go", "use", "avoid", "don't", "dont", "do", "run", "probe", "ignore", "prioritize",
               "prioritise", "continue", "retry", "start", "fuzz", "enumerate", "attack", "exploit"}
_POLITE_REQUEST = re.compile(r"^\s*(can|could|would|will)\s+you\b", re.I)


def looks_like_question(text: str) -> bool:
    """Free text the bridge answers instead of steering with.

    A question mark or an interrogative opening word makes a question; an
    imperative opening word or a polite request ("can you ...") stays a steer.
    """
    t = (text or "").strip().lower()
    if not t or _POLITE_REQUEST.match(t):
        return False
    first = re.split(r"[^a-z']+", t, maxsplit=1)[0]
    if first in _IMPERATIVE:
        return False
    return t.endswith("?") or first in _INTERROGATIVE

_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="chat-bridge")


# ---------------------------------------------------------------------------
# Outbound text filter
# ---------------------------------------------------------------------------

_FENCE_OPEN = re.compile(r"^\s*(`{3,}|~{3,})")
_SECRET_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
     "[private key redacted]"),
    (re.compile(r"\b([a-z][a-z0-9+.-]{1,20}://)[^\s/:@]+:[^\s/@]+@", re.I), r"\1[redacted]@"),
    (re.compile(r"(?im)^(\s*(?:proxy-)?authorization\s*:\s*).+$"), r"\1[redacted]"),
    (re.compile(r"(?im)^(\s*(?:set-)?cookie\s*:\s*).+$"), r"\1[redacted]"),
    (re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [redacted]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"), "[jwt redacted]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[key redacted]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{20,255}\b"), "[key redacted]"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"), "[key redacted]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "[key redacted]"),
    (re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}\b"), "[key redacted]"),
    (re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b"), "[key redacted]"),
    (re.compile(r"\bbot\d+:[A-Za-z0-9_-]{20,}\b"), "[key redacted]"),
    (re.compile(r"(?i)(\bcurl\b[^\n]*?\s-(?:u|-user)\s+)(\S+)"), r"\1[redacted]"),
    (re.compile(r"(?i)\b((?:session|sess|sid|jsessionid|phpsessid|connect\.sid)[A-Za-z0-9_-]*=)[^;\s&]+"),
     r"\1[redacted]"),
    (re.compile(r"""(?i)\b((?:pass(?:word|wd)?|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|"""
                r"""refresh[_-]?token|auth[_-]?token|token)\s*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)"""),
     r"\1[redacted]"),
]


def _drop_code(text: str) -> str:
    """Remove fenced blocks (unclosed ones run to the end) and indented code."""
    out: List[str] = []
    fence: Optional[str] = None
    omitted = False
    for line in text.splitlines():
        if fence is not None:
            stripped = line.strip()
            if stripped.startswith(fence[0] * len(fence)) and set(stripped) <= {fence[0]}:
                fence = None
            continue
        opened = _FENCE_OPEN.match(line)
        if opened:
            fence = opened.group(1)
            if not omitted:
                out.append("[code omitted]")
                omitted = True
            continue
        if line.startswith("    ") or line.startswith("\t"):
            if not omitted:
                out.append("[code omitted]")
                omitted = True
            continue
        omitted = False
        out.append(line)
    return "\n".join(out)


def filter_text(text: Any, extra_secrets: Iterable[str] = (), limit: int = EXCERPT_LIMIT) -> str:
    """Make free-form agent text safe enough for a chat: no code, no secrets, short."""
    value = _drop_code(str(text or ""))
    for secret in sorted({str(s) for s in extra_secrets if s and len(str(s)) >= 4}, key=len, reverse=True):
        value = value.replace(secret, "[redacted]")
    for pattern, replacement in _SECRET_PATTERNS:
        value = pattern.sub(replacement, value)
    try:
        from app.services.agent.observability import redact_string

        value = redact_string(value)
    except Exception:
        pass
    value = re.sub(r"\n{3,}", "\n\n", value).strip()
    if len(value) > limit:
        value = value[: max(0, limit - 1)].rstrip() + "…"
    return value


# ---------------------------------------------------------------------------
# Telegram Bot API
# ---------------------------------------------------------------------------


class BridgeApiError(RuntimeError):
    pass


_TOKEN_RE = re.compile(r"bot\d+:[A-Za-z0-9_-]+")


class TelegramBotApi:
    def __init__(self, token: str, *, api_base: str = "https://api.telegram.org",
                 client: Optional[httpx.Client] = None):
        self._token = token
        self._base = api_base.rstrip("/")
        self._client = client

    def _call(self, method: str, payload: Dict[str, Any], timeout: float = 15.0) -> Any:
        url = f"{self._base}/bot{self._token}/{method}"
        try:
            if self._client is not None:
                response = self._client.post(url, json=payload, timeout=timeout)
            else:
                with httpx.Client(follow_redirects=False) as client:
                    response = client.post(url, json=payload, timeout=timeout)
        except httpx.HTTPError as exc:
            raise BridgeApiError(f"telegram {method}: transport error {type(exc).__name__}") from None
        try:
            body = response.json()
        except ValueError:
            body = {}
        if response.status_code != 200 or not body.get("ok"):
            description = _TOKEN_RE.sub("bot[redacted]", str(body.get("description") or ""))[:200]
            raise BridgeApiError(f"telegram {method}: HTTP {response.status_code} {description}")
        return body.get("result")

    def get_me(self) -> Dict[str, Any]:
        return self._call("getMe", {}) or {}

    def get_updates(self, offset: int, timeout: int) -> List[Dict[str, Any]]:
        result = self._call("getUpdates", {
            "offset": int(offset or 0), "timeout": int(timeout),
            "allowed_updates": ["message", "callback_query"],
        }, timeout=float(timeout) + 10)
        return result if isinstance(result, list) else []

    def send_message(self, chat_id: str, text: str, reply_markup: Optional[dict] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"chat_id": chat_id, "text": text[:4000],
                                   "disable_web_page_preview": True}
        if reply_markup:
            payload["reply_markup"] = reply_markup
        return self._call("sendMessage", payload) or {}

    def edit_message_text(self, chat_id: str, message_id: int, text: str) -> None:
        # No reply_markup: the inline keyboard is removed.
        self._call("editMessageText", {"chat_id": chat_id, "message_id": int(message_id),
                                       "text": text[:4000], "disable_web_page_preview": True})

    def answer_callback_query(self, callback_id: str, text: str) -> None:
        self._call("answerCallbackQuery", {"callback_query_id": callback_id, "text": text[:190]})


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class BridgeConfig:
    organization_id: int
    token: str
    allowed_chats: Set[str] = field(default_factory=set)
    allowed_users: Set[str] = field(default_factory=set)
    share_text: bool = False
    update_offset: int = 0
    config_version: int = 1


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def global_token() -> str:
    from app.core.config import settings

    return (getattr(settings, "TELEGRAM_BOT_TOKEN", "") or "").strip()


def _row_token(row: Any) -> str:
    from app.services.secret_box import decrypt_text

    return decrypt_text(row.token_encrypted or "") or global_token()


def effective_token(organization_id: Optional[int]) -> str:
    """The org's own bot token, else the platform one."""
    if organization_id:
        from app.models.chat_bridge import ChatBridgeConfig

        try:
            with _session() as db:
                row = db.query(ChatBridgeConfig).filter(
                    ChatBridgeConfig.organization_id == int(organization_id),
                    ChatBridgeConfig.kind == "telegram").first()
                if row is not None:
                    return _row_token(row)
        except Exception:
            logger.debug("chat bridge token lookup failed", exc_info=True)
    return global_token()


def _ids(raw: Any) -> Set[str]:
    out = set()
    for item in raw or []:
        value = str(item).strip()
        if re.fullmatch(r"-?\d{1,20}", value):
            out.add(value)
    return out


def config_from_row(row: Any) -> BridgeConfig:
    return BridgeConfig(
        organization_id=int(row.organization_id), token=_row_token(row),
        allowed_chats=_ids(row.allowed_chat_ids), allowed_users=_ids(row.allowed_user_ids),
        share_text=bool(row.share_text), update_offset=int(row.update_offset or 0),
        config_version=int(getattr(row, "config_version", None) or 1),
    )


def fresh_config(db: Any, organization_id: int) -> Optional[BridgeConfig]:
    """The org's bridge settings as stored now (not the poller's cached copy)."""
    from app.models.chat_bridge import ChatBridgeConfig

    db.expire_all()
    row = db.query(ChatBridgeConfig).filter(ChatBridgeConfig.organization_id == organization_id,
                                            ChatBridgeConfig.kind == "telegram").first()
    if row is None or not row.enabled:
        return None
    return config_from_row(row)


def load_configs(session_factory: Optional[Callable] = None) -> List[BridgeConfig]:
    from app.models.chat_bridge import ChatBridgeConfig

    with (session_factory or _session)() as db:
        rows = db.query(ChatBridgeConfig).filter(ChatBridgeConfig.enabled.is_(True),
                                                 ChatBridgeConfig.kind == "telegram").all()
        return [cfg for cfg in (config_from_row(r) for r in rows) if cfg.token]


def authorize(cfg: BridgeConfig, chat_id: str, chat_type: str, user_id: str) -> Tuple[bool, str]:
    if chat_id not in cfg.allowed_chats:
        return False, f"This chat is not allowed. Chat ID: {chat_id}"
    if chat_type != "private" and user_id not in cfg.allowed_users:
        return False, f"You are not allowed to use this bot here. Your user ID: {user_id}"
    if chat_type == "private" and chat_id != user_id:
        return False, f"You are not allowed to use this bot. Your user ID: {user_id}"
    return True, ""


def nonce_hash(nonce: str) -> str:
    return hashlib.sha256(nonce.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Bridge: one per bot token
# ---------------------------------------------------------------------------


class Bridge:
    def __init__(self, configs: List[BridgeConfig], api: Any, *,
                 session_factory: Optional[Callable] = None,
                 store: Any = None, clock: Callable[[], float] = time.time,
                 stop_run: Optional[Callable[[str], bool]] = None,
                 steer: Optional[Callable[[str, str], bool]] = None,
                 running: Optional[Callable[[str], bool]] = None,
                 refused: Optional[Set[str]] = None,
                 pause_run: Optional[Callable[[int, str, str], Dict[str, Any]]] = None,
                 resume_run: Optional[Callable[[int, str, str], Dict[str, Any]]] = None,
                 ask: Optional[Callable[[int, str, str], Dict[str, Any]]] = None):
        self.configs = configs
        self.api = api
        self._factory = session_factory or _session
        self._store = store
        self._clock = clock
        self._stop_run = stop_run
        self._steer = steer
        self._running = running
        self._pause_run = pause_run
        self._resume_run = resume_run
        self._ask = ask
        self.refused = refused if refused is not None else set()

    # -- plumbing -----------------------------------------------------------

    def store(self) -> Any:
        if self._store is None:
            from app.services.agent.confirmation_service import get_store

            return get_store()
        return self._store

    def _now(self) -> datetime:
        return datetime.utcfromtimestamp(self._clock())

    def route(self, chat_id: str) -> Tuple[Optional[BridgeConfig], str]:
        owners = [cfg for cfg in self.configs if chat_id in cfg.allowed_chats]
        if len(owners) == 1:
            return owners[0], ""
        if len(owners) > 1:
            return None, "This chat is allowlisted by more than one organization; ask an admin to fix it."
        return None, f"This chat is not allowed. Chat ID: {chat_id}"

    def _reply(self, chat_id: str, text: str) -> None:
        try:
            self.api.send_message(chat_id, text)
        except Exception as exc:
            logger.warning("[chatbridge] reply to chat %s failed: %s", chat_id, exc)

    def _refuse_once(self, chat_id: str, text: str, key: str = "") -> None:
        key = key or chat_id
        if key in self.refused:
            return
        if len(self.refused) >= MAX_REFUSED_CHATS:
            self.refused.clear()
        self.refused.add(key)
        self._reply(chat_id, text)

    def _audit(self, action: str, cfg: BridgeConfig, user_id: str, target: str,
               detail: Optional[dict] = None) -> None:
        try:
            from app.services.platform_audit import record

            record(action, organization_id=cfg.organization_id, actor=f"telegram:{user_id}",
                   target=target, detail=detail or {})
        except Exception:
            logger.debug("chat bridge audit skipped", exc_info=True)

    # -- updates ------------------------------------------------------------

    def handle_update(self, update: Dict[str, Any]) -> None:
        if "callback_query" in update:
            self.handle_callback(update["callback_query"])
        elif "message" in update:
            self.handle_message(update["message"])

    def handle_message(self, message: Dict[str, Any]) -> None:
        chat = message.get("chat") or {}
        chat_id = str(chat.get("id") or "")
        user_id = str((message.get("from") or {}).get("id") or "")
        text = str(message.get("text") or "").strip()
        if not chat_id or not text:
            return
        if self._clock() - float(message.get("date") or 0) > MAX_MESSAGE_AGE_SECONDS:
            logger.info("[chatbridge] dropped stale message from chat %s user %s", chat_id, user_id)
            return
        cfg, why = self.route(chat_id)
        if cfg is None:
            logger.info("[chatbridge] refused chat %s user %s", chat_id, user_id)
            self._refuse_once(chat_id, why)
            return
        ok, why = authorize(cfg, chat_id, str(chat.get("type") or ""), user_id)
        if not ok:
            logger.info("[chatbridge] refused user %s in chat %s", user_id, chat_id)
            self._refuse_once(chat_id, why, key=f"{chat_id}|{user_id}")
            return
        reply = self.command(cfg, chat_id, user_id, text)
        if reply:
            self._reply(chat_id, reply)

    def command(self, cfg: BridgeConfig, chat_id: str, user_id: str, text: str) -> str:
        from app.services import platform_queries as pq

        parts = text.split()
        head = parts[0].split("@", 1)[0].lower() if parts else ""
        arg = parts[1] if len(parts) > 1 else ""
        if head in ("/help", "/start"):
            return HELP_TEXT
        if head == "/whoami":
            return f"Chat ID: {chat_id}\nYour user ID: {user_id}"
        with self._factory() as db:
            if head == "/runs":
                runs = pq.list_runs(db, cfg.organization_id, limit=10)
                if not runs:
                    return "No runs yet."
                return "Recent runs:\n" + "\n".join(
                    f"{r['short_id']} [{r['status']}] {self._label(cfg, r['objective'])}" for r in runs)
            if head == "/run":
                if not arg:
                    selected = self._selected(db, cfg, chat_id)
                    if not selected:
                        return "No run selected. Use /runs, then /run <id>."
                    run = pq.get_run(db, cfg.organization_id, selected)
                    return self._run_text(cfg, run) if run else "The selected run no longer exists."
                run = pq.resolve_run(db, cfg.organization_id, arg)
                if run is None:
                    return "No such run (or the id is ambiguous). Use /runs."
                self._select(db, cfg, chat_id, run.session_id)
                return "Selected.\n" + self._run_text(cfg, pq.get_run(db, cfg.organization_id, run.session_id))
            if head == "/stop":
                session_id = self._target(db, cfg, chat_id, arg)
                if not session_id:
                    return f"No such run. Use /runs, then {head} <id>."
                stopped = (self._stop_run or _default_stop)(session_id)
                self._audit("chatbridge.stop", cfg, user_id, session_id,
                            {"cancelled": bool(stopped), "command": head})
                logger.info("[chatbridge] user %s stopped run %s from chat %s", user_id, session_id, chat_id)
                return (f"Stop requested for run {session_id[:8]}." if stopped
                        else f"Run {session_id[:8]} is not running here; nothing to stop.")
            if head == "/pause":
                session_id = self._target(db, cfg, chat_id, arg)
                if not session_id:
                    return "No such run. Use /runs, then /pause <id>."
                try:
                    (self._pause_run or _default_pause)(cfg.organization_id, session_id,
                                                        f"telegram:{user_id}")
                except (LookupError, ValueError) as exc:
                    self._audit("chatbridge.pause_refused", cfg, user_id, session_id,
                                {"reason": str(exc)[:200]})
                    return f"Run {session_id[:8]} cannot be paused: {_fixed_reason(exc)}"
                self._audit("chatbridge.pause", cfg, user_id, session_id, {})
                logger.info("[chatbridge] user %s paused run %s from chat %s", user_id, session_id, chat_id)
                return (f"Pause requested for run {session_id[:8]}. The commander and its specialists "
                        "hold at their next step; tools already running finish. /resume continues it.")
            if head == "/resume":
                session_id = self._target(db, cfg, chat_id, arg)
                if not session_id:
                    return "No such run. Use /runs, then /resume <id>."
                try:
                    out = (self._resume_run or _default_resume)(cfg.organization_id, session_id,
                                                                f"telegram:{user_id}")
                except (LookupError, ValueError) as exc:
                    self._audit("chatbridge.resume_refused", cfg, user_id, session_id,
                                {"reason": str(exc)[:200]})
                    running = (self._running or _default_running)(session_id)
                    if running:
                        return f"Run {session_id[:8]} is running and not paused; nothing to resume."
                    return RESUME_TEXT
                self._audit("chatbridge.resume", cfg, user_id, session_id,
                            {"mode": str((out or {}).get("resume_mode") or "")})
                if (out or {}).get("resume_mode") == "rebuilt":
                    return (f"Run {session_id[:8]} is resuming from its saved checkpoint "
                            "(its process had ended while it was paused).")
                return f"Run {session_id[:8]} resumed."
            if head == "/ask":
                question = text.split(None, 1)[1].strip() if len(text.split(None, 1)) > 1 else ""
                if not question:
                    return "Usage: /ask <question>"
                selected = self._selected(db, cfg, chat_id)
                if not selected:
                    return "Select a run first: /runs, then /run <id>."
                return self._answer(cfg, user_id, selected, question)
            if head == "/steer":
                steer_text = text.split(None, 1)[1].strip() if len(text.split(None, 1)) > 1 else ""
                if not steer_text:
                    return "Usage: /steer <instruction>"
                selected = self._selected(db, cfg, chat_id)
                if not selected:
                    return "Select a run first: /runs, then /run <id>."
                return self._steer_text(cfg, chat_id, user_id, selected, steer_text)
            if head == "/findings":
                session_id = self._target(db, cfg, chat_id, arg) if arg else self._selected(db, cfg, chat_id)
                if arg and not session_id:
                    return "No such run. Use /runs."
                counts = pq.finding_counts(db, cfg.organization_id, session_id=session_id or None)
                top = pq.list_findings(db, cfg.organization_id, session_id=session_id or None, limit=10)
                scope = f"run {session_id[:8]}" if session_id else "organization"
                lines = [f"Findings ({scope}): " + ", ".join(
                    f"{k} {v}" for k, v in counts.items() if v) if any(counts.values())
                    else f"No findings ({scope})."]
                lines += [f"#{f['id']} [{f['severity']}] {f['title'][:120]} ({f['status']})" for f in top]
                return "\n".join(lines)
            if head.startswith("/"):
                return "Unknown command. /help lists the commands."
            selected = self._selected(db, cfg, chat_id)
        if not selected:
            return "Select a run first: /runs, then /run <id>."
        if _answer_questions() and looks_like_question(text):
            return self._answer(cfg, user_id, selected, text)
        return self._steer_text(cfg, chat_id, user_id, selected, text)

    def _answer(self, cfg: BridgeConfig, user_id: str, session_id: str, question: str) -> str:
        """Answer through side questions (read-only); the reply is filtered."""
        try:
            out = (self._ask or _default_ask)(cfg.organization_id, session_id, question[:4000])
        except Exception as exc:
            logger.info("[chatbridge] side question failed: %s", type(exc).__name__)
            self._audit("chatbridge.ask", cfg, user_id, session_id,
                        {"chars": len(question), "status": "refused"})
            return (f"Could not answer about run {session_id[:8]}: {_fixed_reason(exc)} "
                    "Use /steer to send it to the run instead.")
        status = str((out or {}).get("status") or "")
        self._audit("chatbridge.ask", cfg, user_id, session_id,
                    {"chars": len(question), "status": status})
        if status != "answered":
            return (f"No answer about run {session_id[:8]} ({status or 'unknown'}). "
                    "Use /steer to send it to the run instead.")
        if not cfg.share_text:
            return (f"Answered (run {session_id[:8]}). Excerpts are off for this chat: read it in "
                    "Prowl, Run control > Ask. Use /steer to send it to the run instead.")
        return (f"Run {session_id[:8]}, side answer (the run was not steered):\n\n"
                + filter_text(str(out.get("answer") or ""), limit=EXCERPT_LIMIT))

    def _steer_text(self, cfg: BridgeConfig, chat_id: str, user_id: str, selected: str,
                    text: str) -> str:
        is_running = (self._running or _default_running)(selected)
        if not is_running:
            return f"Run {selected[:8]} is not running; nothing was sent."
        delivered = (self._steer or _default_steer)(selected, text[:4000])
        self._audit("chatbridge.steer", cfg, user_id, selected,
                    {"chars": len(text), "delivered": bool(delivered)})
        logger.info("[chatbridge] user %s steered run %s from chat %s", user_id, selected, chat_id)
        return self._steer_ack(cfg, selected, text, bool(delivered))

    def _steer_ack(self, cfg: BridgeConfig, session_id: str, text: str, delivered: bool) -> str:
        """Short relay back to the chat: the steer was received and where it went."""
        cut = len(text) > 4000
        where = (f"queued as an operator steer for run {session_id[:8]}; the commander reads it "
                 "at its next step" if delivered else
                 f"queued for run {session_id[:8]}, but the run did not confirm it is still "
                 "active; it is read if the run continues")
        ack = f"Received ({min(len(text), 4000)} chars{', cut to 4000' if cut else ''}): {where}."
        if cfg.share_text:
            ack += "\nYou said: " + filter_text(text, limit=200)
        return ack

    def _label(self, cfg: BridgeConfig, objective: str) -> str:
        return filter_text(objective, limit=80) if cfg.share_text else "(objective hidden)"

    def _run_text(self, cfg: BridgeConfig, run: Optional[Dict[str, Any]]) -> str:
        if not run:
            return "Run not found."
        found = ", ".join(f"{k} {v}" for k, v in (run.get("findings") or {}).items() if v) or "none"
        text = (f"Run {run['short_id']} [{run['status']}] {self._label(cfg, run['objective'])}\n"
                f"Started {run['started_at']}" + (f", ended {run['ended_at']}" if run.get("ended_at") else "")
                + f"\nFindings: {found}")
        if cfg.share_text and run.get("reason"):
            text += "\nReason: " + filter_text(run["reason"], limit=300)
        return text

    def _selected(self, db: Any, cfg: BridgeConfig, chat_id: str) -> str:
        from app.models.chat_bridge import ChatBridgeChat

        row = db.query(ChatBridgeChat).filter(ChatBridgeChat.organization_id == cfg.organization_id,
                                              ChatBridgeChat.chat_id == chat_id).first()
        return row.selected_session_id if row else ""

    def _select(self, db: Any, cfg: BridgeConfig, chat_id: str, session_id: str) -> None:
        from app.models.chat_bridge import ChatBridgeChat

        row = db.query(ChatBridgeChat).filter(ChatBridgeChat.organization_id == cfg.organization_id,
                                              ChatBridgeChat.chat_id == chat_id).first()
        if row is None:
            row = ChatBridgeChat(organization_id=cfg.organization_id, chat_id=chat_id)
            db.add(row)
        row.selected_session_id = session_id
        db.commit()

    def _target(self, db: Any, cfg: BridgeConfig, chat_id: str, arg: str) -> str:
        from app.services import platform_queries as pq

        if not arg:
            return self._selected(db, cfg, chat_id)
        run = pq.resolve_run(db, cfg.organization_id, arg)
        return run.session_id if run is not None else ""

    # -- approvals ----------------------------------------------------------

    def announce_pending(self) -> int:
        """Send Allow/Deny buttons for new pending approvals of selected runs."""
        from app.models.chat_bridge import ChatApprovalMessage, ChatBridgeChat

        sent = 0
        now = self._now()
        for cfg in self.configs:
            pending = [pc for pc in self.store().list_pending(organization_id=cfg.organization_id)
                       if pc.session_id]
            if not pending:
                continue
            with self._factory() as db:
                chats = db.query(ChatBridgeChat).filter(
                    ChatBridgeChat.organization_id == cfg.organization_id,
                    ChatBridgeChat.selected_session_id.in_({pc.session_id for pc in pending})).all()
                for pc in pending:
                    expires = min(datetime.utcfromtimestamp(pc.created_at + pc.timeout_seconds),
                                  now + timedelta(seconds=APPROVAL_MAX_SECONDS))
                    if expires <= now:
                        continue
                    for chat in chats:
                        if chat.selected_session_id != pc.session_id or chat.chat_id not in cfg.allowed_chats:
                            continue
                        # A group with no allowed users has nobody who may press.
                        if chat.chat_id.startswith("-") and not cfg.allowed_users:
                            continue
                        exists = db.query(ChatApprovalMessage.id).filter(
                            ChatApprovalMessage.confirmation_token == pc.token,
                            ChatApprovalMessage.chat_id == chat.chat_id).first()
                        if exists:
                            continue
                        nonce = secrets.token_urlsafe(16)
                        markup = {"inline_keyboard": [[
                            {"text": "Allow", "callback_data": f"a:{nonce}"},
                            {"text": "Deny", "callback_data": f"d:{nonce}"},
                        ]]}
                        try:
                            message = self.api.send_message(chat.chat_id, self._approval_text(cfg, pc, expires),
                                                            reply_markup=markup)
                        except Exception as exc:
                            logger.warning("[chatbridge] approval message to chat %s failed: %s",
                                           chat.chat_id, exc)
                            continue
                        db.add(ChatApprovalMessage(
                            organization_id=cfg.organization_id, confirmation_token=pc.token,
                            session_id=pc.session_id, chat_id=chat.chat_id,
                            message_id=(message or {}).get("message_id"), nonce_hash=nonce_hash(nonce),
                            expires_at=expires, status="pending",
                            config_version=cfg.config_version))
                        db.commit()
                        sent += 1
        return sent

    def _approval_text(self, cfg: BridgeConfig, pc: Any, expires: datetime) -> str:
        score = (pc.risk or {}).get("score") if isinstance(pc.risk, dict) else None
        minutes = max(1, int((expires - self._now()).total_seconds() // 60))
        text = (f"Approval needed\nRun: {str(pc.session_id)[:8]}\nTool: {pc.tool_name}"
                + (f"\nRisk: {score}/100" if score is not None else "")
                + f"\nExpires in {minutes} min.")
        if cfg.share_text:
            try:
                from app.services.agent.confirmation_service import preview_tool_args

                args = preview_tool_args(pc.tool_args or {})
            except Exception:
                args = {}
            if args:
                import json as _json

                text += "\nArguments: " + filter_text(_json.dumps(args, default=str), limit=600)
        return text

    def handle_callback(self, callback: Dict[str, Any]) -> str:
        """Act on an Allow/Deny press. Returns the outcome shown to the presser."""
        from sqlalchemy import update

        from app.models.chat_bridge import ChatApprovalMessage

        callback_id = str(callback.get("id") or "")
        message = callback.get("message") or {}
        chat = message.get("chat") or {}
        chat_id = str(chat.get("id") or "")
        message_id = message.get("message_id")
        user_id = str((callback.get("from") or {}).get("id") or "")
        data = str(callback.get("data") or "")

        def answer(text: str) -> str:
            try:
                self.api.answer_callback_query(callback_id, text)
            except Exception:
                logger.debug("answerCallbackQuery failed", exc_info=True)
            return text

        if not re.fullmatch(r"[ad]:[A-Za-z0-9_-]{16,64}", data):
            return answer("Unknown button.")
        cfg, why = self.route(chat_id)
        if cfg is None:
            return answer(why)
        ok, why = authorize(cfg, chat_id, str(chat.get("type") or ""), user_id)
        if not ok:
            logger.info("[chatbridge] refused press by user %s in chat %s", user_id, chat_id)
            return answer(why)
        approved = data[0] == "a"
        digest = nonce_hash(data[2:])
        now = self._now()
        changed_text = ("The chat bridge settings changed after this message was sent, so its "
                        "buttons no longer work. Decide in Prowl.")
        with self._factory() as db:
            # d3: authorize against the settings as stored now, and bind the
            # version: a press under other settings than the message was sent
            # with (allowlist, token, sharing, enabled) is refused.
            fresh = fresh_config(db, cfg.organization_id)
            if fresh is None:
                return answer("The chat bridge is turned off for this organization. Decide in Prowl.")
            ok, why = authorize(fresh, chat_id, str(chat.get("type") or ""), user_id)
            if not ok:
                logger.info("[chatbridge] refused press by user %s in chat %s (current settings)",
                            user_id, chat_id)
                return answer(why)
            bound = fresh.config_version
            spent = db.execute(
                update(ChatApprovalMessage)
                .where(ChatApprovalMessage.nonce_hash == digest,
                       ChatApprovalMessage.organization_id == cfg.organization_id,
                       ChatApprovalMessage.chat_id == chat_id,
                       ChatApprovalMessage.message_id == message_id,
                       ChatApprovalMessage.used_at.is_(None),
                       ChatApprovalMessage.status == "pending",
                       ChatApprovalMessage.config_version == bound,
                       ChatApprovalMessage.expires_at > now)
                .values(used_at=now, status="decided")
            ).rowcount
            db.commit()
            if spent != 1:
                stale = db.query(ChatApprovalMessage).filter(
                    ChatApprovalMessage.nonce_hash == digest,
                    ChatApprovalMessage.organization_id == cfg.organization_id,
                    ChatApprovalMessage.chat_id == chat_id,
                    ChatApprovalMessage.status == "pending",
                    ChatApprovalMessage.used_at.is_(None)).first()
                if stale is not None and stale.config_version != bound:
                    stale.status, stale.outcome = "closed", "Settings changed. Decide in Prowl."
                    db.commit()
                    self._audit("chatbridge.approval_refused", cfg, user_id,
                                stale.confirmation_token,
                                {"reason": "config_version", "bound": stale.config_version,
                                 "current": bound})
                    self._edit(chat_id, message_id,
                               (message.get("text") or "Approval") + "\n\n" + changed_text)
                    return answer(changed_text)
                return answer("This button has expired or was already used. Decide in Prowl.")
            row = db.query(ChatApprovalMessage).filter(ChatApprovalMessage.nonce_hash == digest).first()
            again = fresh_config(db, cfg.organization_id)
            if again is None or again.config_version != bound:
                # Settings changed between the check and the decision.
                row.status, row.outcome = "closed", "Settings changed. Decide in Prowl."
                db.commit()
                self._edit(chat_id, message_id, (message.get("text") or "Approval") + "\n\n" + changed_text)
                return answer(changed_text)
            pc = self.store().get(row.confirmation_token)
            decided = None
            if pc is not None and pc.organization_id == cfg.organization_id:
                decided = self.store().decide(
                    row.confirmation_token, approved, decided_by=f"telegram:{user_id}",
                    reason="Decided from Telegram", kind="human")
            if decided is None:
                outcome = "Already decided in Prowl or expired."
            else:
                outcome = f"{'Allowed' if approved else 'Denied'} by telegram:{user_id}."
                self._audit("chatbridge.approval", cfg, user_id, row.confirmation_token,
                            {"approved": approved, "tool": getattr(pc, "tool_name", ""),
                             "config_version": bound})
                logger.info("[chatbridge] user %s %s approval %s in chat %s", user_id,
                            "allowed" if approved else "denied", row.confirmation_token, chat_id)
            row.outcome = outcome
            db.commit()
            self._edit(chat_id, message_id, (message.get("text") or "Approval") + f"\n\n{outcome}")
        return answer(outcome)

    def _edit(self, chat_id: str, message_id: Any, text: str) -> None:
        if not message_id:
            return
        try:
            self.api.edit_message_text(chat_id, int(message_id), text)
        except Exception as exc:
            logger.debug("[chatbridge] edit of message %s failed: %s", message_id, exc)

    def sweep(self) -> int:
        """Close button messages whose approval was decided elsewhere or expired."""
        from app.models.chat_bridge import ChatApprovalMessage

        closed = 0
        now = self._now()
        for cfg in self.configs:
            with self._factory() as db:
                rows = db.query(ChatApprovalMessage).filter(
                    ChatApprovalMessage.organization_id == cfg.organization_id,
                    ChatApprovalMessage.status == "pending").limit(200).all()
                for row in rows:
                    pc = self.store().get(row.confirmation_token)
                    if pc is not None and pc.status == "pending" and row.expires_at > now:
                        continue
                    if pc is not None and pc.status in ("approved", "denied"):
                        who = pc.decided_by or pc.decided_by_kind or "Prowl"
                        outcome = f"{pc.status.capitalize()} by {who}."
                    else:
                        outcome = "Expired. Decide in Prowl."
                    row.status, row.outcome = "closed", outcome
                    db.commit()
                    self._edit(row.chat_id, row.message_id,
                               f"Approval for run {row.session_id[:8]}: {outcome}")
                    closed += 1
        return closed


def _default_stop(session_id: str) -> bool:
    from app.api.routes.agent import _stop_agent_session

    return _stop_agent_session(session_id)


def _default_steer(session_id: str, text: str) -> bool:
    from app.services.agent.run_control import queue_steer

    return queue_steer(session_id, text)


def _default_running(session_id: str) -> bool:
    from app.services.agent.run_control import has_running_task

    return has_running_task(session_id)


def _answer_questions() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "CHAT_BRIDGE_ANSWER_QUESTIONS", True))


def _fixed_reason(exc: Exception) -> str:
    """Only fixed texts go to a chat (a model or DB error may carry internals)."""
    text = str(exc).strip("'\" ")
    known = ("the run is not running", "the run is already paused", "the run is stopping",
             "the run is not paused", "session not found",
             "that specialist is not running in this session",
             "a side question is already being answered for this session")
    for k in known:
        if text.startswith(k):
            return k + "."
    if isinstance(exc, ValueError) and "question" in text:
        return "the question is empty or too long."
    return "it is not available now."


def _on_main_loop(factory: Callable[[], Any], timeout: float) -> Any:
    """Run a coroutine on the app's event loop from a bridge worker thread."""
    loop = None
    try:
        from app.services import coordination

        loop = coordination.get().loop
    except Exception:
        loop = None
    if loop is not None and loop.is_running():
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is not loop:
            return asyncio.run_coroutine_threadsafe(factory(), loop).result(timeout=timeout)
    return asyncio.run(factory())


def _default_pause(organization_id: int, session_id: str, by: str) -> Dict[str, Any]:
    from app.services.agent import run_pause

    if not run_pause.enabled():
        raise ValueError("pause is disabled")
    return run_pause.request_pause(session_id, organization_id=organization_id, by=by,
                                   reason="chat bridge")


def _default_resume(organization_id: int, session_id: str, by: str) -> Dict[str, Any]:
    from app.services.agent import run_pause

    out = run_pause.request_resume(session_id, organization_id=organization_id, by=by)
    if out:
        return out
    from app.api.routes.agent_run_work import rebuild_paused_run

    return _on_main_loop(lambda: rebuild_paused_run(organization_id, session_id, by), 60)


def _default_ask(organization_id: int, session_id: str, question: str) -> Dict[str, Any]:
    from app.services.agent import side_questions

    if not side_questions.enabled():
        raise ValueError("side questions are disabled")
    return _on_main_loop(lambda: side_questions.ask(organization_id, session_id, question),
                         side_questions.timeout_seconds() + 20)


# ---------------------------------------------------------------------------
# Run-end announcements
# ---------------------------------------------------------------------------


def announce_run_end(organization_id: Optional[int], *, session_id: str, status: str,
                     reason: str = "", background: bool = True) -> Any:
    """Tell chats that selected this run that it ended. Never raises."""
    from app.core.config import settings

    if not organization_id or not getattr(settings, "CHAT_BRIDGE_ENABLED", False):
        return None
    if background:
        try:
            return _pool.submit(_announce_run_end, int(organization_id), session_id, status, reason)
        except RuntimeError:
            return None
    return _announce_run_end(int(organization_id), session_id, status, reason)


def _announce_run_end(organization_id: int, session_id: str, status: str, reason: str,
                      api: Any = None, session_factory: Optional[Callable] = None) -> int:
    from app.models.chat_bridge import ChatBridgeChat, ChatBridgeConfig

    try:
        with (session_factory or _session)() as db:
            row = db.query(ChatBridgeConfig).filter(ChatBridgeConfig.organization_id == organization_id,
                                                    ChatBridgeConfig.enabled.is_(True)).first()
            if row is None:
                return 0
            cfg = config_from_row(row)
            chats = [c.chat_id for c in db.query(ChatBridgeChat).filter(
                ChatBridgeChat.organization_id == organization_id,
                ChatBridgeChat.selected_session_id == session_id).all() if c.chat_id in cfg.allowed_chats]
        if not chats or not cfg.token:
            return 0
        api = api or TelegramBotApi(cfg.token)
        text = f"Run {session_id[:8]} ended: {status}."
        if cfg.share_text and reason:
            text += "\nReason: " + filter_text(reason, limit=300)
        for chat_id in chats:
            try:
                api.send_message(chat_id, text)
            except Exception as exc:
                logger.warning("[chatbridge] run-end message to chat %s failed: %s", chat_id, exc)
        return len(chats)
    except Exception:
        logger.debug("chat bridge run-end announcement failed", exc_info=True)
        return 0


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------


def _set_status(token: str, state: str, error: str = "", username: Optional[str] = None,
                offset: Optional[int] = None) -> None:
    from app.models.chat_bridge import ChatBridgeConfig

    try:
        with _session() as db:
            for row in db.query(ChatBridgeConfig).filter(ChatBridgeConfig.enabled.is_(True)).all():
                if _row_token(row) != token:
                    continue
                row.status = state
                row.last_error = _TOKEN_RE.sub("bot[redacted]", error)[:300]
                if username is not None:
                    row.bot_username = username[:64]
                if offset is not None:
                    row.update_offset = offset
            db.commit()
    except Exception:
        logger.debug("chat bridge status write failed", exc_info=True)


def _token_key(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:16]


async def _poll_token(token: str, refused: Set[str]) -> None:
    from app.core.config import settings

    api = TelegramBotApi(token)
    timeout = int(getattr(settings, "CHAT_BRIDGE_POLL_TIMEOUT_SECONDS", 25) or 25)
    _set_status_bg = lambda *a, **k: asyncio.to_thread(_set_status, token, *a, **k)  # noqa: E731
    await _set_status_bg("connecting")
    try:
        me = await asyncio.to_thread(api.get_me)
        await _set_status_bg("online", "", username=str(me.get("username") or ""))
    except Exception as exc:
        await _set_status_bg("error", str(exc))
        await asyncio.sleep(30)
        return
    while True:
        configs = [c for c in await asyncio.to_thread(load_configs) if c.token == token]
        if not configs:
            return
        offset = max(c.update_offset for c in configs)
        try:
            updates = await asyncio.to_thread(api.get_updates, offset, timeout)
        except Exception as exc:
            await _set_status_bg("error", str(exc))
            await asyncio.sleep(10)
            continue
        if not updates:
            continue
        # Commit the cursor first: a crash loses a batch rather than replaying it.
        new_offset = max(int(u.get("update_id") or 0) for u in updates) + 1
        await _set_status_bg("online", "", offset=new_offset)
        bridge = Bridge(configs, api, refused=refused)
        for update in updates:
            try:
                await asyncio.to_thread(bridge.handle_update, update)
            except Exception:
                logger.exception("[chatbridge] update handling failed")


async def _approvals_token(token: str, refused: Set[str]) -> None:
    api = TelegramBotApi(token)
    while True:
        configs = [c for c in await asyncio.to_thread(load_configs) if c.token == token]
        if not configs:
            return
        bridge = Bridge(configs, api, refused=refused)
        try:
            await asyncio.to_thread(bridge.announce_pending)
            await asyncio.to_thread(bridge.sweep)
        except Exception:
            logger.debug("[chatbridge] approval pass failed", exc_info=True)
        await asyncio.sleep(3)


async def bridge_loop(interval: float = 15.0) -> None:
    """Supervisor: one poller and one approval loop per distinct bot token."""
    tasks: Dict[str, List[asyncio.Task]] = {}
    refused: Dict[str, Set[str]] = {}
    while True:
        try:
            configs = await asyncio.to_thread(load_configs)
        except Exception:
            logger.debug("[chatbridge] config load failed", exc_info=True)
            configs = []
        tokens = {_token_key(c.token): c.token for c in configs}
        for key in list(tasks):
            alive = [t for t in tasks[key] if not t.done()]
            if key not in tokens or len(alive) < 2:
                for t in alive:
                    t.cancel()
                tasks.pop(key, None)
        for key, token in tokens.items():
            if key not in tasks:
                seen = refused.setdefault(key, set())
                tasks[key] = [asyncio.create_task(_poll_token(token, seen)),
                              asyncio.create_task(_approvals_token(token, seen))]
        await asyncio.sleep(interval)

