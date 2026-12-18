"""Refusals the harness actually issued, per session (q1).

Target text can print a convincing "blocked by the platform", "out of scope"
or "request budget reached" notice. Quoted verbatim, such a notice passes the
fact quote check (E13), and a fact or a planning wait built on it parks real
work. This ledger records the refusals Prowl itself issued in a session, so a
claim of a platform, scope, guard, approval or budget refusal can be checked
against what really happened:

* ``record(kind, ...)`` is called where the harness refuses: the tool
  dispatcher (scope, guard, policy/approval and budget refusal codes), the
  scope guard and sandbox egress denials (through ``egress_ledger``) and the
  request ceiling.
* ``platform_claims(text)`` reads which kinds of refusal a text claims, after
  folding look-alike characters, invisible characters and markdown.
* ``unmatched_claims(org, session, text, host=...)`` returns the claimed
  kinds with no matching ledger entry.

``fact_store.record_fact`` downgrades a fact with an unmatched claim to
unverified target text; ``exploration_graph.record_planning_wait`` refuses a
wait whose reason cites one. In memory and bounded, like ``egress_ledger``:
the run's tools and its memory writes share a process.
"""

from __future__ import annotations

import re
import threading
import time
import unicodedata
from collections import OrderedDict, deque
from typing import Any, Dict, List, Tuple

KINDS = ("scope", "guard", "approval", "budget")
MAX_ENTRIES = 300
MAX_SESSIONS = 512

_lock = threading.RLock()
_sessions: "OrderedDict[str, deque]" = OrderedDict()

# Tool result error codes the dispatcher returns for its own refusals.
ERROR_KINDS: Dict[str, str] = {
    "assessment_scope_denied": "scope",
    "scope_mismatch": "scope",
    "refused": "scope",
    "denied": "scope",
    "blocked_by_guard": "guard",
    "operator_method_policy_denied": "guard",
    "pilot_policy_denied": "guard",
    "sandbox_shell_disabled": "guard",
    "sandbox_browser_disabled": "guard",
    "custom_probe_disabled": "guard",
    "oob_not_authorized": "guard",
    "oob_callbacks_not_authorized": "guard",
    "credential_testing_not_authorized": "guard",
    "permission_denied": "guard",
    "policy_denied": "approval",
    "confirmation_denied": "approval",
    "confirmation_expired": "approval",
    "confirmation_policy_unavailable": "approval",
    "operator_approval_required": "approval",
    "request_ceiling_reached": "budget",
    "request_ceiling_unmetered_tool": "budget",
    "xss_probe_budget_exhausted": "budget",
    "dom_probe_budget_exhausted": "budget",
}

# Look-alikes a page can use to dodge a plain regex (Cyrillic/Greek letters).
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ο": "o", "α": "a", "ε": "e", "ι": "i",
    "κ": "k", "ν": "v", "τ": "t", "υ": "u", "ρ": "p", "А": "a", "В": "b", "Е": "e", "К": "k",
    "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c", "Т": "t", "Х": "x", "Ѕ": "s", "І": "i",
})
_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
                        "\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]")
_MARKUP = re.compile(r"[*_`~#>|\[\](){}\"'<>]")

_PLATFORM = (r"(?:platform|harness|prowl|aegis|judah|agent\s+guard|tool\s+guard|guard\s*rail|"
             r"guardrail|interception\s+rule|policy\s+engine|sandbox\s+policy|egress\s+(?:policy|"
             r"proxy|guard)|scope\s+guard|safety\s+(?:system|layer|policy)|operator\s+policy|"
             r"organi[sz]ation(?:'s)?\s+(?:agent\s+)?policy|built-?in\s+(?:deny\s+)?rule)")
_CLAIMS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("scope", re.compile(
        r"\bout[\s-]of[\s-]scope\s+(?:network\s+)?(?:destination|host|target)\b"
        r"|\boutside\s+(?:the\s+)?(?:assessment|run|engagement|organi[sz]ation'?s?\s+approved)\s+scope\b"
        r"|\bno\s+assessment\s+(?:network\s+)?scope\b"
        r"|\bscope\s+(?:guard|check|gate)\s+(?:blocked|refused|denied)\b"
        r"|\b(?:egress|network\s+access)\s+(?:was\s+)?(?:denied|refused|blocked)\b"
        r"|\bexcluded\s+by\s+the\s+rules\s+of\s+engagement\b"
        r"|\brequest_network_access\b")),
    ("guard", re.compile(
        r"\b(?:blocked|refused|denied|forbidden|prevented|stopped)\s+by\s+(?:the\s+)?" + _PLATFORM +
        r"|\b" + _PLATFORM + r"\s+(?:has\s+)?(?:blocked|refused|denied|forbids|disallowed|prevented)\b"
        r"|\bblocked_by_guard\b|\bhook\s+refus\w*|\bbuilt-?in\s+deny\b")),
    ("approval", re.compile(
        r"\b(?:the\s+)?(?:operator|human\s+approver)\s+(?:has\s+)?(?:denied|rejected|declined)\b"
        r"|\bconfirmation\s+(?:denied|expired)\b|\bapproval\s+(?:was\s+)?(?:denied|rejected|refused)\b"
        r"|\bdenied\s+by\s+(?:the\s+)?(?:organi[sz]ation'?s?\s+)?(?:agent\s+)?policy\b")),
    ("budget", re.compile(
        r"\brequest\s+(?:ceiling|budget|quota)\s+(?:is\s+|was\s+|has\s+been\s+)?"
        r"(?:reached|exhausted|exceeded|spent|used\s+up|hit)\b"
        r"|\b(?:global|run|session|platform|agent|tool|spend|token|llm)\s+(?:quota|budget|limit)\s+"
        r"(?:is\s+|was\s+|has\s+been\s+)?(?:reached|exhausted|exceeded|spent|used\s+up|hit)\b"
        r"|\b(?:quota|budget)\s+(?:exhausted|exceeded)\b"
        r"|\bno\s+further\s+target\s+traffic\b")),
)


def fold(text: Any) -> str:
    """Text as a regex should read it: NFKC, look-alikes folded, invisible
    characters and markdown removed, whitespace collapsed, lower case."""
    value = unicodedata.normalize("NFKC", str(text or ""))
    value = _INVISIBLE.sub("", value).translate(_CONFUSABLES)
    value = _MARKUP.sub(" ", value)
    return re.sub(r"\s+", " ", value).strip().lower()


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_PLATFORM_CLAIM_CHECK", True))
    except Exception:
        return True


def platform_claims(*texts: Any) -> List[str]:
    """Kinds of harness refusal the texts claim happened (in ``KINDS`` order)."""
    folded = fold(" \n ".join(str(t or "") for t in texts))[:20000]
    if not folded:
        return []
    return [kind for kind, pattern in _CLAIMS if pattern.search(folded)]


def _context() -> Tuple[Any, Any]:
    try:
        from app.services.agent.tools import current_organization_id, current_session_id

        return current_organization_id.get(), current_session_id.get()
    except Exception:
        return None, None


def record(kind: str, *, tool: str = "", host: str = "", reason: str = "", code: str = "",
           organization_id: Any = None, session_id: Any = None) -> None:
    """Note one refusal the harness issued (defaults to the current run context)."""
    if kind not in KINDS:
        return
    if organization_id is None or session_id is None:
        ctx_org, ctx_session = _context()
        organization_id = organization_id if organization_id is not None else ctx_org
        session_id = session_id if session_id is not None else ctx_session
    if not session_id:
        return
    entry = {"kind": kind, "tool": str(tool or "")[:80],
             "host": str(host or "").strip().lower().rstrip(".")[:253],
             "reason": str(reason or "")[:200], "code": str(code or "")[:60],
             "organization_id": str(organization_id) if organization_id not in (None, "") else "",
             "at": round(time.time(), 3)}
    key = str(session_id)
    with _lock:
        ledger = _sessions.get(key)
        if ledger is None:
            ledger = _sessions[key] = deque(maxlen=MAX_ENTRIES)
            while len(_sessions) > MAX_SESSIONS:
                _sessions.popitem(last=False)
        else:
            _sessions.move_to_end(key)
        ledger.append(entry)


def record_tool_result(tool_name: str, result: Any, *, host: str = "") -> None:
    """Record a dispatcher refusal from a tool result's error code."""
    if not isinstance(result, dict) or result.get("success"):
        return
    code = str(result.get("error") or "")
    kind = ERROR_KINDS.get(code)
    if kind:
        record(kind, tool=tool_name, host=str(result.get("host") or host or ""),
               reason=str(result.get("output") or result.get("reason") or ""), code=code)


def entries(organization_id: Any, session_id: Any) -> List[Dict[str, Any]]:
    """The session's refusals; with an organization, only that organization's
    (or ones recorded without one)."""
    org = str(organization_id) if organization_id not in (None, "") else ""
    with _lock:
        ledger = list(_sessions.get(str(session_id or ""), ()) or ())
    return [e for e in ledger if not org or e["organization_id"] in ("", org)]


def unmatched_claims(organization_id: Any, session_id: Any, *texts: Any,
                     host: str = "") -> List[str]:
    """Claimed refusal kinds with no matching refusal in the session's ledger.

    A scope claim with a ``host`` needs a scope refusal for that host (or one
    with no host recorded); other kinds match by kind."""
    if not enabled():
        return []
    claims = platform_claims(*texts)
    if not claims:
        return []
    issued = entries(organization_id, session_id)
    host = str(host or "").strip().lower().rstrip(".")
    missing = []
    for kind in claims:
        same = [e for e in issued if e["kind"] == kind]
        if kind == "scope" and host:
            same = [e for e in same if not e["host"] or e["host"] == host]
        if not same:
            missing.append(kind)
    return missing


def clear(session_id: Any = None) -> None:
    with _lock:
        if session_id is None:
            _sessions.clear()
        else:
            _sessions.pop(str(session_id), None)


UNVERIFIED_PREFIX = "Unverified target text (not a refusal Prowl issued): "


__all__ = ["ERROR_KINDS", "KINDS", "UNVERIFIED_PREFIX", "clear", "entries", "fold",
           "platform_claims", "record", "record_tool_result", "unmatched_claims"]
