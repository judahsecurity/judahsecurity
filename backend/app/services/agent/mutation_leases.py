"""Per-host mutation leases shared by every specialist in one agent run.

Parallel specialists that change state on the same host interfere with each
other: one deletes the record another is about to prove an IDOR on, two
intruder batches trip the same lockout, a password change lands between
another worker's login and its follow-up. Reads are safe to overlap; writes
are not. This module serializes state-changing tool calls per host:

* a tool call is a mutation when it carries a non-GET/HEAD/OPTIONS method
  (structured ``method``, a nested request ``method`` or ``curl -X``), or is
  an inherently state-changing tool (intruder, credential spray, captured
  request mutation, unless an explicit safe method is given);
* before such a call runs, the caller takes the lease for each target host
  (scheme + host + port, as ``egress_governor.host_key``) in the run's
  registry, keyed by (organization, session, run) like the egress governor,
  so leases never cross tenants or runs;
* a caller waits up to ``AGENT_MUTATION_LEASE_WAIT_SECONDS`` and otherwise
  gets a refusal naming the holder; the lease is released when the call ends
  (including cancellation);
* nested tool calls inside a lease, in the same task, are re-entrant (no
  self-deadlock); a child task waits like any other caller.

``lease_status()`` lists the holders for the run (the ``lease_status`` tool),
and ``format_lease_brief()`` is the "who holds what" block shown to
specialists.

Behind ``AGENT_MUTATION_LEASES`` (default off). Idea from ARTEX task leases;
independent implementation.

d2 additions (docs/parity/d2-engine-depth.md):

* **Intent leases** (``AGENT_INTENT_LEASES``, needs the base flag): a
  specialist's whole directive is one intent. A host lease it takes is held
  until the intent ends (not released after each call), so a multi-step
  chain (create, then modify, then read back) is not interleaved with a
  teammate's writes. Intents whose directive allows ``state_change`` take the
  target host's lease at dispatch. Every call heartbeats the intent; a lease
  whose intent has not beaten for ``AGENT_MUTATION_LEASE_TTL_SECONDS``
  (900 s) is expired by the next waiter.
* **Implicit mutations** in shell commands: curl data/form/upload flags
  (``-d``, ``--data*``, ``--json``, ``-F``/``--form*``, ``-T``/``--upload-file``),
  clustered short flags (``-sSXPOST``, ``-sd``), ``--request[=]``, httpie
  data items and methods, and ``wget --post-data/--post-file/--method``.
* **Baseline gate** (``AGENT_MUTATION_BASELINE_GATE``): a mutation to a host is
  refused until a successful (2xx/3xx) GET or HEAD to that host was recorded
  in this run.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shlex
import threading
import time
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, AsyncIterator, Optional

logger = logging.getLogger(__name__)

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
STATE_CHANGING_TOOLS = frozenset({
    "run_intruder_batch", "test_credential_spray", "execute_hydra", "execute_brutus",
    "mutate_captured_request",
})
# Tools that can send any method; a mutation only when the method says so.
_METHOD_TOOLS_PREFIXES = ("scoped_assessment_", "scoped_input_")
_METHOD_TOOLS = frozenset({
    "replay_http_request", "execute_curl", "sandbox_shell", "shell_send", "run_custom_probe",
    "run_poc_python", "compare_requests", "execute_browser", "sandbox_browser",
    "run_assessment_workflow", "test_authorization_boundary",
})
_URL = re.compile(r'https?://[^\s"\'<>},\\]+')
_CURL_METHOD = re.compile(r"(?:-X|--request)\s*['\"]?([A-Za-z]+)")
_JSON_METHOD = re.compile(r'"method"\s*:\s*"([A-Za-z]+)"')
_PY_METHOD = re.compile(r"(?:requests|httpx|session|client)\.(post|put|patch|delete)\("
                        r"|method\s*=\s*['\"](POST|PUT|PATCH|DELETE)", re.I)
_BROWSER_WRITE = ('"click"', '"fill"', '"submit"')

current_specialist: ContextVar[str] = ContextVar("current_specialist", default="")
# Outside an intent, the lease owner is the calling task: re-entry only counts
# inside the task that holds the lease, not in child tasks that copied the
# context. Inside an intent, the intent is the owner (child tasks included).


def leases_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_MUTATION_LEASES", False))


def _wait_seconds() -> float:
    from app.core.config import settings

    try:
        return max(0.0, float(getattr(settings, "AGENT_MUTATION_LEASE_WAIT_SECONDS", 90.0)))
    except (TypeError, ValueError):
        return 90.0


# ---------------------------------------------------------------------------
# Implicit mutations in shell commands
# ---------------------------------------------------------------------------

_HTTP_CLIENTS = frozenset({"curl", "wget", "http", "https", "xh", "xhs"})
_CURL_DATA_LONG = frozenset({
    "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json",
    "--form", "--form-string",
})
# Short curl options that take a value: the rest of a cluster is that value.
_CURL_SHORT_WITH_VALUE = set("HAbcCeEoOuxwKmrYyzDUQtPhdFTX")
_HTTPIE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
_HTTPIE_DATA_ITEM = re.compile(r"^[^=:@\s]*(?::=@?|=@|(?<!=)=(?!=)|@)")
_SEGMENT_SPLIT = frozenset({";", "&&", "||", "|", "&", "(", ")"})


def _segments(command: str) -> list[list[str]]:
    """Shell-ish token lists, one per simple command (never raises)."""
    out: list[list[str]] = []
    for line in str(command or "").splitlines():
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        try:
            tokens = list(lexer)
        except ValueError:
            tokens = line.split()
        current: list[str] = []
        for token in tokens:
            if token in _SEGMENT_SPLIT:
                if current:
                    out.append(current)
                current = []
            else:
                current.append(token)
        if current:
            out.append(current)
    return out


def _curl_method(tokens: list[str]) -> str:
    method, data, upload, get, head = "", False, False, False, False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else ""
        if tok.startswith("--"):
            name, eq, value = tok.partition("=")
            if name in ("--request", "-X"):
                method = (value if eq else nxt).strip().upper()
                i += 0 if eq else 1
            elif name in _CURL_DATA_LONG:
                data = True
            elif name == "--upload-file":
                upload = True
            elif name == "--get":
                get = True
            elif name == "--head":
                head = True
        elif tok.startswith("-") and len(tok) > 1:
            cluster = tok[1:]
            for at, char in enumerate(cluster):
                rest = cluster[at + 1:]
                if char == "X":
                    method = (rest or nxt).strip().upper()
                    if not rest:
                        i += 1
                    break
                if char in "dF":
                    data = True
                elif char == "T":
                    upload = True
                elif char == "G":
                    get = True
                elif char == "I":
                    head = True
                if char in _CURL_SHORT_WITH_VALUE:
                    if not rest:
                        i += 1  # the value is the next token
                    break
        i += 1
    if method:
        return method
    if upload:
        return "PUT"
    if data:
        return "GET" if get else "POST"
    return "HEAD" if head else "GET"


def _wget_method(tokens: list[str]) -> str:
    method = ""
    post = False
    for at, tok in enumerate(tokens):
        name, eq, value = tok.partition("=")
        if name == "--method":
            method = (value if eq else (tokens[at + 1] if at + 1 < len(tokens) else "")).upper()
        elif name in ("--post-data", "--post-file"):
            post = True
    return method or ("POST" if post else "GET")


def _httpie_method(tokens: list[str]) -> str:
    positional = [t for t in tokens if not t.startswith("-")]
    flags = {t.split("=", 1)[0] for t in tokens if t.startswith("-")}
    if positional and positional[0].upper() in _HTTPIE_METHODS and len(positional) > 1:
        return positional[0].upper()
    items = positional[1:]
    if (any(_HTTPIE_DATA_ITEM.match(item) for item in items)
            or flags & {"--raw", "-f", "--form", "--multipart"}):
        return "POST"
    return "GET"


def shell_methods(command: str) -> set[str]:
    """HTTP methods the curl / wget / httpie commands in ``command`` would send."""
    found: set[str] = set()
    for tokens in _segments(command):
        for at, token in enumerate(tokens):
            program = token.rsplit("/", 1)[-1]
            if program not in _HTTP_CLIENTS:
                continue
            rest = tokens[at + 1:]
            if program == "curl":
                found.add(_curl_method(rest))
            elif program == "wget":
                found.add(_wget_method(rest))
            elif any("://" in t or re.match(r"^[\w.-]+(:\d+)?/", t) or t.startswith(":")
                     for t in rest):
                found.add(_httpie_method(rest))
            break
    return {m for m in found if m}


def _command_strings(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, dict):
        for item in value.values():
            out.extend(_command_strings(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            out.extend(_command_strings(item))
    elif isinstance(value, str) and re.search(r"\b(curl|wget|https?|xhs?)\b", value):
        out.append(value)
    return out


def _methods(tool_name: str, args: dict) -> set[str]:
    found: set[str] = set()
    method = str(args.get("method") or "").strip().upper()
    if method:
        found.add(method)
    blob = json.dumps(args, default=str)
    found.update(m.upper() for m in _JSON_METHOD.findall(blob))
    found.update(m.upper() for m in _CURL_METHOD.findall(blob))
    for command in _command_strings(args)[:20]:
        if tool_name == "execute_curl" and not re.search(r"\bcurl\b", command):
            command = "curl " + command  # execute_curl takes curl's arguments only
        found.update(shell_methods(command[:20000]))
    for a, b in _PY_METHOD.findall(blob):
        found.add((a or b).upper())
    if tool_name in {"execute_browser", "sandbox_browser"} and any(
            token in blob.lower() for token in _BROWSER_WRITE):
        found.add("POST")
    return found


def is_mutation(tool_name: str, args: Any) -> bool:
    args = args if isinstance(args, dict) else {}
    methods = _methods(tool_name, args)
    if tool_name in STATE_CHANGING_TOOLS:
        # An explicit, all-safe method list (a GET captured request) is a read.
        return not (methods and methods <= SAFE_METHODS)
    if tool_name in _METHOD_TOOLS or tool_name.startswith(_METHOD_TOOLS_PREFIXES):
        return bool(methods - SAFE_METHODS)
    return False


def mutation_hosts(args: Any) -> list[str]:
    from app.services.agent.egress_governor import host_key

    args = args if isinstance(args, dict) else {}
    hosts = []
    for raw in _URL.findall(json.dumps(args, default=str)):
        key = host_key(raw.rstrip(".)"))
        if key.split("://", 1)[-1].split(":")[0]:
            hosts.append(key)
    if not hosts:
        try:
            from app.services.agent.tools import current_seed_target

            seed = current_seed_target.get() or ""
        except Exception:
            seed = ""
        if seed:
            hosts.append(host_key(seed if "://" in seed else f"https://{seed}"))
    return sorted(set(hosts))


@dataclass
class _Holder:
    holder: str
    tool: str
    acquired_at: float
    owner: str = ""
    depth: int = 0              # calls in flight under this holder
    intent: bool = False        # held until its intent ends
    beat_at: float = 0.0


class _RunLeases:
    def __init__(self) -> None:
        self.locks: dict[str, asyncio.Lock] = {}
        self.holders: dict[str, _Holder] = {}
        self.waiting: dict[str, list[str]] = {}
        self.last_used = time.monotonic()

    def lock_for(self, host: str) -> asyncio.Lock:
        lock = self.locks.get(host)
        if lock is None:
            lock = self.locks[host] = asyncio.Lock()
        return lock

    def drop(self, host: str) -> None:
        self.holders.pop(host, None)
        lock = self.locks.get(host)
        if lock is not None and lock.locked():
            lock.release()


_registry: dict[tuple, _RunLeases] = {}
_registry_lock = threading.Lock()
_IDLE_EVICT_SECONDS = 3600.0


def _run_leases() -> _RunLeases:
    from app.services.agent.egress_governor import current_scope

    key = current_scope()
    now = time.monotonic()
    with _registry_lock:
        leases = _registry.get(key)
        if leases is None:
            for stale in [k for k, v in _registry.items()
                          if now - v.last_used > _IDLE_EVICT_SECONDS and not v.holders]:
                _registry.pop(stale, None)
            leases = _registry[key] = _RunLeases()
        leases.last_used = now
        return leases


def reset() -> None:
    with _registry_lock:
        _registry.clear()


class LeaseBusy(Exception):
    def __init__(self, host: str, holder: Optional[_Holder]):
        self.host = host
        self.holder = holder
        super().__init__(host)

    def refusal(self, tool_name: str) -> dict:
        who = self.holder
        held = (f"{who.holder} ({who.tool}, {int(time.monotonic() - who.acquired_at)}s)"
                if who else "another specialist")
        scope = " for its whole directive" if who is not None and who.intent else ""
        return {
            "success": False,
            "error": "mutation_lease_busy",
            "output": (
                f"Not sent: {tool_name} changes state on {self.host}, and {held} holds that "
                f"host's mutation lease{scope}. State-changing calls on one host run one at a "
                "time so parallel workers do not overwrite each other's records. Do read-only "
                "work now, call lease_status, or retry the change later."
            ),
        }


def _holder_name() -> str:
    return current_specialist.get() or "joshua"


# ---------------------------------------------------------------------------
# Intents (d2): one specialist directive holds its leases until it ends
# ---------------------------------------------------------------------------


def intent_leases_enabled() -> bool:
    from app.core.config import settings

    return leases_enabled() and bool(getattr(settings, "AGENT_INTENT_LEASES", False))


def lease_ttl_seconds() -> float:
    from app.core.config import settings

    try:
        return max(5.0, float(getattr(settings, "AGENT_MUTATION_LEASE_TTL_SECONDS", 900.0)))
    except (TypeError, ValueError):
        return 900.0


@dataclass
class _Intent:
    owner: str
    holder: str
    hosts: set
    leases: Any = None
    ended: bool = False

    def beat(self) -> None:
        if self.leases is None:
            return
        now = time.monotonic()
        for host in list(self.hosts):
            held = self.leases.holders.get(host)
            if held is not None and held.owner == self.owner:
                held.beat_at = now


_intent: ContextVar[Optional[_Intent]] = ContextVar("mutation_lease_intent", default=None)


def _owner_key() -> str:
    intent = _intent.get()
    if intent is not None and not intent.ended:
        return intent.owner
    return f"task:{id(asyncio.current_task())}"


async def _acquire(leases: _RunLeases, host: str, *, owner: str, holder: str, tool: str,
                   wait: float, intent: Optional[_Intent]) -> bool:
    """Take ``host`` for ``owner``. True when newly taken, False when re-entered."""
    held = leases.holders.get(host)
    if held is not None and held.owner == owner:
        held.depth += 1
        held.beat_at = time.monotonic()
        return False
    lock = leases.lock_for(host)
    deadline = time.monotonic() + max(0.001, wait)
    leases.waiting.setdefault(host, []).append(holder)
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LeaseBusy(host, leases.holders.get(host))
            try:
                await asyncio.wait_for(lock.acquire(), timeout=min(remaining, 1.0))
                break
            except asyncio.TimeoutError:
                current = leases.holders.get(host)
                if (current is not None and current.intent
                        and time.monotonic() - current.beat_at > lease_ttl_seconds()):
                    logger.warning("mutation lease on %s held by %s expired (no heartbeat "
                                   "for %.0fs)", host, current.holder, lease_ttl_seconds())
                    leases.drop(host)
    finally:
        queue = leases.waiting.get(host) or []
        if holder in queue:
            queue.remove(holder)
    now = time.monotonic()
    leases.holders[host] = _Holder(holder, tool, now, owner=owner, depth=1,
                                   intent=intent is not None, beat_at=now)
    if intent is not None:
        intent.hosts.add(host)
        intent.leases = leases
    return True


def _release_call(leases: _RunLeases, host: str, owner: str) -> None:
    held = leases.holders.get(host)
    if held is None or held.owner != owner:
        return
    held.depth = max(0, held.depth - 1)
    if held.depth == 0 and not held.intent:
        leases.drop(host)


@asynccontextmanager
async def intent_lease(holder: str, *, hosts: Any = (), owner: str = "",
                       wait_seconds: Optional[float] = None) -> AsyncIterator[Optional[_Intent]]:
    """Scope one specialist directive as an intent.

    Leases taken inside are held until the block ends. ``hosts`` (a mutating
    intent's targets) are taken up front; when busy, the intent starts anyway
    and its first mutation waits like any other call.
    """
    if not intent_leases_enabled():
        yield None
        return
    import uuid

    intent = _Intent(owner=owner or f"intent:{uuid.uuid4().hex}", holder=holder or "joshua",
                     hosts=set())
    token = _intent.set(intent)
    leases = _run_leases()
    intent.leases = leases
    try:
        wait = _wait_seconds() if wait_seconds is None else wait_seconds
        for host in sorted({h for h in (hosts or ()) if h}):
            try:
                await _acquire(leases, host, owner=intent.owner, holder=intent.holder,
                               tool="directive", wait=wait, intent=intent)
                leases.holders[host].depth = 0
            except LeaseBusy as busy:
                logger.info("intent %s starts without %s's lease (held by %s)", intent.holder,
                            host, busy.holder.holder if busy.holder else "?")
        yield intent
    finally:
        intent.ended = True
        _intent.reset(token)
        for host in list(intent.hosts):
            held = leases.holders.get(host)
            if held is not None and held.owner == intent.owner:
                leases.drop(host)


def heartbeat() -> None:
    """Refresh the current intent's leases (each specialist turn and tool call)."""
    intent = _intent.get()
    if intent is not None and not intent.ended:
        intent.beat()


def directive_hosts(directive: Any) -> list[str]:
    """Hosts a directive allowed to change state should hold from dispatch."""
    if directive is None:
        return []
    actions = {str(a).lower() for a in (getattr(directive, "allowed_actions", None) or [])}
    if "state_change" not in actions:
        return []
    from app.services.agent.egress_governor import host_key

    target = str(getattr(directive, "target", "") or "").strip()
    if not target:
        return []
    return [host_key(target if "://" in target else f"https://{target}")]


@asynccontextmanager
async def mutation_lease(tool_name: str, args: Any, *,
                         wait_seconds: Optional[float] = None) -> AsyncIterator[list[str]]:
    """Hold every target host's lease for a state-changing call.

    Yields the hosts acquired (empty when not a mutation, leases are off, or
    the caller already holds them). Raises :class:`LeaseBusy` on timeout.
    Inside an intent, the leases stay held after the call until the intent
    ends.
    """
    if not leases_enabled():
        yield []
        return
    heartbeat()
    if not is_mutation(tool_name, args):
        yield []
        return
    intent = _intent.get()
    if intent is not None and intent.ended:
        intent = None
    owner = _owner_key()
    leases = _run_leases()
    hosts = mutation_hosts(args)
    if not hosts:
        yield []
        return
    wait = _wait_seconds() if wait_seconds is None else wait_seconds
    holder = intent.holder if intent is not None else _holder_name()
    entered: list[str] = []
    acquired: list[str] = []
    try:
        for host in hosts:  # sorted: a fixed order cannot deadlock within one call
            if await _acquire(leases, host, owner=owner, holder=holder, tool=tool_name,
                              wait=wait, intent=intent):
                acquired.append(host)
            entered.append(host)
        yield acquired
    finally:
        for host in entered:
            _release_call(leases, host, owner)


def lease_status() -> list[dict]:
    """Current holders and waiters for this run."""
    if not leases_enabled():
        return []
    leases = _run_leases()
    now = time.monotonic()
    rows = []
    for host in sorted(set(leases.holders) | {h for h, q in leases.waiting.items() if q}):
        holder = leases.holders.get(host)
        rows.append({
            "host": host,
            "holder": holder.holder if holder else "",
            "tool": holder.tool if holder else "",
            "held_seconds": round(now - holder.acquired_at, 1) if holder else 0,
            "scope": ("intent" if holder.intent else "call") if holder else "",
            "waiting": list(leases.waiting.get(host) or []),
        })
    return rows


def format_lease_brief(exclude_holder: str = "") -> str:
    """'Who holds what' block for a specialist's context; "" when idle."""
    rows = [r for r in lease_status() if r["holder"] and r["holder"] != exclude_holder]
    if not rows:
        return ""
    lines = ["Mutation leases held by teammates (state changes on these hosts wait):"]
    for row in rows[:8]:
        waiting = f"; waiting: {', '.join(row['waiting'])}" if row["waiting"] else ""
        lines.append(f"- {row['host']}: {row['holder']} via {row['tool']} "
                     f"({row['held_seconds']}s){waiting}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Baseline gate (d2): no mutation before a successful read of the host
# ---------------------------------------------------------------------------


def baseline_gate_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_MUTATION_BASELINE_GATE", False))


def observe_exchange(store: Any, payload: Any) -> None:
    """Called by ``EvidenceStore.record`` for every ``http_exchange``: remember
    hosts that answered a GET/HEAD with 2xx/3xx in this run."""
    if not isinstance(payload, dict):
        return
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    if str(request.get("method") or "GET").upper() not in ("GET", "HEAD"):
        return
    try:
        status = int(response.get("status") or 0)
    except (TypeError, ValueError):
        return
    if not 200 <= status < 400:
        return
    url = str(request.get("url") or "")
    if "://" not in url:
        return
    from app.services.agent.egress_governor import host_key

    seen = store.__dict__.setdefault("_baseline_hosts", set())
    seen.add(host_key(url))


def baseline_refusal(manager: Any, tool_name: str, args: Any) -> Optional[dict]:
    """A refusal when a mutation targets a host with no successful GET/HEAD yet."""
    if not leases_enabled() or not baseline_gate_enabled() or not is_mutation(tool_name, args):
        return None
    try:
        from app.services.agent.evidence_store import verification_run

        if verification_run.get():
            return None
    except Exception:
        pass
    store = getattr(manager, "_evidence_store", None)
    seen = getattr(store, "_baseline_hosts", None) or set() if store is not None else set()
    missing = [h for h in mutation_hosts(args) if h not in seen]
    if not missing:
        return None
    host = missing[0]
    return {
        "success": False,
        "error": "mutation_baseline_missing",
        "output": (
            f"Not sent: {tool_name} would change state on {host}, but this run has not yet "
            f"seen a successful GET or HEAD to {host}. Read first: fetch the page or "
            "resource you are about to change (a 2xx/3xx answer), so the change can be "
            "compared against a known baseline, then retry the change."
        ),
    }


def purge_session(organization_id, session_id: str) -> int:
    """Drop idle lease tables of one (org, session), whatever the run id (sec3)."""
    dropped = 0
    with _registry_lock:
        for key in [k for k, v in _registry.items()
                    if len(k) >= 2 and k[1] == session_id
                    and (organization_id is None or k[0] in (organization_id, str(organization_id)))
                    and not v.holders]:
            _registry.pop(key, None)
            dropped += 1
    return dropped


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("mutation_leases", lambda ctx: purge_session(ctx.organization_id, ctx.session_id))
