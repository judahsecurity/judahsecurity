"""Keep Joshua (the commander) planning instead of probing.

After ARTEX's planner rule: the planner may make a few read-only probes only
while the graph is empty, and everything after that is written as an intent
for a worker. Two checks run before a model-chosen commander tool call:

1. **Kickoff duplicates** (``AGENT_COMMANDER_RECON_DEDUP``, default on). The
   kickoff already starts ``httpx_tech``, ``waf_probe``, ``whatweb`` (and
   ``subdomain_enum`` in autonomy) as parallel recon streams. A commander call
   of the matching scanner on the same host is refused while that stream is
   queued, running or completed; its brief is injected into the next planning
   round anyway. A failed stream, another host or port, or a list input
   (``-l`` / ``-list`` / ``-iL``) is allowed.
2. **Hunting probes** (``AGENT_COMMANDER_PROBE_GATE``: ``off`` | ``shadow``
   (default) | ``enforce``). Once the engagement brain has open hypothesis
   cards, the commander's own exploit probes are work for a specialist.
   ``shadow`` only logs what would have been refused; ``enforce`` refuses it
   and points at ``fireteam_dispatch``.

Forced pipeline steps are code-owned and never pass through here.
"""
from __future__ import annotations

import logging
import os
import re
import shlex
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional, Set
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

# Commander tool → the kickoff recon stream kinds that already do its job.
KICKOFF_DUPLICATES: Dict[str, tuple] = {
    "execute_httpx": ("httpx_tech",),
    "execute_wafw00f": ("waf_probe",),
    "execute_whatweb": ("whatweb",),
    "execute_wappalyzer": ("whatweb", "httpx_tech"),
    "execute_subfinder": ("subdomain_enum",),
}

# Direct exploit probes that belong to a specialist once cards exist.
# compare_requests stays with the commander: the prompt uses it for its own
# one-variable authz checks.
HUNT_PROBES: Set[str] = {
    "execute_curl",
    "replay_http_request",
    "mutate_captured_request",
    "mutate_list",
    "run_custom_probe",
    "execute_sqlmap",
    "execute_dalfox",
    "execute_xsstrike",
    "execute_commix",
    "execute_ffuf",
    "bypass_403",
    "test_credential_spray",
}

_LIST_FLAGS = {"-l", "-list", "-il", "--list", "-input-file"}
_NOT_HOST_EXT = {
    "json", "jsonl", "txt", "xml", "html", "htm", "csv", "yaml", "yml", "log",
    "md", "out", "js", "php", "asp", "aspx", "jsp", "py", "sh", "conf", "cfg",
    "ini", "lst", "list", "gz", "zip", "tar", "pem", "key", "crt",
}
_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*(?::\d{1,5})?$|"
                      r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class GateVerdict:
    rule: str          # kickoff_duplicate | hunt_probe
    message: str


def _flag(name: str, default: str) -> str:
    return (os.getenv(name) or default).strip().lower()


def recon_dedup_enabled() -> bool:
    return _flag("AGENT_COMMANDER_RECON_DEDUP", "true") not in ("0", "false", "off", "no")


def probe_gate_mode() -> str:
    mode = _flag("AGENT_COMMANDER_PROBE_GATE", "shadow")
    return mode if mode in ("off", "shadow", "enforce") else "shadow"


def host_key(value: str) -> str:
    """Lower-case hostname, plus the port only when it is not the scheme default."""
    raw = (value or "").strip().strip("'\"").rstrip("/")
    if not raw:
        return ""
    has_scheme = "://" in raw
    try:
        parts = urlsplit(raw if has_scheme else f"//{raw}")
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    scheme = parts.scheme.lower() if has_scheme else ""
    if port is None or port == _DEFAULT_PORTS.get(scheme):
        return host
    return f"{host}:{port}"


def target_hosts(tool_args: Any) -> Optional[Set[str]]:
    """Hosts a CLI scanner call targets, or None when that can't be told.

    None means "do not judge": a list-file input, no recognisable host, or
    arguments that don't parse.
    """
    if isinstance(tool_args, dict):
        raw = tool_args.get("args")
        if raw is None:
            raw = tool_args.get("target") or tool_args.get("url") or ""
    else:
        raw = tool_args
    if isinstance(raw, (list, tuple)):
        tokens = [str(t) for t in raw]
    else:
        try:
            tokens = shlex.split(str(raw or ""))
        except ValueError:
            return None
    hosts: Set[str] = set()
    for token in tokens:
        low = token.lower()
        if low in _LIST_FLAGS:
            return None
        if low.startswith("-"):
            continue
        for piece in low.split(","):
            piece = piece.strip()
            if not piece:
                continue
            if "://" in piece:
                key = host_key(piece)
            else:
                bare = piece.rstrip("/")
                if bare.rsplit(".", 1)[-1] in _NOT_HOST_EXT or not _HOST_RE.match(bare):
                    continue
                key = host_key(bare)
            if key:
                hosts.add(key)
    return hosts or None


def _covering_stream(session_id: str, host: str, kinds: Iterable[str]) -> Optional[Dict[str, str]]:
    try:
        from app.services.agent.recon_workers import stream_for_host
    except Exception:
        return None
    for kind in kinds:
        rec = stream_for_host(session_id, host, kind, key=host_key)
        if rec:
            return rec
    return None


def _open_cards(brain: Any) -> int:
    if not isinstance(brain, dict):
        return 0
    return sum(
        1 for h in brain.get("hypotheses") or []
        if isinstance(h, dict) and h.get("status") in ("open", "in_progress")
    )


def check_commander_call(
    tool_name: str,
    tool_args: Any,
    *,
    session_id: str,
    brain: Any = None,
    mode: str = "agent",
) -> Optional[GateVerdict]:
    """Return a refusal for a commander call that a worker should do, else None."""
    if not tool_name or mode == "pilot":
        return None

    kinds = KICKOFF_DUPLICATES.get(tool_name)
    if kinds and recon_dedup_enabled():
        hosts = target_hosts(tool_args)
        if hosts:
            covered = {h: _covering_stream(session_id, h, kinds) for h in hosts}
            if all(covered.values()):
                rec = next(iter(covered.values()))
                state = "already finished" if rec["status"] == "completed" else "is still running"
                return GateVerdict(
                    rule="kickoff_duplicate",
                    message=(
                        f"Not run: the kickoff's parallel `{rec['kind']}` stream {state} for "
                        f"{', '.join(sorted(hosts))}. Its result is injected into your next "
                        "planning round as a recon brief (wait_recon_workers to block on it). "
                        "Plan from it: dispatch specialists on the mapped surface instead of "
                        "re-fingerprinting. Run this scanner only for a different host or port."
                    ),
                )

    if tool_name in HUNT_PROBES:
        gate = probe_gate_mode()
        cards = _open_cards(brain)
        if gate != "off" and cards:
            message = (
                f"Not run: {cards} hypothesis card(s) are open, so exploit probes are "
                "specialist work. Dispatch them with fireteam_dispatch (one directive per "
                "card) and read the returned verdicts instead of probing from the commander."
            )
            if gate == "shadow":
                logger.info("[commander_probe_gate shadow] would refuse %s (%d open cards)",
                            tool_name, cards)
                return None
            return GateVerdict(rule="hunt_probe", message=message)
    return None
