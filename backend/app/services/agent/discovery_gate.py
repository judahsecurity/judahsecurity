"""Discovery gate: "no more routes" needs real discovery first (E18, f3).

A worker that sent a handful of guesses at root nouns and got 404s would
record "route space exhausted" or "no more API routes", and the planner
stopped looking. That claim is only worth something after real discovery.

This module keeps a per-run discovery ledger on the tools manager, fed by
every tool call the commander and the specialists make
(``observe_tool_call``), and refuses an exhaustion or coverage-completion
claim unless the run has one of:

(a) a wordlist run of at least ``MIN_WORDLIST_ENTRIES`` entries
    (ffuf, feroxbuster, kiterunner, gobuster or dirsearch, as a tool or
    inside ``sandbox_shell``), or
(b) all four of: a recorded crawl, parameter discovery, a method probe
    (a non-GET/HEAD method or OPTIONS) and a JS or API-docs review.

The ledger is in-process (like the mutation baseline gate): after a restart
the run needs one discovery call again before such a claim.

Behind ``AGENT_DISCOVERY_GATE`` (default on: it only refuses one narrow kind
of claim, and the refusal says exactly what is missing).

Idea from ARTEX's discovery gate (agent/discovery_gate.go); independent
implementation.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional

MIN_WORDLIST_ENTRIES = 50

CLAIM_RE = re.compile(
    r"\b(?:route|endpoint|path|url|surface|api)s?(?:\s+space)?\s+(?:is\s+|are\s+)?exhaust(?:ed|ion)?"
    r"|\bexhaust(?:ed|ion)\s+(?:of\s+)?(?:all\s+)?(?:the\s+)?(?:routes|endpoints|paths|surface)"
    r"|\bno\s+(?:more|other|further|additional|hidden)\s+(?:api\s+)?(?:routes|endpoints|paths)"
    r"|\b(?:all|every)\s+(?:api\s+)?(?:routes|endpoints|paths)\s+(?:have\s+been\s+|were\s+|are\s+)?"
    r"(?:found|discovered|enumerated|covered|tested)"
    r"|\b(?:full|complete|100\s*%)\s+(?:route|endpoint|surface|attack[\s-]surface)?\s*coverage"
    r"|\bcoverage\s+(?:is\s+)?(?:complete|exhaustive|done)"
    r"|\bnothing\s+(?:else|more)\s+to\s+(?:discover|enumerate|find)",
    re.IGNORECASE,
)

WORDLIST_TOOLS = ("ffuf", "feroxbuster", "kiterunner", "kr", "gobuster", "dirsearch", "dirb",
                  "wfuzz")
CRAWL_TOOLS = frozenset({"execute_katana", "execute_deep_crawl", "ingest_urls_into_map",
                         "execute_gau", "execute_waybackurls", "sandbox_browser"})
PARAM_TOOLS = frozenset({"discover_parameters", "execute_arjun", "get_parameter_inventory"})
JS_DOCS_TOOLS = frozenset({"extract_js_endpoints", "fetch_lazy_chunks", "scan_js_sinks",
                           "fingerprint_api", "scan_assigned_js", "re_sourcemap",
                           "get_api_operation_inventory", "execute_schemathesis"})
METHOD_TOOLS = frozenset({"execute_curl", "replay_http_request", "mutate_captured_request",
                          "compare_requests", "sandbox_shell", "shell_send", "bypass_403",
                          "scoped_assessment_probe", "run_custom_probe", "run_poc_python"})
_PROGRESS = re.compile(r"Progress:\s*\[\s*\d+\s*/\s*(\d+)\s*\]")
_CURATED = re.compile(r"(?:/opt/wordlists/|seclists|/usr/share/wordlists/|/usr/share/dirb/"
                      r"|/usr/share/dirbuster/|apiroutes-\d+|routes-(?:small|large))", re.I)
_KR_LIMIT = re.compile(r"-A=?\s*[\w.-]+:(\d+)")
_METHOD_RE = re.compile(r"(?:-X|--request|--method)\s*=?\s*['\"]?(OPTIONS|PUT|PATCH|DELETE|POST|TRACE)\b",
                        re.I)


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_DISCOVERY_GATE", True))


def is_exhaustion_claim(text: Any) -> bool:
    return bool(CLAIM_RE.search(str(text or "")))


def _ledger(manager: Any) -> Dict[str, Any]:
    ledger = getattr(manager, "_discovery_ledger", None)
    if not isinstance(ledger, dict):
        ledger = {"wordlist_runs": [], "crawl": [], "params": [], "methods": [], "js_docs": []}
        try:
            manager._discovery_ledger = ledger
        except Exception:
            pass
    return ledger


def _blob(args: Any) -> str:
    if isinstance(args, str):
        return args
    try:
        return json.dumps(args or {}, default=str)
    except Exception:
        return str(args)


def _wordlist_entries(text: str, output: str) -> int:
    """Entries a wordlist run covered: the tool's own progress total, a
    kiterunner ``-A=list:N`` limit, a curated list path (counted as at least
    the minimum) or an inline list. 0 when unknown."""
    totals = [int(n) for n in _PROGRESS.findall(output or "")]
    if totals:
        return max(totals)
    limit = _KR_LIMIT.search(text)
    if limit:
        return int(limit.group(1))
    if _CURATED.search(text):
        return MIN_WORDLIST_ENTRIES
    return 0


def _wordlist_command(text: str) -> Optional[str]:
    lowered = text.lower()
    for name in WORDLIST_TOOLS:
        if re.search(rf"(?:^|[\s;&|/\"'(]){re.escape(name)}(?:\s|$)", lowered):
            return name
    return None


def observe_tool_call(manager: Any, tool_name: str, args: Any, success: bool,
                      output: Any = "") -> None:
    """Record what discovery a finished tool call did. Never raises."""
    if manager is None or not success:
        return
    try:
        _observe(manager, str(tool_name or ""), args, str(output or "")[:200000])
    except Exception:
        pass


def _observe(manager: Any, tool: str, args: Any, output: str) -> None:
    ledger = _ledger(manager)
    text = _blob(args)
    wordlist_tool = None
    if tool in ("execute_ffuf", "execute_feroxbuster", "execute_kiterunner"):
        wordlist_tool = tool.replace("execute_", "")
    elif tool in ("sandbox_shell", "shell_send"):
        wordlist_tool = _wordlist_command(text)
    if wordlist_tool:
        entries = _wordlist_entries(text, output)
        ledger["wordlist_runs"].append({"tool": wordlist_tool, "entries": entries})
        del ledger["wordlist_runs"][:-20]
    if tool in CRAWL_TOOLS or (tool in ("sandbox_shell", "shell_send")
                               and re.search(r"\b(katana|gospider|hakrawler)\b", text)):
        ledger["crawl"].append(tool)
    if tool in PARAM_TOOLS or (tool in ("sandbox_shell", "shell_send")
                               and re.search(r"\b(arjun|paramspider|x8)\b", text)):
        ledger["params"].append(tool)
    if tool in JS_DOCS_TOOLS:
        ledger["js_docs"].append(tool)
    if tool in METHOD_TOOLS:
        method = ""
        if isinstance(args, dict):
            method = str(args.get("method") or "").upper()
        if method not in ("OPTIONS", "PUT", "PATCH", "DELETE", "POST", "TRACE"):
            match = _METHOD_RE.search(text)
            method = match.group(1).upper() if match else ""
        if method:
            ledger["methods"].append(method)
    for key in ("crawl", "params", "methods", "js_docs"):
        del ledger[key][:-20]


def missing_checks(manager: Any) -> list:
    """What the run still lacks before an exhaustion claim; [] when satisfied."""
    ledger = _ledger(manager)
    if any(int(run.get("entries") or 0) >= MIN_WORDLIST_ENTRIES
           for run in ledger["wordlist_runs"]):
        return []
    missing = []
    if not ledger["crawl"]:
        missing.append("a recorded crawl (execute_katana, execute_deep_crawl, ingest_urls_into_map)")
    if not ledger["params"]:
        missing.append("parameter discovery (discover_parameters, execute_arjun)")
    if not ledger["methods"]:
        missing.append("a method probe (OPTIONS or a non-GET method on a discovered route)")
    if not ledger["js_docs"]:
        missing.append("a JS or API-docs review (extract_js_endpoints, fetch_lazy_chunks, "
                       "fingerprint_api)")
    return missing


def refusal_for_claim(manager: Any, text: Any) -> str:
    """Why ``text`` may not be recorded as a claim now; "" when it may."""
    if not enabled() or not is_exhaustion_claim(text):
        return ""
    missing = missing_checks(manager)
    if not missing:
        return ""
    return ("discovery_gate: a 'route space exhausted' / 'no more routes' / coverage-complete "
            "claim needs a discovery artifact in this run: either a wordlist run of at least "
            f"{MIN_WORDLIST_ENTRIES} entries (ffuf, feroxbuster, kiterunner with a curated list), "
            "or all of: " + "; ".join(missing) + ". A few 404s on guessed paths do not show "
            "the route space is exhausted. Run the discovery, or record what you tested as a "
            "scoped negative without the exhaustion claim.")


def ledger_view(manager: Any) -> Dict[str, Any]:
    ledger = _ledger(manager)
    return {"wordlist_runs": list(ledger["wordlist_runs"][-5:]),
            "crawl": sorted(set(ledger["crawl"])), "params": sorted(set(ledger["params"])),
            "methods": sorted(set(ledger["methods"])), "js_docs": sorted(set(ledger["js_docs"])),
            "missing": missing_checks(manager)}


__all__ = ["MIN_WORDLIST_ENTRIES", "enabled", "is_exhaustion_claim", "ledger_view",
           "missing_checks", "observe_tool_call", "refusal_for_claim"]
