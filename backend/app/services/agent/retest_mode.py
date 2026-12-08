"""Retest-only runs: "retest finding 12" is not a new assessment.

When the operator asks to retest filed findings, the run follows the retest
procedure instead of the assessment pipeline: no forced crawl, directory brute
force or fireteam, hunt tools are refused, and completion waits only for a
recorded verdict on every named finding:

1. ``get_finding_retest_context``: read the original request/response, PoC,
   steps and the identity the proof needs;
2. re-prove with a minimal, targeted check (``replay_finding_proof`` for a
   faithful replay of the sealed original request, and/or normal scoped tools),
   plus a normal control request;
3. ``record_finding_retest`` with the verdict, the evidence of this run and the
   argument against it.

Mirrors ARTEX's dedicated retest sessions (github.com/BaaRai/ARTEX,
agent/retester.go); independent implementation.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

_RETEST_RE = re.compile(r"\bre-?test(?:s|ed|ing)?\b|\brecheck\b|\bre-?verify\b|\bis\b.{0,40}\bstill\b.{0,40}\b(?:vulnerable|open|exploitable|there)\b",
                        re.IGNORECASE)
_ID_RE = re.compile(
    r"(?:\bfindings?|\bvulns?|\bvulnerabilit(?:y|ies)|\bissues?)\s*(?:ids?\s*)?[:#]?\s*#?(\d{1,10}(?:\s*(?:,|and|&)\s*#?\d{1,10})*)"
    r"|#(\d{1,10})\b",
    re.IGNORECASE,
)
_FULL_ASSESS_RE = re.compile(
    r"\b(?:full|complete|new)\s+(?:assessment|pentest|scan|test)\b|\bpentest\b", re.IGNORECASE,
)

RETEST_TOOLS = frozenset({
    "get_finding_retest_context", "replay_finding_proof", "record_finding_retest",
})


def _objective(state: Optional[Dict[str, Any]]) -> str:
    state = state or {}
    parts = [str(state.get("original_objective") or ""), str(state.get("objective") or "")]
    return " ".join(p for p in parts if p)


def retest_finding_ids(text: str) -> List[int]:
    ids: List[int] = []
    for match in _ID_RE.finditer(text or ""):
        group = match.group(1) or match.group(2) or ""
        for number in re.findall(r"\d+", group):
            value = int(number)
            if value not in ids:
                ids.append(value)
    return ids[:20]


def is_retest_request(state: Optional[Dict[str, Any]] = None) -> bool:
    text = _objective(state)
    if not text or not _RETEST_RE.search(text) or _FULL_ASSESS_RE.search(text):
        return False
    return bool(retest_finding_ids(text))


def _ok_steps(state: Optional[Dict[str, Any]], tool: str) -> List[Dict[str, Any]]:
    return [s for s in (state or {}).get("execution_trace") or []
            if isinstance(s, dict) and s.get("tool_name") == tool and s.get("success")]


def _ids_in(steps: List[Dict[str, Any]]) -> set:
    found = set()
    for step in steps:
        args = step.get("tool_args") or {}
        try:
            found.add(int(args.get("finding_id")))
        except (TypeError, ValueError):
            continue
    return found


def retest_missing(state: Optional[Dict[str, Any]]) -> List[Dict[str, str]]:
    """What still blocks completion of a retest-only run."""
    ids = retest_finding_ids(_objective(state))
    loaded = _ids_in(_ok_steps(state, "get_finding_retest_context"))
    recorded = _ids_in(_ok_steps(state, "record_finding_retest"))
    missing = []
    for fid in ids:
        if fid not in loaded:
            missing.append({
                "id": f"retest_context_{fid}",
                "title": f"Original evidence of finding {fid} not read",
                "next": f"get_finding_retest_context(finding_id={fid})",
            })
        elif fid not in recorded:
            missing.append({
                "id": f"retest_verdict_{fid}",
                "title": f"No retest verdict recorded for finding {fid}",
                "next": (f"re-prove finding {fid} (replay_finding_proof and/or a minimal scoped "
                         f"check plus a normal control), then record_finding_retest(finding_id={fid}, ...)"),
            })
    return missing


# Full-assessment tools a retest must not launch.
RETEST_BLOCKED_TOOLS = frozenset({
    "fireteam_dispatch", "execute_interceptor", "execute_deep_crawl", "spawn_recon_workers",
    "execute_feroxbuster", "execute_ffuf", "execute_katana", "execute_nuclei", "execute_wpscan",
    "execute_naabu", "execute_nmap", "execute_masscan", "discover_parameters", "execute_arjun",
    "fetch_lazy_chunks", "extract_js_endpoints", "fingerprint_api", "sync_engagement_brain",
    "build_threat_model", "probe_observed_input_batch", "run_assessment_workflow",
    "execute_subfinder", "execute_amass",
})


def retest_tool_block(tool_name: str, state: Optional[Dict[str, Any]] = None) -> Optional[str]:
    if not tool_name or tool_name not in RETEST_BLOCKED_TOOLS or not is_retest_request(state):
        return None
    return (
        f"Blocked: '{tool_name}' is a full-assessment tool and this run is a retest of named "
        "findings. Read get_finding_retest_context, re-prove with a minimal targeted check "
        "(replay_finding_proof, or the specific request tool the proof used) plus a normal "
        "control, then record_finding_retest."
    )


__all__ = [
    "RETEST_BLOCKED_TOOLS",
    "RETEST_TOOLS",
    "is_retest_request",
    "retest_finding_ids",
    "retest_missing",
    "retest_tool_block",
]
