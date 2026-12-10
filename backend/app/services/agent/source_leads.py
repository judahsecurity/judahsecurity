"""Static-analysis leads → Prowl proof classes and live routes.

A lead is a SAST hit (Semgrep, the Vanguard ``/code-scan`` skill, anything
that can say "file, line, what kind of bug"). It is never evidence. A lead
that maps to a proof class and to a route becomes a *pending* candidate
against the live URL, which Prowl's independent verifier must prove or
reject with its own requests. Leads that map to no route stay notes.
"""

from __future__ import annotations

import re
from typing import Any, Optional

MAX_LEADS = 200
MAX_CANDIDATES_FROM_LEADS = 25

# Checked in order: specific classes before broad ones ("nosql" before "sql").
_CLASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("nosql", re.compile(r"no-?sql|mongo", re.I)),
    ("sql_injection", re.compile(r"sql[-_ ]?i|sql[-_ ]injection|\bsql\b|raw[-_ ]query|formatted[-_ ]sql", re.I)),
    ("command_injection", re.compile(r"command[-_ ]injection|os[-_ ]command|shell[-_ ]?(true|injection)|subprocess|child[-_]process|\bexec\b|cmdi", re.I)),
    ("ssti", re.compile(r"ssti|template[-_ ]injection|server[-_ ]side[-_ ]template|jinja|render_template_string", re.I)),
    ("client_template_injection", re.compile(r"client[-_ ]side[-_ ]template|angular[-_ ]template", re.I)),
    ("xxe", re.compile(r"\bxxe\b|xml[-_ ]external|external[-_ ]entit", re.I)),
    ("ssrf", re.compile(r"ssrf|server[-_ ]side[-_ ]request", re.I)),
    ("path_traversal", re.compile(r"path[-_ ]traversal|directory[-_ ]traversal|\blfi\b|file[-_ ]inclusion|zip[-_ ]?slip|tainted[-_ ]path", re.I)),
    ("dom_open_redirect", re.compile(r"dom[-_ ]open[-_ ]redirect|location\.href", re.I)),
    ("open_redirect", re.compile(r"open[-_ ]redirect|unvalidated[-_ ]redirect", re.I)),
    ("client_prototype_pollution", re.compile(r"prototype[-_ ]pollution", re.I)),
    ("xss", re.compile(r"\bxss\b|cross[-_ ]site[-_ ]scripting|innerhtml|dangerouslysetinnerhtml|mark_safe|\|\s*safe", re.I)),
    ("csrf", re.compile(r"csrf|xsrf|cross[-_ ]site[-_ ]request", re.I)),
    ("jwt", re.compile(r"\bjwt\b|json[-_ ]web[-_ ]token|alg[-_ ]none", re.I)),
    ("cors", re.compile(r"\bcors\b|access-control-allow-origin", re.I)),
    ("crlf", re.compile(r"crlf|header[-_ ]injection|response[-_ ]splitting", re.I)),
    ("race_condition", re.compile(r"race[-_ ]condition|toctou|double[-_ ]spend", re.I)),
    ("account_enumeration", re.compile(r"user(name)?[-_ ]enumeration|account[-_ ]enumeration", re.I)),
    ("authorization", re.compile(
        r"idor|insecure[-_ ]direct[-_ ]object|broken[-_ ]access|access[-_ ]control|missing[-_ ]auth|"
        r"authori[sz]ation|privilege[-_ ]escalation|bola|bfla|mass[-_ ]assignment|tenant", re.I)),
)
# Things a dynamic test cannot confirm through the app's HTTP surface.
_NOT_DYNAMIC = re.compile(r"hard-?coded|secret|credential|api[-_ ]?key|weak[-_ ]hash|md5|sha1|random|crypto|"
                          r"dependency|vulnerable[-_ ]package|cve-\d", re.I)
_SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEVERITY_ALIASES = {"error": "high", "warning": "medium", "note": "low", "information": "info",
                     "informational": "info", "moderate": "medium"}


def _text(value: Any, limit: int) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()[:limit]


def normalize_lead(raw: Any) -> Optional[dict[str, Any]]:
    """Validate one lead from a pipeline request. Returns None if unusable."""
    if not isinstance(raw, dict):
        return None
    from app.services.agent.source_routes import clean_relpath

    file = clean_relpath(_text(raw.get("file"), 400))
    try:
        line = int(raw.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    if not file or line < 1:
        return None
    severity = _text(raw.get("severity"), 20).lower()
    severity = _SEVERITY_ALIASES.get(severity, severity)
    return {
        "file": file,
        "line": line,
        "rule": _text(raw.get("rule"), 200),
        "category": _text(raw.get("category"), 200),
        "title": _text(raw.get("title"), 200),
        "message": _text(raw.get("message"), 1000),
        "severity": severity if severity in _SEVERITIES else "medium",
        "tool": _text(raw.get("tool"), 40) or "sast",
    }


def classify(lead: dict[str, Any]) -> Optional[str]:
    """Proof class for a lead, or None when it cannot be tested dynamically."""
    blob = " ".join(str(lead.get(k) or "") for k in ("category", "rule", "title", "message"))
    for vclass, pattern in _CLASS_PATTERNS:
        if pattern.search(blob):
            return vclass
    if _NOT_DYNAMIC.search(blob):
        return None
    return None


def guess_parameter(lead: dict[str, Any], params: list[str]) -> str:
    """The route parameter the lead's text mentions, if exactly one does."""
    blob = " ".join(str(lead.get(k) or "") for k in ("message", "title"))
    hits = [p for p in params if re.search(rf"\b{re.escape(p)}\b", blob)]
    return hits[0] if len(hits) == 1 else ""
