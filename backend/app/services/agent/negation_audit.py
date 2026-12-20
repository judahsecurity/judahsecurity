"""Catch negative claims that say more than the check behind them.

A worker that probed one parameter and wrote "no SQL injection" or "the app
is not vulnerable to XSS" has turned a local observation into a universal
one. Left alone, that negative closes a whole class for the planner. This
module flags such claims so the caller can keep the fact but mark it as
inferred and local-only, which leaves the route open for a re-check.

Idea from ARTEX's negation audit (github.com/BaaRai/ARTEX,
agent/negation_audit.go); this is an independent implementation with its own
rules. Deterministic: no model call.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SCOPE_NOTE = "[local only: does not rule out other inputs or variants]"

# Most specific first, so "sql injection" wins over bare "injection".
_CLASSES = (
    ("sqli", r"(?:no)?sql(?:\s+|-)?injection|n?o?sqli"),
    ("ssti", r"(?:server[- ]side\s+)?template\s+injection|ssti"),
    ("ssrf", r"server[- ]side\s+request\s+forgery|ssrf"),
    ("xss", r"cross[- ]site\s+scripting|xss"),
    ("csrf", r"cross[- ]site\s+request\s+forgery|csrf|xsrf"),
    ("idor", r"idor|bola|bfla|broken\s+(?:object\s+level\s+authori[sz]ation|access\s+control)"
             r"|insecure\s+direct\s+object\s+references?"),
    ("race_condition", r"race\s+conditions?|toctou"),
    ("command_injection", r"(?:os\s+)?command\s+injection|cmdi"),
    ("rce", r"(?:remote\s+)?code\s+execution|rce"),
    ("auth_bypass", r"(?:auth\w*|login|jwt|session)\s+bypass"),
    ("path_traversal", r"(?:path|directory)\s+traversal|lfi|local\s+file\s+inclusion"
                       r"|arbitrary\s+file\s+read"),
    ("xxe", r"xml\s+external\s+entit(?:y|ies)|xxe"),
    ("deserialization", r"(?:insecure\s+)?deseriali[sz]ation"),
    ("open_redirect", r"open\s+redirect(?:ion)?"),
    ("privilege_escalation", r"privilege\s+escalation|privesc"),
    ("injection", r"injection"),
)
_CLASS_RE = "(?:" + "|".join(pattern for _, pattern in _CLASSES) + ")"
_CLASS_BY_NAME = [(name, re.compile(rf"\b(?:{pattern})\b", re.I)) for name, pattern in _CLASSES]

# Nouns that make "no <class> ..." an observation about a defence or an
# artefact ("no CSRF token", "no SQL error"), not a claim about the bug.
_ARTEFACT = (r"token|tokens|header|headers|error|errors|filter|filters|protection|payload|"
             r"payloads|response|responses|cookie|cookies|marker|signal|signals|indicator|"
             r"string|test|tests|check|checks|probe|probes|evidence|sink|sinks|reflection")

_NEGATIONS = [
    # "no SQLi", "no XSS found" (but not "no CSRF token")
    re.compile(rf"\bno\s+(?:sign\s+of\s+|evidence\s+of\s+)?{_CLASS_RE}\b(?!\s+(?:{_ARTEFACT})\b)", re.I),
    # "not vulnerable to XSS", "not susceptible to SSRF", "immune to ..."
    re.compile(rf"\b(?:not\s+(?:vulnerable|susceptible|exploitable)\s+to|immune\s+to|"
               rf"free\s+(?:of|from)|safe\s+(?:from|against))\s+(?:\w+\s+){{0,2}}{_CLASS_RE}\b", re.I),
    # "SQLi is not present / possible / exploitable", "XSS was ruled out"
    re.compile(rf"\b{_CLASS_RE}\s+(?:is|was|are|were)\s+(?:not\s+(?:present|possible|"
               rf"exploitable|feasible)|ruled\s+out|impossible|absent)\b", re.I),
]

_UNIVERSAL = re.compile(
    r"\b(?:anywhere|everywhere|throughout|across\s+(?:the\s+)?(?:app|application|site|target|api)"
    r"|(?:any|all|every)\s+(?:of\s+the\s+)?(?:endpoints?|parameters?|params?|inputs?|routes?|"
    r"pages?|forms?|fields?)"
    r"|(?:the\s+)?(?:whole|entire)\s+(?:app|application|site|target|api|surface)"
    r"|(?:the\s+)?(?:app|application|site|target)\s+(?:is|appears|seems)\s+(?:secure|safe|"
    r"not\s+vulnerable))\b", re.I)

# Something concrete the claim is about: a path, a URL, a named parameter.
_LOCUS = re.compile(
    r"(?:https?://\S+|(?:^|\s)/[\w.\-~%]+|\b(?:param(?:eter)?|field|input|header|cookie)\s+"
    r"[`'\"]?[\w.\-\[\]]+|[`'\"][\w.\-\[\]]{1,64}[`'\"]|\b\w+=)", re.I)


@dataclass
class NegationAudit:
    overbroad: bool = False
    risk_class: str = ""
    reason: str = ""


def _risk_class(text: str) -> str:
    for name, pattern in _CLASS_BY_NAME:
        if pattern.search(text):
            return name
    return ""


def audit_negation(text: str) -> NegationAudit:
    """Is ``text`` a negative claim about a vulnerability class wider than a
    single, named place? Empty and positive text is never overbroad."""
    norm = " ".join(str(text or "").split())
    if not norm:
        return NegationAudit()
    match = next((m for pattern in _NEGATIONS for m in [pattern.search(norm)] if m), None)
    if match is None:
        return NegationAudit()
    risk_class = _risk_class(match.group(0))
    if _UNIVERSAL.search(norm):
        return NegationAudit(True, risk_class, "universal_quantifier")
    if not _LOCUS.search(norm):
        return NegationAudit(True, risk_class, "no_tested_locus")
    return NegationAudit(False, risk_class, "")


def scoped_summary(summary: str) -> str:
    """``summary`` with the local-only note, once."""
    summary = str(summary or "").strip()
    if SCOPE_NOTE in summary:
        return summary
    return f"{summary} {SCOPE_NOTE}".strip()
