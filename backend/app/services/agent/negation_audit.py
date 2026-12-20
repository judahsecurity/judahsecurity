"""Audit of universal negative claims on state writes (x2, E96; extends E13).

A worker that probes one parameter once and writes "SQL injection is not
possible on this site" has, in effect, closed a vulnerability class for the
whole target. E13 warns about generalising structured negatives in the fact
store; this module looks at the *wording* of every negative written to run
state (hunt-worker facts, ``record_fact``, hypothesis kills, worker
debriefs) and:

* detects universal negatives: a claim that a risk class is absent, that the
  target is not vulnerable / immune / safe, that every technique failed, or
  that nothing more exists;
* leaves protection-absence statements alone ("no CSRF token", "rate limiting
  is not enforced"): those are positive observations about a missing control,
  not dead ends;
* checks for scope qualifiers in three dimensions: which input (a path, URL,
  parameter, header, field), which technique (payload family, encoding, blind
  or timing variant, tool) and which identity (anonymous, a named user or
  role). Structured context the writer already holds (target, parameter,
  actor) counts;
* downgrades an unqualified universal claim to a scoped negative: the text is
  rewritten to say it holds only for what was tried, it is stored as
  ``inferred`` (re-checkable) and closed hypotheses carry a marker that lets
  them be reopened with a reason alone.

Pure functions, no I/O. Idea from ARTEX (negation audit on state writes);
independent implementation and vocabulary.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SCOPED_NEGATIVE_MARK = "[scoped negative] "
DIMENSIONS = ("input", "technique", "identity")

_CLASS_WORDS = (
    r"sql\s*-?\s*injection|sqli|nosql\s*injection|xss|cross[- ]site\s+scripting|ssrf|xxe|"
    r"idor|bola|bfla|csrf|rce|remote\s+code\s+execution|command\s+injection|os\s+injection|"
    r"ssti|template\s+injection|path\s+traversal|directory\s+traversal|lfi|rfi|file\s+inclusion|"
    r"open\s+redirect|injection|auth(?:entication)?\s+bypass|authori[sz]ation\s+(?:bypass|flaw)s?|"
    r"access\s+control\s+(?:issue|flaw|bypass)s?|privilege\s+escalation|deserialization|"
    r"race\s+condition|request\s+smuggling|cache\s+poisoning|prototype\s+pollution|"
    r"mass\s+assignment|jwt\s+(?:issue|flaw|bypass)s?|account\s+takeover|"
    r"vulnerabilit(?:y|ies)|vulns?|bugs?|issues?|findings?|weakness(?:es)?|attack\s+surface"
)

_UNIVERSAL_PATTERNS = [
    re.compile(r"\b(?:is|are|was|were|seems?|appears?)?\s*(?:not|n't|never)\s+"
               r"(?:\w+\s+)?(?:vulnerable|exploitable|injectable|affected|susceptible|"
               r"exploitable)\b", re.I),
    re.compile(rf"\b(?:no|zero|without\s+any)\s+(?:\w+\s+){{0,2}}(?:{_CLASS_WORDS})\b", re.I),
    re.compile(rf"\b(?:{_CLASS_WORDS})\s+(?:is|are|was|were)\s+(?:not\s+(?:possible|present|"
               rf"feasible|found|exploitable)|impossible|ruled\s+out|absent)\b", re.I),
    re.compile(r"\b(?:immune|invulnerable|hardened|safe|secure|protected)\s+"
               r"(?:to|from|against)\b", re.I),
    re.compile(r"\b(?:all|every|each|any)\s+(?:\w+\s+)?(?:techniques?|payloads?|vectors?|"
               r"attempts?|approaches|bypass(?:es)?|methods?)\s+(?:\w+\s+)?(?:fail(?:s|ed)?|"
               r"(?:were|was|are|is)\s+(?:blocked|rejected|filtered|unsuccessful))\b", re.I),
    re.compile(r"\b(?:cannot|can\s*not|can't|could\s+not|couldn't|impossible\s+to)\s+(?:be\s+)?"
               r"(?:exploit|inject|bypass|abuse|compromise)\w*", re.I),
    re.compile(r"\bno\s+(?:more|other|further|additional|hidden)\s+(?:\w+\s+)?"
               r"(?:routes?|endpoints?|inputs?|parameters?|paths?|pages?)\b", re.I),
    re.compile(r"\b(?:nothing|none)\s+(?:\w+\s+)?(?:exploitable|vulnerable|interesting|found|"
               r"works?|worked)\b", re.I),
    re.compile(r"\bno\s+\w+(?:\s+\w+)?\s+(?:exists?|is\s+present)\b", re.I),
    re.compile(r"\bfully\s+(?:secure|protected|patched|sanitized|sanitised)\b", re.I),
]

# Negations about a missing protection are positive observations, not dead
# ends: "no CSRF token", "rate limiting is not enforced", "no HttpOnly flag".
_PROTECTION = re.compile(
    r"\b(?:no|not|n't|without|missing|lacks?|absent)\s+(?:\w+\s+){0,3}?"
    r"(?:token|nonce|protection|rate[- ]?limit\w*|throttl\w*|lockout|captcha|validation|"
    r"validated|sanitiz\w*|sanitis\w*|escap\w*|encod(?:ed|ing)\s+output|auth(?:entication|"
    r"orization)?\s+(?:check|required|enforced)|enforced|httponly|samesite|secure\s+flag|csp|"
    r"hsts|content[- ]security[- ]policy|signature\s+check|verification|verified|checks?)\b",
    re.I)

_INPUT_QUALIFIER = re.compile(
    r"(?:https?://\S+|(?:^|\s)/[\w.~%-]+|\bparam(?:eter)?s?\b|\bfield\b|\bheader\b|\bcookie\b|"
    r"\bquery\s+string\b|\bjson\s+body\b|\bform\b|\bbody\b|[`'\"][\w.\[\]-]{1,40}[`'\"]|"
    r"\b(?:input|argument|endpoint|route)\s+[\w/.-]+|\bon\s+(?:GET|POST|PUT|PATCH|DELETE)\b|"
    r"\b(?:GET|POST|PUT|PATCH|DELETE)\s+/)", re.I)
_TECHNIQUE_QUALIFIER = re.compile(
    r"\b(?:boolean|time[- ]based|timing|union|error[- ]based|stacked|blind|out[- ]of[- ]band|"
    r"oob|polyglot|encod\w*|double[- ]encod\w*|unicode|case\s+variation|waf|"
    r"sqlmap|dalfox|nuclei|ffuf|fuzz\w*|wordlist|tested\s+with|using|via|with\s+\w+|"
    r"reflect\w*|dom|stored|svg|event\s+handler|script\s+tag|"
    r"sleep|benchmark|quote|comment)\b", re.I)
_IDENTITY_QUALIFIER = re.compile(
    r"\b(?:as\s+[\w.@-]+|anonymous(?:ly)?|unauthenticated|authenticated|logged[- ]?in|"
    r"logged[- ]?out|guest|admin(?:istrator)?|user\s+[a-z0-9_.@-]+|role\s+\w+|identity\s+\w+|"
    r"session|tenant\s+\w+|low[- ]privilege\w*|high[- ]privilege\w*)\b", re.I)


@dataclass
class NegationAudit:
    universal: bool = False
    missing: List[str] = field(default_factory=list)
    matched: str = ""

    @property
    def needs_scoping(self) -> bool:
        """Universal and missing the input or technique qualifier."""
        return self.universal and bool({"input", "technique"} & set(self.missing))


def _protection_only(text: str, match: re.Match) -> bool:
    """True when the negation at ``match`` is about a missing protection."""
    window = text[max(0, match.start() - 4): match.end() + 60]
    return bool(_PROTECTION.search(window)) and not re.search(
        r"\b(?:vulnerable|exploitable|injectable|vulnerabilit\w+)\b", match.group(0), re.I)


def find_universal(text: str) -> str:
    """The universal negative phrase in ``text`` ("" when there is none)."""
    text = str(text or "")
    if not text.strip():
        return ""
    for pattern in _UNIVERSAL_PATTERNS:
        for match in pattern.finditer(text):
            if _protection_only(text, match):
                continue
            return match.group(0).strip()
    return ""


def audit(text: str, *, target: str = "", parameter: str = "", actor: str = "",
          technique: str = "") -> NegationAudit:
    """Classify one negative claim. Structured context counts as qualifiers."""
    text = str(text or "")
    phrase = find_universal(text)
    if not phrase:
        return NegationAudit()
    missing = []
    if not (str(parameter or "").strip() or _INPUT_QUALIFIER.search(text)
            or _path_like(target)):
        missing.append("input")
    if not (str(technique or "").strip() or _TECHNIQUE_QUALIFIER.search(text)):
        missing.append("technique")
    if not (str(actor or "").strip() or _IDENTITY_QUALIFIER.search(text)):
        missing.append("identity")
    return NegationAudit(universal=True, missing=missing, matched=phrase[:120])


def _path_like(target: str) -> bool:
    target = str(target or "").strip()
    if not target:
        return False
    from urllib.parse import urlsplit

    try:
        path = urlsplit(target if "://" in target else "http://x" + (
            target if target.startswith("/") else "/" + target)).path
    except ValueError:
        return False
    return bool(path and path != "/")


def scoped_text(text: str, result: NegationAudit, *, target: str = "", parameter: str = "",
                actor: str = "", limit: int = 300) -> str:
    """``text`` rewritten as a negative scoped to what was actually tried."""
    text = str(text or "").strip()
    if text.startswith(SCOPED_NEGATIVE_MARK):
        return text[:limit]
    where = " ".join(x for x in (str(parameter or "").strip(), (f"at {target}" if target else ""))
                     if x)
    bits = [f"only for what was tried{(' on ' + where) if where else ''}"]
    if actor:
        bits.append(f"as {actor}")
    if result.missing:
        bits.append("untested: other " + ", other ".join(
            {"input": "inputs", "technique": "techniques", "identity": "identities"}[m]
            for m in result.missing))
    prefix = f"{SCOPED_NEGATIVE_MARK}({'; '.join(bits)}) "
    return (prefix + text)[:limit]


def downgrade(row: Dict[str, Any], *, text_key: str = "summary", target: str = "",
              parameter: str = "", actor: str = "", limit: int = 300) -> Optional[NegationAudit]:
    """Scope an unqualified universal negative in ``row`` in place.

    ``row`` is a fact-like dict (``summary``, ``negative``/``outcome``,
    ``confidence``, ``detail``). Returns the audit when the row was changed."""
    negative = bool(row.get("negative")) or str(row.get("outcome") or "") == "negative"
    text = str(row.get(text_key) or "")
    if not text:
        return None
    if not negative and not find_universal(text):
        return None
    result = audit(" ".join([text, str(row.get("detail") or "")]), target=target,
                   parameter=parameter, actor=actor)
    if not result.needs_scoping:
        return None
    row[text_key] = scoped_text(text, result, target=target, parameter=parameter, actor=actor,
                                limit=limit)
    row["confidence"] = "inferred"
    row["negation_audit"] = {"universal": result.matched, "missing": list(result.missing)}
    return result


def enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return False
    return bool(getattr(settings, "AGENT_NEGATION_AUDIT", False))


def is_scoped_close(reason: str) -> bool:
    return str(reason or "").startswith(SCOPED_NEGATIVE_MARK)


__all__ = ["DIMENSIONS", "NegationAudit", "SCOPED_NEGATIVE_MARK", "audit", "downgrade",
           "enabled", "find_universal", "is_scoped_close", "scoped_text"]
