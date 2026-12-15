"""Operator-supplied regular expressions with a bounded running time.

Interception rules and traffic rewrite rules let an operator type a regex
that the backend then runs against tool arguments, URL paths and response
bodies. Python's ``re`` backtracks, so a pattern such as ``(a+)+$`` can pin a
CPU for minutes on a short subject (ReDoS).

When the third-party ``regex`` module is installed (it is, as a pinned
dependency), patterns compile with it and every search or substitution runs
with a timeout. Without it, a conservative static check refuses patterns
with nested quantifiers and subjects are capped; callers that run on the
event loop additionally evaluate off it with a time budget.

f8: ``backend/probe_sandbox/safe_regex.py`` is a byte copy for the sandbox's
egress relay (which applies the same rewrite rules to sandboxed tools'
traffic); ``backend/tests/test_f8_sandbox_rules.py`` fails when they differ.
Standard library only, plus the optional ``regex`` module.
"""

from __future__ import annotations

import re
from typing import Any, Optional

try:  # pragma: no cover - exercised through _engine()
    import regex as _regex_module
except ImportError:  # pragma: no cover
    _regex_module = None

MAX_PATTERN_LEN = 500
MAX_SUBJECT = 64 * 1024
MATCH_TIMEOUT = 0.25  # seconds per search
SUB_TIMEOUT = 0.5


class RegexTimeout(Exception):
    """A search or substitution ran out of its time budget."""


def _engine():
    return _regex_module


def _repeat_depth_ok(items: Any, inside_repeat: bool, parser: Any) -> bool:
    for op, av in items:
        name = str(op)
        if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            low, high, sub = av
            unbounded = high is parser.MAXREPEAT or (isinstance(high, int) and high > 1)
            if unbounded and inside_repeat:
                return False
            if not _repeat_depth_ok(sub, inside_repeat or unbounded, parser):
                return False
        elif name == "SUBPATTERN":
            if not _repeat_depth_ok(av[-1], inside_repeat, parser):
                return False
        elif name == "BRANCH":
            if inside_repeat:  # (a|aa)+ backtracks exponentially too
                return False
            for branch in av[1]:
                if not _repeat_depth_ok(branch, inside_repeat, parser):
                    return False
        elif name in ("ASSERT", "ASSERT_NOT"):
            if not _repeat_depth_ok(av[1], inside_repeat, parser):
                return False
    return True


def has_nested_quantifier(pattern: str) -> bool:
    """Conservative: True if a repeated group contains a repetition or alternation."""
    try:
        from re import _parser as parser  # Python 3.11+
    except ImportError:  # pragma: no cover
        import sre_parse as parser  # type: ignore[no-redef]
    try:
        tree = parser.parse(pattern)
    except re.error:
        return False
    return not _repeat_depth_ok(list(tree), False, parser)


def compile_pattern(pattern: Any, what: str = "pattern"):
    """Compile an operator regex or raise ``ValueError``."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN_LEN:
        raise ValueError(f"{what} must be a regex of 1 to {MAX_PATTERN_LEN} characters")
    try:
        re.compile(pattern)  # same syntax rules as before for every engine
    except re.error as exc:
        raise ValueError(f"invalid {what}: {exc}") from exc
    engine = _engine()
    if engine is None:
        if has_nested_quantifier(pattern):
            raise ValueError(f"{what} has nested quantifiers (such as (a+)+), which can run "
                             "for minutes; rewrite it without repeating a repeated group")
        return re.compile(pattern)
    try:
        return engine.compile(pattern)
    except engine.error as exc:
        raise ValueError(f"invalid {what}: {exc}") from exc


def _is_engine_pattern(compiled: Any) -> bool:
    engine = _engine()
    return engine is not None and not isinstance(compiled, re.Pattern)


def search(compiled: Any, subject: str, *, timeout: float = MATCH_TIMEOUT,
           max_subject: int = MAX_SUBJECT) -> Optional[Any]:
    subject = subject[:max_subject]
    if _is_engine_pattern(compiled):
        try:
            return compiled.search(subject, timeout=timeout)
        except TimeoutError as exc:
            raise RegexTimeout(str(exc)) from exc
    return compiled.search(subject)


def sub(compiled: Any, replacement: str, subject: str, *, timeout: float = SUB_TIMEOUT) -> str:
    if _is_engine_pattern(compiled):
        try:
            return compiled.sub(replacement, subject, timeout=timeout)
        except TimeoutError as exc:
            raise RegexTimeout(str(exc)) from exc
    return compiled.sub(replacement, subject)
