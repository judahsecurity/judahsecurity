"""Operator rules on tool arguments: allow, deny or ask, per organization.

The organization's agent settings may carry ``tool_rules``::

    [{"name": "no prod db", "action": "deny", "pattern": "db\\.prod\\.",
      "tools": ["execute_sqlmap", "sandbox_shell"], "priority": 10,
      "reminder": "Production database hosts are off limits."}]

* ``action``: ``deny`` refuses the call; ``ask`` sends it to a person (never
  auto-approved, never the AI reviewer); ``allow`` lets a call that the tool
  policy would confirm run without asking. ``allow`` never overrides the
  approvals that always need a person (deletes, scope requests, governance,
  login crawls, a bounded pilot).
* ``pattern``: a regular expression matched against the tool name, the
  serialized arguments and every nested string, URL-decoded up to three
  times (the same walk as ``tool_guard``).
* ``tools``: optional list of tool names the rule applies to (empty = all).
* ``priority``: lower runs first; the first matching rule decides.

A rule with an invalid pattern is skipped and logged; it never breaks the gate.

Idea from ARTEX's interception rules (github.com/BaaRai/ARTEX,
intercept/intercept.go); independent implementation.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

from app.services.agent.tool_guard import MAX_PATTERN_BYTES, MAX_RULES, candidate_texts

logger = logging.getLogger(__name__)

ACTIONS = ("allow", "deny", "ask")


@dataclass(frozen=True)
class OperatorRule:
    name: str
    action: str
    pattern: "re.Pattern[str]"
    tools: frozenset
    priority: int
    reminder: str = ""


@dataclass(frozen=True)
class RuleMatch:
    rule: OperatorRule
    match: str

    @property
    def message(self) -> str:
        if self.rule.reminder:
            return self.rule.reminder[:1000]
        verb = {"deny": "blocked", "ask": "sent for approval"}.get(self.rule.action, "allowed")
        return (f"Operator rule '{self.rule.name}' {verb} this call "
                f"(matched '{self.match[:80]}').")


def compile_operator_rules(raw: Any) -> List[OperatorRule]:
    rules: List[OperatorRule] = []
    for index, row in enumerate(raw if isinstance(raw, list) else []):
        if len(rules) >= MAX_RULES:
            break
        if not isinstance(row, dict) or row.get("enabled") is False:
            continue
        name = str(row.get("name") or f"rule-{index + 1}").strip()[:120]
        action = str(row.get("action") or "").strip().lower()
        pattern = row.get("pattern")
        if action not in ACTIONS or not isinstance(pattern, str) or not pattern.strip():
            logger.warning("operator rule %r skipped: needs action allow|deny|ask and a pattern", name)
            continue
        if len(pattern.encode("utf-8")) > MAX_PATTERN_BYTES:
            logger.warning("operator rule %r skipped: pattern too long", name)
            continue
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            logger.warning("operator rule %r skipped: invalid pattern (%s)", name, exc)
            continue
        tools = frozenset(str(t).strip() for t in (row.get("tools") or []) if str(t).strip())
        try:
            priority = int(row.get("priority", 100))
        except (TypeError, ValueError):
            priority = 100
        rules.append(OperatorRule(name=name, action=action, pattern=compiled, tools=tools,
                                  priority=priority, reminder=str(row.get("reminder") or "")))
    rules.sort(key=lambda r: (r.priority, r.name))
    return rules


def validate_rules(raw: Any) -> str:
    """"" when every rule is valid, else the first problem (for the settings API)."""
    if raw in (None, []):
        return ""
    if not isinstance(raw, list):
        return "must be a list of rules"
    if len(raw) > MAX_RULES:
        return f"at most {MAX_RULES} rules"
    for index, row in enumerate(raw):
        label = f"rule {index + 1}"
        if not isinstance(row, dict):
            return f"{label} must be an object"
        if str(row.get("action") or "").strip().lower() not in ACTIONS:
            return f"{label}: action must be allow, deny or ask"
        pattern = row.get("pattern")
        if not isinstance(pattern, str) or not pattern.strip():
            return f"{label}: pattern is required"
        if len(pattern.encode("utf-8")) > MAX_PATTERN_BYTES:
            return f"{label}: pattern is too long"
        try:
            re.compile(pattern)
        except re.error as exc:
            return f"{label}: invalid pattern ({exc})"
        tools = row.get("tools")
        if tools is not None and not isinstance(tools, list):
            return f"{label}: tools must be a list of tool names"
        if "priority" in row:
            try:
                int(row["priority"])
            except (TypeError, ValueError):
                return f"{label}: priority must be a number"
    return ""


_cache: Dict[str, List[OperatorRule]] = {}


def rules_for(policy: Dict[str, Any]) -> List[OperatorRule]:
    raw = (policy or {}).get("tool_rules")
    if not raw:
        return []
    key = hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode()).hexdigest()
    rules = _cache.get(key)
    if rules is None:
        rules = compile_operator_rules(raw)
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = rules
    return rules


def match(tool_name: str, tool_args: Any, rules: Sequence[OperatorRule]) -> Optional[RuleMatch]:
    """The first rule (by priority) that applies to this tool and matches."""
    applicable = [r for r in rules if not r.tools or tool_name in r.tools]
    if not applicable:
        return None
    texts = list(candidate_texts(tool_name, tool_args))
    for rule in applicable:
        for text in texts:
            found = rule.pattern.search(text)
            if found:
                return RuleMatch(rule=rule, match=found.group(0))
    return None


__all__ = ["OperatorRule", "RuleMatch", "compile_operator_rules", "rules_for", "match",
           "validate_rules"]
