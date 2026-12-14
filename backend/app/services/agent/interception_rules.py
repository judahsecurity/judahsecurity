"""Argument-aware interception rules and a deterministic risk score.

The per-org ``tool_confirmation_policy`` decides by tool name only. These
rules let an operator decide by what a call *does*:

* ``tool``   - the tool pattern alone (fnmatch, e.g. ``execute_sqlmap``)
* ``string`` - a substring of the call's canonical JSON arguments
* ``regex``  - a regular expression searched in the canonical arguments
* ``argv``   - an exact argv prefix of a single simple shell command, e.g.
  ``["git", "push"]`` (``sandbox_shell`` and ``execute_<binary>`` only)

Each rule has an action: ``allow`` (turn a confirm into auto), ``confirm``
(pause for an operator even if the policy says auto) or ``deny``.

Precedence: any matching ``deny`` wins. Otherwise the highest ``priority``
wins and, on a tie, ``confirm`` beats ``allow``. An ``allow`` rule never
lifts a confirmation that Rules of Engagement, a pilot, a login crawl or a
DELETE request demands (``confirmation_service.gate`` checks those first).

The argv matcher is deliberately strict, the same idea as ARTEX's argv
rules (independent implementation): it matches only one simple command.
Pipes, lists, redirections, ``VAR=`` prefix assignments, subshells,
background jobs, command or parameter substitution and wrapper programs
(``env``, ``sudo``, ``sh -c`` ...) never match. Flags are not skipped, so
``["git", "push"]`` covers ``git push --force`` but ``git -C /repo push``
matches nothing.
"""

from __future__ import annotations

import json
import re
import shlex
import uuid
from dataclasses import dataclass, field
from fnmatch import fnmatch, fnmatchcase
from typing import Any, Iterable, Optional

from app.services.agent import safe_regex

ACTIONS = ("allow", "confirm", "deny")
MATCH_TYPES = ("tool", "string", "regex", "argv")
MAX_PATTERN_LEN = 500
MAX_ARGV_TOKENS = 8
_MAX_SUBJECT = 64 * 1024

# Tools whose approval a person must always give: never derived into an
# "always allow" rule and never accepted by turbo mode.
NEVER_AUTO_TOOLS = frozenset({
    "request_delete_approval",
    "mcp_connect",
    "mcp_call",
    "add_engagement_credential",
    "run_custom_probe",
    "run_poc_python",
    "execute_masscan",
    "run_intruder_batch",
})
NEVER_AUTO_PREFIXES = ("execute_metasploit",)

_SHELL_META = re.compile(r"[|;&<>`\n\r]|\$\(|\$\{|\$[A-Za-z_]")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
WRAPPER_PROGRAMS = frozenset({
    "env", "sudo", "su", "doas", "nohup", "timeout", "nice", "ionice", "stdbuf",
    "xargs", "exec", "command", "builtin", "time", "watch", "strace", "chroot",
    "proxychains", "proxychains4", "torsocks", "busybox",
    "sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python3", "perl", "ruby", "node",
})


# Admin-registered custom tools all run through this one dispatcher; their
# policy key is ``custom:<name>`` (P8). Only an explicit admin policy entry
# may let one run unattended, never an allow rule or turbo.
CUSTOM_TOOL_DISPATCH = "custom_tool_call"


def never_auto(tool_name: str) -> bool:
    return tool_name in NEVER_AUTO_TOOLS or tool_name.startswith(NEVER_AUTO_PREFIXES)


def needs_person(tool_name: str) -> bool:
    """True if no allow rule or turbo may approve this tool."""
    name = str(tool_name or "")
    return never_auto(name) or name == CUSTOM_TOOL_DISPATCH or name.startswith("custom:")


_GLOB_META = re.compile(r"[*?\[]")


def _glob_may_match_prefix(pattern: str, prefix: str) -> bool:
    """Conservative: could fnmatch ``pattern`` match some name starting with ``prefix``?"""
    meta = _GLOB_META.search(pattern)
    if meta is None:
        return pattern.startswith(prefix)
    literal = pattern[:meta.start()]
    return literal.startswith(prefix) or prefix.startswith(literal)


def allow_pattern_hits_protected(tool_pattern: str) -> Optional[str]:
    """The protected tool an allow rule's tool pattern could match, or None."""
    pattern = str(tool_pattern or "")
    if not pattern or set(pattern) <= {"*", "?"}:
        return "*"
    for name in sorted(NEVER_AUTO_TOOLS | {CUSTOM_TOOL_DISPATCH}):
        if fnmatchcase(name, pattern):
            return name
    for prefix in (*NEVER_AUTO_PREFIXES, "custom:"):
        if _glob_may_match_prefix(pattern, prefix):
            return prefix + "*"
    return None


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


@dataclass
class InterceptionRule:
    id: str
    action: str
    match_type: str = "tool"
    tool: str = "*"
    pattern: Any = None  # str for string/regex, list[str] for argv
    priority: int = 0
    enabled: bool = True
    name: str = ""
    note: str = ""
    session_id: Optional[str] = None
    created_by: str = ""
    origin: str = "manual"  # manual | always_allow
    _regex: Any = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "action": self.action,
            "match_type": self.match_type, "tool": self.tool, "pattern": self.pattern,
            "priority": self.priority, "enabled": self.enabled, "note": self.note,
            "session_id": self.session_id, "created_by": self.created_by, "origin": self.origin,
        }


def validate_rule(data: dict) -> InterceptionRule:
    """Build a rule from untrusted input or raise ``ValueError``."""
    if not isinstance(data, dict):
        raise ValueError("rule must be an object")
    action = str(data.get("action") or "").strip().lower()
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {', '.join(ACTIONS)}")
    match_type = str(data.get("match_type") or "tool").strip().lower()
    if match_type not in MATCH_TYPES:
        raise ValueError(f"match_type must be one of {', '.join(MATCH_TYPES)}")
    tool = str(data.get("tool") or "*").strip() or "*"
    if len(tool) > 128:
        raise ValueError("tool pattern is too long")
    pattern = data.get("pattern")
    compiled = None
    if match_type == "tool":
        pattern = None
    elif match_type in ("string", "regex"):
        if not isinstance(pattern, str) or not pattern:
            raise ValueError(f"{match_type} rules need a non-empty pattern")
        if len(pattern) > MAX_PATTERN_LEN:
            raise ValueError(f"pattern is longer than {MAX_PATTERN_LEN} characters")
        if match_type == "regex":
            compiled = safe_regex.compile_pattern(pattern, "regex")
    else:  # argv
        if isinstance(pattern, str):
            try:
                pattern = json.loads(pattern)
            except ValueError as exc:
                raise ValueError("argv pattern must be a JSON array of strings") from exc
        if (not isinstance(pattern, list) or not 1 <= len(pattern) <= MAX_ARGV_TOKENS
                or not all(isinstance(t, str) and t and len(t) <= 200 for t in pattern)):
            raise ValueError(f"argv pattern must be 1 to {MAX_ARGV_TOKENS} non-empty strings")
    try:
        priority = int(data.get("priority") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("priority must be an integer") from exc
    if action == "allow":
        if match_type == "tool" and tool == "*":
            raise ValueError("an allow rule must name a tool or match its arguments")
        hit = allow_pattern_hits_protected(tool)
        if hit == "*":
            raise ValueError("an allow rule must name a tool, not a bare wildcard")
        if hit is not None:
            raise ValueError(f"an allow rule cannot cover '{hit}': it always needs a person's approval")
    return InterceptionRule(
        id=str(data.get("id") or uuid.uuid4().hex[:12]),
        action=action, match_type=match_type, tool=tool, pattern=pattern,
        priority=max(-1000, min(1000, priority)),
        enabled=bool(data.get("enabled", True)),
        name=str(data.get("name") or "")[:120], note=str(data.get("note") or "")[:500],
        session_id=(str(data["session_id"]) if data.get("session_id") else None),
        created_by=str(data.get("created_by") or "")[:200],
        origin=str(data.get("origin") or "manual")[:32],
        _regex=compiled,
    )


def canonical_args(tool_args: Optional[dict]) -> str:
    clean = {k: v for k, v in (tool_args or {}).items() if not str(k).startswith("_")}
    try:
        text = json.dumps(clean, sort_keys=True, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        text = str(clean)
    return text[:_MAX_SUBJECT]


def command_text(tool_name: str, tool_args: Optional[dict]) -> Optional[str]:
    """The shell command a call runs, for argv matching; None if it runs none."""
    args = tool_args or {}
    if tool_name == "sandbox_shell":
        cmd = args.get("command")
        return cmd if isinstance(cmd, str) else None
    if tool_name.startswith("execute_") and not tool_name.endswith("_help"):
        binary = tool_name[len("execute_"):]
        raw = args.get("args")
        if raw is None:
            return binary
        if not isinstance(raw, str):
            return None
        return f"{binary} {raw}".strip()
    return None


def simple_argv(command: Optional[str]) -> Optional[list[str]]:
    """Parse one simple command into argv, or None if it is anything else."""
    if not command or not isinstance(command, str):
        return None
    if _SHELL_META.search(command) or "(" in command or ")" in command:
        return None
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return None
    if not tokens or _ASSIGNMENT.match(tokens[0]):
        return None
    program = tokens[0].rsplit("/", 1)[-1]
    if program in WRAPPER_PROGRAMS:
        return None
    return tokens


def rule_matches(rule: InterceptionRule, tool_name: str, tool_args: Optional[dict]) -> bool:
    if not rule.enabled or not fnmatch(tool_name, rule.tool):
        return False
    if rule.match_type == "tool":
        return True
    if rule.match_type == "string":
        return str(rule.pattern) in canonical_args(tool_args)
    if rule.match_type == "regex":
        compiled = rule._regex or safe_regex.compile_pattern(str(rule.pattern), "regex")
        try:
            return safe_regex.search(compiled, canonical_args(tool_args)) is not None
        except safe_regex.RegexTimeout:
            # Fail closed: a deny/confirm rule that cannot finish holds the
            # call; an allow rule that cannot finish allows nothing.
            return rule.action != "allow"
    argv = simple_argv(command_text(tool_name, tool_args))
    if argv is None:
        return False
    want = list(rule.pattern or [])
    if not want or len(argv) < len(want):
        return False
    got = [argv[0].rsplit("/", 1)[-1], *argv[1:len(want)]]
    return got == want


_RANK = {"allow": 0, "confirm": 1, "deny": 2}


def evaluate(rules: Iterable[InterceptionRule], tool_name: str,
             tool_args: Optional[dict]) -> Optional[InterceptionRule]:
    """The rule that decides this call, or None if no rule matches."""
    best: Optional[InterceptionRule] = None
    for rule in rules:
        try:
            if not rule_matches(rule, tool_name, tool_args):
                continue
        except (re.error, ValueError):
            continue
        if rule.action == "deny":
            return rule
        if best is None or (rule.priority, _RANK[rule.action]) > (best.priority, _RANK[best.action]):
            best = rule
    return best


def derive_always_allow(tool_name: str, tool_args: Optional[dict]) -> dict:
    """A narrow allow rule from an approved call, or raise ``ValueError``.

    Shell calls become an argv rule over the program and its leading
    non-flag words (at most two), so "always allow ``git status``" does not
    allow ``git push``. Any other tool becomes a tool-only rule.
    """
    if needs_person(tool_name):
        raise ValueError(f"'{tool_name}' always needs a person's approval")
    argv = simple_argv(command_text(tool_name, tool_args))
    if argv is not None:
        prefix = [argv[0].rsplit("/", 1)[-1]]
        for token in argv[1:]:
            if token.startswith("-") or len(prefix) >= 2:
                break
            prefix.append(token)
        return {"action": "allow", "match_type": "argv", "tool": tool_name, "pattern": prefix,
                "origin": "always_allow", "name": f"Always allow {' '.join(prefix)}"}
    if command_text(tool_name, tool_args) is not None:
        raise ValueError("this command is not a single simple command, so no rule can be derived")
    return {"action": "allow", "match_type": "tool", "tool": tool_name,
            "origin": "always_allow", "name": f"Always allow {tool_name}"}


# ---------------------------------------------------------------------------
# Risk score
# ---------------------------------------------------------------------------

_DESTRUCTIVE = re.compile(
    r"\b(drop\s+table|truncate|delete\s+from|rm\s+-[a-z]*r[a-z]*|mkfs|shutdown|reboot|"
    r"xp_cmdshell|format\s+c:)\b"
    r"|(?<![\w-])--(os-shell|os-pwn|os-cmd|file-write|sql-shell)\b", re.I)
_STATE_METHOD = re.compile(r"\b(POST|PUT|PATCH|DELETE)\b")
_BROAD = re.compile(
    r"(/(?:[0-9]|1[0-9])\b(?![0-9.]))|(\*\.)|(-p-)|(--top-ports\s+[0-9]{4,})|"
    r"(--level[ =]?[45])|(--risk[ =]?3)|(-t\s*(?:[5-9][0-9]|[0-9]{3,})\b)|"
    r"(--rate[ =]?[0-9]{4,})|(-c\s*[0-9]{3,})")
_SECRET = re.compile(r"(password|passwd|secret|api[_-]?key|token|authorization|cookie)", re.I)

HIGH_RISK_TOOLS = frozenset({
    "execute_sqlmap", "run_intruder_batch", "run_custom_probe", "run_poc_python",
    "execute_masscan", "execute_llm_red_team", "mcp_call", "mcp_connect",
    "request_delete_approval", "test_credential_spray", "sandbox_shell",
})


def risk_score(tool_name: str, tool_args: Optional[dict]) -> dict:
    """A deterministic 0-100 risk estimate with the reasons behind it."""
    text = canonical_args(tool_args)
    factors: list[str] = []
    score = 10
    if tool_name in HIGH_RISK_TOOLS or tool_name.startswith(NEVER_AUTO_PREFIXES):
        score += 30
        factors.append("tool can change state or run arbitrary code")
    elif tool_name.startswith("execute_"):
        score += 10
        factors.append("active scanner")
    if _DESTRUCTIVE.search(text):
        score += 40
        factors.append("destructive verb in arguments")
    if _STATE_METHOD.search(text):
        score += 15
        factors.append("state-changing HTTP method")
    if _BROAD.search(text):
        score += 15
        factors.append("broad target range, depth or rate")
    if _SECRET.search(text):
        score += 5
        factors.append("carries credential material")
    command = command_text(tool_name, tool_args)
    if command is not None and simple_argv(command) is None:
        score += 10
        factors.append("compound shell command")
    score = max(0, min(100, score))
    level = "high" if score >= 60 else "medium" if score >= 35 else "low"
    return {"score": score, "level": level, "factors": factors}
