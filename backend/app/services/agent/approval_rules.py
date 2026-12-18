"""Argument-level approval rules for the confirmation gate.

``tool_confirmation_policy`` decides by tool name only. An organization could
not say "confirm ``sandbox_shell`` only when it runs ``sqlmap``" or "deny a
``DELETE`` to ``/api/admin``" without confirming every call of the tool.
``tool_confirmation_rules`` is a list next to that map; each rule names a tool
(glob), one or more argument matchers, and a decision:

.. code-block:: json

    [{"id": "no-sqlmap", "tool": "sandbox_shell", "argv_prefix": ["sqlmap"],
      "decision": "confirm"},
     {"id": "admin-writes", "tool": "*", "method": ["DELETE", "PUT"],
      "url_regex": "/api/admin/", "decision": "deny"}]

Matchers (every one a rule names must match):

* ``argv_prefix``: 1 to 8 tokens. The call's command (``command``/``cmd``/
  ``script``, or ``execute_<binary>`` with its ``args`` string) must be a
  single simple command whose leading tokens equal the prefix; the first token
  is compared by basename (``/usr/bin/sqlmap`` is ``sqlmap``). Flags are
  ordinary tokens, so ``["git", "push"]`` covers ``git push --force`` but
  ``git -C /repo push`` matches nothing.
* ``method``: the call's ``method`` argument, case-insensitive. A call with no
  ``method`` argument does not match.
* ``url_regex``: searched in every URL of the call (``url``, ``target``,
  ``endpoint``, ``uri``, ``urls`` and URLs inside the command).

A command with pipes, ``;``, ``&&``, ``||``, redirections, background ``&``,
``$(...)``, backticks, a leading ``VAR=value`` or a wrapper program (``env``,
``sudo``, ``sh -c``, ``xargs``, ``timeout``, ...) is not a simple command. It
never matches an ``auto`` or ``confirm`` rule. If a ``deny`` rule with
``argv_prefix`` names the tool, such a command *may* match it, so the call is
sent to a person (``confirm``) instead of running or being refused.

Among matching rules ``deny`` wins over ``confirm`` over ``auto``; the first
rule in the list wins a tie. Rules without an argument matcher belong in
``tool_confirmation_policy`` and are rejected. Invalid rules are rejected when
settings are saved (``validate``); at gate time an invalid entry is skipped
and logged.

Idea from ARTEX's interception gate with argv-prefix rules
(github.com/BaaRai/ARTEX); independent implementation.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Any, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

DECISIONS = ("auto", "confirm", "deny")
_RANK = {"auto": 0, "confirm": 1, "deny": 2}
MAX_RULES = 100
MAX_PREFIX = 8
MAX_REGEX = 300
MAX_ID = 64
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_METHOD_RE = re.compile(r"^[A-Za-z]{1,16}$")
_COMMAND_KEYS = ("command", "cmd", "script")
_URL_KEYS = ("url", "target", "endpoint", "uri", "base_url", "request_url")
_URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>|;&)]+", re.I)
# Shell syntax that makes a command more than one simple command. Operators
# are found by a quote-aware tokenizer; substitution and newlines anywhere.
_SUBSTITUTION = re.compile(r"`|\$\(|[\n\r]")
_OPERATOR_CHARS = frozenset("();<>|&")
_WRAPPERS = frozenset({
    "env", "sudo", "doas", "sh", "bash", "zsh", "dash", "ksh", "xargs", "timeout",
    "nohup", "nice", "ionice", "stdbuf", "time", "command", "exec", "eval", "busybox",
    "su", "watch", "parallel", "script", "python", "python3", "perl", "ruby", "node",
})
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    tool: str
    decision: str
    argv_prefix: Tuple[str, ...] = ()
    methods: Tuple[str, ...] = ()
    url_regex: Optional[re.Pattern] = None


@dataclass
class RuleHit:
    """The rule that decides a call. ``may_match_deny``: an unparseable command
    under a deny rule; the decision is then ``confirm`` and must reach a person."""
    decision: str
    rule_id: str
    may_match_deny: bool = False
    matched: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"decision": self.decision, "rule": self.rule_id,
                "may_match_deny": self.may_match_deny, "matched": list(self.matched)}


# -- parsing -----------------------------------------------------------------

def parse_rule(raw: Any, index: int = 0) -> Rule:
    where = f"rule {index + 1}"
    if not isinstance(raw, dict):
        raise RuleError(f"{where}: must be an object")
    unknown = set(raw) - {"id", "tool", "decision", "argv_prefix", "method", "url_regex", "note"}
    if unknown:
        raise RuleError(f"{where}: unknown keys {sorted(unknown)}")
    rule_id = str(raw.get("id") or "").strip()
    if not _ID_RE.match(rule_id):
        raise RuleError(f"{where}: id must be 1-{MAX_ID} letters, digits, '_', '.', ':' or '-'")
    where = f"rule '{rule_id}'"
    tool = str(raw.get("tool") or "*").strip()
    if not tool or len(tool) > 128:
        raise RuleError(f"{where}: tool must be a tool name or glob")
    decision = str(raw.get("decision") or "").strip().lower()
    if decision not in DECISIONS:
        raise RuleError(f"{where}: decision must be one of {', '.join(DECISIONS)}")

    prefix: Tuple[str, ...] = ()
    if raw.get("argv_prefix") is not None:
        value = raw["argv_prefix"]
        if (not isinstance(value, list) or not 1 <= len(value) <= MAX_PREFIX
                or not all(isinstance(t, str) and t.strip() and t == t.strip() for t in value)):
            raise RuleError(f"{where}: argv_prefix must be a list of 1-{MAX_PREFIX} non-empty tokens")
        prefix = tuple(value)

    methods: Tuple[str, ...] = ()
    if raw.get("method") is not None:
        value = raw["method"]
        value = [value] if isinstance(value, str) else value
        if (not isinstance(value, list) or not value
                or not all(isinstance(m, str) and _METHOD_RE.match(m) for m in value)):
            raise RuleError(f"{where}: method must be an HTTP method or a list of them")
        methods = tuple(sorted({m.upper() for m in value}))

    pattern = None
    if raw.get("url_regex") is not None:
        value = raw["url_regex"]
        if not isinstance(value, str) or not value or len(value) > MAX_REGEX:
            raise RuleError(f"{where}: url_regex must be a non-empty string of at most {MAX_REGEX} characters")
        try:
            pattern = re.compile(value)
        except re.error as exc:
            raise RuleError(f"{where}: url_regex does not compile: {exc}") from exc

    if not (prefix or methods or pattern):
        raise RuleError(f"{where}: needs argv_prefix, method or url_regex "
                        "(tool-only decisions belong in tool_confirmation_policy)")
    return Rule(id=rule_id, tool=tool, decision=decision, argv_prefix=prefix,
                methods=methods, url_regex=pattern)


def validate(raw: Any) -> List[Rule]:
    """Parse a whole rule list, or raise RuleError naming the first problem."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RuleError("tool_confirmation_rules must be a list")
    if len(raw) > MAX_RULES:
        raise RuleError(f"at most {MAX_RULES} rules")
    rules = [parse_rule(item, i) for i, item in enumerate(raw)]
    seen = set()
    for rule in rules:
        if rule.id in seen:
            raise RuleError(f"rule id '{rule.id}' is used twice")
        seen.add(rule.id)
    return rules


def load(raw: Any) -> List[Rule]:
    """Gate-time parse: skip (and log) invalid entries instead of failing."""
    if not isinstance(raw, list):
        if raw not in (None, [], {}):
            logger.warning("tool_confirmation_rules ignored: not a list")
        return []
    rules = []
    for index, item in enumerate(raw[:MAX_RULES]):
        try:
            rules.append(parse_rule(item, index))
        except RuleError as exc:
            logger.warning("tool_confirmation_rules entry skipped: %s", exc)
    return rules


# -- call facts --------------------------------------------------------------

def command_of(tool_name: str, tool_args: Dict[str, Any]) -> Optional[str]:
    """The shell-like command a call runs, if any."""
    args = tool_args if isinstance(tool_args, dict) else {}
    for key in _COMMAND_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value
    if tool_name.startswith("execute_") and len(tool_name) > len("execute_"):
        binary = tool_name[len("execute_"):]
        extra = args.get("args")
        if isinstance(extra, list):
            extra = " ".join(shlex.quote(str(x)) for x in extra)
        return f"{binary} {extra}" if isinstance(extra, str) and extra.strip() else binary
    return None


def simple_argv(command: str) -> Optional[List[str]]:
    """argv of a single simple command, or None when it is anything more."""
    if not command or _SUBSTITUTION.search(command):
        return None
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        if any(token and set(token) <= _OPERATOR_CHARS for token in lexer):
            return None  # a quoted lone operator also lands here: conservative
        argv = shlex.split(command, posix=True)
    except ValueError:
        return None
    if not argv or _ASSIGNMENT.match(argv[0]):
        return None
    argv[0] = os.path.basename(argv[0])
    if argv[0] in _WRAPPERS:
        return None
    return argv


def urls_of(tool_args: Dict[str, Any], command: Optional[str]) -> List[str]:
    args = tool_args if isinstance(tool_args, dict) else {}
    out: List[str] = []
    for key in _URL_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            out.append(value.strip())
    listed = args.get("urls")
    for value in listed if isinstance(listed, list) else []:
        if isinstance(value, str) and value.strip():
            out.append(value.strip())
    if command:
        out += _URL_IN_TEXT.findall(command)
    return list(dict.fromkeys(out))


def method_of(tool_args: Dict[str, Any]) -> str:
    value = (tool_args or {}).get("method") if isinstance(tool_args, dict) else None
    return value.strip().upper() if isinstance(value, str) else ""


# -- evaluation --------------------------------------------------------------

def _match(rule: Rule, tool_name: str, tool_args: Dict[str, Any]) -> Tuple[str, List[str]]:
    """("yes" | "no" | "maybe", what matched). "maybe" only for argv on a complex command."""
    if not (rule.tool == tool_name or fnmatch(tool_name, rule.tool)):
        return "no", []
    matched = [f"tool={rule.tool}"]
    command = command_of(tool_name, tool_args)
    maybe = False
    if rule.argv_prefix:
        if command is None:
            return "no", []
        argv = simple_argv(command)
        if argv is None:
            maybe = True
        elif tuple(argv[:len(rule.argv_prefix)]) != rule.argv_prefix:
            return "no", []
        else:
            matched.append("argv_prefix=" + " ".join(rule.argv_prefix))
    if rule.methods:
        method = method_of(tool_args)
        if method not in rule.methods:
            return "no", []
        matched.append(f"method={method}")
    if rule.url_regex is not None:
        hits = [u for u in urls_of(tool_args, command) if rule.url_regex.search(u)]
        if not hits:
            return "no", []
        matched.append("url_regex")
    return ("maybe" if maybe else "yes"), matched


def evaluate(rules: Iterable[Rule], tool_name: str, tool_args: Dict[str, Any]) -> Optional[RuleHit]:
    """The deciding rule for a call, or None when no rule applies."""
    best: Optional[RuleHit] = None
    for rule in rules:
        outcome, matched = _match(rule, tool_name, tool_args or {})
        if outcome == "no":
            continue
        if outcome == "maybe":
            if rule.decision != "deny":
                continue  # a complex command never matches auto/confirm
            hit = RuleHit("confirm", rule.id, may_match_deny=True,
                          matched=matched + ["command is not a simple command"])
        else:
            hit = RuleHit(rule.decision, rule.id, matched=matched)
        if best is None or _rank(hit) > _rank(best):
            best = hit
    return best


def _rank(hit: RuleHit) -> int:
    # A certain deny outranks a "may match" confirm, which outranks a plain confirm.
    if hit.may_match_deny:
        return _RANK["confirm"] * 2 + 1
    return _RANK[hit.decision] * 2


def stricter(policy_decision: str, rule_decision: str) -> str:
    return rule_decision if _RANK.get(rule_decision, 0) > _RANK.get(policy_decision, 0) else policy_decision


def preview(raw_rules: Any, tool_name: str, tool_args: Dict[str, Any]) -> Dict[str, Any]:
    """What the rules say about a sample call (for the settings page)."""
    rules = validate(raw_rules)
    hit = evaluate(rules, tool_name, tool_args or {})
    command = command_of(tool_name, tool_args or {})
    return {
        "tool": tool_name,
        "command": command,
        "simple_command": None if command is None else simple_argv(command) is not None,
        "method": method_of(tool_args or {}) or None,
        "urls": urls_of(tool_args or {}, command),
        "hit": hit.to_dict() if hit else None,
    }


# -- "always allow" from a pending approval ----------------------------------------

# Programs an always-allow rule may never name. With their flags left open they
# run arbitrary code, reach other hosts freely, or do damage no prefix bounds:
# shells and interpreters, launchers and wrappers, package managers and build
# tools, remote and file-transfer tools, orchestration, destructive system
# tools, and the attack tools a person must always see. Owned by code on
# purpose: there is no setting that shrinks it. nmap and ffuf are left off on
# purpose because orgs approve them constantly; an always-allow rule for
# them covers every flag, including nmap --script and file output.
ALWAYS_ALLOW_DENYLIST = frozenset("""
sh bash zsh dash ksh fish csh tcsh ash mksh pwsh powershell python pypy ipython perl ruby irb
node deno bun php lua luajit rscript tclsh expect awk gawk mawk nawk sed jshell osascript
env command builtin exec eval source nohup timeout nice ionice stdbuf setsid chroot unshare
nsenter systemd-run su sudo doas pkexec runuser watch busybox toybox xargs parallel make find
script ssh scp sftp rsync socat ncat nc netcat strace ltrace gdb unbuffer rlwrap proxychains
torsocks tar zip unzip vim vi nvim emacs less more man tmux screen tee
npm npx pnpm yarn pip pipx uv uvx poetry conda composer gem bundle cargo go mvn gradle dotnet
apt apt-get dpkg dnf yum rpm apk brew snap git
docker docker-compose podman kubectl helm ansible ansible-playbook terraform vagrant
rm dd mkfs mkswap wipefs fdisk parted shred truncate chmod chown chattr kill pkill killall
systemctl service iptables ip6tables nft ufw mount umount shutdown reboot poweroff halt crontab
insmod rmmod modprobe
sqlmap msfconsole msfvenom metasploit masscan hydra medusa ncrack crackmapexec netexec
""".split())

# How many leading tokens name the program and its subcommand ("amass enum").
# Programs not listed take one token.
_ARITY = {"amass": 2, "gobuster": 2, "openssl": 2, "aws": 3, "gcloud": 3, "az": 3, "gh": 3}
_SCRIPT_EXT = re.compile(r"\.(exe|cmd|bat|ps1|py|pl|rb|sh|bash|lua|php|js)$")
_VERSION_TAIL = re.compile(r"[0-9.]+$")


def program_name(token: str) -> str:
    """Basename, lower case, without a script extension or trailing version."""
    name = os.path.basename(token).lower()
    if name.startswith("mkfs."):
        return "mkfs"
    name = _SCRIPT_EXT.sub("", name)
    trimmed = _VERSION_TAIL.sub("", name)
    return trimmed or name


def always_allow_prefix(tool_name: str, tool_args: Dict[str, Any]) -> List[str]:
    """The argv prefix an always-allow rule for this call would name.

    Raises RuleError when the call is not a single simple command or names a
    program that may never be always allowed.
    """
    from app.services.agent.approval_reviewer import NEVER_AI_TOOLS

    if tool_name in NEVER_AI_TOOLS or tool_name.startswith("execute_metasploit"):
        raise RuleError(f"'{tool_name}' always needs a person; it cannot be always allowed")
    command = command_of(tool_name, tool_args or {})
    if command is None:
        raise RuleError("always allow applies to commands only; this call runs no command")
    argv = simple_argv(command)
    if argv is None:
        raise RuleError("this is not a single simple command (it has pipes, chaining, "
                        "substitution or a wrapper); write a rule by hand instead")
    raw_program = shlex.split(command, posix=True)[0]
    if ("/" in raw_program and not raw_program.startswith("/")) or _SCRIPT_EXT.search(argv[0].lower()):
        raise RuleError(f"'{raw_program}' runs a local script, which can do anything, so it "
                        "cannot be always allowed")
    program = program_name(argv[0])
    if program in ALWAYS_ALLOW_DENYLIST:
        raise RuleError(f"'{argv[0]}' can run arbitrary code or cause damage whatever its "
                        "arguments, so it cannot be always allowed")
    size = min(_ARITY.get(program, 1), len(argv), MAX_PREFIX)
    prefix = [argv[0]]
    for token in argv[1:size]:
        if token.startswith("-"):
            break
        prefix.append(token)
    return prefix


def always_allow_rule(raw_rules: Any, tool_name: str, tool_args: Dict[str, Any], *,
                      note: str = "") -> Tuple[Dict[str, Any], bool]:
    """An ``auto`` rule for this call's prefix, and whether it is new.

    Returns the existing rule when one already allows the same tool and
    prefix. The rule only relaxes ``confirm``: any deny rule or deny policy,
    and every hard rule in the gate, still win over it.
    """
    existing = validate(raw_rules)
    prefix = always_allow_prefix(tool_name, tool_args)
    for rule, raw in zip(existing, raw_rules or []):
        if rule.decision == "auto" and rule.tool == tool_name and list(rule.argv_prefix) == prefix:
            return dict(raw), False
    if len(existing) >= MAX_RULES:
        raise RuleError(f"there are already {MAX_RULES} rules; remove one first")
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", "-".join(prefix)).strip("-.") or "cmd"
    base = f"always-allow-{slug}"[:MAX_ID - 4].rstrip("-.")
    taken = {rule.id for rule in existing}
    rule_id, n = base, 2
    while rule_id in taken:
        rule_id, n = f"{base}-{n}", n + 1
    rule = {"id": rule_id, "tool": tool_name, "argv_prefix": prefix, "decision": "auto"}
    if note:
        rule["note"] = note[:200]
    parse_rule(rule, len(existing))  # never store a rule that would not load
    return rule, True
