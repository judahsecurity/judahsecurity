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

Argv rules (d1, T27) look at every simple command a shell line may run, as
found by ``shell_split.analyze``: lists, pipelines, command and process
substitution, here-documents fed to a shell, wrappers (``sudo``, ``env``,
``timeout``, ``xargs``, ``watch`` ...) and payloads (``bash -c``, ``eval``,
``find -exec``). Flags are not skipped, so ``["git", "push"]`` covers
``git push --force`` and ``sudo git push`` but ``git -C /repo push`` matches
nothing.

* A deny or confirm argv rule matches if any of those commands starts with
  its tokens. If the line cannot be read with confidence (a program built at
  run time, a script piped into a shell, a word that only expands at run
  time where the rule compares it ...) the rule is a *possible* match: a
  confirm rule then holds the call, and a deny rule holds it as a confirm.
* An allow argv rule matches only when the line was read with confidence
  and every command in it is covered by some allow argv rule for the tool.

"Always allow" (``derive_always_allow``) still derives only from a single
simple command, and never for a program on ``ALWAYS_ALLOW_DENYLIST``.
"""

from __future__ import annotations

import dataclasses
import functools
import json
import logging
import re
import shlex
import uuid
from dataclasses import dataclass, field
from fnmatch import fnmatch, fnmatchcase
from typing import Any, Iterable, Optional

from app.services.agent import safe_regex, shell_split

logger = logging.getLogger(__name__)

ACTIONS = ("allow", "confirm", "deny")
TIMEOUT_ACTIONS = ("deny",)
MIN_RULE_TIMEOUT_S = 10
MAX_RULE_TIMEOUT_S = 24 * 3600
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
    "set_finding_status",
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


# ---------------------------------------------------------------------------
# Always-allow denylist (d1, T28)
# ---------------------------------------------------------------------------

# Programs that no "always allow" may name: whatever flags follow, a prefix
# rule for one of them would approve running arbitrary code, moving data off
# the host, changing privileges or the system, or active attacks. Compared
# after ``program_key`` (basename, lower case, launcher extension and trailing
# version removed). Kept in code on purpose: no setting widens it.
ALWAYS_ALLOW_DENYLIST = frozenset("""
    sh bash zsh dash ksh mksh ash csh tcsh fish rbash pwsh powershell cmd
    python pypy ipython jupyter perl ruby irb node nodejs deno bun php lua luajit
    tclsh wish expect rscript julia java jshell groovy scala osascript cscript wscript
    awk gawk mawk nawk sed busybox toybox
    env sudo su doas pkexec runuser setpriv sg nohup timeout nice ionice stdbuf setsid
    chroot unshare nsenter systemd-run exec command builtin eval source watch xargs
    parallel find make gmake cmake ninja strace ltrace gdb flock taskset chrt unbuffer
    script tmux screen firejail bwrap proxychains torsocks vim vi nvim emacs nano ed
    less more man
    ssh scp sftp rsync socat nc ncat netcat telnet ftp tftp curl wget
    tar bsdtar zip unzip 7z 7za cpio unrar ar
    pip pipx uv uvx poetry pipenv conda mamba npm npx pnpm yarn bunx corepack gem
    bundle bundler rake cargo rustup go mvn gradle dotnet nuget composer apt apt-get
    aptitude dpkg yum dnf rpm zypper pacman apk brew snap flatpak nix
    git hg svn
    docker docker-compose podman nerdctl ctr crictl buildah kubectl helm kustomize
    minikube kind k3s oc ansible ansible-playbook terraform pulumi vagrant
    rm rmdir dd mkfs mkswap wipefs fdisk sfdisk parted shred truncate chmod chown chgrp
    chattr mv cp install ln tee kill pkill killall systemctl service iptables ip6tables
    nft ufw mount umount swapoff shutdown reboot poweroff halt init telinit crontab at
    insmod rmmod modprobe useradd userdel usermod passwd chpasswd visudo setcap capsh
    sqlite psql mysql mongo mongosh redis-cli
    nmap masscan zmap naabu rustscan unicornscan hping sqlmap sqlmapapi ghauri commix
    nuclei nikto wpscan joomscan droopescan xsstrike dalfox ffuf gobuster dirb dirbuster
    dirsearch wfuzz feroxbuster hydra medusa ncrack patator crowbar kerbrute
    crackmapexec netexec nxc responder evil-winrm metasploit msfconsole msfvenom msfdb
    searchsploit routersploit setoolkit bettercap ettercap arpspoof john hashcat
    aircrack-ng wifite reaver
""".split())
# Families matched by name prefix: every mkfs.* and msf* tool, impacket-*
# scripts, interpreter and orchestration variants.
ALWAYS_ALLOW_DENY_PREFIXES = ("mkfs", "msf", "impacket-", "ansible", "docker", "kube",
                              "python", "perl", "ruby", "node", "php", "terraform")
_LAUNCHER_EXT = (".exe", ".cmd", ".bat", ".ps1", ".py", ".pl", ".rb", ".sh", ".bash",
                 ".lua", ".php", ".js", ".jar")
_VERSION_SUFFIX = re.compile(r"(?<=[a-z])[-_]?[0-9][0-9.]*$")


def program_key(token: str) -> str:
    """A program word as the denylist compares it: ``/usr/bin/Python3.11`` -> ``python``."""
    name = shell_split.program_name(str(token or "")).strip().lower()
    if name.startswith("mkfs."):
        return "mkfs"
    for ext in _LAUNCHER_EXT:
        if name.endswith(ext) and len(name) > len(ext):
            name = name[:-len(ext)]
            break
    return _VERSION_SUFFIX.sub("", name) or name


def always_allow_denied(program: str) -> bool:
    """True if no always-allow rule may name this program."""
    key = program_key(program)
    return key in ALWAYS_ALLOW_DENYLIST or key.startswith(ALWAYS_ALLOW_DENY_PREFIXES)


def _always_allow_program(rule: "InterceptionRule") -> Optional[str]:
    """The denylisted program a stored always-allow rule covers, or None."""
    if rule.action != "allow" or rule.origin != "always_allow":
        return None
    if rule.match_type == "argv" and rule.pattern and always_allow_denied(rule.pattern[0]):
        return str(rule.pattern[0])
    tool = rule.tool or ""
    if tool.startswith("execute_") and always_allow_denied(tool[len("execute_"):]):
        return tool[len("execute_"):]
    return None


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
    # Confirm rules: how long the request may wait for a person, and what
    # happens then. Only "deny" exists: an unanswered request never runs.
    timeout_s: Optional[int] = None
    timeout_action: str = "deny"
    _regex: Any = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        out = {
            "id": self.id, "name": self.name, "action": self.action,
            "match_type": self.match_type, "tool": self.tool, "pattern": self.pattern,
            "priority": self.priority, "enabled": self.enabled, "note": self.note,
            "session_id": self.session_id, "created_by": self.created_by, "origin": self.origin,
        }
        if self.timeout_s is not None:
            out["timeout_s"] = self.timeout_s
            out["timeout_action"] = self.timeout_action
        return out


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
    timeout_s = data.get("timeout_s")
    timeout_action = str(data.get("timeout_action") or "deny").strip().lower()
    if timeout_s in (None, ""):
        timeout_s = None
    else:
        if action != "confirm":
            raise ValueError("timeout_s applies to confirm rules only")
        try:
            timeout_s = int(timeout_s)
        except (TypeError, ValueError) as exc:
            raise ValueError("timeout_s must be a whole number of seconds") from exc
        if not MIN_RULE_TIMEOUT_S <= timeout_s <= MAX_RULE_TIMEOUT_S:
            raise ValueError(f"timeout_s must be between {MIN_RULE_TIMEOUT_S} and {MAX_RULE_TIMEOUT_S}")
    if timeout_action not in TIMEOUT_ACTIONS:
        raise ValueError("timeout_action must be 'deny': an unanswered request is never allowed")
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
        timeout_s=timeout_s, timeout_action=timeout_action,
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


@functools.lru_cache(maxsize=256)
def _analyze_cached(command: str) -> shell_split.Analysis:
    return shell_split.analyze(command)


def shell_analysis(tool_name: str, tool_args: Optional[dict]) -> Optional[shell_split.Analysis]:
    """Every simple command the call may run, or None if it runs no shell command."""
    command = command_text(tool_name, tool_args)
    if command is None:
        return None
    return _analyze_cached(command)


NO_MATCH, POSSIBLE, MATCH = 0, 1, 2


def _prefix_status(cmd: shell_split.SimpleCommand, want: list[str]) -> int:
    words = cmd.words
    for i, token in enumerate(want):
        if i >= len(words):
            # A word that expands at run time may split into more words.
            return POSSIBLE if any(not w.literal for w in words) else NO_MATCH
        word = words[i]
        if not word.literal:
            return POSSIBLE
        got = shell_split.program_name(word.text) if i == 0 else word.text
        if got != token:
            return NO_MATCH
    return MATCH


def argv_status(rule: InterceptionRule, analysis: Optional[shell_split.Analysis]) -> int:
    """How a deny/confirm argv rule meets a shell line: no, possible or yes."""
    if analysis is None:
        return NO_MATCH
    want = list(rule.pattern or [])
    if not want:
        return NO_MATCH
    best = NO_MATCH
    for cmd in analysis.commands:
        status = _prefix_status(cmd, want)
        if status == MATCH:
            return MATCH
        best = max(best, status)
    if not analysis.confident:
        return POSSIBLE
    return best


def _argv_covers(rules: list[InterceptionRule], analysis: Optional[shell_split.Analysis]) -> bool:
    """True if the line was read with confidence and every command in it is
    matched exactly by one of these allow argv rules."""
    if analysis is None or not analysis.confident or not analysis.commands or not rules:
        return False
    for cmd in analysis.commands:
        if not any(_prefix_status(cmd, list(r.pattern or [])) == MATCH for r in rules):
            return False
    return True


def _tool_matches(rule: InterceptionRule, tool_name: str, aliases: Iterable[str] = ()) -> bool:
    return fnmatch(tool_name, rule.tool) or any(fnmatch(a, rule.tool) for a in aliases)


def rule_matches(rule: InterceptionRule, tool_name: str, tool_args: Optional[dict],
                 *, aliases: Iterable[str] = ()) -> bool:
    """Whether this one rule matches (a possible argv match counts for deny and
    confirm rules; an allow argv rule must cover every command by itself)."""
    if not rule.enabled or not _tool_matches(rule, tool_name, aliases):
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
    analysis = shell_analysis(tool_name, tool_args)
    if rule.action == "allow":
        return _argv_covers([rule], analysis)
    return argv_status(rule, analysis) != NO_MATCH


_RANK = {"allow": 0, "confirm": 1, "deny": 2}


def _as_possible(rule: InterceptionRule) -> InterceptionRule:
    """A deny argv rule that only possibly matches holds the call as a confirm."""
    return dataclasses.replace(
        rule, action="confirm",
        name=f"{rule.name or rule.id} (possible match: the command could not be fully read)")


def evaluate(rules: Iterable[InterceptionRule], tool_name: str,
             tool_args: Optional[dict], *, aliases: Iterable[str] = ()) -> Optional[InterceptionRule]:
    """The rule that decides this call, or None if no rule matches.

    ``aliases`` are other names the call answers to (``custom:<name>`` for a
    custom tool call)."""
    rules = list(rules)
    aliases = tuple(aliases)
    analysis = shell_analysis(tool_name, tool_args)
    allow_argv = [r for r in rules if r.enabled and r.action == "allow" and r.match_type == "argv"
                  and _tool_matches(r, tool_name, aliases) and _always_allow_program(r) is None]
    covered = _argv_covers(allow_argv, analysis)
    best: Optional[InterceptionRule] = None
    possible_deny: Optional[InterceptionRule] = None
    for rule in rules:
        stale = _always_allow_program(rule)
        if stale is not None:
            logger.warning("Ignoring always-allow rule %s: '%s' can no longer be always allowed",
                           rule.id, stale)
            continue
        try:
            if rule.match_type == "argv" and rule.enabled and _tool_matches(rule, tool_name, aliases):
                if rule.action == "allow":
                    if not covered or not any(_prefix_status(c, list(rule.pattern or [])) == MATCH
                                              for c in analysis.commands):
                        continue
                else:
                    status = argv_status(rule, analysis)
                    if status == NO_MATCH:
                        continue
                    if status == POSSIBLE and rule.action == "deny":
                        possible_deny = possible_deny or _as_possible(rule)
                        continue
            elif not rule_matches(rule, tool_name, tool_args, aliases=aliases):
                continue
        except (re.error, ValueError):
            continue
        if rule.action == "deny":
            return rule
        if best is None or (rule.priority, _RANK[rule.action]) > (best.priority, _RANK[best.action]):
            best = rule
    # A possible deny is never outranked by an allow rule.
    if possible_deny is not None and (best is None or best.action == "allow"):
        return possible_deny
    return best


def derive_always_allow(tool_name: str, tool_args: Optional[dict]) -> dict:
    """A narrow allow rule from an approved call, or raise ``ValueError``.

    Shell calls become an argv rule over the program and its leading
    non-flag words (at most two), so "always allow ``git status``" does not
    allow ``git push``. Any other tool becomes a tool-only rule.
    """
    if needs_person(tool_name):
        raise ValueError(f"'{tool_name}' always needs a person's approval")
    if tool_name.startswith("execute_") and always_allow_denied(tool_name[len("execute_"):]):
        raise ValueError(f"'{tool_name[len('execute_'):]}' cannot be always allowed: whatever its "
                         "arguments, it can run code, move data or attack a target")
    from app.services.agent.untrusted_code import KIND_LABELS, classify

    untrusted = classify(tool_name, tool_args)
    if untrusted:
        raise ValueError(f"this call {KIND_LABELS.get(untrusted[0].kind, untrusted[0].kind)} "
                         f"({untrusted[0].origin}): target-supplied code is approved one call "
                         "at a time")
    analysis = shell_analysis(tool_name, tool_args)
    for cmd in (analysis.commands if analysis is not None else []):
        if cmd.words and cmd.words[0].literal and always_allow_denied(cmd.words[0].text):
            raise ValueError(f"'{shell_split.program_name(cmd.words[0].text)}' cannot be always "
                             "allowed: whatever its arguments, it can run code, move data or "
                             "change the system")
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
    r"xp_cmdshell|format\s+c:|shred|wipefs)\b"
    r"|\bdd\b[^\n;|&]*\bof=/dev/"
    r"|(?<![\w-])--(os-shell|os-pwn|os-cmd|file-write|sql-shell)\b", re.I)
_STATE_METHOD = re.compile(r"\b(POST|PUT|PATCH|DELETE)\b")
_BROAD = re.compile(
    r"(/(?:[0-9]|1[0-9])\b(?![0-9.]))|(\*\.)|(-p-)|(--top-ports\s+[0-9]{4,})|"
    r"(--level[ =]?[45])|(--risk[ =]?3)|(-t\s*(?:[5-9][0-9]|[0-9]{3,})\b)|"
    r"(--rate[ =]?[0-9]{4,})|(-c\s*[0-9]{3,})")
_SECRET = re.compile(r"(password|passwd|secret|api[_-]?key|token|authorization|cookie)", re.I)

# d1 (T32) signals. "Any text" signals are searched in the command or script
# and in the canonical arguments (rendered request for custom tools); "shell"
# signals only in a shell command line, where their syntax means what it says.
_REVERSE_SHELL = re.compile(
    r"/dev/(tcp|udp)/"
    r"|\b(nc|ncat|netcat)\b[^\n;|&]*\s-[a-z]*[ec]\b"
    r"|\b(ba|z|k|da)?sh\s+-i\b[^\n;|]*>\s*&"
    r"|\bsocat\b[^\n;|&]*\b(exec|system):"
    r"|\bpty\.spawn\s*\("
    r"|\bos\.dup2\s*\("
    r"|\bmkfifo\b[^\n]*\b(nc|ncat|netcat|sh|bash)\b"
    r"|\bpowershell\b[^\n]*\bnet\.sockets\.tcpclient", re.I)
_DOWNLOAD_EXEC = re.compile(
    r"\b(curl|wget|fetch)\b[^\n;&]*\|\s*(sudo\s+)?(ba|z|k|da)?sh\b"
    r"|\b(curl|wget)\b[^\n;&]*\|\s*(sudo\s+)?(python[0-9.]*|perl|ruby|php|node)\b"
    r"|\b(ba|z|k|da)?sh\s+(-c\s+)?[\"']?(<\(|\$\(|`)\s*(curl|wget)\b"
    r"|\b(source|\.)\s+<\(\s*(curl|wget)\b"
    r"|\biex\b[^\n]*downloadstring", re.I)
_EXFIL = re.compile(
    r"\bcurl\b[^\n;|&]*\s(-d|--data[\w-]*|-F|--form[\w-]*|-T|--upload-file)(\s|=|@|$)"
    r"|\bwget\b[^\n;|&]*--post-(file|data)\b"
    r"|\bscp\b[^\n;|&]*\s[^\s:/]+:"
    r"|\brsync\b[^\n;|&]*\s[^\s:/]+:"
    r"|\bsftp\b|\bsocat\b"
    r"|\b(nc|ncat|netcat)\s+(-\S+\s+)*[\w.-]+\s+[0-9]{1,5}\b", re.I)
_SECRET_PATH = re.compile(
    r"/etc/(shadow|gshadow|sudoers|master\.passwd)\b"
    r"|\.ssh/|\bid_(rsa|dsa|ecdsa|ed25519)\b|\bauthorized_keys\b"
    r"|\.aws/(credentials|config)\b|\.kube/config\b|\.docker/config\.json"
    r"|\.git-credentials\b|\.netrc\b|\.pgpass\b|/proc/self/environ"
    r"|/var/run/secrets/kubernetes|(^|[\s/\"'=:])\.env\b", re.I)
_PRIVILEGE = re.compile(
    r"(^|[\s;&|(`])(sudo|su|doas|pkexec)(\s|$)"
    r"|\bchmod\s+(-\S+\s+)*(0?777|[2467][0-7]{3}|[ugoa]*\+[rwx]*s[rwx]*)\b"
    r"|\bsetcap\b|\bchown\s+(-\S+\s+)*root\b"
    r"|\busermod\b[^\n;|&]*\s(sudo|wheel|root)\b", re.I)
_TEE = re.compile(r"(^|[|;&]\s*)tee\b|\bdd\b[^\n;|&]*\bof=")
_SENSITIVE_TARGET = re.compile(
    r">>?\s*(/etc/|/root/|/boot/|~?/?[^\s]*\.(bashrc|profile|zshrc|bash_profile)\b|[^\s]*authorized_keys)"
    r"|\btee\s+(-a\s+)?(/etc/|/root/|[^\s]*authorized_keys)")

HIGH_RISK_TOOLS = frozenset({
    "execute_sqlmap", "run_intruder_batch", "run_custom_probe", "run_poc_python",
    "execute_masscan", "execute_llm_red_team", "mcp_call", "mcp_connect",
    "request_delete_approval", "test_credential_spray", "sandbox_shell",
})
_SCRIPT_KEYS = ("code", "script", "source")
_COMPOUND = re.compile(r"[;|\n`]|(?<![<>&])&(?![>&])|&&|\$\(|<\(|>\(")


def _writes_file(command: str) -> bool:
    """An output redirection to a file (not to an fd or /dev/null), tee or dd of=."""
    if _TEE.search(command):
        return True
    for m in re.finditer(r"(?<![<>&0-9])[0-9]*>>?(?!\()", command):
        rest = command[m.end():].lstrip(" \t")
        if rest.startswith("&") or rest.startswith("/dev/null") or not rest:
            continue
        return True
    return False


def _script_text(tool_name: str, tool_args: Optional[dict]) -> str:
    """Code a call runs that is not a shell line: a PoC or probe script, or a
    custom sandbox_script tool's rendered script."""
    args = tool_args or {}
    parts = [str(args[k]) for k in _SCRIPT_KEYS if isinstance(args.get(k), str)]
    rendered = args.get("rendered_request")
    if isinstance(rendered, dict) and isinstance(rendered.get("script"), str):
        parts.append(rendered["script"])
    return "\n".join(parts)[:_MAX_SUBJECT]


def risk_score(tool_name: str, tool_args: Optional[dict]) -> dict:
    """A deterministic 0-100 risk estimate with the reasons behind it.

    Levels: low < 30 <= medium < 60 <= high. A code-running tool starts at 40;
    one reverse-shell or download-and-execute signal makes any call high, and
    so does exfiltration, a secret path or a privilege change on a code-running
    tool."""
    text = canonical_args(tool_args)
    command = command_text(tool_name, tool_args)
    shell = command if isinstance(command, str) else ""
    anything = "\n".join(p for p in (shell, _script_text(tool_name, tool_args), text) if p)
    factors: list[str] = []
    score = 10

    def add(points: int, reason: str) -> None:
        nonlocal score
        score += points
        factors.append(reason)

    if tool_name in HIGH_RISK_TOOLS or tool_name.startswith(NEVER_AUTO_PREFIXES):
        add(30, "tool can change state or run arbitrary code")
    elif tool_name == CUSTOM_TOOL_DISPATCH:
        add(20, "admin-defined custom tool")
    elif tool_name.startswith("execute_"):
        add(10, "active scanner")
    if _DESTRUCTIVE.search(anything):
        add(40, "destructive verb in arguments")
    if _REVERSE_SHELL.search(anything):
        add(50, "reverse shell pattern")
    if _DOWNLOAD_EXEC.search(anything):
        add(50, "downloads and runs code")
    if shell and _EXFIL.search(shell):
        add(30, "possible data exfiltration (upload or raw socket)")
    if _SECRET_PATH.search(anything):
        add(30, "touches a secret or credential path")
    if shell and _PRIVILEGE.search(shell):
        add(30, "privilege change")
    if shell and _writes_file(shell):
        add(10, "writes files")
        if _SENSITIVE_TARGET.search(shell):
            add(20, "writes a system, credential or shell startup file")
    if _STATE_METHOD.search(text):
        add(15, "state-changing HTTP method")
    if _BROAD.search(text):
        add(15, "broad target range, depth or rate")
    if _SECRET.search(text):
        add(5, "carries credential material")
    if command is not None:
        if _COMPOUND.search(command):
            add(10, "compound shell command")
        if not _analyze_cached(command).confident:
            add(10, "shell command could not be fully read")
    score = max(0, min(100, score))
    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return {"score": score, "level": level, "factors": factors}
