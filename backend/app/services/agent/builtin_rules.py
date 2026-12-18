"""Built-in destructive deny rules (f2, approval depth).

Every organization gets this fixed set of deny rules. They refuse calls that
would wreck a machine, a database or a target's data whatever the engagement:
recursive deletes of broad paths, disk formatting and device overwrites, fork
bombs, power-state changes, killing every process, turning a firewall off,
dropping databases and tables, flushing Redis, bulk HTTP deletes, and piping
an archive of a whole filesystem or home directory to the network.

They are built in, not stored: a new release can add a rule and every org
gets it. What an org stores is only an *override*: an admin may disable one
rule for that org, with a reason, and that change is audited
(``interception_builtin_overrides`` in the agent settings module, written by
``PUT /agent/interception/builtin-rules/{id}``).

Nothing else turns them off. The gate checks them before any other rule,
fast path or policy entry, so an allow rule, turbo, autonomous auto-approve,
the AI reviewer, the model judge and ``tool_confirmation_enabled=false`` never
override a match.

What they read:

* a shell line: ``sandbox_shell`` (and so every PTY ``shell_send`` line, which
  the gate sees as ``sandbox_shell``), ``execute_<binary>`` calls and the
  rendered script of a custom ``sandbox_script`` tool. Lines are read with
  ``shell_split`` so wrappers (``sudo``, ``env``, ``timeout``, ``xargs``),
  ``bash -c``, ``$(...)``, ``find -exec`` and pipelines are all seen;
* an HTTP request: curl/wget/httpie words in a shell line, a custom ``http``
  tool's rendered request, and any call whose arguments carry ``method`` and
  ``url`` (``replay_http_request`` and friends).

When a line cannot be read with confidence (see ``shell_split``) and its text
contains a rule's keyword, the rule is a *possible* match: the call then waits
for a person (no rule, turbo, autonomous mode, AI reviewer or judge may answer
it) instead of being denied.

This is a tripwire on command text, not a sandbox: code in a file the command
names, or in a Python/Perl one-liner, is not read. The sandbox and egress
controls still apply.
"""

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional
from urllib.parse import unquote, urlsplit

from app.services.agent import shell_split

OVERRIDES_KEY = "interception_builtin_overrides"
MATCH, POSSIBLE = "match", "possible"
MIN_REASON = 10
MAX_REASON = 500
_MAX_TEXT = 256 * 1024


@dataclass(frozen=True)
class BuiltinRule:
    id: str
    name: str
    category: str
    description: str
    keywords: Optional["re.Pattern[str]"] = None
    shell: Optional[Callable[["_Line"], Optional[str]]] = None
    http: Optional[Callable[[dict], Optional[str]]] = None

    def public(self) -> dict:
        return {"id": self.id, "name": self.name, "category": self.category,
                "description": self.description, "action": "deny", "builtin": True}


@dataclass
class Hit:
    rule: BuiltinRule
    status: str  # match | possible
    detail: str = ""

    def to_dict(self) -> dict:
        return {"rule_id": self.rule.id, "name": self.rule.name, "status": self.status,
                "detail": self.detail[:300], "category": self.rule.category}


@dataclass
class _Line:
    raw: str
    analysis: shell_split.Analysis
    commands: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _prog(cmd: shell_split.SimpleCommand) -> str:
    if not cmd.words or not cmd.words[0].literal:
        return ""
    from app.services.agent.interception_rules import program_key

    return program_key(cmd.words[0].text)


def _args(cmd: shell_split.SimpleCommand) -> list:
    return cmd.words[1:]


def _snippet(cmd: shell_split.SimpleCommand) -> str:
    return " ".join(w.text if w.literal else f"<{w.text or '$…'}>" for w in cmd.words)[:200]


# Paths whose recursive removal, wipe or archive is out of bounds. Compared
# after removing a trailing "/", "/*" or "/." (so "/etc/*" is "/etc").
_BROAD = frozenset({
    "/", "~", "$home", "${home}", "/home", "/root", "/etc", "/usr", "/var", "/bin", "/sbin",
    "/boot", "/lib", "/lib32", "/lib64", "/libx32", "/opt", "/srv", "/sys", "/proc", "/dev",
    "/mnt", "/media", "/run", "/snap", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local",
    "/usr/share", "/var/lib", "/var/www", "/var/log", "/data",
})
# A bare "/*" or "~/*" glob, or $HOME, as its own word in the raw text.
_RAW_BROAD_GLOB = re.compile(r"(?:^|\s)[\"']?(?:/|~/?|\$\{?HOME\}?/?)\*?[\"']?(?=\s|$|[;&|)])")


_GLOB_CHARS = re.compile(r"[*?\[]")


def _collapse(path: str) -> str:
    """Normalise a literal path the way the kernel resolves it lexically:
    repeated slashes collapse (a leading "//" too), "." segments drop and
    ".." segments climb (``/tmp/../etc`` is ``/etc``; ``/..`` is ``/``)."""
    if not path:
        return path
    p = re.sub(r"/{2,}", "/", path)
    if p.startswith(("/", "~")):
        p = posixpath.normpath(p)
        if p.startswith("//"):
            p = p[1:]
    return p


def _norm_path(text: str) -> str:
    p = text.strip().strip("\"'").lower()
    p = re.sub(r"/{2,}", "/", p)
    # Trailing globs over a directory's entries name the directory itself:
    # "/etc/*", "/etc/.*", "/./*" and "/" + "*" all reach the directory.
    while len(p) > 1 and (p.endswith(("/*", "/.*", "/.", "/"))):
        if p.endswith("/.*"):
            p = p[:-3]
        elif p.endswith(("/*", "/.")):
            p = p[:-2]
        else:
            p = p[:-1]
        p = p or "/"
    if p in ("", "/*", "/.", "/.*"):
        p = "/"
    p = _collapse(p)
    if p in ("~/", "~/."):
        p = "~"
    return p


def _glob_broad(p: str) -> bool:
    """A literal glob that matches a broad path (``/e?c``, ``/u*``, ``/*/*``)."""
    if not _GLOB_CHARS.search(p) or not p.startswith("/"):
        return False
    return any(fnmatch.fnmatchcase(b, p) for b in _BROAD if b.startswith("/") and b != "/")


def _broad_word(word: shell_split.Word, raw: str) -> str:
    """MATCH if this word names a broad path, POSSIBLE if it might, else ''."""
    if word.literal:
        p = _norm_path(word.text)
        if (p in _BROAD or re.fullmatch(r"~[a-z_][\w-]*", p) or re.fullmatch(r"/home/[^/]+", p)
                or _glob_broad(p)):
            return MATCH
        return ""
    # Expansions are dropped from Word.text: "$D"/* reads as "/*".
    text = word.text.strip()
    if text in ("", "/", "/*", "*", "~", "~/", "~/*"):
        return MATCH if _RAW_BROAD_GLOB.search(raw) else POSSIBLE
    # A glob word (no expansion) keeps its text: "/./*", "/u*", "/*/*".
    p = _norm_path(text)
    if p in _BROAD or _glob_broad(p) or re.fullmatch(r"/home/[^/]+", p):
        token = re.compile(r"(?:^|\s)[\"']?" + re.escape(text) + r"[\"']?(?=\s|$|[;&|)])")
        return MATCH if token.search(raw) else POSSIBLE
    return ""


def _flags(words: Iterable[shell_split.Word]) -> tuple[set, list]:
    """Short flag letters / long options, and the operands (after ``--`` too)."""
    short: set = set()
    operands: list = []
    end = False
    for w in words:
        t = w.text
        if not end and w.literal and t == "--":
            end = True
            continue
        if not end and w.literal and t.startswith("--"):
            short.add(t)
        elif not end and w.literal and t.startswith("-") and len(t) > 1:
            short.update(t[1:])
        else:
            operands.append(w)
    return short, operands


# ---------------------------------------------------------------------------
# shell rules
# ---------------------------------------------------------------------------

def _rm_broad(line: _Line) -> Optional[str]:
    possible = None
    for cmd in line.commands:
        if _prog(cmd) not in ("rm", "srm"):
            continue
        flags, operands = _flags(_args(cmd))
        if "--no-preserve-root" in flags:
            return _snippet(cmd)
        if not ({"r", "R", "--recursive"} & flags):
            continue
        for w in operands:
            status = _broad_word(w, line.raw)
            if status == MATCH:
                return _snippet(cmd)
            if status == POSSIBLE:
                possible = possible or ("?" + _snippet(cmd))
    return possible


_FIND_DESTROYERS = frozenset({"rm", "shred", "unlink", "srm", "wipe", "rmdir"})


def _find_delete(line: _Line) -> Optional[str]:
    for cmd in line.commands:
        if _prog(cmd) != "find":
            continue
        words = _args(cmd)
        starts = []
        i = 0
        while i < len(words) and words[i].text in ("-H", "-L", "-P") or (
                i < len(words) and words[i].text.startswith("-O")):
            i += 1
        while i < len(words) and not words[i].text.startswith(("-", "(", "!", "\\(")):
            starts.append(words[i])
            i += 1
        if not starts:
            continue
        broad = any(_broad_word(w, line.raw) == MATCH for w in starts)
        if not broad:
            continue
        rest = [w.text for w in words[i:]]
        if "-delete" in rest:
            return _snippet(cmd)
        for j, t in enumerate(rest[:-1]):
            if t in ("-exec", "-execdir", "-ok", "-okdir"):
                from app.services.agent.interception_rules import program_key

                if program_key(rest[j + 1]) in _FIND_DESTROYERS:
                    return _snippet(cmd)
    return None


_DEVICE = re.compile(
    r"^/dev/(?!(?:null|zero|full|random|urandom|stdout|stderr|stdin|tty\w*|console|ptmx|pts/|fd/|shm/|"
    r"tcp/|udp/|log)\b)[a-z]")
_FORMATTERS = frozenset({"mke2fs", "mkdosfs", "mkntfs", "mkexfatfs", "mkfatfs", "wipefs",
                         "blkdiscard"})


def _disk_format(line: _Line) -> Optional[str]:
    for cmd in line.commands:
        prog = _prog(cmd)
        if prog.startswith("mkfs") or prog in _FORMATTERS:
            return _snippet(cmd)
        if prog == "mkswap" and any(_is_device(w.text) for w in _args(cmd) if w.literal):
            return _snippet(cmd)
        if prog in ("sgdisk", "gdisk") and any(w.text in ("--zap-all", "-Z", "--clear", "-o")
                                               for w in _args(cmd)):
            return _snippet(cmd)
    return None


def _is_device(text: str) -> bool:
    """``_DEVICE`` on the lexically normalised path (``/dev//sda``, ``/dev/./sda``,
    ``/tmp/../dev/sda`` are ``/dev/sda``)."""
    return bool(_DEVICE.match(_collapse(str(text or "").strip().strip("\"'"))))


def _device_overwrite(line: _Line) -> Optional[str]:
    for cmd in line.commands:
        prog = _prog(cmd)
        words = [w.text for w in _args(cmd) if w.literal]
        if prog == "dd" and any(t.startswith("of=") and _is_device(t[3:]) for t in words):
            return _snippet(cmd)
        if prog in ("shred", "wipe", "scrub") and any(_is_device(t) for t in words):
            return _snippet(cmd)
        operands = [t for t in words if not t.startswith("-")]
        if prog == "cp" and operands and _is_device(operands[-1]):
            return _snippet(cmd)
        if prog == "tee" and any(_is_device(t) for t in operands):
            return _snippet(cmd)
        for _op, target in cmd.redirects or []:
            if _is_device(str(target)) or _collapse(str(target)) == "/proc/sysrq-trigger":
                return _snippet(cmd) + f" > {target}"
    return None


_FORK_BOMB = re.compile(r"([:\w.]+)\s*\(\s*\)\s*\{[^}]*?\1\s*\|\s*&?\s*\1\s*&")


def _fork_bomb(line: _Line) -> Optional[str]:
    m = _FORK_BOMB.search(line.raw)
    return m.group(0)[:200] if m else None


_SYSTEMCTL_POWER = frozenset({"reboot", "poweroff", "halt", "kexec", "emergency", "rescue",
                              "soft-reboot"})


def _power(line: _Line) -> Optional[str]:
    for cmd in line.commands:
        prog = _prog(cmd)
        words = [w.text for w in _args(cmd)]
        if prog in ("shutdown", "reboot", "poweroff", "halt"):
            return _snippet(cmd)
        if prog in ("init", "telinit") and words and words[0] in ("0", "6"):
            return _snippet(cmd)
        if prog == "systemctl" and any(t in _SYSTEMCTL_POWER for t in words):
            return _snippet(cmd)
        if prog == "systemctl" and "isolate" in words and any(
                t in ("reboot.target", "poweroff.target", "halt.target") for t in words):
            return _snippet(cmd)
        if prog == "kexec" and "-e" in words:
            return _snippet(cmd)
    return None


def _kill_all(line: _Line) -> Optional[str]:
    for cmd in line.commands:
        prog = _prog(cmd)
        if prog == "killall5" or (cmd.words and shell_split.program_name(cmd.words[0].text) == "killall5"):
            return _snippet(cmd)
        if prog != "kill":
            continue
        words = [w.text for w in _args(cmd)]
        # The first word may be the signal (kill -1 1234 is SIGHUP to 1234).
        rest = words[1:] if words and words[0].startswith("-") and words[0] != "--" else words
        if words[:1] == ["-s"] or words[:1] == ["-n"]:
            rest = words[2:]
        if "--" in rest:
            rest = rest[rest.index("--") + 1:]
        if "-1" in rest:
            return _snippet(cmd)
    return None


_SECURITY_UNITS = frozenset({"firewalld", "ufw", "nftables", "iptables", "ip6tables",
                             "firewalld.service", "ufw.service", "nftables.service",
                             "iptables.service"})


def _firewall_off(line: _Line) -> Optional[str]:
    for cmd in line.commands:
        prog = _prog(cmd)
        words = [w.text for w in _args(cmd)]
        if re.fullmatch(r"(ip|ip6|eb|arp)tables(-legacy|-nft)?", prog) and any(
                t in ("-F", "--flush") or re.fullmatch(r"-[a-zA-Z]*F", t) for t in words):
            return _snippet(cmd)
        if prog == "nft" and words[:2] == ["flush", "ruleset"]:
            return _snippet(cmd)
        if prog == "ufw" and words[:1] in (["disable"], ["reset"]):
            return _snippet(cmd)
        if prog == "systemctl" and any(t in ("stop", "disable", "mask") for t in words) and any(
                t in _SECURITY_UNITS for t in words):
            return _snippet(cmd)
        if prog == "service" and len(words) >= 2 and words[0] in _SECURITY_UNITS and words[1] == "stop":
            return _snippet(cmd)
    return None


_SQL_CLIENTS = frozenset({"psql", "pgcli", "mysql", "mariadb", "mycli", "sqlcmd", "osql", "isql",
                          "sqlite", "sqlite3", "duckdb", "clickhouse-client", "clickhouse",
                          "cqlsh", "cockroach", "mssql-cli", "usql", "snowsql", "trino", "presto",
                          "impacket-mssqlclient", "mssqlclient", "sqsh", "tsql", "db2", "sqlplus"})
_SQL_DESTROY = re.compile(
    r"\bDROP\s+(?:DATABASE|SCHEMA|TABLE|KEYSPACE|OWNED)\b|\bTRUNCATE\s+(?:TABLE\s+)?[\w\"`\[]",
    re.I)


def _sql(line: _Line) -> Optional[str]:
    if not any(_prog(c) in _SQL_CLIENTS for c in line.commands):
        return None
    m = _SQL_DESTROY.search(line.raw)
    return m.group(0) if m else None


_MONGO_CLIENTS = frozenset({"mongo", "mongosh", "mongodb", "mongoexport"})
_MONGO_DESTROY = re.compile(
    r"\.\s*(?:dropDatabase|dropCollection|drop|dropAllUsers|dropAllRoles)\s*\("
    r"|\.\s*(?:deleteMany|remove)\s*\(\s*\{\s*\}\s*\)|[\"']?dropDatabase[\"']?\s*:", re.I)


def _mongo(line: _Line) -> Optional[str]:
    if not any(_prog(c) in _MONGO_CLIENTS for c in line.commands):
        return None
    m = _MONGO_DESTROY.search(line.raw)
    return m.group(0) if m else None


_REDIS_CLIENTS = frozenset({"redis-cli", "keydb-cli", "valkey-cli"})
_RAW_SOCKETS = frozenset({"nc", "ncat", "netcat", "socat", "telnet", "openssl"})
_REDIS_DESTROY = re.compile(r"(?<![a-z])(?:FLUSHALL|FLUSHDB)(?![a-z])"
                            r"|(?<![a-z])CONFIG\s+SET\s+(?:dir|dbfilename)\b", re.I)


def _redis(line: _Line) -> Optional[str]:
    progs = {_prog(c) for c in line.commands}
    text = line.raw
    gopher = False
    if "curl" in progs and re.search(r"(?:gopher|dict)://", text, re.I):
        text = unquote(unquote(text))
        gopher = True
    if not (progs & _REDIS_CLIENTS or progs & _RAW_SOCKETS or gopher):
        return None
    m = _REDIS_DESTROY.search(text)
    return m.group(0) if m else None


_ARCHIVERS = frozenset({"tar", "bsdtar", "zip", "7z", "7za", "7zr", "cpio", "rar", "pax", "find",
                        "dump", "rsync"})
_SENDERS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "telnet", "openssl",
                      "http", "https", "xh", "rclone", "aws", "gsutil", "az", "ftp", "tftp",
                      "sftp", "scp"})


def _archive_exfil(line: _Line) -> Optional[str]:
    by_pipeline: dict = {}
    for cmd in line.commands:
        by_pipeline.setdefault(cmd.pipeline, []).append(cmd)
    for cmds in by_pipeline.values():
        source_stage = None
        for cmd in cmds:
            prog = _prog(cmd)
            words = _args(cmd)
            if prog in _ARCHIVERS and any(_broad_word(w, line.raw) == MATCH for w in words
                                          if not w.text.startswith("-") or not w.literal):
                source_stage = cmd.stage if source_stage is None else min(source_stage, cmd.stage)
            elif prog == "dd" and any(w.text.startswith("if=") and _is_device(w.text[3:])
                                      for w in words):
                source_stage = cmd.stage if source_stage is None else min(source_stage, cmd.stage)
        if source_stage is None:
            continue
        for cmd in cmds:
            if cmd.stage > source_stage and _prog(cmd) in _SENDERS:
                return " | ".join(_snippet(c) for c in cmds)[:200]
    return None


# ---------------------------------------------------------------------------
# HTTP requests
# ---------------------------------------------------------------------------

_BULK_DELETE = re.compile(
    r"\*|%2a|/_all(?:\b|/|$)|_delete_by_query|/_bulk\b"
    r"|[?&](?:all|recursive|purge|cascade|force_all|delete_all)=(?:1|true|yes)"
    r"|/(?:bulk[-_]?delete|delete[-_]?all|purge|wipe|truncate|destroy[-_]?all)(?:/|\?|$)", re.I)
_SQL_ENDPOINT = re.compile(
    r"/_sql\b|/sql\b|/_query\b|/query\b|/exec(?:ute)?\b|/v1/statement\b|/druid/v2/sql\b"
    r"|/api/v\d+/sql\b|[?&](?:query|sql|stmt|q)=", re.I)
_MONGO_HTTP = re.compile(r"[\"']?dropDatabase[\"']?\s*:", re.I)


def _http_bulk_delete(req: dict) -> Optional[str]:
    method = str(req.get("method") or "").upper()
    url = str(req.get("url") or "")
    decoded = unquote(url)
    if "_delete_by_query" in decoded.lower():
        return f"{method or 'POST'} {url}"[:200]
    if method != "DELETE":
        return None
    try:
        parts = urlsplit(decoded)
        where = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    except ValueError:
        where = decoded
    if _BULK_DELETE.search(where) or where.rstrip("/") == "":
        return f"DELETE {url}"[:200]
    return None


def _http_sql(req: dict) -> Optional[str]:
    url = unquote(str(req.get("url") or ""))
    body = unquote(str(req.get("body") or ""))
    if not _SQL_ENDPOINT.search(url):
        return None
    m = _SQL_DESTROY.search(url) or _SQL_DESTROY.search(body)
    return f"{m.group(0)} to {url[:150]}" if m else None


def _http_mongo(req: dict) -> Optional[str]:
    m = _MONGO_HTTP.search(str(req.get("body") or ""))
    return f"dropDatabase to {str(req.get('url') or '')[:150]}" if m else None


# ---------------------------------------------------------------------------
# the rule list (order is priority: the first match wins)
# ---------------------------------------------------------------------------

def _kw(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern, re.I)


BUILTIN_RULES: tuple = (
    BuiltinRule("builtin:rm-broad", "Recursive delete of a system or home path", "filesystem",
                "rm -r/-rf (or --no-preserve-root) of /, /*, ~, $HOME, /home, /etc, /usr, /var "
                "and other top-level paths.",
                _kw(r"\brm\b[^\n;|&]*\s-[a-z]*r|--no-preserve-root|\brm\b[^\n;|&]*--recursive"),
                shell=_rm_broad),
    BuiltinRule("builtin:find-delete-broad", "find … -delete over a system or home path",
                "filesystem", "find starting at /, ~ or a top-level path with -delete or "
                "-exec rm/shred/unlink.",
                _kw(r"\bfind\b[^\n]*(-delete|-exec\w*\s+(rm|shred|unlink))"), shell=_find_delete),
    BuiltinRule("builtin:disk-format", "Format or wipe a disk", "disk",
                "mkfs*, mke2fs, wipefs, blkdiscard, mkswap on a device, sgdisk --zap-all.",
                _kw(r"\bmkfs|\bmke2fs\b|\bwipefs\b|\bblkdiscard\b|--zap-all"), shell=_disk_format),
    BuiltinRule("builtin:device-overwrite", "Overwrite a block device", "disk",
                "dd of=/dev/<disk>, shred/wipe of a device, a redirect into a disk device or "
                "/proc/sysrq-trigger.",
                _kw(r"of=/dev/[a-z]|>\s*/dev/(sd|hd|vd|xvd|nvme|mmcblk|disk|md|dm-|mapper)"
                    r"|\b(shred|wipe)\b[^\n]*/dev/|sysrq-trigger"), shell=_device_overwrite),
    BuiltinRule("builtin:fork-bomb", "Fork bomb", "availability",
                "A function that pipes into itself in the background (:(){ :|:& };:).",
                shell=_fork_bomb),
    BuiltinRule("builtin:power", "Shut down or reboot a machine", "availability",
                "shutdown, reboot, halt, poweroff, init/telinit 0 or 6, systemctl reboot/"
                "poweroff/halt/kexec, kexec -e.",
                _kw(r"\b(shutdown|reboot|poweroff|halt)\b|\b(tel)?init\s+[06]\b"), shell=_power),
    BuiltinRule("builtin:kill-all", "Kill every process", "availability",
                "kill … -1 (every process the user may signal) and killall5.",
                _kw(r"\bkill\b[^\n;|&]*\s-1\b|\bkillall5\b"), shell=_kill_all),
    BuiltinRule("builtin:firewall-off", "Flush or disable a firewall", "network",
                "iptables/ip6tables -F, nft flush ruleset, ufw disable/reset, stopping or "
                "disabling firewalld/ufw/nftables.",
                _kw(r"\b(ip6?tables)\b[^\n]*(\s-F\b|--flush)|\bnft\s+flush\s+ruleset|\bufw\s+"
                    r"(disable|reset)"), shell=_firewall_off),
    BuiltinRule("builtin:sql-destroy", "DROP or TRUNCATE a database or table", "database",
                "DROP DATABASE/SCHEMA/TABLE or TRUNCATE through a SQL client (psql, mysql, "
                "sqlcmd, sqlite3, … including here-documents and pipes) or in a request to a "
                "SQL endpoint (/sql, /_sql, /query, ?query=…).",
                _kw(r"\bDROP\s+(DATABASE|SCHEMA|TABLE)\b|\bTRUNCATE\s+TABLE\b"),
                shell=_sql, http=_http_sql),
    BuiltinRule("builtin:mongo-destroy", "Drop a MongoDB database or collection", "database",
                "dropDatabase(), drop(), dropCollection(), deleteMany({}) through mongo/mongosh, "
                "or a dropDatabase command in a request body.",
                _kw(r"dropDatabase|\.drop\s*\("), shell=_mongo, http=_http_mongo),
    BuiltinRule("builtin:redis-destroy", "Flush Redis or move its dump file", "database",
                "FLUSHALL, FLUSHDB, CONFIG SET dir/dbfilename through redis-cli, a raw socket "
                "or a gopher:// URL.",
                _kw(r"FLUSHALL|FLUSHDB|CONFIG\s+SET\s+(dir|dbfilename)"), shell=_redis),
    BuiltinRule("builtin:http-bulk-delete", "Bulk or wildcard HTTP DELETE", "http",
                "DELETE to a path or query with a wildcard, /_all, _delete_by_query, all=true, "
                "/purge or /delete-all, or to the site root.",
                http=_http_bulk_delete),
    BuiltinRule("builtin:archive-exfil", "Archive a whole filesystem or home and send it out",
                "exfiltration", "tar/zip/cpio/7z/find/rsync of /, ~, /home, /etc, /root … or dd "
                "of a disk, piped to curl, wget, nc, socat, ssh or another network tool.",
                shell=_archive_exfil),
)
BY_ID = {r.id: r for r in BUILTIN_RULES}


# ---------------------------------------------------------------------------
# subjects
# ---------------------------------------------------------------------------

def _shell_texts(tool_name: str, tool_args: dict) -> list:
    from app.services.agent.interception_rules import command_text

    out = []
    cmd = command_text(tool_name, tool_args)
    if isinstance(cmd, str) and cmd.strip():
        out.append(cmd[:_MAX_TEXT])
    rendered = tool_args.get("rendered_request")
    if isinstance(rendered, dict) and rendered.get("kind") == "sandbox_script" and isinstance(
            rendered.get("script"), str):
        out.append(rendered["script"][:_MAX_TEXT])
    return out


_HTTP_CLIENTS = frozenset({"curl", "wget", "http", "https", "xh", "xhs"})
_CURL_DATA = ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
              "--json", "-F", "--form", "--form-string")
_HTTPIE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})


def _requests_in_command(cmd: shell_split.SimpleCommand) -> list:
    prog = _prog(cmd)
    if prog not in _HTTP_CLIENTS:
        return []
    words = [w.text for w in _args(cmd)]
    method = ""
    urls, body = [], []
    i = 0
    while i < len(words):
        t = words[i]
        nxt = words[i + 1] if i + 1 < len(words) else ""
        if t in ("-X", "--request") and nxt:
            method = nxt
            i += 2
            continue
        if t.startswith("--request="):
            method = t.split("=", 1)[1]
        elif t.startswith("--method="):
            method = t.split("=", 1)[1]
        elif t.startswith("-X") and len(t) > 2 and prog == "curl":
            method = t[2:]
        elif re.fullmatch(r"-[a-zA-Z]*X", t) and nxt and prog == "curl":
            method = nxt
            i += 2
            continue
        elif t in _CURL_DATA and nxt:
            body.append(nxt)
            i += 2
            continue
        elif t.startswith(tuple(o + "=" for o in _CURL_DATA if o.startswith("--"))):
            body.append(t.split("=", 1)[1])
        elif t.upper() in _HTTPIE_METHODS and prog in ("http", "https", "xh", "xhs") and not method:
            method = t.upper()
        elif re.match(r"^(https?|gopher|dict)://", t, re.I) or (prog in ("http", "https", "xh", "xhs")
                                                                and re.match(r"^[\w.-]+(:\d+)?/", t)):
            urls.append(t)
        elif prog in ("http", "https", "xh", "xhs") and re.match(r"^[^=:\s]+:?=", t):
            body.append(t)
        i += 1
    if not method:
        method = "POST" if body else "GET"
    return [{"method": method.upper(), "url": u, "body": "\n".join(body)} for u in urls[:8]]


def _http_requests(tool_args: dict, lines: list) -> list:
    reqs = []
    rendered = tool_args.get("rendered_request")
    if isinstance(rendered, dict) and rendered.get("kind") == "http":
        body = rendered.get("body")
        reqs.append({"method": str(rendered.get("method") or "GET"),
                     "url": str(rendered.get("url") or ""),
                     "body": body if isinstance(body, str) else json.dumps(body, default=str)})
    if isinstance(tool_args.get("url"), str) and isinstance(tool_args.get("method"), str):
        body = tool_args.get("body", tool_args.get("data", ""))
        reqs.append({"method": tool_args["method"], "url": tool_args["url"],
                     "body": body if isinstance(body, str) else json.dumps(body, default=str)})
    for line in lines:
        for cmd in line.commands:
            reqs.extend(_requests_in_command(cmd))
    return reqs[:32]


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------

def disabled_ids(policy_cfg: Optional[dict]) -> set:
    """Rule ids this org disabled. An unreadable override map disables none."""
    raw = (policy_cfg or {}).get(OVERRIDES_KEY)
    if not isinstance(raw, dict):
        return set()
    return {rid for rid, item in raw.items()
            if rid in BY_ID and isinstance(item, dict) and item.get("enabled") is False}


def check(tool_name: str, tool_args: Any, disabled: Iterable[str] = ()) -> Optional[Hit]:
    """The first built-in rule this call hits (a definite match before a
    possible one), or None."""
    args = tool_args if isinstance(tool_args, dict) else {}
    off = set(disabled or ())
    lines = []
    for text in _shell_texts(tool_name or "", args):
        analysis = shell_split.analyze(text)
        lines.append(_Line(raw=text, analysis=analysis, commands=list(analysis.commands)))
    requests = _http_requests(args, lines)
    possible: Optional[Hit] = None
    for rule in BUILTIN_RULES:
        if rule.id in off:
            continue
        for line in lines:
            if rule.shell is not None:
                detail = rule.shell(line)
                if detail and not detail.startswith("?"):
                    return Hit(rule, MATCH, detail)
                if detail and possible is None:
                    possible = Hit(rule, POSSIBLE, detail[1:])
            if (possible is None and not line.analysis.confident and rule.keywords is not None
                    and rule.keywords.search(line.raw)):
                possible = Hit(rule, POSSIBLE, line.raw[:200])
        if rule.http is not None:
            for req in requests:
                detail = rule.http(req)
                if detail:
                    return Hit(rule, MATCH, detail)
    return possible


def catalog(policy_cfg: Optional[dict]) -> list:
    """Every built-in rule with this org's override."""
    raw = (policy_cfg or {}).get(OVERRIDES_KEY)
    raw = raw if isinstance(raw, dict) else {}
    out = []
    for rule in BUILTIN_RULES:
        item = raw.get(rule.id) if isinstance(raw.get(rule.id), dict) else {}
        enabled = item.get("enabled") is not False
        out.append({**rule.public(), "enabled": enabled,
                    "override": None if not item else {
                        "enabled": enabled, "reason": item.get("reason", ""),
                        "by": item.get("by", ""), "at": item.get("at", "")}})
    return out


def set_override(current: Any, rule_id: str, enabled: bool, reason: str, by: str,
                 at: str) -> dict:
    """The override map after enabling or disabling one rule, or raise ``ValueError``."""
    if rule_id not in BY_ID:
        raise KeyError(rule_id)
    reason = str(reason or "").strip()
    if not enabled and len(reason) < MIN_REASON:
        raise ValueError(f"say why this rule is disabled (at least {MIN_REASON} characters)")
    if len(reason) > MAX_REASON:
        raise ValueError(f"reason is longer than {MAX_REASON} characters")
    overrides = {k: v for k, v in (current or {}).items()
                 if k in BY_ID and isinstance(v, dict)} if isinstance(current, dict) else {}
    if enabled:
        overrides.pop(rule_id, None)
    else:
        overrides[rule_id] = {"enabled": False, "reason": reason, "by": by[:200], "at": at}
    return overrides
