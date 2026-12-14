"""A conservative shell splitter for argv interception rules (parity T27).

``analyze(command)`` lists every simple command a POSIX/Bash command line may
run, so an argv rule such as deny ``["rm"]`` also meets ``true; rm -rf x``,
``sudo rm x``, ``bash -c 'rm x'``, ``$(rm x)``, ``find . -exec rm {} ;`` and the
like. It is not a full shell parser. It is built to err on one side: when it
cannot tell what may run (a program name built at run time, a script read from
a pipe or a file, a construct it does not model, a payload nested too deeply,
input past its limits) it reports ``confident=False``. The rule matcher then
treats deny/confirm rules as a *possible* match and never lets an allow rule
decide.

What it models:

* lists and pipelines: ``;`` ``&`` ``&&`` ``||`` ``|`` ``|&``, newlines, ``( )``
  subshells, ``{ }`` groups and the reserved words of ``if/while/until/for``;
* quoting: single, double, ``$'...'`` and backslash escapes, line
  continuations;
* command substitution ``$(...)`` and backticks, arithmetic ``$((...))``,
  process substitution ``<(...)``/``>(...)``, also inside double quotes and
  unquoted here-documents; each body is analyzed as a nested script;
* redirections (their file words are not argv words), here-strings and
  here-documents; a shell that reads its script from a literal here-document
  or here-string has that script analyzed, from a pipe or a file it is
  unknown;
* wrappers: ``VAR=value`` prefixes and ``sudo doas su env nice ionice nohup
  timeout stdbuf watch xargs time command exec builtin setsid chroot flock
  strace ltrace unbuffer proxychains torsocks busybox runuser pkexec ssh
  parallel``. The wrapper itself is a command too (a rule on ``sudo`` still
  matches), and so is the command it runs. A wrapper option this module does
  not know may take a value, so every later word is then tried as the
  program;
* payloads run by a shell: ``sh|bash|zsh|dash|ksh -c '<script>'``, ``eval``,
  ``su -c``, ``env -S``, ``watch`` and ``ssh`` remote commands, ``flock -c``
  and ``find ... -exec/-execdir/-ok/-okdir ... ;``.

Documented limits (not analyzed, and not marked unknown): code run by a
non-shell interpreter (``python -c``, ``perl -e``, ``awk 'system()'``),
aliases and functions defined earlier in the same line, and programs that run
commands from their own config files (``make``, ``git`` hooks). The
always-allow denylist (``interception_rules.ALWAYS_ALLOW_DENYLIST``) keeps
those programs out of allow rules instead.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

MAX_INPUT = 64 * 1024
MAX_DEPTH = 4
MAX_COMMANDS = 400
MAX_WRAPPER_CANDIDATES = 8

SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "rbash", "busybox-sh"})
_RESERVED_PREFIX = frozenset({"!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done",
                              "while", "until", "coproc"})
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=")
_UNMODELLED = frozenset({"case", "esac", "select", "function", "alias", "source", ".",
                         "trap", "mapfile", "readarray"})
_GLOB_CHARS = set("*?[")


@dataclass
class Word:
    text: str
    literal: bool = True  # False: holds an expansion or a glob, so its value is known only at run time
    assign_like: bool = False  # starts with an unquoted NAME= (a prefix assignment)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return self.text if self.literal else f"<{self.text}>"


@dataclass
class SimpleCommand:
    words: list[Word]
    # n3 (T59): where the command sits. Commands of one pipeline share a
    # ``pipeline`` id; ``stage`` counts from 0 and ``piped_in`` is true when
    # its stdin is the previous stage's output. A wrapped command (``sudo
    # sh``) keeps the position of its wrapper. ``redirects`` lists literal
    # output redirections as (operator, target), e.g. (">", "out.sh").
    pipeline: int = 0
    stage: int = 0
    piped_in: bool = False
    redirects: list = field(default_factory=list)

    @property
    def argv(self) -> list[str]:
        return [w.text for w in self.words]


@dataclass
class Analysis:
    commands: list[SimpleCommand] = field(default_factory=list)
    confident: bool = True
    reasons: list[str] = field(default_factory=list)

    def unsure(self, reason: str) -> None:
        self.confident = False
        if reason not in self.reasons and len(self.reasons) < 10:
            self.reasons.append(reason)

    def add(self, words: list[Word], position: Optional[dict] = None) -> None:
        if len(self.commands) >= MAX_COMMANDS:
            self.unsure("too many commands")
            return
        self.commands.append(SimpleCommand(list(words), **(position or {})))


def program_name(token: str) -> str:
    """Basename of a program word (``/usr/bin/rm`` -> ``rm``)."""
    return str(token or "").rsplit("/", 1)[-1]


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

_OPERATORS = ("&&", "||", "|&", ";;", ";", "&", "|", "\n", "(", ")")
_ANSI_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "a": "\a",
                 "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v", "0": "\0"}


@dataclass
class _Token:
    kind: str  # word | op | redir
    value: str
    word: Optional[Word] = None
    heredoc: Optional[dict] = None


class _Lexer:
    """Turns a command line into words, operators and redirections.

    Substitution bodies are collected into ``self.nested`` (script text plus
    whether the text is literal) and analyzed by the caller."""

    def __init__(self, text: str, analysis: Analysis):
        self.s = text
        self.i = 0
        self.a = analysis
        self.nested: list[str] = []
        self.pending_heredocs: list[dict] = []

    # -- helpers --------------------------------------------------------

    def _peek(self, n: int = 0) -> str:
        j = self.i + n
        return self.s[j] if j < len(self.s) else ""

    def _balanced(self, start: int, open_ch: str = "(", close_ch: str = ")") -> Optional[int]:
        """Index just after the ``close_ch`` matching an already consumed
        ``open_ch`` at ``start``; quotes are skipped. None if unbalanced."""
        depth = 1
        j = start
        n = len(self.s)
        while j < n:
            c = self.s[j]
            if c == "\\":
                j += 2
                continue
            if c == "'":
                k = self.s.find("'", j + 1)
                if k < 0:
                    return None
                j = k + 1
                continue
            if c == '"':
                j += 1
                while j < n and self.s[j] != '"':
                    j += 2 if self.s[j] == "\\" else 1
                j += 1
                continue
            if c == "`":
                k = self.s.find("`", j + 1)
                if k < 0:
                    return None
                j = k + 1
                continue
            if c == open_ch:
                depth += 1
            elif c == close_ch:
                depth -= 1
                if depth == 0:
                    return j + 1
            j += 1
        return None

    def _substitution(self) -> bool:
        """At ``$(``, ``$((``, ``<(`` or ``>(``: consume it and queue its body."""
        start = self.i + 2
        end = self._balanced(start)
        if end is None:
            self.a.unsure("unbalanced substitution")
            self.i = len(self.s)
            return False
        body = self.s[start:end - 1]
        if self.s.startswith("$((", self.i) and body.startswith("(") and body.endswith(")"):
            # $(( arithmetic )): not a command, but may still hold $(...) or `...`.
            _scan_expansions(body[1:-1], self.a, self.nested)
        else:
            self.nested.append(body)
        self.i = end
        return True

    def _backtick(self) -> None:
        j = self.i + 1
        out = []
        while j < len(self.s) and self.s[j] != "`":
            if self.s[j] == "\\" and j + 1 < len(self.s) and self.s[j + 1] in "`\\$":
                out.append(self.s[j + 1])
                j += 2
                continue
            out.append(self.s[j])
            j += 1
        if j >= len(self.s):
            self.a.unsure("unterminated backtick")
            self.i = len(self.s)
            return
        self.nested.append("".join(out))
        self.i = j + 1

    def _parameter(self) -> None:
        """At ``$``: consume a parameter expansion (``$x``, ``${...}``, ``$1``)."""
        nxt = self._peek(1)
        if nxt == "{":
            end = self._balanced(self.i + 2, "{", "}")
            if end is None:
                self.a.unsure("unbalanced parameter expansion")
                self.i = len(self.s)
                return
            inner = self.s[self.i + 2:end - 1]
            if "$(" in inner or "`" in inner:
                self.a.unsure("command substitution inside a parameter expansion")
            self.i = end
            return
        j = self.i + 1
        if j < len(self.s) and (self.s[j].isalnum() or self.s[j] == "_"):
            while j < len(self.s) and (self.s[j].isalnum() or self.s[j] == "_"):
                j += 1
        elif j < len(self.s) and self.s[j] in "@*#?$!-":
            j += 1
        self.i = j

    # -- main loop ------------------------------------------------------

    def tokens(self) -> list[_Token]:
        out: list[_Token] = []
        s = self.s
        n = len(s)
        while self.i < n:
            c = s[self.i]
            if c == "\\" and self._peek(1) == "\n":
                self.i += 2
                continue
            if c in " \t\r":
                self.i += 1
                continue
            if c == "#":
                while self.i < n and s[self.i] != "\n":
                    self.i += 1
                continue
            if c == "\n":
                out.append(_Token("op", "\n"))
                self.i += 1
                if self.pending_heredocs:
                    self._read_heredoc_bodies()
                continue
            # Redirections, optionally with a leading fd number (2>, 2>&1).
            j = self.i
            while j < n and s[j].isdigit():
                j += 1
            if j < n and s[j] in "<>" and not (j + 1 < n and s[j + 1] == "("):
                tok = self._redirection(j)
                if tok is not None:
                    out.append(tok)
                continue
            if c == "&" and self._peek(1) == ">":
                self.i += 1
                tok = self._redirection(self.i)
                if tok is not None:
                    out.append(tok)
                continue
            if c in "<>" and self._peek(1) == "(":
                if self._substitution():
                    out.append(_Token("word", "", Word("<procsub>", literal=False)))
                continue
            op = next((o for o in _OPERATORS if s.startswith(o, self.i)), None)
            if op is not None:
                out.append(_Token("op", op))
                self.i += len(op)
                continue
            word = self._word()
            if word is not None:
                out.append(_Token("word", word.text, word))
        if self.pending_heredocs:
            self.a.unsure("here-document without a body")
        return out

    def _redirection(self, at: int) -> Optional[_Token]:
        s = self.s
        n = len(s)
        j = at
        op = s[j]
        j += 1
        if op == "<" and s.startswith("<<", at):
            if s.startswith("<<<", at):
                self.i = at + 3
                word = self._word_after_space()
                return _Token("redir", "<<<", word)
            j = at + 2
            strip = False
            if j < n and s[j] == "-":
                strip = True
                j += 1
            self.i = j
            delim_word = self._word_after_space()
            if delim_word is None:
                self.a.unsure("here-document without a delimiter")
                return None
            raw = self.s[j:self.i]
            quoted = any(q in raw for q in "'\"\\")
            doc = {"delim": delim_word.text, "strip": strip, "quoted": quoted, "body": None}
            self.pending_heredocs.append(doc)
            return _Token("redir", "<<", heredoc=doc)
        while j < n and s[j] in ">&|<":
            j += 1
        self.i = j
        word = self._word_after_space()
        if word is None:
            return _Token("redir", s[at:j], None)
        return _Token("redir", s[at:j], word)

    def _word_after_space(self) -> Optional[Word]:
        while self.i < len(self.s) and self.s[self.i] in " \t":
            self.i += 1
        if self.i >= len(self.s) or self.s[self.i] in ";&|\n()<>":
            return None
        return self._word()

    def _read_heredoc_bodies(self) -> None:
        for doc in self.pending_heredocs:
            lines = []
            while True:
                if self.i >= len(self.s):
                    self.a.unsure("unterminated here-document")
                    break
                end = self.s.find("\n", self.i)
                line = self.s[self.i:] if end < 0 else self.s[self.i:end]
                self.i = len(self.s) if end < 0 else end + 1
                check = line.lstrip("\t") if doc["strip"] else line
                if check == doc["delim"]:
                    break
                lines.append(check)
            doc["body"] = "\n".join(lines)
            if not doc["quoted"]:
                _scan_expansions(doc["body"], self.a, self.nested)
        self.pending_heredocs = []

    def _word(self) -> Optional[Word]:
        s = self.s
        n = len(s)
        buf: list[str] = []
        literal = True
        glob = False
        start = self.i
        while self.i < n:
            c = s[self.i]
            if c in " \t\r\n;&|()<>":
                break
            if c == "\\":
                if self.i + 1 < n:
                    if s[self.i + 1] != "\n":
                        buf.append(s[self.i + 1])
                    self.i += 2
                else:
                    self.i += 1
                continue
            if c == "'":
                k = s.find("'", self.i + 1)
                if k < 0:
                    self.a.unsure("unterminated quote")
                    self.i = n
                    return None
                buf.append(s[self.i + 1:k])
                self.i = k + 1
                continue
            if c == "$" and self._peek(1) == "'":
                j = self.i + 2
                while j < n and s[j] != "'":
                    if s[j] == "\\" and j + 1 < n:
                        e = s[j + 1]
                        if e in _ANSI_ESCAPES:
                            buf.append(_ANSI_ESCAPES[e])
                            j += 2
                            continue
                        if e == "x":
                            hexd = ""
                            k = j + 2
                            while k < n and len(hexd) < 2 and s[k] in "0123456789abcdefABCDEF":
                                hexd += s[k]
                                k += 1
                            if hexd:
                                buf.append(chr(int(hexd, 16)))
                                j = k
                                continue
                        literal = False  # an escape we do not decode
                        j += 2
                        continue
                    buf.append(s[j])
                    j += 1
                if j >= n:
                    self.a.unsure("unterminated quote")
                    self.i = n
                    return None
                self.i = j + 1
                continue
            if c == '"':
                j = self.i + 1
                while j < n and s[j] != '"':
                    ch = s[j]
                    if ch == "\\" and j + 1 < n and s[j + 1] in '"\\$`\n':
                        if s[j + 1] != "\n":
                            buf.append(s[j + 1])
                        j += 2
                        continue
                    if ch == "$" and j + 1 < n and (s[j + 1] in "({" or s[j + 1].isalnum()
                                                    or s[j + 1] in "_@*#?$!-"):
                        self.i = j
                        if s[j + 1] == "(":
                            self._substitution()
                        else:
                            self._parameter()
                        j = self.i
                        literal = False
                        continue
                    if ch == "`":
                        self.i = j
                        self._backtick()
                        j = self.i
                        literal = False
                        continue
                    buf.append(ch)
                    j += 1
                if j >= n:
                    self.a.unsure("unterminated quote")
                    self.i = n
                    return None
                self.i = j + 1
                continue
            if c == "$" and self._peek(1) == "(":
                self._substitution()
                literal = False
                continue
            if c == "$" and (self._peek(1) == "{" or self._peek(1).isalnum()
                             or self._peek(1) in "_@*#?$!-"):
                self._parameter()
                literal = False
                continue
            if c == "`":
                self._backtick()
                literal = False
                continue
            if c in _GLOB_CHARS:
                glob = True
            elif c == "{":
                close = s.find("}", self.i)
                if close > 0 and ("," in s[self.i:close] or ".." in s[self.i:close]):
                    glob = True  # brace expansion
            buf.append(c)
            self.i += 1
        if self.i == start:
            # A lone character the loop does not consume (cannot happen with
            # the operator table, kept as a guard against an endless loop).
            self.i += 1
            return None
        return Word("".join(buf), literal=literal and not glob,
                    assign_like=bool(_ASSIGN.match(s[start:self.i])))


def _scan_expansions(text: str, analysis: Analysis, nested: list[str]) -> None:
    """Queue the command substitutions of text that the shell expands like a
    double-quoted string (an unquoted here-document body, arithmetic)."""
    lexer = _Lexer(text, analysis)
    while lexer.i < len(text):
        c = text[lexer.i]
        if c == "\\":
            lexer.i += 2
        elif c == "$" and lexer._peek(1) == "(":
            lexer._substitution()
        elif c == "`":
            lexer._backtick()
        else:
            lexer.i += 1
    nested.extend(lexer.nested)


# ---------------------------------------------------------------------------
# Commands and wrappers
# ---------------------------------------------------------------------------

# Wrapper -> (options that take a value, number of leading operands to skip
# before the program). ``None`` for the options means "any option may take
# a value" (try every later word).
_WRAPPERS: dict[str, tuple[Optional[frozenset], int]] = {
    "sudo": (frozenset({"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "-R",
                        "--user", "--group", "--host", "--prompt", "--close-from", "--chdir",
                        "--role", "--type", "--other-user", "--command-timeout", "--chroot"}), 0),
    "doas": (frozenset({"-u", "-C"}), 0),
    "pkexec": (frozenset({"--user"}), 0),
    "runuser": (frozenset({"-u", "-g", "-G", "--user", "--group", "--supp-group"}), 0),
    "env": (frozenset({"-u", "-C", "--unset", "--chdir", "-S", "--split-string"}), 0),
    "nice": (frozenset({"-n", "--adjustment"}), 0),
    "ionice": (frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"}), 0),
    "nohup": (frozenset(), 0),
    "setsid": (frozenset(), 0),
    "time": (frozenset({"-f", "-o", "--format", "--output"}), 0),
    "command": (frozenset(), 0),
    "builtin": (frozenset(), 0),
    "exec": (frozenset({"-a"}), 0),
    "timeout": (frozenset({"-s", "-k", "--signal", "--kill-after"}), 1),
    "stdbuf": (frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}), 0),
    "xargs": (frozenset({"-a", "-d", "-E", "-e", "-I", "-L", "-n", "-P", "-s", "--arg-file",
                         "--delimiter", "--eof", "--replace", "--max-lines", "--max-args",
                         "--max-procs", "--max-chars", "--process-slot-var"}), 0),
    "chroot": (frozenset({"--userspec", "--groups"}), 1),
    "strace": (frozenset({"-e", "-o", "-p", "-s", "-u", "-E", "-a", "-b", "-I", "-O", "-P", "-S", "-X"}), 0),
    "ltrace": (frozenset({"-e", "-o", "-p", "-s", "-u", "-a", "-n", "-l", "-L", "-x"}), 0),
    "unbuffer": (frozenset(), 0),
    "proxychains": (frozenset({"-f"}), 0),
    "proxychains4": (frozenset({"-f"}), 0),
    "torsocks": (frozenset({"-u", "-p", "-a", "-P"}), 0),
    "busybox": (frozenset(), 0),
    "toybox": (frozenset(), 0),
    "firejail": (None, 0),
    "taskset": (None, 1),
    "chrt": (None, 1),
    "nsenter": (None, 0),
    "unshare": (None, 0),
    "sg": (frozenset(), 1),
}
# Wrappers that run their remaining words as a shell script (joined by spaces).
_SCRIPT_WRAPPERS = frozenset({"watch", "parallel"})


def _split_options(words: list[Word], value_opts: Optional[frozenset]) -> tuple[int, bool]:
    """Index of the first operand after a wrapper's options, and whether the
    options were ambiguous (an unknown option that may take a value)."""
    i = 1
    ambiguous = value_opts is None
    while i < len(words):
        w = words[i]
        t = w.text
        if not w.literal:
            return i, True
        if t == "--":
            return i + 1, ambiguous
        if not t.startswith("-") or t == "-":
            return i, ambiguous
        if value_opts is not None:
            if t.startswith("--"):
                if "=" in t:
                    i += 1
                    continue
                if t in value_opts:
                    i += 2
                    continue
                i += 1
                continue
            if t in value_opts:
                i += 2
                continue
            if len(t) > 2 and t[:2] in value_opts:
                i += 1  # value attached: -n5, -oL
                continue
            # A cluster of flags that ends in a value option (-in 5) takes the next word.
            if len(t) > 2 and any(f"-{ch}" in value_opts for ch in t[1:]):
                ambiguous = True
        i += 1
    return i, ambiguous


def _strip_assignments(words: list[Word]) -> list[Word]:
    i = 0
    while i < len(words) and words[i].assign_like:
        i += 1
    return words[i:]


class _Walker:
    def __init__(self, analysis: Analysis):
        self.a = analysis
        self._pipelines = 0
        self._position: Optional[dict] = None

    def _new_pipeline(self) -> int:
        self._pipelines += 1
        return self._pipelines

    def _add(self, words: list[Word]) -> None:
        self.a.add(words, self._position)

    def script(self, text: str, depth: int, stdin: Optional[tuple[str, bool]] = None) -> None:
        if depth > MAX_DEPTH:
            self.a.unsure("payload nested too deeply")
            return
        if not text or not text.strip():
            return
        lexer = _Lexer(text, self.a)
        tokens = lexer.tokens()
        for body in lexer.nested:
            self.script(body, depth + 1)
        current: list[Word] = []
        redirs: list[_Token] = []
        piped_in = False
        next_piped = False
        pipeline, stage = self._new_pipeline(), 0
        for tok in tokens + [_Token("op", "\n")]:
            if tok.kind == "word":
                current.append(tok.word)  # type: ignore[arg-type]
                continue
            if tok.kind == "redir":
                redirs.append(tok)
                continue
            # operator: close the current simple command
            if tok.value in ("|", "|&"):
                next_piped = True
            if current or redirs:
                self.command(current, redirs, depth, piped_in=piped_in,
                             outer_stdin=None if piped_in else stdin,
                             position=(pipeline, stage))
            current, redirs = [], []
            piped_in = next_piped
            next_piped = False
            if piped_in:
                stage += 1
            elif tok.value not in ("(", ")"):
                pipeline, stage = self._new_pipeline(), 0
            if tok.value == ";;":
                self.a.unsure("case statement")

    def command(self, words: list[Word], redirs: list[_Token], depth: int, *,
                piped_in: bool, outer_stdin: Optional[tuple[str, bool]],
                position: tuple[int, int] = (0, 0)) -> None:
        outer = self._position
        self._position = {
            "pipeline": position[0], "stage": position[1], "piped_in": piped_in,
            "redirects": [(r.value, r.word.text) for r in redirs
                          if r.word is not None and r.word.literal and ">" in r.value
                          and "&" not in r.value],
        }
        try:
            self._command(words, redirs, depth, piped_in=piped_in, outer_stdin=outer_stdin)
        finally:
            self._position = outer

    def _command(self, words: list[Word], redirs: list[_Token], depth: int, *,
                 piped_in: bool, outer_stdin: Optional[tuple[str, bool]]) -> None:
        # Reserved words that open or close compound commands.
        while words and words[0].literal and words[0].text in _RESERVED_PREFIX:
            words = words[1:]
        if words and words[0].literal and words[0].text == "for":
            return  # "for x in a b": the words are a list, not a command
        if words and words[0].text in ("[[", "[") or (words and words[0].literal and words[0].text == "test"):
            return
        if words and words[0].literal and words[0].text in _UNMODELLED:
            self.a.unsure(f"'{words[0].text}' is not modelled")
        # stdin for a shell that reads its script: a literal here-document or
        # here-string, a pipe (unknown) or a file (unknown).
        stdin: Optional[tuple[str, bool]] = outer_stdin
        stdin_unknown = piped_in
        for r in redirs:
            if r.value == "<<" and r.heredoc is not None:
                body = r.heredoc.get("body")
                if body is None:
                    stdin_unknown = True
                else:
                    stdin = (body, r.heredoc.get("quoted") or "$" not in body and "`" not in body)
                    stdin_unknown = False
            elif r.value == "<<<":
                stdin = (r.word.text, r.word.literal) if r.word is not None else None
                stdin_unknown = r.word is None
            elif r.value.lstrip("0123456789") in ("<", "<&", "<>"):
                stdin_unknown = True
                stdin = None
        if piped_in:
            stdin = None
        words = _strip_assignments(words)
        if not words:
            return
        self.unwrap(words, depth, stdin, stdin_unknown)

    def unwrap(self, words: list[Word], depth: int, stdin: Optional[tuple[str, bool]],
               stdin_unknown: bool) -> None:
        first = words[0]
        if not first.literal:
            self.a.unsure("program name is only known at run time")
            self._add(words)
            return
        self._add(words)
        name = program_name(first.text)
        if name in _WRAPPERS:
            if depth > MAX_DEPTH:
                self.a.unsure("wrappers nested too deeply")
                return
            value_opts, operands = _WRAPPERS[name]
            if name == "busybox" or name == "toybox":
                start, ambiguous = 1, False
            else:
                start, ambiguous = _split_options(words, value_opts)
            if name == "env":
                for k, w in enumerate(words[1:start], start=1):
                    if w.text in ("-S", "--split-string") and k + 1 < len(words):
                        self._payload(words[k + 1], depth)
                    elif w.text.startswith("--split-string=") or (w.text.startswith("-S") and len(w.text) > 2):
                        payload = w.text.split("=", 1)[1] if "=" in w.text else w.text[2:]
                        self._payload(Word(payload, w.literal), depth)
                rest = _strip_assignments(words[start:])
            else:
                rest = words[start + operands:]
            if name in ("sudo", "su") and any(w.text in ("-s", "-i", "--shell", "--login")
                                              for w in words[1:start]) and rest:
                self._payload(Word(" ".join(w.text for w in rest),
                                   all(w.literal for w in rest)), depth)
            if rest:
                self.unwrap(rest, depth + 1, stdin, stdin_unknown)
            if ambiguous:
                self._candidates(words, start, depth, stdin, stdin_unknown)
            return
        if name in _SCRIPT_WRAPPERS:
            start, _ = _split_options(words, None if name == "parallel" else frozenset(
                {"-n", "--interval", "-d", "--differences", "-q", "--equexit"}))
            rest = words[start:]
            if name == "parallel" and any(w.text in (":::", "::::") for w in rest):
                rest = rest[:next(i for i, w in enumerate(rest) if w.text in (":::", "::::"))]
            if rest:
                self._payload(Word(" ".join(w.text for w in rest), all(w.literal for w in rest)),
                              depth)
            if any(not w.literal for w in words[1:start]):
                self.a.unsure(f"{name} options are only known at run time")
            return
        if name == "su":
            for k, w in enumerate(words[1:], start=1):
                if w.text in ("-c", "--command") and k + 1 < len(words):
                    self._payload(words[k + 1], depth)
                elif w.text.startswith("--command="):
                    self._payload(Word(w.text.split("=", 1)[1], w.literal), depth)
            return
        if name == "flock":
            for k, w in enumerate(words[1:], start=1):
                if w.text in ("-c", "--command") and k + 1 < len(words):
                    self._payload(words[k + 1], depth)
                    return
            start, _ = _split_options(words, frozenset({"-w", "--timeout", "-E", "--conflict-exit-code"}))
            rest = words[start + 1:]
            if rest:
                self.unwrap(rest, depth + 1, stdin, stdin_unknown)
            return
        if name == "eval":
            rest = words[1:]
            if rest:
                self._payload(Word(" ".join(w.text for w in rest), all(w.literal for w in rest)),
                              depth)
            return
        if name == "ssh":
            start, ambiguous = _split_options(words, frozenset(
                {"-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m",
                 "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"}))
            rest = words[start + 1:]
            if rest:
                self._payload(Word(" ".join(w.text for w in rest), all(w.literal for w in rest)),
                              depth)
            if ambiguous:
                self.a.unsure("ssh options are ambiguous")
            return
        if name in ("find",):
            self._find(words, depth)
            return
        if name in SHELLS:
            self._shell(words, depth, stdin, stdin_unknown)
            return

    def _candidates(self, words: list[Word], start: int, depth: int,
                    stdin: Optional[tuple[str, bool]], stdin_unknown: bool) -> None:
        tried = 0
        for k in range(1, len(words)):
            if k == start:
                continue
            w = words[k]
            if not w.literal or w.text.startswith("-"):
                continue
            tried += 1
            if tried > MAX_WRAPPER_CANDIDATES:
                self.a.unsure("too many ways to read a wrapper's options")
                return
            self.unwrap(words[k:], depth + 1, stdin, stdin_unknown)

    def _payload(self, word: Word, depth: int) -> None:
        if not word.literal:
            self.a.unsure("a command string is only known at run time")
            return
        self.script(word.text, depth + 1)

    def _find(self, words: list[Word], depth: int) -> None:
        k = 1
        while k < len(words):
            if words[k].text in ("-exec", "-execdir", "-ok", "-okdir"):
                j = k + 1
                inner = []
                while j < len(words) and words[j].text not in (";", "+"):
                    inner.append(words[j])
                    j += 1
                if j >= len(words):
                    self.a.unsure("find -exec without a terminator")
                if inner:
                    self.unwrap(inner, depth + 1, None, False)
                k = j + 1
                continue
            k += 1

    def _shell(self, words: list[Word], depth: int, stdin: Optional[tuple[str, bool]],
               stdin_unknown: bool) -> None:
        k = 1
        while k < len(words):
            w = words[k]
            if not w.literal:
                self.a.unsure("shell arguments are only known at run time")
                return
            t = w.text
            if t == "--":
                k += 1
                break
            if t.startswith("-") or t.startswith("+"):
                if "c" in t[1:] and not t.startswith("--"):
                    if k + 1 < len(words):
                        self._payload(words[k + 1], depth)
                    else:
                        self.a.unsure("shell -c without a command")
                    return
                if t in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                    if t in ("--rcfile", "--init-file"):
                        self.a.unsure("shell reads a startup file")
                    k += 2
                    continue
                k += 1
                continue
            break
        if k < len(words):
            self.a.unsure("shell runs a script file")
            return
        if stdin is not None:
            text, literal = stdin
            if not literal:
                self.a.unsure("shell script from a here-document with expansions")
                return
            self.script(text, depth + 1)
            return
        if stdin_unknown:
            self.a.unsure("shell reads its script from a pipe or a file")


def analyze(command: Optional[str]) -> Analysis:
    """Every simple command ``command`` may run, and whether the list is complete."""
    analysis = Analysis()
    if not isinstance(command, str) or not command.strip():
        return analysis
    if len(command) > MAX_INPUT:
        analysis.unsure("command is too long to analyze")
        return analysis
    try:
        _Walker(analysis).script(command, 0)
    except (RecursionError, IndexError, ValueError) as exc:  # pragma: no cover - guard
        analysis.unsure(f"parser error ({type(exc).__name__})")
    return analysis
