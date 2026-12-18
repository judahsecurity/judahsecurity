"""Target-supplied code: a built-in approval class nobody can turn off (n3, T59).

During an assessment the agent meets code it did not write: repositories on
the target, packages a target's manifest names, scripts behind a URL,
serialized objects in a response, container images. Running or loading any of
them runs someone else's code inside the sandbox. ``classify`` finds the calls
that would do so, and the confirmation gate sends each of them to a person:
no turbo, no allow rule, no autonomous auto-approve, and the AI reviewer may
only recommend.

What counts (``Finding.kind``):

* ``git_fetch``: ``git clone/fetch/pull``, ``git submodule add/update``,
  ``gh repo clone``, ``hg clone/pull``, ``svn checkout/export`` of a remote
  that is not on the org's trusted list. A named remote (``origin``) cannot be
  checked against the list, so it always asks.
* ``package_install``: ``pip/pipx/uv/poetry/pipenv/conda``, ``npm/yarn/pnpm/
  bun``, ``gem/bundle``, ``cargo install/add``, ``go install/get``,
  ``composer``: anything that may run install or build scripts.
* ``run_package``: ``npx``, ``bunx``, ``uvx``, ``pnpm/yarn dlx``, ``npm exec``,
  ``pipx run``, ``go run pkg@version``.
* ``pipe_to_shell``: a downloader's output piped into a shell or interpreter,
  ``bash <(curl ...)``, ``sh -c "$(curl ...)"``.
* ``downloaded_exec``: running, sourcing or ``chmod +x``-ing a file that was
  downloaded in this session (the session ledger, see ``interception_store``)
  or earlier in the same command line, or a build tool run after ``cd`` into
  a downloaded directory.
* ``loader``: deserialization of data (``pickle``, ``marshal``, ``joblib``,
  ``dill``, ``shelve``, ``torch.load``, unsafe ``yaml.load``, ``allow_pickle``,
  ``read_pickle``, PHP/Node ``unserialize``, Ruby ``Marshal.load``, Java
  ``ObjectInputStream``) in an inline script or a code-running tool, and
  ``java -jar/-cp`` of a downloaded file.
* ``container_image``: ``docker/podman/nerdctl run|create|pull``, ``compose
  up/pull/run``, ``docker load/import``, ``kubectl run --image`` of an image
  that is not on the trusted list; ``docker build`` of a downloaded directory.
* ``archive_extract``: extracting an archive into a system or executable path
  (``/usr``, ``/opt``, ``/etc``, a ``bin`` directory, the home directory,
  ``site-packages`` ...) or with absolute member names (``tar -P``).

The org's trusted list (``untrusted_code_allowlist`` in the agent settings,
written through ``PUT /agent/interception/trusted-sources``) exempts git
remotes, package registries and container images. It never exempts piping
into a shell, running a downloaded file, a loader or an archive extraction.
The default list is empty.

Like ``shell_split`` this is a tripwire on what the command line says, not a
sandbox: code that only lives in a file the command names, a loader renamed
after import, or a download tool it does not know are not seen. The
``third_party_code_review`` skill pack tells the agent what it must do
whether or not the gate fires.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import urlsplit

from app.services.agent import shell_split

REASON_CLASS = "target_supplied_code"
REASON_LABEL = "target-supplied code"
ALLOWLIST_KEY = "untrusted_code_allowlist"
MAX_ALLOWLIST_ENTRIES = 100
MAX_FINDINGS = 12

KIND_LABELS = {
    "git_fetch": "fetches a repository",
    "package_install": "installs packages (install scripts may run)",
    "run_package": "downloads and runs a package",
    "pipe_to_shell": "pipes downloaded content into a shell or interpreter",
    "downloaded_exec": "runs a file downloaded in this session",
    "loader": "loads serialized objects or a downloaded program",
    "container_image": "runs or pulls a container image",
    "archive_extract": "extracts an archive into an executable path",
    "unreadable": "may fetch or run third-party code (the command could not be fully read)",
}

# Programs whose output the next pipeline stage may run.
DOWNLOADERS = frozenset({"curl", "wget", "fetch", "aria2c", "http", "https", "xh", "httpie",
                         "lynx", "links", "nc", "ncat", "netcat", "socat", "tftp", "ftp", "gh",
                         "invoke-webrequest", "iwr"})
INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "python",
                          "pypy", "ipython", "perl", "ruby", "node", "nodejs", "deno", "bun",
                          "php", "lua", "luajit", "rscript", "tclsh", "pwsh", "powershell",
                          "source", ".", "osascript", "groovy", "jshell", "busybox"})
BUILD_TOOLS = frozenset({"make", "gmake", "cmake", "ninja", "meson", "mvn", "gradle", "gradlew",
                         "ant", "cargo", "go", "npm", "yarn", "pnpm", "bun", "pip", "python",
                         "setup", "configure", "bazel", "scons", "rake", "bundle", "composer",
                         "tox", "nox", "pytest", "docker", "podman"})
_PY_KEYS = ("python", "pypy", "ipython")
_URL = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
_SCP_REMOTE = re.compile(r"^(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}:(?!//)\S+")
_PLAIN_PACKAGE = re.compile(r"^@?[A-Za-z0-9][A-Za-z0-9._/-]*(\[[A-Za-z0-9_,.-]*\])?"
                            r"(@[A-Za-z0-9._^~*<>=-]+|[<>=!~]=?[A-Za-z0-9.*+!-]+(,[<>=!~]=?[A-Za-z0-9.*+!-]+)*)?$")

# Loaders that turn bytes into live objects (or code). Searched in inline
# scripts (``python -c``, here-documents fed to an interpreter, a PoC's code).
_LOADER = re.compile(
    r"\b(?:c?pickle|_pickle|dill|cloudpickle|joblib)\.(?:load|loads|Unpickler)\b"
    r"|\bfrom\s+(?:c?pickle|_pickle|dill|cloudpickle|joblib|marshal|shelve)\s+import\b"
    r"|\bimport\s+(?:c?pickle|dill|cloudpickle)\s+as\b"
    r"|\bshelve\.open\s*\(|\bdbm\.open\s*\(|\bmarshal\.loads?\s*\("
    r"|\btorch\.load\s*\("
    r"|\byaml\.(?:unsafe_load|full_load|unsafe_load_all|full_load_all)\s*\("
    r"|\byaml\.load(?:_all)?\s*\("
    r"|\ballow_pickle\s*=\s*True|\bread_pickle\s*\(|\bjsonpickle\.decode\s*\("
    r"|\bunserialize\s*\(|\bMarshal\.load\b|\bYAML\.unsafe_load\b|\bObjectInputStream\b"
    r"|\bXMLDecoder\b|\bBinaryFormatter\b")
_RETRIEVE = re.compile(r"urlretrieve\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]")
# Download-and-run spelled with substitutions (the pipeline walk covers "|").
_SUBST_EXEC = re.compile(
    r"\b(?:ba|z|k|da)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\(|`)\s*(?:curl|wget|fetch)\b"
    r"|\b(?:source|\.)\s+<\(\s*(?:curl|wget|fetch)\b"
    r"|\beval\s+[\"']?(?:\$\(|`)\s*(?:curl|wget|fetch)\b"
    r"|\b(?:python[0-9.]*|perl|ruby|node|php)\s+(?:-c\s+|-e\s+)?[\"']?(?:<\(|\$\(|`)\s*(?:curl|wget)\b"
    r"|\biex\b[^\n]*downloadstring", re.I)
# A command line that may do one of the above when it cannot be read with
# confidence (a program built at run time, a script read from a pipe ...).
_KEYWORDS = re.compile(
    r"\b(?:git\s+(?:clone|fetch|pull|submodule)|pip[0-9.]*\s+(?:install|download|wheel)|pipx|uvx"
    r"|npm\s+(?:i|install|ci|add|exec|x)|npx|bunx|yarn|pnpm|gem\s+install|bundle\s+install"
    r"|cargo\s+(?:install|add)|go\s+(?:install|get)|composer\s+(?:require|install)"
    r"|(?:docker|podman|nerdctl)\s+(?:run|pull|create|load)|unserialize|pickle|torch\.load"
    r"|java\s+-jar)\b", re.I)
_DYNAMIC_SUBCOMMANDS = frozenset({"install", "i", "add", "ci", "clone", "fetch", "pull", "get",
                                  "exec", "x", "dlx", "run", "create", "load", "submodule",
                                  "-jar", "require", "update"})
_URL_IN_TEXT = re.compile(r"[a-z][a-z0-9+.-]*://[^\s'\"<>`|;&)]+", re.I)

# Destinations where extracted files can run without being asked for.
_EXEC_PREFIXES = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/opt", "/etc", "/boot",
                  "/root", "/var/lib", "/srv")
_EXEC_SEGMENTS = re.compile(r"(^|/)(bin|sbin|\.local|\.config|\.ssh|site-packages|dist-packages"
                            r"|node_modules|init\.d|cron[^/]*|systemd|profile\.d)(/|$)")


@dataclass
class Finding:
    kind: str
    origin: str
    command: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "label": KIND_LABELS.get(self.kind, self.kind),
                "origin": self.origin[:500], "command": self.command[:300],
                "detail": self.detail[:300]}


@dataclass
class Download:
    path: str
    origin: str
    is_dir: bool = False
    source: str = ""


# ---------------------------------------------------------------------------
# Trusted sources (org allowlist)
# ---------------------------------------------------------------------------


def normalize_remote(url: str) -> Optional[str]:
    """``https://user@GitHub.com/Org/Repo.git/`` -> ``github.com/Org/Repo``;
    ``git@github.com:org/repo.git`` -> ``github.com/org/repo``. None for a
    local path or a named remote."""
    text = str(url or "").strip()
    if not text:
        return None
    if text.startswith("git+"):
        text = text[4:]
    if _URL.match(text):
        parts = urlsplit(text)
        if parts.scheme.lower() == "file" or not parts.hostname:
            return None
        host = parts.hostname.lower()
        if parts.port:
            host = f"{host}:{parts.port}"
        path = parts.path
    else:
        m = _SCP_REMOTE.match(text)
        if not m:
            return None
        host_part, path = text.split(":", 1)
        host = host_part.rsplit("@", 1)[-1].lower()
    path = re.sub(r"/+", "/", path.split("#", 1)[0].split("?", 1)[0]).strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if ".." in path.split("/"):
        return None
    return f"{host}/{path}" if path else host


def normalize_image(ref: str) -> tuple[str, str]:
    """(repository, tag or digest) of an image reference, Docker Hub expanded."""
    text = str(ref or "").strip()
    digest = ""
    if "@" in text:
        text, digest = text.split("@", 1)
        digest = "@" + digest
    tag = ""
    last = text.rsplit("/", 1)[-1]
    if ":" in last:
        text, tag = text.rsplit(":", 1)
        tag = ":" + tag
    parts = text.split("/")
    if len(parts) == 1 or not ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        if len(parts) == 1:
            parts = ["library"] + parts
        parts = ["docker.io"] + parts
    if parts[0] in ("index.docker.io", "registry-1.docker.io"):
        parts[0] = "docker.io"
    return "/".join(parts).lower(), (digest or tag)


def _prefix_match(value: str, entry: str) -> bool:
    if entry.endswith("/*"):
        base = entry[:-2]
        return value == base or value.startswith(base + "/")
    return value == entry


def _clean_entry(kind: str, raw: Any) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"{kind} entries must be strings")
    entry = raw.strip()
    if not entry or len(entry) > 200 or re.search(r"\s", entry):
        raise ValueError(f"invalid {kind} entry {entry[:60]!r}")
    if "*" in entry[:-2] or (entry.endswith("*") and not entry.endswith("/*")):
        raise ValueError(f"{kind} entry {entry!r}: only a trailing '/*' wildcard is allowed")
    if kind == "remotes":
        norm = normalize_remote(entry if "://" in entry or ":" in entry.split("/", 1)[0]
                                else "https://" + entry.rstrip("*").rstrip("/"))
        if not norm or "/" not in norm:
            raise ValueError(f"remote entry {entry!r} must name a host and a path "
                             "(e.g. github.com/my-org/*)")
        return norm + ("/*" if entry.endswith("/*") else "")
    if kind == "registries":
        norm = normalize_remote("https://" + entry.split("://", 1)[-1].rstrip("*").rstrip("/"))
        if not norm or "." not in norm.split("/", 1)[0]:
            raise ValueError(f"registry entry {entry!r} must be a host name")
        return norm
    # images
    if entry.endswith("/*"):
        base = entry[:-2].lower()
        parts = base.split("/")
        if any(c in base for c in ":@") and not parts[0].count(":"):
            raise ValueError(f"image entry {entry!r}: a wildcard entry cannot pin a tag")
        if "." in parts[0] or ":" in parts[0] or parts[0] == "localhost":
            if len(parts) < 2 or not all(parts):
                raise ValueError(f"image entry {entry!r} is too broad: name an organization")
            repo = base
        else:
            repo = "docker.io/" + base
        if parts[-1] in ("docker.io", "library") or repo == "docker.io/library":
            raise ValueError(f"image entry {entry!r} is too broad: name an organization")
        return repo + "/*"
    repo, pin = normalize_image(entry)
    if repo.count("/") < 1 or repo.split("/")[0] in ("", "*"):
        raise ValueError(f"image entry {entry!r} is not an image name")
    return repo + pin


def validate_allowlist(raw: Any) -> dict:
    """A clean ``{"remotes": [], "registries": [], "images": []}`` or ``ValueError``."""
    if raw in (None, ""):
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("the trusted-source list must be an object")
    unknown = set(raw) - {"remotes", "registries", "images"}
    if unknown:
        raise ValueError(f"unknown keys: {', '.join(sorted(unknown))}")
    out: dict = {}
    for kind in ("remotes", "registries", "images"):
        items = raw.get(kind) or []
        if not isinstance(items, list):
            raise ValueError(f"{kind} must be a list")
        if len(items) > MAX_ALLOWLIST_ENTRIES:
            raise ValueError(f"at most {MAX_ALLOWLIST_ENTRIES} {kind}")
        clean: list[str] = []
        for item in items:
            entry = _clean_entry(kind, item)
            if entry not in clean:
                clean.append(entry)
        out[kind] = clean
    return out


@dataclass
class TrustedSources:
    remotes: list = field(default_factory=list)
    registries: list = field(default_factory=list)
    images: list = field(default_factory=list)

    @classmethod
    def from_config(cls, raw: Any) -> "TrustedSources":
        """From stored settings. An invalid list trusts nothing (fail closed)."""
        try:
            clean = validate_allowlist(raw)
        except ValueError:
            return cls()
        return cls(**clean)

    def remote_ok(self, url: str) -> bool:
        norm = normalize_remote(url)
        return bool(norm) and any(_prefix_match(norm, e) for e in self.remotes)

    def registry_ok(self, registry: str) -> bool:
        norm = normalize_remote(registry if "://" in registry else "https://" + registry)
        return bool(norm) and norm.rstrip("/") in self.registries

    def image_ok(self, ref: str) -> bool:
        repo, pin = normalize_image(ref)
        for entry in self.images:
            if entry.endswith("/*"):
                if repo.startswith(entry[:-1]):
                    return True
                continue
            e_repo, e_pin = normalize_image(entry)
            if e_repo == repo and (not e_pin or e_pin == pin):
                return True
        return False


NO_TRUST = TrustedSources()


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------


def normalize_path(path: str) -> str:
    text = str(path or "").strip().strip("'\"")
    if not text:
        return ""
    if text.startswith("$HOME/"):
        text = "~/" + text[6:]
    norm = posixpath.normpath(text)
    return "" if norm in (".", "/") else norm


class Ledger:
    """Paths known to hold downloaded or target-supplied content."""

    def __init__(self, entries: Iterable[Mapping[str, Any]] = ()):
        self.files: dict[str, str] = {}
        self.dirs: dict[str, str] = {}
        for e in entries:
            self.add(str(e.get("path") or ""), str(e.get("origin") or ""), bool(e.get("is_dir")))

    def add(self, path: str, origin: str, is_dir: bool = False) -> None:
        norm = normalize_path(path)
        if not norm:
            return
        (self.dirs if is_dir else self.files).setdefault(norm, origin)

    def lookup(self, path: str) -> Optional[str]:
        """The origin of a tracked path (or of a tracked directory holding it)."""
        norm = normalize_path(path)
        if not norm or norm.startswith("-"):
            return None
        if norm in self.files:
            return self.files[norm]
        if norm in self.dirs:
            return self.dirs[norm]
        base = posixpath.basename(norm)
        relative = not norm.startswith(("/", "~"))
        for tracked, origin in self.files.items():
            # The working directory is unknown: a relative name may be the
            # same file as a tracked path with the same basename.
            if posixpath.basename(tracked) == base and (relative or not tracked.startswith(("/", "~"))):
                return origin
        for tracked, origin in self.dirs.items():
            if norm.startswith(tracked + "/"):
                return origin
            if relative:
                first = norm.split("/", 1)[0]
                if first == posixpath.basename(tracked) and "/" in norm:
                    return origin
        return None

    def __bool__(self) -> bool:
        return bool(self.files or self.dirs)


# ---------------------------------------------------------------------------
# Command helpers
# ---------------------------------------------------------------------------


def _key(word: shell_split.Word) -> str:
    from app.services.agent.interception_rules import program_key

    return program_key(word.text) if word.literal else ""


def _text(cmd: shell_split.SimpleCommand) -> str:
    return " ".join(w.text if w.literal else f"<{w.text}>" for w in cmd.words)[:300]


def _shown(word: shell_split.Word) -> str:
    return word.text if word.literal else f"{word.text} (known only at run time)"


def _operands(words: list[shell_split.Word], value_opts: Iterable[str] = (),
              short_value: str = "") -> tuple[list[shell_split.Word], dict[str, list[str]]]:
    """Non-option words and the values of options, for a simple option grammar."""
    value_opts = set(value_opts)
    out: list[shell_split.Word] = []
    opts: dict[str, list[str]] = {}
    k = 0
    while k < len(words):
        w = words[k]
        t = w.text
        if t == "--":
            out.extend(words[k + 1:])
            break
        if w.literal and t.startswith("--") and len(t) > 2:
            name, eq, val = t.partition("=")
            if eq:
                opts.setdefault(name, []).append(val)
            elif name in value_opts and k + 1 < len(words):
                opts.setdefault(name, []).append(words[k + 1].text)
                k += 1
            else:
                opts.setdefault(name, []).append("")
        elif w.literal and t.startswith("-") and len(t) > 1:
            if t in value_opts and k + 1 < len(words):
                opts.setdefault(t, []).append(words[k + 1].text)
                k += 1
            else:
                for i, ch in enumerate(t[1:], start=1):
                    if ch in short_value:
                        rest = t[i + 1:]
                        if rest:
                            opts.setdefault("-" + ch, []).append(rest)
                        elif k + 1 < len(words):
                            opts.setdefault("-" + ch, []).append(words[k + 1].text)
                            k += 1
                        break
                    opts.setdefault("-" + ch, []).append("")
        else:
            out.append(w)
        k += 1
    return out, opts


def _url_basename(url: str) -> str:
    try:
        path = urlsplit(url).path
    except ValueError:
        return ""
    return posixpath.basename(path.rstrip("/"))


# ---------------------------------------------------------------------------
# Downloads (what a command line stores)
# ---------------------------------------------------------------------------

_CURL_VALUE = "oHdXuAebcxmwTFKrEUyYzCPQ"
_WGET_VALUE = "OoaPeitTwQUlARDIX"


def _cmd_downloads(cmd: shell_split.SimpleCommand) -> list[Download]:
    words = cmd.words
    if not words:
        return []
    key = _key(words[0])
    args = words[1:]
    found: list[Download] = []
    src = _text(cmd)
    if key in ("curl", "wget", "aria2c", "axel", "fetch", "http", "xh"):
        if key == "curl":
            ops, opts = _operands(args, {"--output", "--output-dir", "--url", "--header",
                                         "--data", "--user", "--proxy", "--config"}, _CURL_VALUE)
        elif key == "wget":
            ops, opts = _operands(args, {"--output-document", "--directory-prefix", "--output-file",
                                         "--header", "--user", "--password"}, _WGET_VALUE)
        else:
            ops, opts = _operands(args, {"--out", "--dir", "--output", "--download"}, "od")
        urls = [w.text for w in ops if w.literal and _URL.match(w.text)]
        urls += [u for u in opts.get("--url", []) if _URL.match(u)]
        origin = urls[0] if urls else (_shown(ops[0]) if ops else "unknown URL")
        outdir = (opts.get("--output-dir") or opts.get("--directory-prefix") or opts.get("-P")
                  or opts.get("-d") or opts.get("--dir") or [""])[-1]
        names: list[str] = []
        if key == "curl":
            names += opts.get("-o", []) + opts.get("--output", [])
            if "-O" in opts or "--remote-name" in opts or "--remote-name-all" in opts:
                names += [_url_basename(u) for u in urls]
        elif key == "wget":
            explicit = opts.get("-O", []) + opts.get("--output-document", [])
            names += explicit
            if not explicit:
                names += [_url_basename(u) or "index.html" for u in urls]
        else:
            names += opts.get("-o", []) + opts.get("--out", []) + opts.get("--output", [])
            if not names:
                names += [_url_basename(u) for u in urls]
        names += [t for op, t in cmd.redirects]
        for name in names:
            # q1: judge the normalised path ("/dev/../tmp/x.sh" is /tmp/x.sh).
            if not name or name == "-" or posixpath.normpath(
                    re.sub(r"/{2,}", "/", name)).startswith("/dev/"):
                continue
            path = posixpath.join(outdir, name) if outdir and not name.startswith("/") else name
            found.append(Download(path, origin, source=src))
        if key == "wget" and ("-r" in opts or "--recursive" in opts or "--mirror" in opts or "-m" in opts):
            host = urlsplit(urls[0]).hostname if urls else ""
            if host:
                found.append(Download(posixpath.join(outdir, host) if outdir else host, origin,
                                      is_dir=True, source=src))
        return found
    if key == "git":
        sub, rest = _git_sub(args)
        if sub == "clone":
            ops, _ = _operands(rest, _GIT_CLONE_VALUE)
            if ops:
                origin = _shown(ops[0])
                dest = ops[1].text if len(ops) > 1 and ops[1].literal else \
                    _url_basename(ops[0].text if "://" in ops[0].text else
                                  "x://h/" + ops[0].text.split(":", 1)[-1])
                if dest.endswith(".git"):
                    dest = dest[:-4]
                if dest:
                    found.append(Download(dest, origin, is_dir=True, source=src))
        return found
    if key == "gh" and len(args) >= 3 and args[0].text == "repo" and args[1].text == "clone":
        repo = args[2].text
        dest = args[3].text if len(args) > 3 and not args[3].text.startswith("-") else \
            posixpath.basename(repo.rstrip("/"))
        found.append(Download(dest, "github.com/" + repo if "://" not in repo else repo,
                              is_dir=True, source=src))
        return found
    if key in ("hg", "svn") and args and args[0].text in ("clone", "checkout", "co", "export"):
        ops, _ = _operands(args[1:])
        if ops:
            dest = ops[1].text if len(ops) > 1 else _url_basename(ops[0].text)
            if dest:
                found.append(Download(dest, _shown(ops[0]), is_dir=True, source=src))
        return found
    if key in ("scp", "rsync"):
        ops, _ = _operands(args, {"-i", "-P", "-o", "-F", "-e", "--rsh", "-c", "-l", "-J"})
        if len(ops) >= 2 and any(_SCP_REMOTE.match(w.text) or "::" in w.text or
                                 w.text.startswith("rsync://") for w in ops[:-1]):
            found.append(Download(ops[-1].text, ops[0].text, is_dir=True, source=src))
        return found
    if key == "pip" and args and args[0].text == "download":
        _, opts = _operands(args[1:], _PIP_VALUE, "dirc")
        dest = (opts.get("-d") or opts.get("--dest") or ["."])[-1]
        if dest not in (".", ""):
            found.append(Download(dest, "python packages", is_dir=True, source=src))
        return found
    if key in _PY_KEYS:
        for w in words:
            for m in _RETRIEVE.finditer(w.text):
                found.append(Download(m.group(2), m.group(1), source=src))
    return found


def downloads_in(tool_name: str, tool_args: Optional[dict]) -> list[Download]:
    """Files and directories this call stores from a remote source."""
    from app.services.agent.interception_rules import shell_analysis

    analysis = shell_analysis(tool_name, tool_args)
    out: list[Download] = []
    for cmd in (analysis.commands if analysis is not None else []):
        out.extend(_cmd_downloads(cmd))
    seen = set()
    unique = []
    for d in out:
        key = (normalize_path(d.path), d.is_dir)
        if key[0] and key not in seen:
            seen.add(key)
            unique.append(d)
    return unique[:50]


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

_GIT_GLOBAL_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
                     "--exec-path", "--super-prefix"}
_GIT_CLONE_VALUE = {"-b", "--branch", "-o", "--origin", "--depth", "-c", "--config", "--reference",
                    "--reference-if-able", "--separate-git-dir", "-u", "--upload-pack", "-j",
                    "--jobs", "--filter", "--template", "--shallow-since", "--shallow-exclude",
                    "--server-option", "--bundle-uri", "--revision"}
_GIT_FETCH_VALUE = {"--depth", "--deepen", "--shallow-since", "--shallow-exclude", "-j", "--jobs",
                    "--upload-pack", "-o", "--server-option", "--negotiation-tip", "--refmap",
                    "--recurse-submodules-default", "-s", "--strategy", "-X", "--strategy-option"}
_PIP_VALUE = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
              "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root",
              "--src", "--platform", "--python-version", "--implementation", "--abi", "-d",
              "--dest", "--no-binary", "--only-binary", "--progress-bar", "--trusted-host",
              "--proxy", "--cert", "--client-cert", "--log", "--retries", "--timeout",
              "--upgrade-strategy", "--python", "--report", "-C", "--config-settings",
              "--global-option", "--use-feature", "--cache-dir", "--exists-action"}


def _git_sub(args: list[shell_split.Word]) -> tuple[str, list[shell_split.Word]]:
    k = 0
    while k < len(args):
        t = args[k].text
        if t in _GIT_GLOBAL_VALUE:
            k += 2
            continue
        if t.startswith("-"):
            k += 1
            continue
        return (t if args[k].literal else "?"), args[k + 1:]
    return "", []


def _remote_finding(remote: shell_split.Word, cmd: shell_split.SimpleCommand,
                    trusted: TrustedSources, kind: str = "git_fetch") -> Optional[Finding]:
    if not remote.literal:
        return Finding(kind, _shown(remote), _text(cmd), "the remote is built at run time")
    if trusted.remote_ok(remote.text):
        return None
    if normalize_remote(remote.text) is None and not remote.text.startswith(("/", ".", "~")) \
            and not _URL.match(remote.text):
        return Finding(kind, f"remote '{remote.text}' (its URL is configured in the repository)",
                       _text(cmd), "a named remote cannot be checked against the trusted list")
    return Finding(kind, remote.text, _text(cmd))


def _classify_git(cmd: shell_split.SimpleCommand, args: list[shell_split.Word],
                  trusted: TrustedSources) -> list[Finding]:
    sub, rest = _git_sub(args)
    if sub == "?":
        return [Finding("git_fetch", "a git subcommand known only at run time", _text(cmd))]
    if sub == "clone":
        ops, opts = _operands(rest, _GIT_CLONE_VALUE)
        if not ops:
            return [Finding("git_fetch", "a remote that could not be read", _text(cmd))]
        out = [f for f in [_remote_finding(ops[0], cmd, trusted)] if f]
        if "--recurse-submodules" in opts or "--recursive" in opts:
            out.append(Finding("git_fetch", f"submodules listed in {ops[0].text}", _text(cmd),
                               "submodule remotes come from the cloned repository"))
        return out
    if sub in ("fetch", "pull"):
        ops, opts = _operands(rest, _GIT_FETCH_VALUE)
        if "--all" in opts or "--multiple" in opts:
            return [Finding("git_fetch", "every remote configured in the repository", _text(cmd))]
        remote = ops[0] if ops else shell_split.Word("origin")
        found = _remote_finding(remote, cmd, trusted)
        return [found] if found else []
    if sub == "submodule":
        ops, _ = _operands(rest, {"-b", "--branch", "--name", "--reference", "--depth", "-j",
                                  "--jobs"})
        action = ops[0].text if ops else ""
        if action == "add" and len(ops) > 1:
            found = _remote_finding(ops[1], cmd, trusted)
            return [found] if found else []
        if action in ("update", "foreach", "init"):
            return [Finding("git_fetch", "submodule remotes listed in .gitmodules", _text(cmd),
                            "submodule remotes come from the repository itself")]
    return []


def _registry_for(eco: str, opts: dict) -> list[str]:
    if eco == "pypi":
        regs = opts.get("-i", []) + opts.get("--index-url", []) + opts.get("--extra-index-url", [])
        regs += opts.get("--index", []) + opts.get("--default-index", [])
        return regs or ["pypi.org"]
    if eco == "npm":
        return opts.get("--registry", []) or ["registry.npmjs.org"]
    if eco == "gem":
        return opts.get("--source", []) + opts.get("-s", []) or ["rubygems.org"]
    if eco == "cargo":
        return opts.get("--index", []) + opts.get("--registry", []) or ["crates.io"]
    if eco == "go":
        return ["proxy.golang.org"]
    if eco == "composer":
        return ["packagist.org"]
    if eco == "conda":
        return [f"conda.anaconda.org/{c}" for c in opts.get("-c", []) + opts.get("--channel", [])] \
            or ["conda.anaconda.org"]
    return ["an unknown registry"]


def _package_finding(cmd: shell_split.SimpleCommand, kind: str, eco: str,
                     specs: list[shell_split.Word], opts: dict, trusted: TrustedSources,
                     *, from_manifest: str = "") -> Optional[Finding]:
    registries = _registry_for(eco, opts)
    reasons: list[str] = []
    plain = True
    shown: list[str] = []
    for w in specs:
        shown.append(_shown(w))
        if not w.literal or not _PLAIN_PACKAGE.match(w.text) or w.text.startswith((".", "/", "~")) \
                or w.text.endswith((".whl", ".tar.gz", ".tgz", ".zip", ".gem", ".crate")):
            plain = False
            if w.literal and (_URL.match(w.text) or w.text.startswith("git+")):
                if trusted.remote_ok(w.text):
                    shown[-1] = ""
                    continue
            reasons.append(f"{_shown(w)} is not a registry package name")
    shown = [s for s in shown if s]
    if from_manifest:
        plain = False
        shown.append(from_manifest)
    for local in ("-r", "--requirement", "-e", "--editable", "-f", "--find-links", "-c",
                  "--constraint", "--path", "--git"):
        for value in opts.get(local, []):
            plain = False
            shown.append(f"{local} {value}")
    if not shown:
        return None
    registries_ok = all(trusted.registry_ok(r) for r in registries)
    if plain and registries_ok:
        return None
    origin = ", ".join(shown[:6]) + (" ..." if len(shown) > 6 else "")
    if registries and registries != ["an unknown registry"]:
        origin += f" from {', '.join(registries[:3])}"
    detail = "; ".join(reasons[:2]) or ("" if registries_ok else "the registry is not on the trusted list")
    return Finding(kind, origin, _text(cmd), detail)


_PM_INSTALL = {
    # program: (ecosystem, {subcommand: kind}, value options, short value letters)
    "pip": ("pypi", {"install": "package_install", "download": "package_install",
                     "wheel": "package_install"}, _PIP_VALUE, ""),
    "pipx": ("pypi", {"install": "package_install", "inject": "package_install",
                      "run": "run_package", "upgrade": "package_install"},
             {"--index-url", "--pip-args", "--python", "--suffix", "--spec"}, ""),
    "npm": ("npm", {"install": "package_install", "i": "package_install", "add": "package_install",
                    "ci": "package_install", "update": "package_install", "up": "package_install",
                    "rebuild": "package_install", "exec": "run_package", "x": "run_package",
                    "install-test": "package_install", "it": "package_install"},
            {"--registry", "--prefix", "-w", "--workspace", "--package"}, ""),
    "yarn": ("npm", {"add": "package_install", "install": "package_install",
                     "dlx": "run_package", "upgrade": "package_install", "": "package_install"},
             {"--registry", "--cwd", "-p", "--package"}, ""),
    "pnpm": ("npm", {"add": "package_install", "install": "package_install", "i": "package_install",
                     "update": "package_install", "up": "package_install", "dlx": "run_package"},
             {"--registry", "-C", "--dir", "--filter"}, ""),
    "bun": ("npm", {"add": "package_install", "install": "package_install", "i": "package_install",
                    "x": "run_package", "update": "package_install"},
            {"--registry", "--cwd"}, ""),
    "gem": ("gem", {"install": "package_install", "update": "package_install"},
            {"--source", "-s", "-v", "--version", "-i", "--install-dir"}, ""),
    "bundle": ("gem", {"install": "package_install", "update": "package_install",
                       "": "package_install"}, {"--gemfile", "--path"}, ""),
    "cargo": ("cargo", {"install": "package_install", "add": "package_install"},
              {"--git", "--path", "--index", "--registry", "--branch", "--tag", "--rev",
               "--version", "--root", "--features", "-F"}, ""),
    "go": ("go", {"install": "package_install", "get": "package_install"}, {"-C"}, ""),
    "composer": ("composer", {"require": "package_install", "install": "package_install",
                              "update": "package_install", "create-project": "package_install"},
                 {"-d", "--working-dir"}, ""),
    "poetry": ("pypi", {"add": "package_install", "install": "package_install",
                        "update": "package_install"}, {"-C", "--directory", "--source"}, ""),
    "pipenv": ("pypi", {"install": "package_install", "sync": "package_install",
                        "update": "package_install"}, {"-i", "--index", "--pypi-mirror"}, ""),
    "conda": ("conda", {"install": "package_install", "create": "package_install",
                        "update": "package_install"}, {"-c", "--channel", "-n", "--name", "-p",
                                                       "--prefix", "--file"}, ""),
    "mamba": ("conda", {"install": "package_install", "create": "package_install",
                        "update": "package_install"}, {"-c", "--channel", "-n", "--name", "-p",
                                                       "--prefix", "--file"}, ""),
}
_RUNNERS = {"npx": "npm", "bunx": "npm", "uvx": "pypi", "pnpx": "npm"}
_MANIFEST = {"npm": "dependencies in package.json", "gem": "gems in the Gemfile",
             "pypi": "dependencies in the project manifest", "go": "modules in go.mod",
             "composer": "dependencies in composer.json", "cargo": "the crate's dependencies",
             "conda": "the environment file"}


def _classify_packages(cmd: shell_split.SimpleCommand, key: str, args: list[shell_split.Word],
                       trusted: TrustedSources) -> list[Finding]:
    if key in _RUNNERS:
        ops, opts = _operands(args, {"-p", "--package", "--registry", "--from", "--with",
                                     "--index-url", "--python"})
        specs = ops[:1] + [shell_split.Word(v) for v in opts.get("-p", []) + opts.get("--package", [])
                           + opts.get("--from", []) + opts.get("--with", [])]
        if not specs:
            return []
        found = _package_finding(cmd, "run_package", _RUNNERS[key], specs, opts, trusted)
        return [found] if found else []
    if key == "uv":
        if args and args[0].text == "pip":
            return _classify_packages(cmd, "pip", args[1:], trusted)
        if args and args[0].text == "tool" and len(args) > 1:
            sub = args[1].text
            if sub in ("install", "run"):
                ops, opts = _operands(args[2:], {"--from", "--with", "--index-url", "--index",
                                                 "--python"})
                kind = "run_package" if sub == "run" else "package_install"
                found = _package_finding(cmd, kind, "pypi", ops[:1], opts, trusted)
                return [found] if found else []
            return []
        if args and args[0].text in ("add", "sync"):
            ops, opts = _operands(args[1:], {"--index", "--default-index", "--index-url",
                                             "--extra-index-url", "-r", "--requirements"})
            found = _package_finding(cmd, "package_install", "pypi", ops, opts, trusted,
                                     from_manifest="" if ops else _MANIFEST["pypi"])
            return [found] if found else []
        return []
    if key == "go" and args and args[0].text == "run":
        ops, _ = _operands(args[1:], {"-C", "-exec", "-o", "-tags", "-ldflags"})
        if ops and "@" in ops[0].text:
            found = _package_finding(cmd, "run_package", "go", ops[:1], {}, trusted)
            return [found] if found else []
        return []
    spec = _PM_INSTALL.get(key)
    if spec is None:
        return []
    eco, subs, value_opts, short_value = spec
    # Skip global options to the subcommand.
    k = 0
    while k < len(args) and args[k].literal and args[k].text.startswith("-"):
        k += 2 if args[k].text in value_opts else 1
    sub_word = args[k] if k < len(args) else None
    sub = sub_word.text if sub_word is not None else ""
    if sub_word is not None and not sub_word.literal:
        return [Finding("package_install", f"{key} {_shown(sub_word)}", _text(cmd))]
    if key == "yarn" and sub == "global" and k + 1 < len(args):
        k += 1
        sub = args[k].text
    if key == "pnpm" and sub == "exec":
        return []
    kind = subs.get(sub) if sub in subs else (subs.get("") if sub_word is None else None)
    if kind is None:
        return []
    rest = args[k + 1:] if sub_word is not None else []
    ops, opts = _operands(rest, value_opts, short_value)
    for flag in ("-g", "--global", "-D", "--dev", "-E", "--exact", "-U", "--upgrade", "--user"):
        opts.pop(flag, None)
    if kind == "run_package":
        ops = ops[:1]
    manifest = ""
    if not ops and not any(o in opts for o in ("-r", "--requirement", "-e", "--editable", "--git",
                                                "--path", "--file")):
        manifest = _MANIFEST.get(eco, "the project manifest")
    found = _package_finding(cmd, kind, eco, ops, opts, trusted, from_manifest=manifest)
    return [found] if found else []


_DOCKER_GLOBAL_VALUE = {"-H", "--host", "-c", "--context", "--config", "-l", "--log-level",
                        "--tlscacert", "--tlscert", "--tlskey", "--url", "--connection",
                        "--root", "--runroot", "--storage-driver", "--namespace", "-n"}
_DOCKER_RUN_VALUE = {
    "-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "-u", "--user",
    "--network", "--net", "--entrypoint", "-l", "--label", "--mount", "--platform", "--pull",
    "--cpus", "-m", "--memory", "--add-host", "--dns", "--env-file", "-h", "--hostname",
    "--cap-add", "--cap-drop", "--device", "--security-opt", "--restart", "--runtime", "--tmpfs",
    "--ulimit", "--log-driver", "--log-opt", "--ipc", "--pid", "--shm-size", "--gpus",
    "--stop-signal", "--health-cmd", "--cidfile", "--link", "--expose", "-a", "--attach",
    "--group-add", "--volumes-from", "--memory-swap", "--cpu-shares", "-c", "--cpuset-cpus",
    "--userns", "--uts", "--cgroupns", "--label-file", "--network-alias", "--ip", "--ip6",
    "--mac-address", "--sysctl", "--stop-timeout", "--storage-opt", "--isolation",
    "--detach-keys", "--domainname", "--dns-search", "--dns-option", "--blkio-weight",
    "--oom-score-adj", "--pids-limit", "--cgroup-parent", "--annotation", "--arch", "--os",
    "--variant", "--creds", "--authfile", "--image-volume", "--secret", "--timeout"}
_DOCKER_RUN_BOOL = {"-d", "--detach", "-i", "--interactive", "-t", "--tty", "-it", "-ti", "--rm",
                    "--privileged", "-P", "--publish-all", "--init", "--read-only", "-q", "--quiet",
                    "--no-healthcheck", "--oom-kill-disable", "--sig-proxy", "--disable-content-trust",
                    "--replace", "--tls-verify", "-a", "--all-tags"}


def _docker_image(args: list[shell_split.Word]) -> tuple[Optional[shell_split.Word], bool]:
    """(image word, read with certainty) of ``run``/``create``/``pull`` arguments."""
    k = 0
    while k < len(args):
        w = args[k]
        t = w.text
        if not w.literal:
            return w, False
        if t == "--":
            k += 1
            break
        if not t.startswith("-") or t == "-":
            return w, True
        if "=" in t or t in _DOCKER_RUN_BOOL:
            k += 1
            continue
        if t in _DOCKER_RUN_VALUE:
            k += 2
            continue
        if t.startswith("--"):
            # An option we do not know may take a value: the image is unclear.
            nxt = args[k + 1] if k + 1 < len(args) else None
            return nxt, False
        if len(t) > 2 and all(("-" + ch) in _DOCKER_RUN_BOOL for ch in t[1:]):
            k += 1
            continue
        if ("-" + t[-1]) in _DOCKER_RUN_VALUE:
            k += 2
            continue
        return (args[k + 1] if k + 1 < len(args) else None), False
    return (args[k] if k < len(args) else None), True


def _classify_docker(cmd: shell_split.SimpleCommand, key: str, args: list[shell_split.Word],
                     trusted: TrustedSources, ledger: Ledger) -> list[Finding]:
    k = 0
    while k < len(args) and args[k].literal and args[k].text.startswith("-"):
        k += 2 if args[k].text in _DOCKER_GLOBAL_VALUE else 1
    if k >= len(args):
        return []
    sub = args[k].text
    rest = args[k + 1:]
    if key == "docker-compose":
        sub, rest = "compose", args[k:]
    if sub in ("container", "image") and rest:
        sub, rest = rest[0].text, rest[1:]
    if sub == "compose":
        ops, _ = _operands(rest, {"-f", "--file", "-p", "--project-name", "--profile",
                                  "--env-file", "--project-directory"})
        action = ops[0].text if ops else ""
        if action in ("up", "pull", "run", "create", "start", "build"):
            return [Finding("container_image", "images and builds named in the compose file",
                            _text(cmd), "compose files are not checked against the trusted list")]
        return []
    if sub in ("load", "import"):
        return [Finding("container_image", "an image read from a file or archive", _text(cmd))]
    if sub in ("build", "buildx"):
        ops, _ = _operands(rest, {"-t", "--tag", "-f", "--file", "--build-arg", "--target",
                                  "--platform", "--network", "--secret", "--ssh", "--label",
                                  "--cache-from", "--cache-to", "--output", "-o", "--progress"})
        ops = [w for w in ops if w.text != "build"]
        if ops:
            ctx = ops[-1]
            origin = ledger.lookup(ctx.text) if ctx.literal else None
            if origin is not None or (ctx.literal and (_URL.match(ctx.text)
                                                       or ctx.text.startswith("git@"))):
                return [Finding("downloaded_exec", f"{ctx.text} (from {origin or ctx.text})",
                                _text(cmd), "the build runs the context's Dockerfile")]
        return []
    if sub not in ("run", "create", "pull"):
        return []
    image, certain = _docker_image(rest)
    if image is None:
        return [Finding("container_image", "an image that could not be read", _text(cmd))]
    if image.literal and certain and trusted.image_ok(image.text):
        return []
    origin = _shown(image)
    if not certain:
        origin += " (image could not be read with certainty)"
    return [Finding("container_image", origin, _text(cmd))]


def _is_exec_path(dest: str) -> bool:
    norm = normalize_path(dest) if dest not in ("/",) else "/"
    if not norm:
        return False
    if norm == "/" or norm in ("~", "$HOME"):
        return True
    if norm.startswith(_EXEC_PREFIXES) and (norm in _EXEC_PREFIXES
                                            or norm.startswith(tuple(p + "/" for p in _EXEC_PREFIXES))):
        return True
    return bool(_EXEC_SEGMENTS.search(norm.lstrip("~")))


def _classify_archive(cmd: shell_split.SimpleCommand, key: str, args: list[shell_split.Word],
                      ledger: Ledger, downloads: list[Download], upstream: str = "") -> list[Finding]:
    archive = ""
    dest = ""
    absolute = False
    extract = False
    if key in ("tar", "bsdtar", "gtar"):
        ops, opts = _operands(args, {"--directory", "--file", "-C", "-f", "--exclude", "-T",
                                     "--files-from", "-X", "--transform", "--strip-components"},
                              "fCTXb")
        if args and args[0].literal and not args[0].text.startswith("-") and "x" in args[0].text:
            extract = True  # old style: tar xzf archive
            if "f" in args[0].text and len(args) > 1:
                archive = args[1].text
        extract = extract or "-x" in opts or "--extract" in opts or "--get" in opts
        archive = archive or (opts.get("-f") or opts.get("--file") or [""])[-1]
        dest = (opts.get("-C") or opts.get("--directory") or [""])[-1]
        absolute = "-P" in opts or "--absolute-names" in opts
    elif key == "unzip":
        ops, opts = _operands(args, {"-d", "-x"}, "dx")
        extract = True
        archive = ops[0].text if ops else ""
        dest = (opts.get("-d") or [""])[-1]
    elif key in ("7z", "7za", "7zr"):
        if args and args[0].text in ("x", "e"):
            extract = True
            for w in args[1:]:
                if w.text.startswith("-o"):
                    dest = w.text[2:]
                elif not w.text.startswith("-") and not archive:
                    archive = w.text
    elif key == "cpio":
        _, opts = _operands(args, {"-D", "--directory", "-F", "--file", "-I", "-O"}, "DFIO")
        if "-i" in opts or "--extract" in opts:
            extract = True
            dest = (opts.get("-D") or opts.get("--directory") or [""])[-1]
            archive = (opts.get("-F") or opts.get("-I") or opts.get("--file") or [""])[-1]
    if not extract:
        return []
    origin = ledger.lookup(archive) if archive else None
    if origin is None and archive:
        origin = next((d.origin for d in downloads
                       if not d.is_dir and posixpath.basename(normalize_path(d.path))
                       == posixpath.basename(normalize_path(archive))), None)
    if cmd.piped_in and not archive:
        archive = "standard input"
        origin = origin or upstream or None
    if absolute or (dest and _is_exec_path(dest)):
        where = "absolute member paths" if absolute and not dest else dest
        return [Finding("archive_extract",
                        f"{archive or 'an archive'}" + (f" (from {origin})" if origin else "")
                        + f" into {where}", _text(cmd))]
    return []


def _chmod_exec(args: list[shell_split.Word]) -> tuple[bool, list[shell_split.Word]]:
    ops = [w for w in args if not (w.literal and w.text.startswith("-") and not w.text.startswith("-x"))]
    if not ops:
        return False, []
    mode = ops[0].text
    executable = False
    if re.fullmatch(r"[0-7]{3,4}", mode):
        executable = any(int(d) & 1 for d in mode[-3:])
    elif re.fullmatch(r"[ugoa]*[+=][rwxXst]*(,[ugoa]*[+=-][rwxXst]*)*", mode):
        executable = "x" in mode.split("-", 1)[0] or "X" in mode
    return executable, ops[1:]


def _interp_script_args(key: str, args: list[shell_split.Word]) -> list[shell_split.Word]:
    """Words an interpreter may read as a script file (conservative: all operands)."""
    out = []
    skip = False
    for w in args:
        if skip:
            skip = False
            continue
        t = w.text
        if t in ("-c", "-e", "-E", "-r", "--eval", "-p", "--print"):
            break  # inline code follows; inline code is checked separately
        if t in ("-m", "-W", "-X", "-I", "--require", "-r"):
            skip = True
            continue
        if w.literal and t.startswith("-"):
            continue
        out.append(w)
    return out


def _reads_stdin_script(key: str, args: list[shell_split.Word]) -> bool:
    if key in ("source", "."):
        return False
    for w in args:
        t = w.text
        if t in ("-c", "-e", "-E", "-r", "--eval", "-m", "-p", "--print", "-V", "--version",
                 "-h", "--help"):
            return False
        if t == "-" or t == "-s":
            return True
        if w.literal and t.startswith("-"):
            continue
        return False
    return True


def _payload_texts(cmd: shell_split.SimpleCommand) -> list[str]:
    """Inline code of ``python -c``, ``perl -e``, ``php -r``, ``node -e``, ``ruby -e``."""
    out = []
    words = cmd.words
    for i, w in enumerate(words[1:], start=1):
        if w.text in ("-c", "-e", "-E", "-r", "--eval", "-p", "--print") and i + 1 < len(words):
            out.append(words[i + 1].text)
    return out


def _loader_snippet(text: str) -> Optional[str]:
    """The first unsafe loader call in ``text``, with its arguments."""
    for m in _LOADER.finditer(text or ""):
        start = m.start()
        end = min(len(text), m.end() + 120)
        depth = 0
        for i in range(m.end(), end):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                if depth == 0:
                    end = i + 1
                    break
                depth -= 1
        snippet = text[start:end].strip()
        if snippet.startswith("yaml.load") and re.search(r"\b(?:C?Safe|Base)Loader\b", snippet):
            continue  # yaml.load with a safe loader builds plain data only
        if snippet.startswith("torch.load") and re.search(r"weights_only\s*=\s*True", snippet):
            continue
        return snippet
    return None


def _data_files(text: str) -> list[str]:
    names = re.findall(r"['\"]([^'\"\s]{1,200}\.(?:pkl|pickle|joblib|pt|pth|ckpt|npy|npz|yaml|yml|"
                       r"ser|bin|db|dat|sav|model))['\"]", text or "", re.I)
    names += _URL_IN_TEXT.findall(text or "")
    out: list[str] = []
    for n in names:
        if n not in out:
            out.append(n)
    return out[:4]


def _loader_finding(text: str, command: str, ledger: Ledger) -> Optional[Finding]:
    snippet = _loader_snippet(text)
    if snippet is None:
        return None
    files = _data_files(text)
    origin = snippet
    if files:
        tracked = [f"{f} (downloaded from {ledger.lookup(f)})" if ledger.lookup(f) else f for f in files]
        origin += " on " + ", ".join(tracked)
    return Finding("loader", origin, command[:300],
                   "deserializing data can run code chosen by whoever produced it")


def _script_texts(tool_name: str, tool_args: Optional[dict]) -> list[str]:
    from app.services.agent.interception_rules import _script_text

    text = _script_text(tool_name, tool_args)
    return [text] if text else []


def classify(tool_name: str, tool_args: Optional[dict], *, ledger: Optional[Ledger] = None,
             trusted: Optional[TrustedSources] = None) -> list[Finding]:
    """Every way this call would fetch and run, or load, target-supplied code."""
    from app.services.agent.interception_rules import command_text, shell_analysis

    ledger = ledger if ledger is not None else Ledger()
    trusted = trusted if trusted is not None else NO_TRUST
    findings: list[Finding] = []
    analysis = shell_analysis(tool_name, tool_args)
    command = command_text(tool_name, tool_args) or ""
    if analysis is not None:
        downloads = [d for c in analysis.commands for d in _cmd_downloads(c)]
        local = Ledger()
        for e in (ledger.files, ledger.dirs):
            for p, o in e.items():
                local.add(p, o, is_dir=e is ledger.dirs)
        for d in downloads:
            local.add(d.path, d.origin, d.is_dir)
        commands = analysis.commands
        downloader_stages = {(c.pipeline, c.stage): c for c in commands
                             if c.words and _key(c.words[0]) in DOWNLOADERS}
        in_untrusted_dir: Optional[str] = None
        python_seen = False
        for cmd in commands:
            if not cmd.words:
                continue
            first = cmd.words[0]
            key = _key(first)
            args = cmd.words[1:]
            if key in _PY_KEYS:
                python_seen = True
            if not first.literal and any(w.literal and w.text in _DYNAMIC_SUBCOMMANDS for w in args):
                # "$PM install x": the program is only known at run time.
                findings.append(Finding("unreadable", f"{_text(cmd)} (program known only at run time)",
                                        _text(cmd)))
                continue
            # cd into a downloaded directory, then build or run from it.
            if key == "cd" and args:
                in_untrusted_dir = local.lookup(args[0].text) if args[0].literal else None
                continue
            if in_untrusted_dir and (key in BUILD_TOOLS or "/" in first.text):
                findings.append(Finding("downloaded_exec", f"working directory from {in_untrusted_dir}",
                                        _text(cmd), "a build or script run inside downloaded code"))
            if key == "git":
                findings += _classify_git(cmd, args, trusted)
            elif key in ("gh",) and len(args) >= 3 and args[0].text == "repo" and args[1].text == "clone":
                f = _remote_finding(shell_split.Word("https://github.com/" + args[2].text, args[2].literal),
                                    cmd, trusted)
                if f:
                    findings.append(f)
            elif key in ("hg", "svn") and args and args[0].text in ("clone", "pull", "checkout", "co",
                                                                    "export", "update"):
                ops, _ = _operands(args[1:])
                remote = ops[0] if ops else shell_split.Word("default")
                f = _remote_finding(remote, cmd, trusted)
                if f:
                    findings.append(f)
            elif key in _PM_INSTALL or key in _RUNNERS or key == "uv":
                findings += _classify_packages(cmd, key, args, trusted)
            elif key in _PY_KEYS and len(args) >= 2 and args[0].text == "-m" and args[1].text == "pip":
                findings += _classify_packages(cmd, "pip", args[2:], trusted)
            elif key in ("docker", "podman", "nerdctl", "docker-compose", "finch"):
                findings += _classify_docker(cmd, key, args, trusted, ledger=local)
            elif key == "kubectl" and args and args[0].text == "run":
                _, opts = _operands(args[1:], set())
                for image in opts.get("--image", []):
                    if not trusted.image_ok(image):
                        findings.append(Finding("container_image", image, _text(cmd)))
            elif key in ("tar", "bsdtar", "gtar", "unzip", "7z", "7za", "7zr", "cpio"):
                ups = [downloader_stages[(cmd.pipeline, s)] for s in range(cmd.stage)
                       if (cmd.pipeline, s) in downloader_stages] if cmd.piped_in else []
                upstream = next((w.text for u in ups for w in u.words
                                 if w.literal and _URL.match(w.text)), "")
                findings += _classify_archive(cmd, key, args, local, downloads, upstream)
            elif key == "chmod":
                executable, targets = _chmod_exec(args)
                for t in targets if executable else []:
                    origin = local.lookup(t.text) if t.literal else None
                    if origin is not None:
                        findings.append(Finding("downloaded_exec", f"{t.text} (from {origin})",
                                                _text(cmd), "marks a downloaded file executable"))
            elif key == "java":
                for i, w in enumerate(args):
                    if w.text in ("-jar", "-cp", "-classpath", "--class-path") and i + 1 < len(args):
                        for part in args[i + 1].text.split(":"):
                            origin = local.lookup(part)
                            if origin is not None:
                                findings.append(Finding("loader", f"{part} (from {origin})", _text(cmd),
                                                        "runs a downloaded Java program"))
            # A downloaded file run directly or by an interpreter.
            if "/" in first.text and first.literal:
                origin = local.lookup(first.text)
                if origin is not None:
                    findings.append(Finding("downloaded_exec", f"{first.text} (from {origin})",
                                            _text(cmd)))
            if key in INTERPRETERS:
                for w in _interp_script_args(key, args):
                    origin = local.lookup(w.text) if w.literal else None
                    if origin is not None:
                        findings.append(Finding("downloaded_exec", f"{w.text} (from {origin})",
                                                _text(cmd)))
                        break
                # Downloaded content piped into a shell or interpreter.
                if cmd.piped_in and _reads_stdin_script(key, args):
                    ups = [downloader_stages[(cmd.pipeline, s)] for s in range(cmd.stage)
                           if (cmd.pipeline, s) in downloader_stages]
                    if ups:
                        urls = [w.text for u in ups for w in u.words if w.literal and _URL.match(w.text)]
                        findings.append(Finding("pipe_to_shell", ", ".join(urls[:3]) or _text(ups[0]),
                                                _text(cmd), f"{_text(ups[0])} | {first.text}"))
                    else:
                        # "cat downloaded.sh | sh": a tracked file fed to the shell.
                        for up in commands:
                            if up.pipeline != cmd.pipeline or up.stage >= cmd.stage:
                                continue
                            hit = next(((w.text, local.lookup(w.text)) for w in up.words[1:]
                                        if w.literal and local.lookup(w.text)), None)
                            if hit:
                                findings.append(Finding("downloaded_exec", f"{hit[0]} (from {hit[1]})",
                                                        _text(cmd), f"{_text(up)} | {first.text}"))
                                break
                for payload in _payload_texts(cmd):
                    f = _loader_finding(payload, _text(cmd), local)
                    if f:
                        findings.append(f)
        if _SUBST_EXEC.search(command):
            urls = _URL_IN_TEXT.findall(command)
            findings.append(Finding("pipe_to_shell", ", ".join(urls[:3]) or "a downloaded script",
                                    command[:300], "downloaded content run through a substitution"))
        # Here-documents and here-strings fed to Python are not argv words.
        if python_seen and not any(f.kind == "loader" for f in findings):
            f = _loader_finding(command, command, local)
            if f:
                findings.append(f)
        if not analysis.confident and not findings and _KEYWORDS.search(command):
            findings.append(Finding("unreadable", "unknown (" + "; ".join(analysis.reasons[:2]) + ")",
                                    command[:300]))
    # Code-running tools: a PoC, probe, browser or custom sandbox script.
    for text in _script_texts(tool_name, tool_args):
        f = _loader_finding(text, text[:300], ledger)
        if f:
            findings.append(f)
    # One finding per (kind, origin).
    unique: list[Finding] = []
    seen = set()
    for f in findings:
        key = (f.kind, f.origin)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique[:MAX_FINDINGS]


def summary(findings: list[Finding]) -> Optional[dict]:
    """What the approval card shows: the class, its label and each exact origin."""
    if not findings:
        return None
    return {"class": REASON_CLASS, "label": REASON_LABEL,
            "origins": [f.to_dict() for f in findings]}


def needs_person_text(findings: list[Finding]) -> str:
    first = findings[0]
    more = f" (+{len(findings) - 1} more)" if len(findings) > 1 else ""
    return (f"Target-supplied code: this call {KIND_LABELS.get(first.kind, first.kind)} "
            f"from {first.origin}{more}. A person must approve it.")
