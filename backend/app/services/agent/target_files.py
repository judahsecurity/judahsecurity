"""Targets the agent passes in files (m3).

Scanner CLIs read target lists from files (``nuclei -l``, ``nmap -iL``,
``subfinder -dL``, ``sqlmap -m`` / ``-r``, ``ffuf -request``, ``curl -K``,
``-u`` / ``-target`` values that name a file, ...). The run-scope gate
(``tool_target_scope``) used to check only targets written inline; a file
could name any host. This module closes that:

* **Where the file may be.** Only inside the run's session workspace
  (``AGENT_WORKSPACE_DIR/<org>/<session>/``: operator uploads, ``sandbox/``,
  ``scripts/``, ``artifacts/``). A relative path is read relative to that
  directory, an absolute path must resolve inside it. Symlinks, hard links,
  ``..`` and anything outside are refused.
* **What is read.** At most ``AGENT_TARGET_FILE_MAX_BYTES`` (1 MiB) and
  ``AGENT_TARGET_FILE_MAX_TARGETS`` lines; a larger file refuses the call and
  says so. Every line must name a host, IP, CIDR or URL (a line that names
  none refuses the call: the tool might still treat it as a host). Request
  files (``sqlmap -r``, ``ffuf -request``) give the request-line URL and the
  ``Host`` header; curl config files give their ``url`` entries and every
  ``http(s)://`` URL in them.
* **What is run.** The checked bytes are copied to a private snapshot
  (``<workspace root>/.target-snapshots/<org>/<session>/``, mode 0600) and the
  argument is rewritten to point at it, so the tool reads exactly what was
  checked, not a file changed after the check.

Every target found goes through the same gate as an inline target. Without
an organization or session context there is no workspace: a file reference
is then refused.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

SNAPSHOT_DIRNAME = ".target-snapshots"
SNAPSHOT_TTL_SECONDS = 6 * 3600

LIST, REQUEST, CURL_CONFIG = "list", "request", "curl_config"

# Flags whose value is a file of targets, for every tool.
_COMMON_FILE_FLAGS: Dict[str, str] = {
    "-list": LIST, "--list": LIST, "-iL": LIST, "-dL": LIST, "-hL": LIST, "-tL": LIST,
    "-hl": LIST, "-input": LIST, "--input": LIST, "-input-file": LIST, "--input-file": LIST,
    "-target-list": LIST, "--target-list": LIST, "--includefile": LIST, "-df": LIST,
    "--targets_in": LIST, "--targets-in": LIST,
}
# Per tool: extra file flags (``-l`` means a list only for these tools).
_TOOL_FILE_FLAGS: Dict[str, Dict[str, str]] = {
    "execute_nuclei": {"-l": LIST},
    "execute_httpx": {"-l": LIST},
    "execute_naabu": {"-l": LIST},
    "execute_dnsx": {"-l": LIST},
    "execute_tlsx": {"-l": LIST},
    "execute_katana": {"-l": LIST},
    "execute_subfinder": {"-l": LIST},
    "execute_shuffledns": {"-l": LIST},
    "execute_alterx": {"-l": LIST},
    "execute_sqlmap": {"-m": LIST, "--bulkfile": LIST, "-l": LIST, "-r": REQUEST,
                       "--requestfile": REQUEST},
    "execute_ffuf": {"-request": REQUEST, "--request": REQUEST},
    "execute_curl": {"-K": CURL_CONFIG, "--config": CURL_CONFIG},
    "execute_testssl": {"--file": LIST},
    "execute_whatweb": {"-i": LIST},
    "execute_wafw00f": {"-i": LIST},
    "execute_arjun": {"-i": LIST},
    "execute_hydra": {"-M": LIST},
    "execute_gospider": {"-S": LIST, "--sites": LIST},
    "execute_commix": {"-m": LIST, "--bulkfile": LIST, "-r": REQUEST},
    "execute_xsstrike": {"--seeds": LIST},
}
# Per tool: common flags that mean something else for that tool.
_NOT_FILE_FLAG: Dict[str, frozenset] = {
    "execute_hydra": frozenset({"-input"}),
}
# Flags whose value cannot be checked at all.
REFUSED_FLAGS: Dict[str, str] = {
    "-iR": "random targets cannot be checked against scope",
}
# Value suffixes that make a target-flag value a file name.
_FILE_SUFFIXES = frozenset({
    "txt", "lst", "list", "csv", "tsv", "json", "jsonl", "xml", "log", "out", "req", "http",
    "har", "conf", "cfg", "gnmap", "nmap", "yaml", "yml", "ini", "toml",
})


class TargetFileError(ValueError):
    """The file reference refuses the call; the message says why."""


@dataclass
class FileRef:
    index: int          # token index holding the path
    flag: str           # flag that introduced it ("" for a positional file)
    value: str          # the path as written
    kind: str           # LIST / REQUEST / CURL_CONFIG
    eq_form: bool = False  # written as --flag=value


@dataclass
class FileTargets:
    ref: FileRef
    snapshot: str
    hosts: List[str] = field(default_factory=list)


def _settings():
    from app.core.config import settings

    return settings


def max_bytes() -> int:
    return max(1, int(getattr(_settings(), "AGENT_TARGET_FILE_MAX_BYTES", 1024 * 1024) or 1))


def max_targets() -> int:
    return max(1, int(getattr(_settings(), "AGENT_TARGET_FILE_MAX_TARGETS", 20000) or 1))


def file_flags(tool_name: str) -> Dict[str, str]:
    flags = {k: v for k, v in _COMMON_FILE_FLAGS.items()
             if k not in _NOT_FILE_FLAG.get(tool_name, frozenset())}
    flags.update(_TOOL_FILE_FLAGS.get(tool_name, {}))
    return flags


def path_like(value: str) -> bool:
    """True when a target-flag value names a file rather than a host or URL."""
    v = str(value or "").strip().strip("'\"")
    if not v or "://" in v:
        return False
    if v.startswith(("/", "./", "../", "~", ".\\")):
        return True
    if "/" in v:
        head = v.split("/", 1)[0]
        try:
            import ipaddress

            ipaddress.ip_network(v, strict=False)
            return False  # a CIDR
        except ValueError:
            pass
        return "." not in head and ":" not in head  # sandbox/x/hosts.txt, artifacts/t
    if "." in v and "," not in v:
        return v.rsplit(".", 1)[-1].lower() in _FILE_SUFFIXES
    return False


def find_refs(tool_name: str, tokens: List[str], target_flags: frozenset,
              skip_flags: frozenset) -> Tuple[List[FileRef], Optional[str]]:
    """File references in a token list, and a refusal reason for flags that
    cannot be checked at all (or None)."""
    flags = file_flags(tool_name)
    refs: List[FileRef] = []
    i = 0
    if tool_name == "execute_dalfox" and len(tokens) > 1 and tokens[0] == "file":
        refs.append(FileRef(1, "", tokens[1], LIST))
        i = 2
    if tool_name == "execute_kiterunner":
        for j, tok in enumerate(tokens):
            if not tok.startswith("-") and path_like(tok) and (j == 0 or not tokens[j - 1].startswith("-")):
                refs.append(FileRef(j, "", tok, LIST))
    while i < len(tokens):
        tok = tokens[i]
        if not tok.startswith("-"):
            i += 1
            continue
        flag, eq, value = tok.partition("=")
        if flag in REFUSED_FLAGS:
            return refs, f"{flag}: {REFUSED_FLAGS[flag]}"
        kind = flags.get(flag)
        if kind is None and flag in target_flags and flag not in skip_flags:
            candidate = value if eq else (tokens[i + 1] if i + 1 < len(tokens) else "")
            if path_like(candidate):
                kind = LIST
        if kind is not None:
            if eq:
                refs.append(FileRef(i, flag, value, kind, eq_form=True))
                i += 1
            else:
                if i + 1 >= len(tokens):
                    return refs, f"{flag} needs a file"
                refs.append(FileRef(i + 1, flag, tokens[i + 1], kind))
                i += 2
            continue
        i += 1
    return refs, None


# ---------------------------------------------------------------------------
# reading
# ---------------------------------------------------------------------------

def _real_base(organization_id, session_id) -> str:
    from app.services.agent import workspace

    try:
        org = int(organization_id)
    except (TypeError, ValueError):
        raise TargetFileError("there is no organization workspace to read target files from")
    try:
        base = workspace.session_dir(org, str(session_id or ""))
    except workspace.WorkspaceError as exc:
        raise TargetFileError(f"there is no run workspace to read target files from ({exc})")
    return os.path.realpath(str(base))


def snapshot_dir(organization_id, session_id, *, create: bool = False) -> str:
    from app.services.agent import workspace

    path = os.path.join(str(workspace.root()), SNAPSHOT_DIRNAME, str(int(organization_id)),
                        str(session_id))
    if create:
        os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def _inside(path: str, base: str) -> bool:
    try:
        return os.path.commonpath([path, base]) == base
    except ValueError:
        return False


def resolve_path(value: str, organization_id, session_id) -> str:
    """Real path of a target file inside the run's workspace (or one of its
    own snapshots), or ``TargetFileError``."""
    text = str(value or "").strip()
    if not text:
        raise TargetFileError("empty file path")
    if "\x00" in text or text.startswith("~") or "\\" in text:
        raise TargetFileError(f"{text}: only files in this run's workspace can be read")
    base = _real_base(organization_id, session_id)
    snaps = os.path.realpath(snapshot_dir(organization_id, session_id))
    if os.path.isabs(text):
        candidate = os.path.normpath(text)
    else:
        parts = text.split("/")
        if any(p in ("..",) for p in parts):
            raise TargetFileError(f"{text}: '..' is not allowed in a target file path")
        candidate = os.path.normpath(os.path.join(base, text))
    # No component below the base may be a symlink.
    root = base if _inside(candidate, base) else snaps if _inside(candidate, snaps) else None
    if root is None:
        raise TargetFileError(
            f"{text}: target files must be in this run's workspace (uploads, sandbox/, "
            "scripts/ or artifacts/); other paths are not read")
    probe = root
    for part in os.path.relpath(candidate, root).split(os.sep):
        if part in ("", "."):
            continue
        probe = os.path.join(probe, part)
        if os.path.islink(probe):
            raise TargetFileError(f"{text}: symlinks are not followed")
    real = os.path.realpath(candidate)
    if not (_inside(real, base) or _inside(real, snaps)):
        raise TargetFileError(f"{text}: the path leaves this run's workspace")
    return real


def _read(real: str, shown: str) -> bytes:
    limit = max_bytes()
    try:
        fd = os.open(real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        raise TargetFileError(f"{shown}: no such file in this run's workspace")
    except OSError as exc:
        raise TargetFileError(f"{shown}: the file cannot be read ({type(exc).__name__})")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TargetFileError(f"{shown}: not a regular file")
        if st.st_nlink > 1:
            raise TargetFileError(f"{shown}: hard-linked files are refused")
        if st.st_size > limit:
            raise TargetFileError(
                f"{shown}: the target file is {st.st_size} bytes; the cap is {limit} bytes "
                "(split it into smaller files)")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise TargetFileError(
                    f"{shown}: the target file is larger than the {limit}-byte cap "
                    "(split it into smaller files)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _host(piece: str) -> Optional[str]:
    from app.services.mcp_direct_guard import _host_from_piece

    try:
        return _host_from_piece(piece)
    except Exception:
        return None


_URL_RE = re.compile(r"https?://[^\s'\"<>,;|]+", re.I)


def _list_hosts(text: str, shown: str) -> List[str]:
    hosts: List[str] = []
    count = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        for piece in re.split(r"[\s,]+", line):
            if not piece:
                continue
            count += 1
            if count > max_targets():
                raise TargetFileError(
                    f"{shown}: more than {max_targets()} targets in one file; split it")
            host = _host(piece)
            if not host:
                raise TargetFileError(
                    f"{shown} line {number}: '{piece[:80]}' is not a host, IP, range or URL")
            hosts.append(host)
    return hosts


def _request_hosts(text: str, shown: str) -> List[str]:
    lines = text.replace("\r\n", "\n").split("\n")
    first = next((ln.strip() for ln in lines if ln.strip()), "")
    hosts: List[str] = []
    parts = first.split()
    if len(parts) >= 2 and "://" in parts[1]:
        host = _host(parts[1])
        if not host:
            raise TargetFileError(f"{shown}: the request line names no host")
        hosts.append(host)
    for ln in lines[1:]:
        if not ln.strip():
            break  # end of headers
        name, _, value = ln.partition(":")
        if name.strip().lower() == "host":
            host = _host(value.strip())
            if not host:
                raise TargetFileError(f"{shown}: the Host header names no host")
            hosts.append(host)
    if not hosts:
        raise TargetFileError(f"{shown}: the request names no host (no absolute URL or Host header)")
    return hosts


def _curl_config_hosts(text: str, shown: str) -> List[str]:
    hosts: List[str] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, value = "", ""
        m = re.match(r"^-{0,2}([A-Za-z0-9-]+)\s*[=:\s]?\s*(.*)$", line)
        if m:
            key, value = m.group(1).lower(), m.group(2).strip().strip("'\"")
        if key in ("url", "proxy", "preproxy", "x", "resolve", "connect-to", "doh-url"):
            if key in ("resolve", "connect-to"):
                raise TargetFileError(f"{shown} line {number}: '{key}' is not allowed in a curl config")
            host = _host(value or "")
            if not host:
                raise TargetFileError(f"{shown} line {number}: '{key}' names no host")
            hosts.append(host)
        for url in _URL_RE.findall(line):
            host = _host(url)
            if host:
                hosts.append(host)
    return hosts


def _purge(directory: str) -> None:
    now = time.time()
    try:
        names = os.listdir(directory)
    except OSError:
        return
    for name in names:
        path = os.path.join(directory, name)
        try:
            if now - os.lstat(path).st_mtime > SNAPSHOT_TTL_SECONDS:
                os.unlink(path)
        except OSError:
            continue


def _snapshot(data: bytes, organization_id, session_id) -> str:
    directory = snapshot_dir(organization_id, session_id, create=True)
    _purge(directory)
    digest = hashlib.sha256(data).hexdigest()[:24]
    path = os.path.join(directory, f"targets-{digest}.txt")
    tmp = f"{path}.{os.getpid()}.{time.monotonic_ns()}.part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)
    return path


def read_ref(ref: FileRef, organization_id, session_id, *, snapshot: bool = True) -> FileTargets:
    """Check the path, read the file, extract every target. ``TargetFileError``
    refuses the call."""
    real = resolve_path(ref.value, organization_id, session_id)
    data = _read(real, ref.value)
    text = data.decode("utf-8", errors="replace")
    if ref.kind == REQUEST:
        hosts = _request_hosts(text, ref.value)
    elif ref.kind == CURL_CONFIG:
        hosts = _curl_config_hosts(text, ref.value)
    else:
        hosts = _list_hosts(text, ref.value)
        if not hosts:
            raise TargetFileError(f"{ref.value}: the target file is empty")
    path = _snapshot(data, organization_id, session_id) if snapshot else real
    seen, unique = set(), []
    for host in hosts:
        host = host.lower().rstrip(".")
        if host not in seen:
            seen.add(host)
            unique.append(host)
    return FileTargets(ref=ref, snapshot=path, hosts=unique)


def rewrite(tokens: List[str], results: List[FileTargets]) -> List[str]:
    """Tokens with each checked file path replaced by its snapshot."""
    out = list(tokens)
    for item in results:
        ref = item.ref
        if ref.eq_form:
            out[ref.index] = f"{ref.flag}={item.snapshot}"
        else:
            out[ref.index] = item.snapshot
    return out


__all__ = [
    "CURL_CONFIG", "FileRef", "FileTargets", "LIST", "REQUEST", "TargetFileError",
    "file_flags", "find_refs", "max_bytes", "max_targets", "path_like", "read_ref",
    "resolve_path", "rewrite", "snapshot_dir",
]
