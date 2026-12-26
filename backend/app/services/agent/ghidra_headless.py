"""Optional Ghidra headless analysis of an uploaded native binary.

Two ways to reach Ghidra, both optional; neither is in the main image:

* **sidecar** (recommended, ``AGENT_GHIDRA_URL`` + ``AGENT_GHIDRA_TOKEN``): the
  ``ghidra-runner`` service from ``docker-compose.ghidra.yml`` (image built from
  ``backend/ghidra_sidecar``). It runs ``analyzeHeadless`` on an internal-only
  network with no egress, read-only root filesystem, dropped capabilities and
  bounded CPU/memory, the same isolation idea as the probe runner. The binary
  is POSTed to it; it answers with the export JSON.
* **local** (``AGENT_GHIDRA_HEADLESS`` = path to ``analyzeHeadless``, or
  ``GHIDRA_INSTALL_DIR``): runs in a private temp directory in this container
  with a wall-clock timeout. Use only where Ghidra was installed on purpose.

If neither is configured the tool returns ``installed: false`` with how to
enable it and never pretends to have analyzed anything.

The analysis is read-only: Ghidra imports and auto-analyzes the file and the
``ProwlExport.java`` post-script writes program info, functions, imports,
exports and defined strings. ``summarize`` turns that into a bounded review
prior: dangerous imports, ranked candidate functions (JNI entry points,
parsers, memory and command sinks), and URLs/hosts/secrets in strings
(secrets redacted). It is a reading order, never a finding.

The analysed project is kept for a day under the file's sha256
(``AGENT_GHIDRA_CACHE_DIR``), so the same file is not analysed twice and
``decompile`` can read any function of it later. ``query_export`` searches and
pages the full lists.

This module has no import-time dependency on the app so the sidecar image can
reuse ``run_local`` unchanged.

Modelled on ARTEX ``ghidra/client.go``, ``agent/tools_ghidra.go``,
``skills/ghidra`` and ``docker-compose.ghidra.yml``. Independent implementation.
"""

from __future__ import annotations

import asyncio
import fcntl
import gzip
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent / "ghidra_scripts"
SCRIPT_NAME = "ProwlExport.java"
DECOMPILE_SCRIPT = "ProwlDecompile.java"
DECOMPILE_TIMEOUT = 420
MAX_ADDRESSES = 5
CACHE_ENTRIES = 8
_ADDRESS = re.compile(r"(?:0x)?[0-9a-fA-F]{1,16}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
DEFAULT_TIMEOUT = 900
MAX_TIMEOUT = 3600
MAX_BINARY_BYTES = 300 * 1024 * 1024
MAX_RESULT_BYTES = 64 * 1024 * 1024

ENABLE_HINT = (
    "Ghidra is not configured. It is optional and not part of the main image. Either run the "
    "isolated sidecar: `docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d` "
    "(sets AGENT_GHIDRA_URL/AGENT_GHIDRA_TOKEN for the backend), or point AGENT_GHIDRA_HEADLESS "
    "at an installed analyzeHeadless (JDK 21 required). See docs/ASSESSMENT_CAPABILITIES.md."
)

DANGEROUS_IMPORTS = {
    "memory": ("strcpy", "strcat", "sprintf", "vsprintf", "gets", "memcpy", "memmove", "strncpy",
               "sscanf", "alloca", "wcscpy", "lstrcpy", "lstrcpya", "lstrcpyw", "strcpya", "scanf"),
    "command": ("system", "popen", "execve", "execl", "execlp", "execv", "execvp", "createprocessa",
                "createprocessw", "shellexecutea", "shellexecutew", "winexec", "dlopen",
                "loadlibrarya", "loadlibraryw"),
    "crypto": ("md5", "md5_init", "des_set_key", "rc4", "evp_des_cbc", "sha1_init", "rand", "srand"),
    "network": ("socket", "connect", "recv", "recvfrom", "send", "bind", "listen", "accept",
                "curl_easy_perform", "ssl_ctx_set_verify", "ssl_set_verify"),
    "format": ("printf", "fprintf", "snprintf", "syslog"),
}
_FUNC_HINTS = (
    (re.compile(r"^Java_|^JNI_OnLoad$", re.I), 40, "jni_entry"),
    (re.compile(r"parse|decode|deserial|unpack|read_?msg|handle|dispatch|process_?req", re.I), 25, "parser"),
    (re.compile(r"auth|login|passw|token|verify|check_?sig|license|root|jailbreak|frida|pin", re.I), 20,
     "security_check"),
    (re.compile(r"crypt|aes|rsa|hmac|key|cipher|sign", re.I), 15, "crypto"),
    (re.compile(r"exec|system|shell|cmd|spawn|popen", re.I), 25, "command"),
)


def _setting(name: str) -> str:
    value = (os.environ.get(name) or "").strip()
    if value:
        return value
    try:
        from app.core.config import settings

        return str(getattr(settings, name, "") or "").strip()
    except Exception:
        return ""


def headless_path() -> Optional[str]:
    explicit = _setting("AGENT_GHIDRA_HEADLESS")
    if not explicit:
        install = _setting("GHIDRA_INSTALL_DIR")
        explicit = str(Path(install) / "support" / "analyzeHeadless") if install else ""
    if not explicit:
        found = shutil.which("analyzeHeadless")
        return found
    return explicit if os.path.isfile(explicit) and os.access(explicit, os.X_OK) else None


def status() -> Dict[str, Any]:
    url, local = _setting("AGENT_GHIDRA_URL"), headless_path()
    if url:
        return {"installed": True, "mode": "sidecar", "url": url.split("@")[-1]}
    if local:
        return {"installed": True, "mode": "local", "analyze_headless": local}
    return {"installed": False, "mode": None, "how_to_enable": ENABLE_HINT}


def _cache_root() -> Path:
    explicit = (os.environ.get("AGENT_GHIDRA_CACHE_DIR") or "").strip()
    root = Path(explicit) if explicit else Path(tempfile.gettempdir()) / f"prowl-ghidra-{os.getuid()}"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or root.stat().st_uid != os.getuid():
        raise OSError("the Ghidra cache directory is not ours")
    return root


def _prune(root: Path) -> None:
    """Drops projects past their age, then the oldest beyond CACHE_ENTRIES."""
    hours = float(os.environ.get("AGENT_GHIDRA_CACHE_HOURS") or 24)
    entries = sorted((d for d in root.iterdir() if d.is_dir() and _SHA256.fullmatch(d.name)),
                     key=lambda d: d.stat().st_mtime, reverse=True)
    for i, entry in enumerate(entries):
        if i >= CACHE_ENTRIES or time.time() - entry.stat().st_mtime > hours * 3600:
            shutil.rmtree(entry, ignore_errors=True)


@contextmanager
def _locked(root: Path, sha256: str) -> Iterator[None]:
    """One Ghidra per project, across processes: a second one cannot open it."""
    with open(root / f"{sha256}.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def cached_export(sha256: str) -> Optional[Dict[str, Any]]:
    if not _SHA256.fullmatch(sha256 or ""):
        return None
    try:
        with gzip.open(_cache_root() / sha256 / "export.json.gz", "rt", encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError, EOFError):
        return None


def _store_export(directory: Path, export: Dict[str, Any]) -> None:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    with gzip.open(directory / "export.json.gz", "wt", encoding="utf-8") as stream:
        json.dump(export, stream)


def _headless(command: List[str], work: Path, timeout: int) -> Dict[str, Any]:
    """Runs analyzeHeadless in ``work`` and stops it, children included, after ``timeout``."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(work),
           "LANG": "C.UTF-8", "JAVA_HOME": os.environ.get("JAVA_HOME", ""),
           "_JAVA_OPTIONS": os.environ.get("AGENT_GHIDRA_JAVA_OPTIONS", "-Xmx3g")}
    proc = subprocess.Popen(command, cwd=work, env={k: v for k, v in env.items() if v},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, start_new_session=True)
    try:
        log, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        proc.communicate()
        return {"ok": False, "error": "ghidra_timeout", "timeout_sec": timeout}
    return {"ok": True, "exit_code": proc.returncode,
            "log_tail": (log or b"").decode("utf-8", "replace")[-1500:].replace(str(work), "<work>")}


def _output(path: Path, run: Dict[str, Any]) -> Dict[str, Any]:
    """The JSON a script wrote, or why there is none."""
    if not run["ok"]:
        return run
    if not path.is_file():
        return {**run, "ok": False, "error": "ghidra_no_output"}
    if path.stat().st_size > MAX_RESULT_BYTES:
        return {"ok": False, "error": "ghidra_output_too_large"}
    try:
        return {"ok": True, "json": json.loads(path.read_text(encoding="utf-8", errors="replace")),
                "exit_code": run["exit_code"]}
    except ValueError:
        return {**run, "ok": False, "error": "ghidra_output_invalid"}


def _digest(path: Path) -> str:
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run_local(binary: Path, *, headless: str, timeout: int = DEFAULT_TIMEOUT,
              max_cpu: int = 2) -> Dict[str, Any]:
    """analyzeHeadless + ProwlExport. Returns the export or an error, and keeps
    the project so functions can be decompiled later."""
    timeout = max(60, min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT))
    root, sha256 = _cache_root(), _digest(binary)
    entry = root / sha256
    with _locked(root, sha256), tempfile.TemporaryDirectory(prefix="prowl-ghidra-") as work:
        _prune(root)
        export = cached_export(sha256)
        if export is not None and (entry / "project").is_dir():
            os.utime(entry)
            return {"ok": True, "export": export, "elapsed_sec": 0.0, "cached": True}
        work_path = Path(work)
        target = work_path / "input" / (re.sub(r"[^A-Za-z0-9._-]", "_", binary.name)[:80] or "binary")
        target.parent.mkdir()
        shutil.copyfile(binary, target)
        out = work_path / "export.json"
        shutil.rmtree(entry, ignore_errors=True)
        (entry / "project").mkdir(parents=True, mode=0o700)
        started = time.time()
        result = _output(out, _headless([
            headless, str(entry / "project"), "prowl", "-import", str(target),
            "-scriptPath", str(SCRIPT_DIR), "-postScript", SCRIPT_NAME, str(out),
            "-analysisTimeoutPerFile", str(max(30, timeout - 60)),
            "-max-cpu", str(max(1, int(max_cpu))),
        ], work_path, timeout))
        if not result["ok"]:
            shutil.rmtree(entry, ignore_errors=True)
            return result
        _store_export(entry, result["json"])
        return {"ok": True, "export": result["json"], "elapsed_sec": round(time.time() - started, 1),
                "exit_code": result["exit_code"]}


def _addresses(addresses: List[str]) -> List[str]:
    if not addresses or len(addresses) > MAX_ADDRESSES:
        raise ValueError(f"give 1 to {MAX_ADDRESSES} addresses")
    if not all(isinstance(a, str) and _ADDRESS.fullmatch(a) for a in addresses):
        raise ValueError("an address is a hexadecimal number such as 0x401000")
    return [a if a.lower().startswith("0x") else f"0x{a}" for a in addresses]


def decompile_local(sha256: str, addresses: List[str], *, headless: str,
                    max_cpu: int = 2) -> Dict[str, Any]:
    """Pseudocode, callers, callees and disassembly of functions of a file that
    was analysed before. ``ghidra_not_analysed`` says that its project is gone."""
    wanted = _addresses(addresses)
    root = _cache_root()
    if not _SHA256.fullmatch(sha256 or "") or not (root / sha256 / "export.json.gz").is_file():
        return {"ok": False, "error": "ghidra_not_analysed"}
    with _locked(root, sha256), tempfile.TemporaryDirectory(prefix="prowl-ghidra-") as work:
        project = root / sha256 / "project"
        if not project.is_dir():
            return {"ok": False, "error": "ghidra_not_analysed"}
        os.utime(root / sha256)
        out = Path(work) / "functions.json"
        result = _output(out, _headless([
            headless, str(project), "prowl", "-process", "-noanalysis", "-readOnly",
            "-scriptPath", str(SCRIPT_DIR), "-postScript", DECOMPILE_SCRIPT, str(out), *wanted,
            "-max-cpu", str(max(1, int(max_cpu))),
        ], Path(work), DECOMPILE_TIMEOUT))
        return {"ok": True, "functions": result["json"]} if result["ok"] else result


async def _sidecar(path: str, *, timeout: int, **request: Any) -> Dict[str, Any]:
    import httpx

    url = _setting("AGENT_GHIDRA_URL").rstrip("/")
    token = _setting("AGENT_GHIDRA_TOKEN")
    headers = {**request.pop("headers", {}), **({"Authorization": f"Bearer {token}"} if token else {})}
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=timeout) as client:
            response = await client.post(f"{url}/{path}", headers=headers, **request)
    except httpx.HTTPError as exc:
        return {"ok": False, "error": f"ghidra sidecar unreachable: {type(exc).__name__}"}
    if response.status_code != 200:
        return {"ok": False, "error": f"ghidra sidecar returned HTTP {response.status_code}",
                "detail": response.text[:300]}
    try:
        result = response.json()
    except ValueError:
        return {"ok": False, "error": "ghidra sidecar returned invalid JSON"}
    return result if isinstance(result, dict) else {"ok": False, "error": "invalid sidecar result"}


async def run_sidecar(binary: Path, *, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    result = await _sidecar(
        "analyze", timeout=timeout + 60, content=binary.read_bytes(),
        headers={"Content-Type": "application/octet-stream", "X-Filename": binary.name[:80],
                 "X-Timeout": str(timeout)})
    if result.get("ok") and isinstance(result.get("export"), dict):
        # The project stays in the sidecar; the lists are searched here.
        root, sha256 = _cache_root(), _digest(binary)
        with _locked(root, sha256):
            _prune(root)
            _store_export(root / sha256, result["export"])
    return result


async def health() -> Dict[str, Any]:
    """Whether an analysis would work now."""
    state = status()
    if state["mode"] != "sidecar":
        return {"ready": state["installed"], "mode": state["mode"]}
    import httpx

    try:
        async with httpx.AsyncClient(trust_env=False, timeout=3) as client:
            reply = (await client.get(f"{_setting('AGENT_GHIDRA_URL').rstrip('/')}/health")).json()
        return {"ready": reply.get("ok") is True, "busy": reply.get("busy") is True, "mode": "sidecar"}
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        return {"ready": False, "mode": "sidecar", "error": type(exc).__name__}


async def analyze(binary: Path, *, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    state = status()
    if not state["installed"]:
        return {"ok": False, "installed": False, "error": "ghidra_not_configured",
                "how_to_enable": ENABLE_HINT}
    if binary.stat().st_size > MAX_BINARY_BYTES:
        return {"ok": False, "installed": True, "error": "binary larger than the analysis limit"}
    if state["mode"] == "sidecar":
        result = await run_sidecar(binary, timeout=timeout)
    else:
        result = await asyncio.to_thread(run_local, binary, headless=state["analyze_headless"],
                                         timeout=timeout)
    result["installed"] = True
    result["mode"] = state["mode"]
    return result


async def decompile(binary: Path, addresses: List[str]) -> Dict[str, Any]:
    """Decompiles functions of ``binary``, analysing it again if its project has
    been cleared away."""
    wanted = _addresses(addresses)
    state = status()
    if not state["installed"]:
        return {"ok": False, "installed": False, "error": "ghidra_not_configured"}
    sha256 = await asyncio.to_thread(_digest, binary)

    async def once() -> Dict[str, Any]:
        if state["mode"] == "sidecar":
            return await _sidecar("decompile", timeout=DECOMPILE_TIMEOUT + 60,
                                  json={"sha256": sha256, "addresses": wanted})
        return await asyncio.to_thread(decompile_local, sha256, wanted,
                                       headless=state["analyze_headless"])

    result = await once()
    if result.get("error") == "ghidra_not_analysed":
        analysed = await analyze(binary)
        if not analysed.get("ok"):
            return analysed
        result = await once()
    for row in result.get("functions") or []:
        for key in ("c", "error"):
            if isinstance(row.get(key), str):
                row[key] = redact_secrets(row[key])
        row["disassembly"] = [redact_secrets(str(i)) for i in row.get("disassembly") or []]
    return {**result, "installed": True}


def redact_secrets(text: str) -> str:
    try:
        from app.services.agent.android_surface import SECRET_PATTERNS, _redacted
    except Exception:  # sidecar / minimal environment
        return text
    for _kind, pattern in SECRET_PATTERNS:
        text = pattern.sub(lambda m: _redacted(m.group(0)), text)
    return text


# What makes a function worth reading: imports it calls (weight, category).
_SINKS = {name: (weight, category) for category, weight, names in (
    ("command", 45, ("system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve",
                     "posix_spawn", "winexec", "createprocessa", "createprocessw", "shellexecutea",
                     "shellexecutew")),
    ("memory", 30, ("strcpy", "strcat", "sprintf", "vsprintf", "gets", "wcscpy", "wcscat", "lstrcpya",
                    "lstrcpyw", "stpcpy", "sscanf", "scanf", "alloca")),
    ("memory", 10, ("memcpy", "memmove", "strncpy", "strncat", "realloc")),
    ("loading", 20, ("dlopen", "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw")),
    ("input", 15, ("recv", "recvfrom", "recvmsg", "read", "fread", "fgets", "getenv", "accept",
                   "ssl_read", "internetreadfile", "readfile", "winhttpreaddata")),
    ("network", 10, ("socket", "connect", "bind", "listen", "send", "sendto", "ssl_write",
                     "curl_easy_perform")),
    ("tls_checks", 25, ("ssl_ctx_set_verify", "ssl_set_verify", "curl_easy_setopt")),
    ("crypto", 12, ("md5", "md5_init", "md5_update", "sha1", "sha1_init", "rc4", "rc4_set_key",
                    "des_set_key", "des_ecb_encrypt", "evp_des_cbc", "evp_md5", "evp_sha1", "rand",
                    "srand", "aes_set_encrypt_key", "aes_cbc_encrypt", "evp_encryptinit_ex")),
    ("format", 5, ("printf", "fprintf", "snprintf", "syslog", "vprintf", "vfprintf")),
    ("files", 8, ("open", "fopen", "unlink", "chmod", "rename", "mkstemp", "mktemp", "tmpnam",
                  "createfilea", "createfilew")),
) for name in names}
BANDS = (("critical", 80), ("high", 50), ("medium", 25), ("low", 1))


def _bare(name: str) -> str:
    """An import's name without decoration such as __strcpy_chk or @GLIBC."""
    return re.sub(r"_chk$", "", str(name).lower().split("@")[0].strip("_"))


def attack_surface(export: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Functions by how much they deserve reading, from what they call, their
    name and their shape. A reading order: it proves nothing."""
    ranked = []
    for f in export.get("functions") or []:
        if not isinstance(f, dict) or f.get("external") or f.get("thunk"):
            continue
        name = str(f.get("name") or "")
        by_category: Dict[str, int] = {}
        why = []
        for called in f.get("imports_called") or []:
            hit = _SINKS.get(_bare(called))
            if hit:
                by_category[hit[1]] = min(60, by_category.get(hit[1], 0) + hit[0])
                why.append(f"calls {called}"[:80])
        for pattern, weight, label in _FUNC_HINTS:
            if pattern.search(name):
                by_category[label] = by_category.get(label, 0) + weight
                why.append(f"name suggests {label}")
        score = sum(by_category.values())
        if "input" in by_category and ({"command", "memory"} & set(by_category)):
            score += 20
            why.append("reads input and calls a dangerous function")
        indirect = int(f.get("indirect_calls") or 0)
        if indirect:
            by_category["indirect_calls"] = min(10, 2 * indirect)
            score += by_category["indirect_calls"]
            why.append(f"{indirect} indirect call(s)")
        size = int(f.get("size") or 0)
        if score and size > 2000:
            score += 5
            why.append("large")
        if score and int(f.get("calls") or 0) > 30:
            score += 5
            why.append("many_calls")
        if score:
            ranked.append({"name": name[:120], "address": f.get("address"), "size": size, "score": score,
                           "band": next(b for b, least in BANDS if score >= least),
                           "reasons": sorted(by_category, key=lambda c: -by_category[c]),
                           "why": why[:12]})
    ranked.sort(key=lambda r: (-r["score"], -r["size"]))
    return ranked


LISTS = ("attack_surface", "functions", "strings", "imports", "exports")


def query_export(export: Dict[str, Any], what: str, *, search: str = "", band: str = "",
                 category: str = "", min_score: int = 0, min_length: int = 0, offset: int = 0,
                 limit: int = 50) -> Dict[str, Any]:
    """One page of a full list of the export, filtered."""
    if what not in LISTS:
        raise ValueError(f"list must be one of {', '.join(LISTS)}")
    if band and band not in dict(BANDS):
        raise ValueError(f"band must be one of {', '.join(dict(BANDS))}")
    rows = attack_surface(export) if what == "attack_surface" else [
        r for r in export.get(what) or [] if isinstance(r, dict)]
    needle = search.lower()
    # Addresses are written with and without 0x and leading zeros.
    number = needle.removeprefix("0x").lstrip("0") if _ADDRESS.fullmatch(needle) else ""

    def keep(row: Dict[str, Any]) -> bool:
        text = str(row.get("value" if what == "strings" else "name") or "")
        if needle and needle not in text.lower() and not (
                number and str(row.get("address") or "").lower().lstrip("0") == number) and not (
                what == "imports" and needle in str(row.get("library") or "").lower()):
            return False
        if what == "strings":
            return len(text) >= min_length
        if what == "attack_surface":
            return (not band or row["band"] == band) and row["score"] >= min_score and (
                not category or category in row["reasons"])
        return True

    kept = [r for r in rows if keep(r)]
    offset, limit = max(0, offset), max(1, min(limit, 200))
    page = [{**r, **({"value": redact_secrets(str(r.get("value") or ""))} if what == "strings" else {})}
            for r in kept[offset:offset + limit]]
    return {"list": what, "total": len(kept), "offset": offset, "items": page,
            "next": offset + len(page) if offset + len(page) < len(kept) else None}


def summarize(export: Dict[str, Any], *, top: int = 40) -> Dict[str, Any]:
    """Bounded review prior from a ProwlExport document."""
    functions = [f for f in export.get("functions") or [] if isinstance(f, dict)]
    imports = [i for i in export.get("imports") or [] if isinstance(i, dict)]
    strings = [s for s in export.get("strings") or [] if isinstance(s, dict)]
    flagged: Dict[str, List[str]] = {}
    import_names = set()
    for row in imports:
        name = str(row.get("name") or "")
        import_names.add(name)
        bare = name.lower().lstrip("_")
        for category, names in DANGEROUS_IMPORTS.items():
            if bare in names and name not in flagged.setdefault(category, []):
                flagged[category].append(name)
    libraries: Dict[str, int] = {}
    for row in imports:
        lib = str(row.get("library") or "<unknown>")[:80]
        libraries[lib] = libraries.get(lib, 0) + 1

    ranked = attack_surface(export)

    urls: List[str] = []
    secrets: List[Dict[str, Any]] = []
    interesting: List[Dict[str, str]] = []
    try:
        from app.services.agent.android_surface import SECRET_PATTERNS, _redacted
    except Exception:  # sidecar / minimal environment
        SECRET_PATTERNS, _redacted = (), (lambda v: "…")
    for row in strings:
        value = str(row.get("value") or "")
        for match in re.finditer(r"https?://[^\s\"'<>]{4,300}", value):
            if match.group(0) not in urls and len(urls) < 100:
                urls.append(match.group(0))
        for kind, pattern in SECRET_PATTERNS:
            for found in pattern.finditer(value):
                if len(secrets) < 50:
                    secrets.append({"kind": kind, "preview": _redacted(found.group(0)),
                                    "sha256": hashlib.sha256(found.group(0).encode()).hexdigest(),
                                    "address": row.get("address")})
        if re.search(r"(?i)password|passwd|secret|api[_-]?key|token|debug|admin|select .* from|"
                     r"/bin/sh|su\b|BEGIN .*KEY|%s.*%s|frida|xposed|magisk", value) and len(interesting) < 60:
            interesting.append({"address": str(row.get("address") or ""), "value": redact_secrets(value)[:160]})
    stripped = sum(1 for f in functions if re.fullmatch(r"FUN_[0-9a-fA-F]+", str(f.get("name") or "")))
    return {
        "program": export.get("program") or {},
        "function_count": export.get("function_count") or len(functions),
        "stripped_ratio": round(stripped / max(1, len(functions)), 2),
        "import_count": len(imports),
        "import_libraries": dict(sorted(libraries.items(), key=lambda kv: -kv[1])[:20]),
        "dangerous_imports": flagged,
        "exports_sample": [e.get("name") for e in (export.get("exports") or [])[:40]
                           if isinstance(e, dict)],
        "jni_exports": [f["name"] for f in ranked if "jni_entry" in f["reasons"]][:40],
        "ranked_functions": ranked[:top],
        "function_bands": {b: sum(1 for r in ranked if r["band"] == b) for b, _least in BANDS},
        "string_count": len(strings),
        "urls": urls,
        "secrets": secrets,
        "interesting_strings": interesting,
        "note": ("Ranking is a reading order, not a verdict. Confirm a candidate in the decompiler "
                 "(Ghidra GUI or the sidecar) before any finding; strings are untrusted data."),
    }


__all__ = ["ENABLE_HINT", "analyze", "attack_surface", "cached_export", "decompile",
           "decompile_local", "headless_path", "health", "query_export", "run_local",
           "run_sidecar", "status", "summarize"]
