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

This module has no import-time dependency on the app so the sidecar image can
reuse ``run_local`` unchanged.

Modelled on ARTEX ``ghidra/client.go``, ``agent/tools_ghidra.go``,
``skills/ghidra`` and ``docker-compose.ghidra.yml``. Independent implementation.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent / "ghidra_scripts"
SCRIPT_NAME = "ProwlExport.java"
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


def run_local(binary: Path, *, headless: str, timeout: int = DEFAULT_TIMEOUT,
              max_cpu: int = 2) -> Dict[str, Any]:
    """analyzeHeadless + ProwlExport in a throwaway project. Returns the export or an error."""
    timeout = max(60, min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT))
    with tempfile.TemporaryDirectory(prefix="prowl-ghidra-") as work:
        work_path = Path(work)
        target = work_path / "input" / re.sub(r"[^A-Za-z0-9._-]", "_", binary.name or "binary")[:80]
        target.parent.mkdir()
        shutil.copyfile(binary, target)
        out = work_path / "export.json"
        command = [
            headless, str(work_path / "project"), "prowl", "-import", str(target),
            "-scriptPath", str(SCRIPT_DIR), "-postScript", SCRIPT_NAME, str(out),
            "-deleteProject", "-analysisTimeoutPerFile", str(max(30, timeout - 60)),
            "-max-cpu", str(max(1, int(max_cpu))),
        ]
        (work_path / "project").mkdir()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(work_path),
               "LANG": "C.UTF-8", "JAVA_HOME": os.environ.get("JAVA_HOME", ""),
               "_JAVA_OPTIONS": os.environ.get("AGENT_GHIDRA_JAVA_OPTIONS", "-Xmx3g")}
        started = time.time()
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
        tail = (log or b"").decode("utf-8", "replace")[-1500:].replace(work, "<work>")
        if not out.is_file():
            return {"ok": False, "error": "ghidra_no_output", "exit_code": proc.returncode,
                    "log_tail": tail}
        if out.stat().st_size > MAX_RESULT_BYTES:
            return {"ok": False, "error": "ghidra_output_too_large"}
        try:
            export = json.loads(out.read_text(encoding="utf-8", errors="replace"))
        except ValueError:
            return {"ok": False, "error": "ghidra_output_invalid", "log_tail": tail}
        return {"ok": True, "export": export, "elapsed_sec": round(time.time() - started, 1),
                "exit_code": proc.returncode}


async def run_sidecar(binary: Path, *, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    import httpx

    url = _setting("AGENT_GHIDRA_URL").rstrip("/")
    token = _setting("AGENT_GHIDRA_TOKEN")
    headers = {"Content-Type": "application/octet-stream", "X-Filename": binary.name[:80],
               "X-Timeout": str(timeout)}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=timeout + 60) as client:
            response = await client.post(f"{url}/analyze", content=binary.read_bytes(), headers=headers)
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
        import asyncio

        result = await asyncio.to_thread(run_local, binary, headless=state["analyze_headless"],
                                         timeout=timeout)
    result["installed"] = True
    result["mode"] = state["mode"]
    return result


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

    ranked = []
    for f in functions:
        if f.get("external") or f.get("thunk"):
            continue
        name = str(f.get("name") or "")
        score, reasons = 0, []
        for pattern, weight, label in _FUNC_HINTS:
            if pattern.search(name):
                score += weight
                reasons.append(label)
        size = int(f.get("size") or 0)
        if size > 2000:
            score += 5
            reasons.append("large")
        if int(f.get("calls") or 0) > 30:
            score += 5
            reasons.append("many_calls")
        if score:
            ranked.append({"name": name[:120], "address": f.get("address"), "size": size,
                           "score": score, "reasons": reasons})
    ranked.sort(key=lambda r: (-r["score"], -r["size"]))

    urls: List[str] = []
    secrets: List[Dict[str, Any]] = []
    interesting: List[Dict[str, str]] = []
    try:
        from app.services.agent.android_surface import SECRET_PATTERNS, _redacted
    except Exception:  # sidecar / minimal environment
        SECRET_PATTERNS, _redacted = (), (lambda v: "…")
    import hashlib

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
            interesting.append({"address": str(row.get("address") or ""), "value": value[:160]})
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
        "string_count": len(strings),
        "urls": urls,
        "secrets": secrets,
        "interesting_strings": interesting,
        "note": ("Ranking is a reading order, not a verdict. Confirm a candidate in the decompiler "
                 "(Ghidra GUI or the sidecar) before any finding; strings are untrusted data."),
    }


__all__ = ["ENABLE_HINT", "analyze", "headless_path", "run_local", "run_sidecar", "status", "summarize"]
