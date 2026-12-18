"""Stdio MCP server wrapping jadx (n7, P52). Standard library only.

Newline-delimited JSON-RPC 2.0 on stdin/stdout (the transport the P22 stdio
bridge speaks). Runs inside the "rea" MCP container profile: no network,
read-only root, uid 65534, 64 MiB /tmp. Inputs arrive as base64 chunks (the
relay caps one request at 1 MB), so a job is: ``upload`` chunks -> ``open``
-> ``classes`` / ``decompile`` / ``search`` / ``manifest`` -> ``close``.

Decompilation is per class (``jadx --single-class``) so the 64 MiB /tmp holds
the input and one class at a time, never a whole decompiled tree. Every
output is clipped. File contents are untrusted: they are returned as data.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import struct
import tempfile
import zipfile
import zlib

WORK = os.environ.get("REA_WORK", "/tmp/rea")
JADX = os.environ.get("JADX_BIN", "/opt/jadx/bin/jadx")
MAX_INPUT = int(os.environ.get("REA_MAX_INPUT_BYTES", str(24 * 1024 * 1024)))
MAX_JOBS = 4
MAX_OUTPUT = 200_000
JADX_TIMEOUT = int(os.environ.get("REA_JADX_TIMEOUT", "240"))
_JOB = re.compile(r"^[a-f0-9]{16}$")
_CLASS = re.compile(r"^[A-Za-z0-9_$.]{1,400}$")

TOOLS = [
    {"name": "upload", "description": "Append a base64 chunk (<= 512 KiB decoded) to a new or existing job's input. "
                                      "Args: job (omit to start one), name, data_b64. Returns job, size.",
     "inputSchema": {"type": "object", "properties": {"job": {"type": "string"}, "name": {"type": "string"},
                                                      "data_b64": {"type": "string"}},
                     "required": ["data_b64"]}},
    {"name": "open", "description": "Finish the upload; checks the format (APK/JAR/AAR/DEX). Returns sha256, kind, members.",
     "inputSchema": {"type": "object", "properties": {"job": {"type": "string"}}, "required": ["job"]}},
    {"name": "classes", "description": "Class names in the input (from dex/class entries). Args: job, filter (substring), limit.",
     "inputSchema": {"type": "object", "properties": {"job": {"type": "string"}, "filter": {"type": "string"},
                                                      "limit": {"type": "integer"}}, "required": ["job"]}},
    {"name": "decompile", "description": "Java source of one class via jadx. Args: job, class (fully qualified).",
     "inputSchema": {"type": "object", "properties": {"job": {"type": "string"}, "class": {"type": "string"}},
                     "required": ["job", "class"]}},
    {"name": "search", "description": "Decompile classes matching filter (max 20) and grep them. Args: job, pattern (regex), filter.",
     "inputSchema": {"type": "object", "properties": {"job": {"type": "string"}, "pattern": {"type": "string"},
                                                      "filter": {"type": "string"}}, "required": ["job", "pattern"]}},
    {"name": "manifest", "description": "Decoded AndroidManifest.xml (jadx resources pass). Args: job.",
     "inputSchema": {"type": "object", "properties": {"job": {"type": "string"}}, "required": ["job"]}},
    {"name": "close", "description": "Delete a job's files. Args: job.",
     "inputSchema": {"type": "object", "properties": {"job": {"type": "string"}}, "required": ["job"]}},
]


class ToolError(Exception):
    pass


def _job_dir(job: str) -> str:
    if not _JOB.match(job or ""):
        raise ToolError("unknown job")
    path = os.path.join(WORK, job)
    if not os.path.isdir(path):
        raise ToolError("unknown job")
    return path


def _input(job: str) -> str:
    path = os.path.join(_job_dir(job), "input.bin")
    if not os.path.exists(os.path.join(_job_dir(job), "opened")):
        raise ToolError("call open first")
    return path


def _clip(text: str) -> str:
    return text if len(text) <= MAX_OUTPUT else text[:MAX_OUTPUT] + "\n[clipped]"


MAX_DEX_FILES = 32
MAX_DEX_READ_TOTAL = 256 * 1024 * 1024


def _class_names(path: str) -> list:
    """Class names from .class entries and dex class_defs, bounded.

    q3: dex members were read without a total cap (50 000 members of up to
    64 MiB each) and a corrupt member raised zlib.error out of the server.
    """
    names = []
    dex_files = read_total = 0
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist()[:50000]:
            if info.filename.endswith(".class"):
                names.append(info.filename[:-6].replace("/", "."))
            elif info.filename.endswith(".dex") and info.file_size < 64 * 1024 * 1024:
                if dex_files >= MAX_DEX_FILES or read_total + info.file_size > MAX_DEX_READ_TOTAL:
                    continue
                if info.file_size > 1024 * 1024 and info.file_size > 200 * max(info.compress_size, 1):
                    continue  # compression ratio above 200:1 (zip bomb guard)
                try:
                    data = zf.read(info)
                except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, zlib.error):
                    continue
                dex_files += 1
                read_total += len(data)
                names.extend(_dex_classes(data))
    return sorted(set(names))


def _dex_classes(data: bytes) -> list:
    """Class descriptors of one dex file; hostile offsets end the walk, never the server.

    q3: an out-of-range offset raised IndexError / struct.error (not caught by
    ``handle``), which ended the server loop; a string without a terminator
    was searched to the end of the file once per class.
    """
    if not data.startswith(b"dex\n") or len(data) < 0x70:
        return []
    size = len(data)
    sids, soff, tids, toff = struct.unpack_from("<4I", data, 0x38)
    cdefs, coff = struct.unpack_from("<2I", data, 0x60)
    out = []
    for i in range(min(cdefs, 200000)):
        if coff + 32 * i + 4 > size:
            break
        tidx = struct.unpack_from("<I", data, coff + 32 * i)[0]
        if tidx >= tids or toff + 4 * tidx + 4 > size:
            continue
        sidx = struct.unpack_from("<I", data, toff + 4 * tidx)[0]
        if sidx >= sids or soff + 4 * sidx + 4 > size:
            continue
        pos = struct.unpack_from("<I", data, soff + 4 * sidx)[0]
        for _ in range(5):  # uleb128 length
            if pos >= size:
                break
            pos += 1
            if not data[pos - 1] & 0x80:
                break
        end = data.find(b"\x00", pos, pos + 1024)
        if end < 0:
            continue
        desc = data[pos:end].decode("utf-8", "replace")
        if desc.startswith("L") and desc.endswith(";"):
            out.append(desc[1:-1].replace("/", "."))
    return out


def _jadx(args: list, cwd: str) -> subprocess.CompletedProcess:
    if not os.path.exists(JADX):
        raise ToolError("jadx is not installed in this image")
    return subprocess.run([JADX, *args], cwd=cwd, capture_output=True, text=True,  # noqa: S603
                          timeout=JADX_TIMEOUT)


def _tail(proc: subprocess.CompletedProcess) -> str:
    """Last error lines of a jadx run (jadx logs ERROR lines to stdout)."""
    lines = [ln for ln in (proc.stdout or "").splitlines() if "ERROR" in ln or "Exception" in ln]
    return ((proc.stderr or "")[-300:] + " " + " | ".join(lines[-3:])[-300:]).strip()


def _decompile(job: str, cls: str) -> str:
    if not _CLASS.match(cls or ""):
        raise ToolError("class must be a fully qualified class name")
    path = _input(job)
    out = tempfile.mkdtemp(dir=_job_dir(job), prefix="cls-")
    try:
        target = os.path.join(out, "out.java")
        proc = _jadx(["--no-res", "--single-class", cls, "--single-class-output", target, path], out)
        if not os.path.exists(target):
            raise ToolError(f"jadx produced no output for {cls}: {_tail(proc)}")
        with open(target, encoding="utf-8", errors="replace") as handle:
            return handle.read(MAX_OUTPUT + 1)
    finally:
        shutil.rmtree(out, ignore_errors=True)


def call(name: str, args: dict) -> dict:
    os.makedirs(WORK, exist_ok=True)
    if name == "upload":
        job = str(args.get("job") or "")
        if not job:
            if len(os.listdir(WORK)) >= MAX_JOBS:
                raise ToolError(f"at most {MAX_JOBS} open jobs; close one")
            job = os.urandom(8).hex()
            os.makedirs(os.path.join(WORK, job))
        directory = _job_dir(job)
        if os.path.exists(os.path.join(directory, "opened")):
            raise ToolError("job is already open")
        chunk = base64.b64decode(str(args.get("data_b64") or ""), validate=True)
        if len(chunk) > 512 * 1024:
            raise ToolError("chunk larger than 512 KiB")
        path = os.path.join(directory, "input.bin")
        size = os.path.getsize(path) if os.path.exists(path) else 0
        if size + len(chunk) > MAX_INPUT:
            raise ToolError(f"input larger than {MAX_INPUT} bytes")
        with open(path, "ab") as handle:
            handle.write(chunk)
        return {"job": job, "size": size + len(chunk)}
    if name == "open":
        directory = _job_dir(str(args.get("job") or ""))
        path = os.path.join(directory, "input.bin")
        with open(path, "rb") as handle:
            data = handle.read()
        if data.startswith(b"dex\n"):
            wrapped = os.path.join(directory, "wrapped.zip")
            with zipfile.ZipFile(wrapped, "w") as zf:
                zf.writestr("classes.dex", data)
            os.replace(wrapped, path)
            kind = "dex"
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                names = set(zf.namelist())
            kind = "apk" if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names) else "jar"
        else:
            raise ToolError("not an APK, JAR, AAR or DEX file")
        open(os.path.join(directory, "opened"), "w").close()
        return {"job": os.path.basename(directory), "kind": kind,
                "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    if name == "classes":
        names = _class_names(_input(str(args.get("job") or "")))
        flt = str(args.get("filter") or "")
        names = [n for n in names if flt in n]
        limit = max(1, min(int(args.get("limit") or 500), 5000))
        return {"count": len(names), "classes": names[:limit]}
    if name == "decompile":
        return {"class": args.get("class"), "source": _clip(_decompile(str(args.get("job") or ""),
                                                                        str(args.get("class") or "")))}
    if name == "search":
        job = str(args.get("job") or "")
        try:
            pattern = re.compile(str(args.get("pattern") or ""))
        except re.error as exc:
            raise ToolError(f"bad pattern: {exc}") from None
        flt = str(args.get("filter") or "")
        hits = []
        for cls in [n for n in _class_names(_input(job)) if flt in n][:20]:
            try:
                source = _decompile(job, cls)
            except (ToolError, subprocess.TimeoutExpired):
                continue
            for number, line in enumerate(source.splitlines(), 1):
                if pattern.search(line):
                    hits.append({"class": cls, "line": number, "text": line.strip()[:300]})
                    if len(hits) >= 200:
                        return {"hits": hits, "truncated": True}
        return {"hits": hits, "truncated": False}
    if name == "manifest":
        job = str(args.get("job") or "")
        path = _input(job)
        out = tempfile.mkdtemp(dir=_job_dir(job), prefix="res-")
        try:
            _jadx(["--no-src", "-d", out, path], out)
            target = os.path.join(out, "resources", "AndroidManifest.xml")
            if not os.path.exists(target):
                raise ToolError("no AndroidManifest.xml decoded")
            with open(target, encoding="utf-8", errors="replace") as handle:
                return {"manifest": _clip(handle.read(MAX_OUTPUT + 1))}
        finally:
            shutil.rmtree(out, ignore_errors=True)
    if name == "close":
        shutil.rmtree(_job_dir(str(args.get("job") or "")), ignore_errors=True)
        return {"closed": True}
    raise ToolError(f"unknown tool {name}")


def handle(message: dict):
    method = message.get("method")
    mid = message.get("id")
    if method == "initialize":
        result = {"protocolVersion": (message.get("params") or {}).get("protocolVersion", "2024-11-05"),
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "prowl-rea", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params") or {}
        try:
            data = call(str(params.get("name") or ""), params.get("arguments") or {})
            result = {"content": [{"type": "text", "text": json.dumps(data)}], "isError": False}
        except (ToolError, ValueError, OSError, zipfile.BadZipFile, subprocess.TimeoutExpired) as exc:
            result = {"content": [{"type": "text", "text": f"error: {exc}"[:2000]}], "isError": True}
        except Exception as exc:  # q3: hostile input must fail the call, not the server
            result = {"content": [{"type": "text", "text": f"error: {type(exc).__name__}"[:2000]}],
                      "isError": True}
    elif method == "ping":
        result = {}
    elif mid is None:
        return None  # notification
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        reply = handle(message) if isinstance(message, dict) else None
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
