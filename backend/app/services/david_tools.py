"""Tools the backend runs for David, the Rust agent service.

David has its own HTTP, browser and sandbox tools. Two things only exist here:
the files an operator uploaded to the session, and the engines that read them
or search public sources (the APK parser, Ghidra, bbot). David asks for them
with its per-run callback token; the session and the organization come from the
run that token belongs to, never from the request.

The reply is ``{"ok": true, ...}`` or ``{"ok": false, "error": ...}``;
``"installed": false`` says the engine is missing, so David stops asking.
Everything read from a file or a public source is untrusted text: David marks
it as such before a model sees it, and checks every host against its own scope.
"""

from __future__ import annotations

import asyncio
import logging
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from app.services import david_bridge
from app.services.agent import session_artifacts

logger = logging.getLogger(__name__)

ENGINE_TIMEOUT_S = 900
MAX_HOSTS = 1000
MAX_SCOPE_ENTRIES = 200


class ToolError(Exception):
    """A request that cannot be carried out, with a reason David may show."""

    def __init__(self, message: str, *, installed: bool = True):
        super().__init__(message)
        self.installed = installed


def _text(args: Dict[str, Any], key: str) -> str:
    value = args.get(key) or ""
    if not isinstance(value, str) or len(value) > 1000:
        raise ToolError(f"{key} must be text")
    return value.strip()


def _texts(args: Dict[str, Any], key: str) -> List[str]:
    value = args.get(key) or []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ToolError(f"{key} must be a list of text")
    if len(value) > MAX_SCOPE_ENTRIES:
        raise ToolError(f"{key} has more than {MAX_SCOPE_ENTRIES} entries")
    return value


async def _list_uploads(run: david_bridge.DavidRun, _args: Dict[str, Any]) -> Dict[str, Any]:
    rows = await asyncio.to_thread(
        session_artifacts.list_artifacts, run.organization_id, run.session_id)
    return {"uploads": [
        {"upload_id": r.get("artifact_id"), "kind": r.get("kind"),
         "filename": r.get("filename"), "size": r.get("size"), "sha256": r.get("sha256")}
        for r in rows]}


async def _analyze_apk(run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent.android_surface import analyze_apk, compact_summary

    path, meta = session_artifacts.resolve(
        run.organization_id, run.session_id, _text(args, "upload_id"), "apk")
    surface = await asyncio.to_thread(analyze_apk, str(path))
    return {"result": {"file": _file(meta), **compact_summary(surface)}}


def _file(meta: Dict[str, Any]) -> Dict[str, Any]:
    return {k: meta.get(k) for k in ("filename", "sha256", "size")}


def _extract(archive_path: Path, member: str, work: Path, limit: int) -> Path:
    """Copies one member of an uploaded archive out, whatever its name says
    about where it belongs and whatever size the archive claims."""
    out = work / "member.bin"
    try:
        with zipfile.ZipFile(archive_path) as archive, archive.open(member) as src:
            data = src.read(limit + 1)
    except (zipfile.BadZipFile, KeyError, OSError, RuntimeError, NotImplementedError) as exc:
        raise ToolError(f"cannot read {member!r} from the file ({type(exc).__name__})") from exc
    if len(data) > limit:
        raise ToolError(f"{member!r} is larger than the analysis limit")
    out.write_bytes(data)
    return out


async def _analyze_binary(run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent import ghidra_headless

    if not ghidra_headless.status()["installed"]:
        raise ToolError("Ghidra is not set up on this server; the operator has to enable it",
                        installed=False)
    path, meta = session_artifacts.resolve(
        run.organization_id, run.session_id, _text(args, "upload_id"))
    member = _text(args, "member")
    if meta.get("kind") not in ("apk", "binary"):
        raise ToolError(f"that file is a {meta.get('kind')}, not a compiled program")
    if meta.get("kind") == "apk" and not member:
        raise ToolError("give member: the path of a library inside the APK (see native_libs)")
    with tempfile.TemporaryDirectory(prefix="david-bin-") as work:
        if member:
            path = await asyncio.to_thread(
                _extract, path, member, Path(work), ghidra_headless.MAX_BINARY_BYTES)
        result = await ghidra_headless.analyze(path, timeout=ENGINE_TIMEOUT_S)
    if not result.get("ok"):
        raise ToolError(str(result.get("error") or "the analysis failed")[:300],
                        installed=result.get("installed") is not False)
    summary = ghidra_headless.summarize(result.get("export") or {})
    return {"result": {"file": {**_file(meta), "member": member}, **summary}}


async def _bbot_recon(_run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent import bbot_recon

    # Only the passive preset: David's own traffic goes through its rate limits
    # and its request record, which bbot's active checks would bypass.
    result = await bbot_recon.run_bbot(
        [_text(args, "domain")], preset="subdomain-enum", scope_hosts=_texts(args, "scope"),
        blacklist=_texts(args, "exclude"), timeout=ENGINE_TIMEOUT_S)
    if not result.get("installed"):
        raise ToolError("bbot is not installed on this server", installed=False)
    if not result.get("ok"):
        detail = result.get("error") or f"bbot exited with {result.get('exit_code')} and no results"
        raise ToolError(str(detail)[:300])
    hosts: Dict[str, None] = {}
    for event in result["parsed"]["in_scope"] + result["parsed"]["intel"]:
        if event.get("host"):
            hosts[event["host"]] = None
    return {"result": {"domain": result["targets"][0], "hosts": list(hosts)[:MAX_HOSTS],
                       "timed_out": bool(result.get("timed_out"))}}


_TOOLS = {
    "list_uploads": _list_uploads,
    "analyze_apk": _analyze_apk,
    "analyze_binary": _analyze_binary,
    "bbot_recon": _bbot_recon,
}


async def run_tool(session_id: str, token: str, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """Runs one tool for the run ``token`` belongs to. Raises
    ``david_bridge.CallbackRejected`` for an unknown run or a wrong token."""
    run = david_bridge.authenticate(session_id, token)
    handler = _TOOLS.get(tool)
    if handler is None:
        return {"ok": False, "error": f"unknown tool {tool[:40]!r}"}
    engine = tool != "list_uploads"
    if engine and run.engine_busy:
        return {"ok": False, "error": "another analysis of this run is still going; "
                                      "try again when it has finished"}
    run.engine_busy = run.engine_busy or engine
    try:
        return {"ok": True, **await handler(run, args)}
    except ToolError as exc:
        return {"ok": False, "error": str(exc), "installed": exc.installed}
    except session_artifacts.ArtifactError as exc:
        return {"ok": False, "error": exc.detail}
    except ValueError as exc:
        return {"ok": False, "error": f"the file could not be read: {exc}"[:300]}
    except Exception:
        logger.exception("David tool %s failed for run %s", tool, session_id)
        return {"ok": False, "error": f"{tool} failed on the server"}
    finally:
        if engine:
            run.engine_busy = False
