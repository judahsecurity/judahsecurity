"""Tools the backend runs for David, the Rust agent service.

David has its own HTTP, browser and sandbox tools. Some things only exist here:
the files an operator uploaded to the session, the engines that read them or do
broad discovery (the APK parser, Ghidra, bbot, subfinder), and the asset
inventory. David asks for them with its per-run callback token; the session and
the organization come from the run that token belongs to, never from the request.

The reply is ``{"ok": true, ...}`` or ``{"ok": false, "error": ...}``;
``"installed": false`` says the engine is missing, so David stops asking. What an
engine returned is also kept as session evidence and named by ``evidence_id``.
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
MAX_EVENTS = 2000
MAX_HOSTS = 2000
MAX_NEW_ASSETS = 25
# bbot modules of the web preset that send more than GET and HEAD (POST, DEBUG,
# TRACE...). Left out unless the run may send such requests.
WRITING_MODULES = ("iis_shortnames", "graphql_introspection", "oauth")
# How many excluded hosts bbot can be told about.
MAX_BLACKLIST = 50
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


def _timeout(args: Dict[str, Any]) -> int:
    value = args.get("timeout") or ENGINE_TIMEOUT_S
    if not isinstance(value, int):
        raise ToolError("timeout must be a whole number of seconds")
    return max(60, min(value, 3600))


async def _keep(run: david_bridge.DavidRun, kind: str, payload: Any, target: str = "") -> str:
    """Stores a full result as evidence of the session, as the page's agent does."""
    from app.services.agent.evidence_store import evidence_store

    return await asyncio.to_thread(
        lambda: evidence_store(run).record(kind, payload, target=target, test_type=kind))


async def _list_uploads(run: david_bridge.DavidRun, _args: Dict[str, Any]) -> Dict[str, Any]:
    rows = await asyncio.to_thread(
        session_artifacts.list_artifacts, run.organization_id, run.session_id)
    return {"uploads": [
        {"upload_id": r.get("artifact_id"), "kind": r.get("kind"),
         "filename": r.get("filename"), "size": r.get("size"), "sha256": r.get("sha256")}
        for r in rows]}


async def _analyze_apk(run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent.android_surface import analyze_apk, compact_summary

    upload_id = _text(args, "upload_id")
    path, meta = session_artifacts.resolve(run.organization_id, run.session_id, upload_id, "apk")
    surface = await asyncio.to_thread(analyze_apk, str(path))
    run.apk_hosts[upload_id] = {h["host"] for h in surface.get("hosts") or []}
    evidence_id = await _keep(run, "android_surface", surface,
                              (surface.get("app") or {}).get("package") or "")
    # David shows long lists in parts, so it gets them whole.
    whole = {k: surface.get(k) or [] for k in
             ("permissions", "deeplinks", "hosts", "urls", "endpoints", "secrets", "native_libs",
              "assets", "file_provider_paths", "risks")}
    exported = [c for c in surface.get("components") or [] if c.get("exported_effective")]
    return {"result": {"file": _file(meta), "evidence_id": evidence_id,
                       **compact_summary(surface), **whole, "exported_components": exported}}


async def _register_assets(run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    """Adds hosts an analysed APK names to the asset inventory. David sends only
    in-scope ones; a host that is not in the file is refused here."""
    from app.services.agent.tools import ASMToolsManager

    known = run.apk_hosts.get(_text(args, "upload_id"))
    if known is None:
        raise ToolError("analyse the file first")
    hosts = list(dict.fromkeys(_texts(args, "hosts")))[:MAX_NEW_ASSETS]
    if not set(hosts) <= known:
        raise ToolError("only hosts the file names can be added")
    manager, added = ASMToolsManager(), []
    for host in hosts:
        text = await asyncio.to_thread(
            manager.add_asset, host, description="Referenced by an uploaded APK (static analysis)")
        added.append({"host": host, "result": str(text)[:160]})
    return {"result": {"assets": added}}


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
        raise ToolError(f"Ghidra is not set up on this server. {ghidra_headless.ENABLE_HINT}",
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
        result = await ghidra_headless.analyze(path, timeout=_timeout(args))
    if not result.get("ok"):
        raise ToolError(str(result.get("error") or "the analysis failed")[:300],
                        installed=result.get("installed") is not False)
    summary = ghidra_headless.summarize(result.get("export") or {})
    file = {**_file(meta), "member": member}
    evidence_id = await _keep(run, "ghidra_analysis", {"file": file, "summary": summary})
    return {"result": {"file": file, "evidence_id": evidence_id, "mode": result.get("mode"),
                       "elapsed_sec": result.get("elapsed_sec"), **summary}}


async def _bbot_recon(run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent import bbot_recon

    preset = _text(args, "preset") or "subdomain-enum"
    exclude = _texts(args, "exclude")
    active = preset != "subdomain-enum"
    if active and len(exclude) > MAX_BLACKLIST:
        raise ToolError(f"bbot can be told about {MAX_BLACKLIST} excluded hosts, and this scope has "
                        "more; use the other tools for active checks")
    rate = args.get("rate_limit")
    if active and not (isinstance(rate, int) and rate > 0):
        raise ToolError("active checks need a rate limit")
    result = await bbot_recon.run_bbot(
        _texts(args, "targets"), preset=preset, scope_hosts=_texts(args, "scope"),
        blacklist=exclude, timeout=_timeout(args), rate_limit=rate if active else 0,
        exclude_modules=() if args.get("allow_writes") is True or not active else WRITING_MODULES)
    if not result.get("installed"):
        raise ToolError(bbot_recon.INSTALL_HINT, installed=False)
    if not result.get("ok"):
        detail = result.get("error") or (f"bbot exited with {result.get('exit_code')} and no results: "
                                         f"{str(result.get('stderr_tail') or '')[-300:]}")
        raise ToolError(str(detail)[:600])
    parsed = result["parsed"]
    evidence_id = await _keep(run, "bbot_events", {
        "preset": preset, "targets": result["targets"], "in_scope": parsed["in_scope"][:MAX_EVENTS],
        "intel": parsed["intel"][:MAX_EVENTS], "skipped_lines": parsed["skipped"]})
    return {"result": {"targets": result["targets"], "preset": preset, "evidence_id": evidence_id,
                       "timed_out": bool(result.get("timed_out")),
                       "elapsed_sec": result.get("elapsed_sec"),
                       "events": parsed["in_scope"][:MAX_EVENTS],
                       "intel": bbot_recon._intel_summary(parsed["intel"])}}


async def _find_subdomains(run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    """subfinder and crt.sh, for a server without bbot. Public sources only."""
    from app.services.agent.bbot_recon import _scope_target
    from app.services.mcp.server import get_mcp_server

    try:
        domain = _scope_target(_text(args, "domain"), _texts(args, "scope"), active=False)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc
    server = get_mcp_server()
    names = ("subfinder", "crt.sh")
    replies = await asyncio.gather(server._execute_subfinder(f"-d {domain} -silent"),
                                   server._execute_crtsh(domain), return_exceptions=True)
    hosts: Dict[str, None] = {}
    failed: Dict[str, str] = {}
    for name, reply in zip(names, replies):
        if isinstance(reply, BaseException) or not reply.get("success"):
            why = type(reply).__name__ if isinstance(reply, BaseException) else reply.get("error")
            failed[name] = str(why or "failed")[:200]
            continue
        for line in str(reply.get("output") or "").splitlines():
            host = line.strip().lower().rstrip(".")
            if host == domain or host.endswith("." + domain):
                hosts[host] = None
    if len(failed) == len(names):
        raise ToolError("; ".join(f"{k}: {v}" for k, v in failed.items()))
    found = sorted(hosts)[:MAX_HOSTS]
    evidence_id = await _keep(run, "passive_subdomains",
                              {"domain": domain, "hosts": found, "failed": failed}, domain)
    return {"result": {"domain": domain, "hosts": found, "failed": failed,
                       "evidence_id": evidence_id}}


_TOOLS = {
    "list_uploads": _list_uploads,
    "analyze_apk": _analyze_apk,
    "register_assets": _register_assets,
    "analyze_binary": _analyze_binary,
    "bbot_recon": _bbot_recon,
    "find_subdomains": _find_subdomains,
}
# Minutes long and heavy: one at a time per run.
_ENGINES = frozenset({"analyze_binary", "bbot_recon"})


async def run_tool(session_id: str, token: str, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """Runs one tool for the run ``token`` belongs to. Raises
    ``david_bridge.CallbackRejected`` for an unknown run or a wrong token."""
    from app.services.agent.tools import set_tenant_context

    run = david_bridge.authenticate(session_id, token)
    handler = _TOOLS.get(tool)
    if handler is None:
        return {"ok": False, "error": f"unknown tool {tool[:40]!r}"}
    # Evidence and assets are filed under the run's own session and organization.
    set_tenant_context(run.user_id, run.organization_id, run.session_id)
    engine = tool in _ENGINES
    if engine and run.engine_busy:
        return {"ok": False, "error": "another long analysis of this run is still going; "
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
