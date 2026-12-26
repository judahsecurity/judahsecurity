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
import re
import tempfile
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Tuple

from app.services import david_bridge
from app.services.agent import session_artifacts

logger = logging.getLogger(__name__)

ENGINE_TIMEOUT_S = 900
MAX_EVENTS = 2000
MAX_HOSTS = 2000
MAX_NEW_ASSETS = 25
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
    from app.services.agent import bbot_recon, ghidra_headless

    return {"engines": {"ghidra": await ghidra_headless.health(),
                        "bbot": {"ready": bbot_recon.bbot_binary() is not None}},
            "uploads": [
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
             ("permissions", "custom_permissions", "meta_data", "backup_rules", "deeplinks", "hosts", "urls", "endpoints", "secrets", "native_libs",
              "assets", "file_provider_paths", "risks")}
    if surface.get("code_pointers"):
        whole["code_pointers"] = surface["code_pointers"]["pointers"]
        whole["code_scan"] = {k: v for k, v in surface["code_pointers"].items() if k != "pointers"}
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
    out = work / re.sub(r"[^A-Za-z0-9._-]", "_", Path(member).name or "member")[:80]
    try:
        with zipfile.ZipFile(archive_path) as archive, archive.open(member) as src:
            data = src.read(limit + 1)
    except (zipfile.BadZipFile, KeyError, OSError, RuntimeError, NotImplementedError) as exc:
        raise ToolError(f"cannot read {member!r} from the file ({type(exc).__name__})") from exc
    if len(data) > limit:
        raise ToolError(f"{member!r} is larger than the analysis limit")
    out.write_bytes(data)
    return out


@asynccontextmanager
async def _program(run: david_bridge.DavidRun, args: Dict[str, Any]
                   ) -> AsyncIterator[Tuple[Path, Dict[str, Any]]]:
    """The compiled program the arguments name, a library inside an APK included."""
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
        # A library in a split bundle is named <apk>!/<path>.
        for part in member.split("!/") if member else ():
            path = await asyncio.to_thread(
                _extract, path, part, Path(work), ghidra_headless.MAX_BINARY_BYTES)
        yield path, {**_file(meta), "member": member}


async def _analyze_binary(run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent import ghidra_headless

    async with _program(run, args) as (path, file):
        result = await ghidra_headless.analyze(path, timeout=_timeout(args))
    if not result.get("ok"):
        raise ToolError(str(result.get("error") or "the analysis failed")[:300],
                        installed=result.get("installed") is not False)
    summary = ghidra_headless.summarize(result.get("export") or {})
    evidence_id = await _keep(run, "ghidra_analysis", {"file": file, "summary": summary})
    return {"result": {"file": file, "evidence_id": evidence_id, "mode": result.get("mode"),
                       "elapsed_sec": result.get("elapsed_sec"), **summary}}


async def _inspect_binary(run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    """Searches the full lists of an analysed program, or decompiles functions of it."""
    from app.services.agent import ghidra_headless

    what = _text(args, "list")
    async with _program(run, args) as (path, file):
        if what == "decompile":
            result = await ghidra_headless.decompile(path, _texts(args, "addresses"))
            if not result.get("ok"):
                raise ToolError(str(result.get("error") or "nothing was decompiled")[:300])
            functions = result["functions"]
            evidence_id = await _keep(run, "ghidra_decompile", {"file": file, "functions": functions})
            return {"result": {"file": file, "evidence_id": evidence_id, "functions": functions}}
        sha256 = await asyncio.to_thread(ghidra_headless._digest, path)
    export = await asyncio.to_thread(ghidra_headless.cached_export, sha256)
    if export is None:
        raise ToolError("run analyze_binary on this file first (its results are kept for a day)")
    numbers = {k: args.get(k) or 0 for k in ("min_score", "min_length", "offset", "limit")}
    if not all(isinstance(v, int) for v in numbers.values()):
        raise ToolError(f"{', '.join(numbers)} must be whole numbers")
    page = await asyncio.to_thread(
        lambda: ghidra_headless.query_export(
            export, what, search=_text(args, "search"), band=_text(args, "band"),
            category=_text(args, "category"), **{**numbers, "limit": numbers["limit"] or 50}))
    return {"result": {"file": file, **page}}


def _password_checks_allowed(organization_id: int) -> bool:
    """Whether this organization permits default-credential checks. Read from
    the org's Rules of Engagement, so David alone cannot turn them on."""
    from app.db.database import SessionLocal
    from app.services import roe_service

    try:
        with SessionLocal() as db:
            return bool(roe_service.load_roe(db, organization_id).get("allow_password_checks"))
    except Exception:
        logger.warning("reading password-check policy failed for run", exc_info=True)
        return False


def _stored_keys(organization_id: int) -> Dict[str, str]:
    """The organization's own API keys that a passive bbot module can use."""
    from app.db.database import SessionLocal
    from app.models.api_config import APIConfig
    from app.services.agent.bbot_recon import KEY_OPTIONS

    keys: Dict[str, str] = {}
    with SessionLocal() as db:
        rows = db.query(APIConfig).filter(
            APIConfig.organization_id == organization_id, APIConfig.is_active.is_(True),
            APIConfig.is_valid.is_(True), APIConfig.service_name.in_(list(KEY_OPTIONS))).all()
        for row in rows:
            key = row.get_api_key()
            if key and row.service_name == "censys" and row.api_user and ":" not in key:
                key = f"{row.api_user}:{key}"
            if key:
                keys.setdefault(row.service_name, key)
    return keys


async def _bbot_recon(run: david_bridge.DavidRun, args: Dict[str, Any]) -> Dict[str, Any]:
    """One bbot scan. David has settled with the run's policy that a scan of
    this mode may run; the mode is worked out here again and has to match."""
    from app.services.agent import bbot_recon

    modules = _texts(args, "modules")
    preset = _text(args, "preset") or "subdomain-enum"
    exclude = _texts(args, "exclude")
    mode = bbot_recon.scan_mode(preset, modules)
    if mode != (_text(args, "mode") or bbot_recon.PASSIVE):
        raise ToolError(f"that is a {mode} scan, which this request was not cleared for")
    active, writes = mode != bbot_recon.PASSIVE, args.get("allow_writes") is True
    if active and len(exclude) > MAX_BLACKLIST:
        raise ToolError(f"bbot can be told about {MAX_BLACKLIST} excluded hosts, and this scope has "
                        "more; use the other tools for active checks")
    rate = args.get("rate_limit")
    if active and not (isinstance(rate, int) and rate > 0):
        raise ToolError("active checks need a rate limit")
    if mode == bbot_recon.LOUD and not writes:
        raise ToolError("loud checks need the run's write policy to allow them")
    credential = preset == "default-passwords" or bool(
        set(modules) & bbot_recon.CREDENTIAL_MODULES)
    if credential:
        if args.get("allow_password_checks") is not True:
            raise ToolError("this scan tries credentials, which this run was not cleared for")
        if not await asyncio.to_thread(_password_checks_allowed, run.organization_id):
            raise ToolError("default-credential checks are turned off for this organization "
                            "(an admin enables them in Rules of Engagement)")
    keys: Dict[str, str] = {}
    if not active:
        try:
            keys = await asyncio.to_thread(_stored_keys, run.organization_id)
        except Exception:
            logger.warning("no stored API keys for bbot in run %s", run.session_id, exc_info=True)
    depth = args.get("spider_depth") or 0
    result = await bbot_recon.run_bbot(
        _texts(args, "targets"), preset=preset, scope_hosts=_texts(args, "scope"),
        blacklist=exclude, timeout=_timeout(args), rate_limit=rate if active else 0,
        exclude_modules=() if writes or not active else bbot_recon.WRITING_MODULES,
        checks=bbot_recon.CHECKS, modules=modules, max_targets=10 if active else 50, api_keys=keys,
        include_subdomains=active and args.get("include_subdomains") is True,
        spider_depth=depth if active and isinstance(depth, int) else 0,
        avoid=_texts(args, "avoid"), user_agent=_text(args, "user_agent"),
        block_internal=args.get("allow_internal") is not True)
    if not result.get("installed"):
        raise ToolError(bbot_recon.INSTALL_HINT, installed=False)
    if not result.get("ok"):
        detail = result.get("error") or (f"bbot exited with {result.get('exit_code')} and no results: "
                                         f"{str(result.get('stderr_tail') or '')[-300:]}")
        raise ToolError(str(detail)[:600])
    parsed = result["parsed"]
    label = "+".join(modules)[:120] or preset
    evidence_id = await _keep(run, "bbot_events", {
        "preset": label, "targets": result["targets"], "in_scope": parsed["in_scope"][:MAX_EVENTS],
        "intel": parsed["intel"][:MAX_EVENTS], "skipped_lines": parsed["skipped"],
        "command": result.get("command"), "failed_modules": result.get("failed_modules") or []})
    return {"result": {"targets": result["targets"], "preset": label, "mode": mode,
                       "evidence_id": evidence_id, "timed_out": bool(result.get("timed_out")),
                       "elapsed_sec": result.get("elapsed_sec"),
                       "failed_modules": result.get("failed_modules") or [],
                       "keys_used": sorted(keys),
                       "events": parsed["in_scope"][:MAX_EVENTS],
                       "events_cut": len(parsed["in_scope"]) > MAX_EVENTS,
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
    "inspect_binary": _inspect_binary,
    "bbot_recon": _bbot_recon,
    "find_subdomains": _find_subdomains,
}
# Minutes long and heavy: one at a time per run.
_ENGINES = frozenset({"analyze_binary", "inspect_binary", "bbot_recon"})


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
