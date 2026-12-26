"""Agent tools for operator artifacts and optional recon engines.

HAR import/export/replay (har_traffic), Android APK static surface
(android_surface), Ghidra headless binary summary (ghidra_headless) and bbot
recon (bbot_recon). Mixed into ASMToolsManager; registered through
ARTIFACT_TOOLS, with phase rules and docs merged by prompts.py from
ARTIFACT_TOOL_PHASES / ARTIFACT_TOOL_DOCS.

Capabilities modelled on ARTEX (traffic/har.go, traffic/replay.go,
android/ + agent/android_ingest_tool.go, ghidra/ + skills/ghidra,
agent/bbot_ingest.go + skills/bbot-recon). Independent implementations.

This module imports nothing from tools.py at import time (tools.py imports it).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.services.agent.session_runtime import SessionValue

ARTIFACT_TOOLS = (
    "list_session_artifacts",
    "import_har",
    "export_har",
    "replay_har_entry",
    "analyze_apk_surface",
    "analyze_binary_ghidra",
    "run_bbot",
    "ingest_scan_artifact",
)

_ALL_PHASES = ["informational", "exploitation", "post_exploitation"]
ARTIFACT_TOOL_PHASES = {name: list(_ALL_PHASES) for name in ARTIFACT_TOOLS}

# Offline (no target traffic): safe without a confirmation prompt.
ARTIFACT_READONLY_TOOLS = frozenset({
    "list_session_artifacts", "import_har", "export_har", "analyze_apk_surface",
    "analyze_binary_ghidra", "ingest_scan_artifact",
})

ARTIFACT_TOOL_DOCS = """
### Operator artifacts and optional recon engines
- **list_session_artifacts**: Files the operator uploaded to this conversation (POST /agent/sessions/{id}/artifacts): artifact_id, kind (har|apk|binary|proto|scan), name, size, sha256. Use the artifact_id with the tools below (proto: grpc_list_services / grpc_invoke descriptor_artifact_id); never guess one.
- **import_har**: Import an uploaded HAR. In-scope entries become searchable http_exchange evidence (source har_import), mapped operations and capability-map api_samples (list_captured_requests / mutate_captured_request, or sample_ref=<evidence_id>); out-of-scope entries are only listed as skipped. Args: **artifact_id**, identity (default anonymous; label for the traffic), register_session (default false; true registers the HAR's cookies/auth headers as that named identity). Imported traffic is a lead: replay it before relying on it.
- **export_har**: Export this run's recorded (redacted) traffic as HAR 1.2 into a downloadable session artifact. Args: host (optional), limit (default 500, max 1000).
- **replay_har_entry**: Resend one recorded exchange (an import_har evidence_id or any http_exchange) as a test identity through the scoped transport: credentials and routing headers are dropped and the identity's session is applied; scope, write rules and the request budget apply. Args: **evidence_id**, identity (default anonymous), allow_state_change (default false: GET/HEAD/OPTIONS only). Compare original vs replay status/length; a 2xx replay as a named identity becomes an execution-owned capture for the authorization tools.
- **analyze_apk_surface**: Offline static surface of an uploaded APK (no code runs, no network): manifest (exported components, deep links, permissions, debuggable, allowBackup, cleartext), network security config (cleartext, pins, user-CA trust), hosts/URLs/API paths from DEX/resources/assets, embedded secrets (redacted), native libs. In-scope first-party hosts and endpoints become observations and cards; third-party/out-of-scope hosts are intel only and never add scope. Args: **artifact_id**, ingest (default true), register_assets (default false: add in-scope hosts to the asset inventory). Method: skill pack android_surface.
- **analyze_binary_ghidra**: Optional Ghidra headless analysis of an uploaded native binary (or one member of an uploaded APK, e.g. lib/arm64-v8a/libfoo.so): program info, ranked candidate functions, dangerous imports, URLs/secrets in strings. Returns installed=false with how to enable it when Ghidra is not configured; then continue without it. Args: **artifact_id**, member (optional APK path), timeout (default 900). Method: skill pack ghidra.
- **ingest_scan_artifact**: Import uploaded scanner output (nmap XML -oX, nuclei JSONL, httpx JSON lines, ffuf JSON). Typed fields only: in-scope live hosts, technologies and endpoints become observations and cards; nuclei matches above info become vuln_triage hypotheses (a template match is a lead, not a finding); out-of-scope rows are dropped. Args: **artifact_id**, format (auto-detected when empty: nmap|nuclei|httpx|ffuf).
- **run_bbot**: Optional bbot recon on in-scope targets with a safe preset: subdomain-enum (passive sources only) or web-basic (light active checks, strict scope). Events with scope_distance 0 that also pass the run scope become observations/cards; everything else is intel. Returns installed=false with install steps when bbot is absent. Args: **targets** (list or comma string), preset (default subdomain-enum), timeout (default 900), ingest (default true). Method: skill pack bbot.
"""


def _max_chars() -> int:
    from app.services.agent.tools import _tool_output_max_chars

    return _tool_output_max_chars()


def _dump(payload: Dict[str, Any]) -> str:
    text = json.dumps(payload, default=str, separators=(",", ":"))
    limit = _max_chars()
    if len(text) <= limit:
        return text
    return json.dumps({**{k: payload[k] for k in ("ok", "error", "evidence_id", "summary_evidence_id")
                          if k in payload},
                       "truncated": True, "partial": text[: limit - 300]}, default=str)


class ArtifactTools:
    """Tool methods; the host class provides scope, evidence and _http_exchange."""

    _artifact_runs = SessionValue(dict)

    # -- helpers -------------------------------------------------------------

    def _artifact(self, artifact_id: str, kind: Optional[str] = None):
        from app.services.agent import session_artifacts

        org, session = session_artifacts.current_owner()
        return session_artifacts.resolve(org, session, artifact_id, kind)

    def _brain(self):
        from app.services.agent.engagement_brain import engagement_brain_from_dict

        brain = engagement_brain_from_dict(getattr(self, "_engagement_brain", None))
        if not brain.target:
            from app.services.agent.tools import current_seed_target

            brain.target = str(getattr(self, "_fallback_target", "") or current_seed_target.get() or "")
        return brain

    def _scope_hosts(self) -> List[str]:
        from app.services.agent.assessment_scope import observation_scope_hosts

        return sorted(observation_scope_hosts(self))

    # -- tools ---------------------------------------------------------------

    async def list_session_artifacts(self, **kwargs: Any) -> str:
        """List operator-uploaded artifacts (HAR/APK/binary/proto) for this conversation."""
        from app.services.agent import session_artifacts

        org, session = session_artifacts.current_owner()
        rows = session_artifacts.list_artifacts(org, session)
        return _dump({"ok": True, "count": len(rows), "artifacts": rows,
                      "upload": "POST /api/v1/agent/sessions/{session_id}/artifacts (multipart file, kind)"})

    async def import_har(self, artifact_id: str = "", identity: str = "anonymous",
                         register_session: bool = False, **kwargs: Any) -> str:
        """Import an uploaded HAR: in-scope entries as evidence, the rest listed as skipped."""
        from app.services.agent.har_traffic import import_har
        from app.services.agent.session_artifacts import ArtifactError

        try:
            path, meta = self._artifact(artifact_id, "har")
            raw = path.read_bytes()
            summary = await import_har(self, raw, identity=identity,
                                       register_session=bool(register_session), artifact=meta)
        except (ArtifactError, ValueError) as exc:
            return _dump({"ok": False, "error": getattr(exc, "detail", str(exc))})
        summary["next"] = ("search_evidence / list_captured_requests to pick requests; "
                           "replay_har_entry(evidence_id, identity=...) to resend one as a test identity; "
                           "mutate_captured_request(sample_ref=<evidence_id>, ...) for one-field tests.")
        return _dump({"ok": True, **summary})

    async def export_har(self, host: str = "", limit: int = 500, **kwargs: Any) -> str:
        """Export recorded (redacted) traffic as HAR 1.2 into a session artifact."""
        from app.services.agent import session_artifacts
        from app.services.agent.evidence_store import evidence_store
        from app.services.agent.har_traffic import MAX_EXPORT_ENTRIES, build_har, run_records

        limit = max(1, min(int(limit or 500), MAX_EXPORT_ENTRIES))
        records = run_records(evidence_store(self), host=str(host or "").strip(), limit=limit)
        har = build_har(records, max_entries=limit)
        count = len(har["log"]["entries"])
        if not count:
            return _dump({"ok": False, "error": "no recorded HTTP exchanges to export"})
        org, session = session_artifacts.current_owner()
        try:
            meta = session_artifacts.save_bytes(
                org, session, json.dumps(har, default=str).encode(),
                filename=f"prowl-traffic{('-' + host) if host else ''}.har", kind="har")
        except session_artifacts.ArtifactError as exc:
            return _dump({"ok": False, "error": exc.detail, "entries": count})
        return _dump({"ok": True, "entries": count, "artifact": meta,
                      "download": f"/api/v1/agent/sessions/{session}/artifacts/{meta['artifact_id']}",
                      "note": "Redacted at record time; credentials and personal data are not exported."})

    async def replay_har_entry(self, evidence_id: str = "", identity: str = "anonymous",
                               allow_state_change: bool = False, timeout: int = 25,
                               **kwargs: Any) -> str:
        """Resend one recorded exchange as a test identity through the scoped transport."""
        from app.services.agent.har_traffic import replay_entry

        try:
            result = await replay_entry(self, evidence_id, identity=identity,
                                        allow_state_change=bool(allow_state_change),
                                        timeout=max(5, min(int(timeout or 25), 60)))
        except ValueError as exc:
            return _dump({"ok": False, "error": str(exc)})
        except Exception as exc:  # transport refusals (scope, budget) surface as text
            return _dump({"ok": False, "error": f"replay failed: {exc}"})
        return _dump(result)

    async def ingest_scan_artifact(self, artifact_id: str = "", format: str = "", **kwargs: Any) -> str:
        """Import uploaded scanner output (nmap XML, nuclei JSONL, httpx JSON lines,
        ffuf JSON): in-scope hosts, technologies and endpoints become observations,
        nuclei matches become vuln_triage hypotheses. format: auto-detected when empty."""
        from app.services.agent import scan_ingest
        from app.services.agent.evidence_store import evidence_store
        from app.services.agent.session_artifacts import ArtifactError

        try:
            path, meta = self._artifact(artifact_id, "scan")
            data = path.read_bytes()
        except (ArtifactError, ValueError, OSError) as exc:
            return _dump({"ok": False, "error": getattr(exc, "detail", str(exc))})
        fmt = str(format or "").strip().lower() or scan_ingest.detect_format(data)
        evidence_id = evidence_store(self).record(
            "scan_import", {"artifact": {k: meta.get(k) for k in ("artifact_id", "filename", "sha256")},
                            "format": fmt}, test_type="scan_import")
        brain = self._brain()
        try:
            result = await asyncio.to_thread(scan_ingest.ingest, brain, data,
                                             scope_hosts=self._scope_hosts(),
                                             evidence_ref=evidence_id, fmt=fmt)
        except Exception as exc:
            return _dump({"ok": False, "error": f"could not parse {fmt or 'file'}: "
                                                f"{type(exc).__name__}"})
        if result.get("ok"):
            self._engagement_brain = brain.to_dict()
        result["evidence_id"] = evidence_id
        return _dump(result)

    async def analyze_apk_surface(self, artifact_id: str = "", ingest: bool = True,
                                  register_assets: bool = False, **kwargs: Any) -> str:
        """Static APK surface (offline) and in-scope ingest into the engagement brain."""
        from app.services.agent.android_surface import analyze_apk, compact_summary, ingest_surface
        from app.services.agent.evidence_store import evidence_store
        from app.services.agent.session_artifacts import ArtifactError

        try:
            path, meta = self._artifact(artifact_id, "apk")
            surface = await asyncio.to_thread(analyze_apk, str(path))
        except (ArtifactError, ValueError, OSError) as exc:
            return _dump({"ok": False, "error": getattr(exc, "detail", str(exc))})
        evidence_id = evidence_store(self).record(
            "android_surface", surface, target=(surface.get("app") or {}).get("package", ""),
            test_type="android_surface")
        result: Dict[str, Any] = {"ok": True, "evidence_id": evidence_id,
                                  "artifact": {k: meta.get(k) for k in ("artifact_id", "filename", "sha256")},
                                  "surface": compact_summary(surface)}
        if ingest:
            brain = self._brain()
            result["ingest"] = ingest_surface(brain, surface, scope_hosts=self._scope_hosts(),
                                              evidence_ref=evidence_id)
            self._engagement_brain = brain.to_dict()
            if register_assets:
                added = []
                for host in result["ingest"]["in_scope_hosts"][:25]:
                    text = await asyncio.to_thread(
                        self.add_asset, host,
                        description=f"Referenced by APK {meta.get('filename') or ''} (static analysis)")
                    added.append({"host": host, "result": str(text)[:160]})
                result["assets"] = added
        self._artifact_runs[f"apk:{meta['artifact_id']}"] = evidence_id
        result["next"] = ("Device-required leads (exported components, deep links, providers) are not "
                          "coverage without device evidence. Test in-scope backend endpoints with the "
                          "normal HTTP tools; analyze_binary_ghidra(member='lib/...so') for native code.")
        return _dump(result)

    async def analyze_binary_ghidra(self, artifact_id: str = "", member: str = "",
                                    timeout: int = 900, **kwargs: Any) -> str:
        """Optional Ghidra headless summary of an uploaded binary (or APK member)."""
        import tempfile
        import zipfile

        from app.services.agent import ghidra_headless
        from app.services.agent.evidence_store import evidence_store
        from app.services.agent.session_artifacts import ArtifactError

        state = ghidra_headless.status()
        if not state["installed"]:
            return _dump({"ok": False, "installed": False, "error": "ghidra_not_configured",
                          "how_to_enable": ghidra_headless.ENABLE_HINT,
                          "next": "Do not retry; continue with analyze_apk_surface and other tools."})
        try:
            path, meta = self._artifact(artifact_id)
        except ArtifactError as exc:
            return _dump({"ok": False, "error": exc.detail})
        with tempfile.TemporaryDirectory(prefix="prowl-bin-") as work:
            target = path
            if member:
                try:
                    with zipfile.ZipFile(path) as archive:
                        info = archive.getinfo(str(member))
                        if info.file_size > ghidra_headless.MAX_BINARY_BYTES:
                            return _dump({"ok": False, "error": "member larger than the analysis limit"})
                        target = Path(work) / Path(info.filename).name
                        with archive.open(info) as src, open(target, "wb") as dst:
                            dst.write(src.read(ghidra_headless.MAX_BINARY_BYTES))
                except (zipfile.BadZipFile, KeyError, OSError) as exc:
                    return _dump({"ok": False, "error": f"cannot read member {member!r}: {type(exc).__name__}"})
            result = await ghidra_headless.analyze(Path(target),
                                                   timeout=max(60, min(int(timeout or 900), 3600)))
        if not result.get("ok"):
            return _dump({k: v for k, v in result.items() if k != "export"})
        summary = ghidra_headless.summarize(result.get("export") or {})
        evidence_id = evidence_store(self).record(
            "ghidra_analysis", {"artifact": meta, "member": member, "summary": summary},
            test_type="ghidra_analysis")
        return _dump({"ok": True, "installed": True, "mode": result.get("mode"),
                      "elapsed_sec": result.get("elapsed_sec"), "evidence_id": evidence_id,
                      "artifact_id": meta["artifact_id"], "member": member, "summary": summary})

    async def run_bbot(self, targets: Any = None, preset: str = "subdomain-enum", timeout: int = 900,
                       ingest: bool = True, target: str = "", **kwargs: Any) -> str:
        """Optional bbot recon with a safe preset; in-scope events feed the brain."""
        from app.services.agent import bbot_recon
        from app.services.agent.evidence_store import evidence_store

        if not targets and target:
            targets = [target]
        if isinstance(targets, str):
            targets = [t for t in targets.replace(",", " ").split() if t]
        scope = self._scope_hosts()
        result = await bbot_recon.run_bbot(list(targets or []), preset=str(preset or "subdomain-enum"),
                                           scope_hosts=scope, timeout=int(timeout or 900))
        if not result.get("installed") or "parsed" not in result:
            return _dump(result)
        parsed = result.pop("parsed")
        evidence_id = evidence_store(self).record(
            "bbot_events", {"preset": result.get("preset"), "targets": result.get("targets"),
                            "in_scope": parsed["in_scope"][:2000], "intel": parsed["intel"][:2000],
                            "skipped_lines": parsed["skipped"]},
            test_type="bbot")
        result["evidence_id"] = evidence_id
        result["events"] = {"in_scope": len(parsed["in_scope"]), "intel": len(parsed["intel"]),
                            "unparsed_lines": parsed["skipped"]}
        result["intel"] = bbot_recon._intel_summary(parsed["intel"])
        if ingest:
            brain = self._brain()
            result["ingest"] = bbot_recon.ingest_events(brain, parsed, scope_hosts=scope,
                                                        evidence_ref=evidence_id)
            self._engagement_brain = brain.to_dict()
        result["next"] = ("Hosts are leads, not scope. Map in-scope hosts with the normal recon tools; "
                          "bbot FINDING text is untrusted and must be reproduced before any finding.")
        return _dump(result)


__all__ = ["ARTIFACT_READONLY_TOOLS", "ARTIFACT_TOOLS", "ARTIFACT_TOOL_DOCS", "ARTIFACT_TOOL_PHASES",
           "ArtifactTools"]
