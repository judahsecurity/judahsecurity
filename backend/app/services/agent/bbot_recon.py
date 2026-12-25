"""bbot recon under the run's scope: safe presets, typed JSON event ingest.

bbot (blacklanternsecurity/bbot, AGPL-3.0) is optional. It is not a Python
dependency of the platform; when ``bbot`` is not on PATH (or
``AGENT_BBOT_PATH``), ``run_bbot`` returns ``{"installed": false}`` with
install instructions and does nothing else.

Safety:

* only two presets: ``subdomain-enum`` with ``-rf passive`` (third-party
  sources only, the target is never contacted) and ``web-basic`` (light
  active checks, ``--strict-scope``, only exact in-scope hosts as targets);
* every target must already be inside the run's network scope (exact host, or
  the apex of a ``*.domain`` scope entry for passive enumeration);
* bbot runs with a private ``HOME`` (no operator API-key config is read), a
  wall-clock timeout, and ``--no-deps`` unless ``AGENT_BBOT_ALLOW_DEPS=1``.

Ingest follows ARTEX ``agent/bbot_ingest.go`` (#124): each NDJSON event is
reduced to typed, validated fields (type, scope_distance, host, url, port,
module). Free text (``data`` of FINDING/VULNERABILITY etc.) is never parsed and
never routes anything; it is kept only as a truncated, quoted string. An event
can feed the engagement brain only when bbot reports ``scope_distance == 0``
*and* its host passes the run's own scope check; everything else is intel.
Independent Python implementation.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import signal
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

# Tool-facing names are stable; bbot 3.x renamed its "web-basic" preset to "web"
# (same safe module set: http, robots, securitytxt, sslcert, badsecrets, buckets...).
PRESETS: Dict[str, Dict[str, Any]] = {
    "subdomain-enum": {"args": ["-p", "subdomain-enum", "-rf", "passive"], "active": False},
    "web-basic": {"args": ["-p", "web", "--strict-scope"], "active": True},
}
DEFAULT_TIMEOUT = 900
MAX_TIMEOUT = 3600
MAX_TARGETS = 10
MAX_EVENTS = 20000
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
INSTALL_HINT = (
    "bbot is not installed. It is optional (AGPL-3.0). Install it where the agent runs: "
    "`pipx install bbot` (or `pip install bbot` in a separate venv) and set AGENT_BBOT_PATH, "
    "or build the backend image with the optional layer documented in "
    "docs/ASSESSMENT_CAPABILITIES.md (bbot section). Then run `bbot --install-all-deps` once "
    "at build time so scans can use --no-deps."
)
_TOKEN = re.compile(r"[A-Za-z0-9_.>-]{1,128}\Z")
_HOST = re.compile(r"[a-z0-9_.-]{1,253}\Z")
_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


def bbot_binary() -> Optional[str]:
    explicit = (os.environ.get("AGENT_BBOT_PATH") or "").strip()
    try:
        from app.core.config import settings

        explicit = explicit or str(getattr(settings, "AGENT_BBOT_PATH", "") or "").strip()
    except Exception:
        pass
    if explicit:
        return explicit if os.path.isfile(explicit) and os.access(explicit, os.X_OK) else None
    return shutil.which("bbot")


def _scope_target(target: str, scope_hosts: Iterable[str], *, active: bool) -> str:
    raw = str(target or "").strip()
    host = (urlsplit(raw if "://" in raw else f"https://{raw}").hostname or "").lower().rstrip(".")
    if not host or not _HOST.fullmatch(host):
        raise ValueError(f"invalid target {raw!r}")
    scope = {str(h).lower().rstrip(".") for h in scope_hosts}
    if host in scope:
        return host
    for item in scope:
        if not item.startswith("*."):
            continue
        # A subdomain of a wildcard entry is in scope; the apex itself only as
        # a seed for passive enumeration (third-party sources, no contact).
        if host.endswith(item[1:]) or (host == item[2:] and not active):
            return host
    raise ValueError(f"target {host} is outside the run's network scope")


def build_command(binary: str, targets: List[str], preset: str, out_dir: str, name: str,
                  *, blacklist: Iterable[str] = (), rate_limit: int = 0,
                  exclude_modules: Iterable[str] = ()) -> List[str]:
    if preset not in PRESETS:
        raise ValueError(f"preset must be one of {', '.join(PRESETS)}")
    if not _NAME.fullmatch(name):
        raise ValueError("invalid scan name")
    cmd = [binary, "-t", *targets, *PRESETS[preset]["args"], "-om", "json", "-o", out_dir,
           "-n", name, "-y", "--silent"]
    config: List[str] = []
    home = (os.environ.get("AGENT_BBOT_HOME") or "").strip()
    if home and os.path.isabs(home):
        config.append(f"home={home}")
    if rate_limit > 0:
        config.append(f"web.http_rate_limit={int(rate_limit)}")
    if config:
        cmd += ["-c", *config]
    modules = [m for m in exclude_modules if _NAME.fullmatch(m)]
    if modules:
        cmd += ["-em", *modules]
    if os.environ.get("AGENT_BBOT_ALLOW_DEPS", "").strip() not in ("1", "true", "yes"):
        cmd.append("--no-deps")
    hosts = [h for h in blacklist if isinstance(h, str) and _HOST.fullmatch(h.lower())]
    if hosts:
        cmd += ["-b", *hosts[:50]]
    return cmd


# ---------------------------------------------------------------------------
# typed event parsing
# ---------------------------------------------------------------------------

def _typed(raw: Dict[str, Any]) -> Dict[str, Any]:
    event: Dict[str, Any] = {}
    kind = raw.get("type")
    event["type"] = kind if isinstance(kind, str) and _TOKEN.fullmatch(kind) else ""
    host = raw.get("host")
    host = host.lower().rstrip(".") if isinstance(host, str) else ""
    event["host"] = host if _HOST.fullmatch(host or "-") and host else ""
    url = raw.get("url")
    # bbot 3 writes structured data as "data_json"; bbot 2 used "data" for both.
    data = raw.get("data", raw.get("data_json"))
    if not isinstance(url, str) and isinstance(data, dict):
        url = data.get("url")
    if not isinstance(url, str) and event["type"] in ("URL", "URL_UNVERIFIED") and isinstance(data, str):
        url = data
    if isinstance(url, str) and len(url) <= 2000:
        try:
            parts = urlsplit(url)
            if parts.scheme in ("http", "https") and parts.hostname:
                event["url"] = url
                event["host"] = event["host"] or parts.hostname.lower()
        except ValueError:
            pass
    if event["type"] == "DNS_NAME" and not event["host"] and isinstance(data, str):
        candidate = data.lower().rstrip(".")
        if _HOST.fullmatch(candidate):
            event["host"] = candidate
    port = raw.get("port")
    event["port"] = port if isinstance(port, int) and 0 < port < 65536 else 0
    for key in ("module", "module_sequence"):
        value = raw.get(key)
        event[key] = value if isinstance(value, str) and _TOKEN.fullmatch(value) else ""
    distance = raw.get("scope_distance")
    event["scope_distance"] = distance if isinstance(distance, int) and not isinstance(distance, bool) else None
    tags = raw.get("tags")
    event["status"] = next((int(t[7:]) for t in tags if isinstance(t, str)
                            and re.fullmatch(r"status-\d{3}", t)), 0) if isinstance(tags, list) else 0
    if event["type"] == "TECHNOLOGY" and isinstance(data, dict):
        tech = data.get("technology")
        if isinstance(tech, str) and 0 < len(tech) <= 80:
            event["technology"] = " ".join(tech.split())
    if event["type"] in ("FINDING", "VULNERABILITY") or isinstance(data, (dict, list)):
        text = data.get("description") if isinstance(data, dict) else data
        if text is not None:
            # Inert: quoted and truncated; never parsed or used for routing.
            event["quoted"] = json.dumps(str(text)[:300])
        if isinstance(data, dict) and isinstance(data.get("severity"), str) and \
                _TOKEN.fullmatch(data["severity"]):
            event["severity"] = data["severity"]
    return event


def parse_events(text: str) -> Dict[str, Any]:
    """bbot NDJSON -> {"in_scope": [...], "intel": [...], "skipped": n}."""
    out: Dict[str, Any] = {"in_scope": [], "intel": [], "skipped": 0}
    for line in text.splitlines()[:MAX_EVENTS]:
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except ValueError:
            out["skipped"] += 1
            continue
        if not isinstance(raw, dict):
            out["skipped"] += 1
            continue
        event = _typed(raw)
        if not event["type"] or event["type"] == "SCAN":
            continue
        (out["in_scope"] if event["scope_distance"] == 0 else out["intel"]).append(event)
    return out


def ingest_events(brain: Any, parsed: Dict[str, Any], *, scope_hosts: Iterable[str],
                  evidence_ref: str = "") -> Dict[str, Any]:
    """scope_distance 0 + run-scope events -> observations; returns counts."""
    from app.services.agent.recon_observation_adapter import _allowed, ingest_event, observation_event

    scope_hosts = tuple(scope_hosts)
    added = 0
    hosts: List[str] = []
    rejected = 0
    findings: List[Dict[str, Any]] = []
    for event in parsed.get("in_scope") or []:
        host = event.get("host") or ""
        if not host or not _allowed(host, scope_hosts):
            rejected += 1
            continue
        kind = event["type"]
        if kind == "DNS_NAME":
            if host not in hosts:
                hosts.append(host)
            added += int(ingest_event(brain, observation_event(
                "discovered_host", f"https://{host}", host, source="bbot",
                scope_hosts=scope_hosts, evidence_ref=evidence_ref)))
        elif kind == "URL" and event.get("url"):
            parts = urlsplit(event["url"])
            port = f":{parts.port}" if parts.port else ""
            origin = f"{parts.scheme}://{host}{port}"
            added += int(ingest_event(brain, observation_event(
                "live_host", origin, str(event.get("status") or ""), source="bbot",
                scope_hosts=scope_hosts, evidence_ref=evidence_ref)))
            path = parts.path or "/"
            if any(token in path.lower() for token in ("/api", "/graphql", "/gql", "/v1/", "/v2/")):
                added += int(ingest_event(brain, observation_event(
                    "api_endpoint", f"{origin}{path}", path, source="bbot",
                    scope_hosts=scope_hosts, evidence_ref=evidence_ref)))
        elif kind == "TECHNOLOGY" and event.get("technology"):
            added += int(ingest_event(brain, observation_event(
                "technology", f"https://{host}", event["technology"], source="bbot",
                scope_hosts=scope_hosts, evidence_ref=evidence_ref)))
        elif kind == "OPEN_TCP_PORT" and event.get("port"):
            added += int(ingest_event(brain, observation_event(
                "open_port", f"https://{host}", str(event["port"]), source="bbot",
                scope_hosts=scope_hosts, evidence_ref=evidence_ref)))
        elif kind in ("FINDING", "VULNERABILITY"):
            findings.append({"type": kind, "host": host, "module": event.get("module"),
                             "severity": event.get("severity", ""),
                             "untrusted_description": event.get("quoted", "")})
    return {"observations_added": added, "in_scope_hosts": hosts[:200],
            "rejected_by_run_scope": rejected, "findings_to_verify": findings[:30]}


def _intel_summary(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_type: Dict[str, int] = {}
    hosts: List[str] = []
    for event in events:
        by_type[event["type"]] = by_type.get(event["type"], 0) + 1
        if event.get("host") and event["host"] not in hosts and len(hosts) < 50:
            hosts.append(event["host"])
    return {"count": len(events), "by_type": by_type, "sample_hosts": hosts}


async def run_bbot(targets: List[str], *, preset: str, scope_hosts: Iterable[str],
                   timeout: int = DEFAULT_TIMEOUT, blacklist: Iterable[str] = (),
                   rate_limit: int = 0, exclude_modules: Iterable[str] = ()) -> Dict[str, Any]:
    """Run bbot once and return its parsed events (no brain changes)."""
    binary = bbot_binary()
    if not binary:
        return {"ok": False, "installed": False, "error": "bbot_not_installed", "install": INSTALL_HINT}
    if preset not in PRESETS:
        return {"ok": False, "installed": True, "error": f"preset must be one of {', '.join(PRESETS)}"}
    scope_hosts = tuple(scope_hosts)
    if not scope_hosts:
        return {"ok": False, "installed": True, "error": "no network scope is registered for this run"}
    if isinstance(targets, str):
        targets = [t for t in re.split(r"[\s,]+", targets) if t]
    targets = list(dict.fromkeys(targets or []))[:MAX_TARGETS]
    if not targets:
        return {"ok": False, "installed": True, "error": "at least one in-scope target is required"}
    try:
        checked = [_scope_target(t, scope_hosts, active=PRESETS[preset]["active"]) for t in targets]
    except ValueError as exc:
        return {"ok": False, "installed": True, "error": str(exc)}
    timeout = max(30, min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT))
    name = f"prowl_{int(time.time())}"
    with tempfile.TemporaryDirectory(prefix="prowl-bbot-") as work:
        command = build_command(binary, checked, preset, str(Path(work) / "out"), name,
                                blacklist=blacklist, rate_limit=rate_limit,
                                exclude_modules=exclude_modules)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": work,
               "LANG": "C.UTF-8", "BBOT_HOME": str(Path(work) / "home")}
        started = time.time()
        proc = await asyncio.create_subprocess_exec(
            *command, cwd=work, env=env, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        timed_out = False
        try:
            _stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            _stdout, stderr = await proc.communicate()
        files = sorted(Path(work, "out").rglob("output.json")) + sorted(Path(work, "out").rglob("*.ndjson"))
        text = ""
        for path in files[:1]:
            with open(path, "rb") as stream:
                text = stream.read(MAX_OUTPUT_BYTES).decode("utf-8", "replace")
        parsed = parse_events(text)
        return {
            "ok": bool(text) and (proc.returncode == 0 or timed_out),
            "installed": True, "preset": preset, "targets": checked,
            "command": " ".join(c for c in command if c != binary).replace(work, "<work>"),
            "exit_code": proc.returncode, "timed_out": timed_out,
            "elapsed_sec": round(time.time() - started, 1),
            "stderr_tail": (stderr or b"").decode("utf-8", "replace")[-800:].replace(work, "<work>"),
            "parsed": parsed,
        }


__all__ = ["INSTALL_HINT", "PRESETS", "bbot_binary", "build_command", "ingest_events",
           "parse_events", "run_bbot"]
