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

``CHECKS`` holds more scans, and ``modules`` picks single ones, for a caller that
enforces a policy per mode (David does): *passive* reads public sources,
*active* sends ordinary requests to the target, *loud* guesses names or
parameters or sends attack payloads. Passive and active modules never run
together. Password-guessing modules are not offered. Lookups at a public
callback server stay off unless ``AGENT_BBOT_INTERACTSH=1``.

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
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

# Tool-facing names are stable; bbot 3.x renamed its "web-basic" preset to "web"
# (same safe module set: http, robots, securitytxt, sslcert, badsecrets, buckets...).
PRESETS: Dict[str, Dict[str, Any]] = {
    "subdomain-enum": {"args": ["-p", "subdomain-enum", "-rf", "passive"], "active": False},
    "web-basic": {"args": ["-p", "web", "--strict-scope"], "active": True},
}

PASSIVE, ACTIVE, LOUD = "passive", "active", "loud"
# Modules by the least a run must permit for them.
MODULES: Dict[str, str] = {name: mode for mode, names in {
    PASSIVE: """anubisdb azure_tenant bevigil bucket_file_enum bufferoverrun builtwith c99 censys_dns
        censys_ip certspotter chaos code_repository crt crt_db dnsbimi dnscaa dnsdumpster dnstlsrpt
        dockerhub emailformat fullhunt github_codesearch github_org github_usersearch google_playstore
        hackertarget hunterio ip2location ipneighbor ipstack leakix myssl otilabs otx pgp postman
        rapiddns scanmalware securitytrails shodan_dns shodan_idb skymem social subdomaincenter
        subdomainradar trickest urlscan viewdns virustotal wayback""",
    ACTIVE: """ajaxpro aspnet_bin_exposure baddns baddns_direct baddns_zone badsecrets bucket_amazon
        bucket_digitalocean bucket_firebase bucket_google bucket_hetzner bucket_microsoft dnscommonsrv
        favicon filedownload fingerprintx git gitlab_com gitlab_onprem gowitness graphql_introspection
        http hunt js_unpacker newsletters ntlm oauth reflected_parameters retirejs robots securitytxt
        sslcert""",
    LOUD: """bypass403 dnsbrute dnsbrute_mutations dotnetnuke generic_ssrf host_header iis_shortnames
        lightfuzz nowafpls nuclei paramminer_cookies paramminer_getparams paramminer_headers portscan
        telerik url_manipulation virtualhost waf_bypass wafw00f webbrute webbrute_shortnames
        legba medusa""",
}.items() for name in names.split()}
# Active modules that send more than GET and HEAD (POST, DEBUG, TRACE...).
WRITING_MODULES = ("ajaxpro", "graphql_introspection", "iis_shortnames", "oauth",
                   "reflected_parameters")
# Modules that try credentials. Only well-known default/weak ones, never a real
# user's password; still off unless the engagement allows credential testing.
CREDENTIAL_MODULES = frozenset({"legba", "medusa"})
CHECKS: Dict[str, Dict[str, Any]] = {
    "subdomain-enum": {**PRESETS["subdomain-enum"], "mode": PASSIVE},
    "archived-urls": {"modules": ("wayback",), "config": ("modules.wayback.urls=true",), "mode": PASSIVE},
    "ip-info": {"modules": ("shodan_idb", "ipneighbor"), "mode": PASSIVE},
    "emails": {"modules": ("dnscaa", "dnstlsrpt", "emailformat", "pgp", "skymem"), "mode": PASSIVE},
    "web-basic": {**PRESETS["web-basic"], "mode": ACTIVE},
    "takeover": {"args": ["-p", "baddns-heavy"], "active": True, "mode": ACTIVE},
    "host-details": {"modules": ("http", "sslcert", "robots", "securitytxt", "badsecrets", "favicon",
                                 "oauth", "graphql_introspection"), "mode": ACTIVE},
    "parameters": {"modules": ("http", "hunt", "reflected_parameters", "paramminer_getparams",
                               "paramminer_headers", "paramminer_cookies"), "mode": LOUD},
    # fingerprintx finds the service; legba/medusa try only default credentials.
    # portscan finds the open services, fingerprintx names them, legba/medusa try
    # only default credentials against them.
    "default-passwords": {"modules": ("portscan", "fingerprintx", "legba", "medusa"), "mode": LOUD,
                          "credential": True},
}
# Stored API keys that a module can use: service name -> module options.
KEY_OPTIONS: Dict[str, tuple] = {
    **{name: (f"{name}.api_key",) for name in (
        "bevigil", "builtwith", "c99", "certspotter", "chaos", "dnsdumpster", "fullhunt", "hunterio",
        "leakix", "otx", "securitytrails", "virustotal", "subdomainradar", "trickest")},
    "shodan": ("shodan_dns.api_key",), "censys": ("censys_dns.api_key", "censys_ip.api_key"),
    "github": ("github_codesearch.api_key", "github_org.api_key", "github_usersearch.api_key"),
    "postman": ("postman.api_key",),
}
# Addresses bbot must not contact when the run may not reach internal ones: a
# name that resolves to one of them is dropped before any request.
INTERNAL_RANGES = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                   "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "::1/128", "fc00::/7",
                   "fe80::/10")
LOGOUT_LINKS = r"RE:/.*(sign|log)[_-]?out"
MAX_AVOID = 30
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
_HOST = re.compile(r"[a-z0-9_][a-z0-9_.-]{0,252}\Z")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\Z")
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


def scan_mode(preset: str, modules: Iterable[str] = ()) -> str:
    """What a scan needs permission for: the most intrusive of its modules."""
    modules = list(modules)
    if not modules:
        if preset not in CHECKS:
            raise ValueError(f"preset must be one of {', '.join(CHECKS)}")
        return CHECKS[preset]["mode"]
    unknown = [m for m in modules if m not in MODULES]
    if unknown:
        raise ValueError(f"unknown or unavailable module(s): {', '.join(map(str, unknown))[:200]}")
    modes = {MODULES[m] for m in modules}
    if PASSIVE in modes and len(modes) > 1:
        raise ValueError("passive modules run on their own; put the others in a second scan")
    return LOUD if LOUD in modes else modes.pop()


def _avoid(items: Iterable[str]) -> List[str]:
    """Blacklist entries for hosts and for everything under a URL."""
    out = []
    for item in list(items)[:MAX_AVOID]:
        item = str(item or "").strip()
        if "://" not in item:
            if not _HOST.fullmatch(item.lower()):
                raise ValueError(f"cannot leave out {item[:80]!r}: give a host or a full URL")
            out.append(item.lower())
            continue
        try:
            parts = urlsplit(item)
            host = (parts.hostname or "").lower()
        except ValueError:
            host = ""
        if parts.scheme not in ("http", "https") or not _HOST.fullmatch(host) or len(item) > 500:
            raise ValueError(f"cannot leave out {item[:80]!r}: give a host or a full URL")
        out.append(rf"RE:^https?://{re.escape(host)}(:\d+)?{re.escape(parts.path or '/')}")
    return out


def build_command(binary: str, targets: List[str], preset: str, out_dir: str, name: str,
                  *, blacklist: Iterable[str] = (), rate_limit: int = 0,
                  exclude_modules: Iterable[str] = (), modules: Iterable[str] = (),
                  include_subdomains: bool = False, spider_depth: int = 0,
                  avoid: Iterable[str] = (), user_agent: str = "",
                  block_internal: bool = False) -> List[str]:
    modules = list(dict.fromkeys(modules))
    check: Dict[str, Any] = {"modules": tuple(modules)} if modules else CHECKS.get(preset) or {}
    mode = scan_mode(preset, modules)
    if not _NAME.fullmatch(name):
        raise ValueError("invalid scan name")
    left_out = {m for m in exclude_modules if _NAME.fullmatch(m)}
    cmd = [binary, "-t", *targets, *check.get("args", ())]
    if check.get("modules"):
        picked = [m for m in check["modules"] if m not in left_out]
        if not picked:
            raise ValueError("none of these modules can run (missing here, or held back by the write policy)")
        # --force: one module that cannot start does not stop the others.
        cmd += ["-m", *picked, "--force"]
    if mode == PASSIVE and "-rf" not in cmd:
        cmd += ["-rf", "passive"]
    if mode != PASSIVE:
        if include_subdomains:
            cmd = [c for c in cmd if c != "--strict-scope"]
        elif "--strict-scope" not in cmd:
            cmd.append("--strict-scope")
    cmd += ["-om", "json", "-o", out_dir, "-n", name, "-y"]
    config: List[str] = list(check.get("config", ()))
    if modules and "wayback" in modules:
        config.append("modules.wayback.urls=true")
    # Credential checks stay slow and single-threaded: look for a stuck default,
    # not a brute force that could lock an account out.
    picked_names = set(check.get("modules") or modules)
    if "legba" in picked_names:
        config += ["modules.legba.rate_limit=2", "modules.legba.concurrency=1"]
        # Offline runners cannot fetch legba's default (remote) wordlists; an
        # operator points them at a local combined username:password list.
        cred_wl = (os.environ.get("AGENT_BBOT_CRED_WORDLIST") or "").strip()
        if cred_wl and os.path.isfile(cred_wl):
            config += [f"modules.legba.{p}_wordlist={cred_wl}"
                       for p in ("ssh", "ftp", "telnet", "mssql", "mysql", "postgresql")]
    if "medusa" in picked_names:
        config += ["modules.medusa.threads=1"]
        snmp_wl = (os.environ.get("AGENT_BBOT_SNMP_WORDLIST") or "").strip()
        if snmp_wl and os.path.isfile(snmp_wl):
            config.append(f"modules.medusa.snmp_wordlist={snmp_wl}")
    home = (os.environ.get("AGENT_BBOT_HOME") or "").strip()
    if home and os.path.isabs(home):
        config.append(f"home={home}")
    if rate_limit > 0:
        config.append(f"web.http_rate_limit={int(rate_limit)}")
    if preset not in PRESETS or modules:
        # Archived addresses and parameters are left out of bbot's output by default.
        config.append("omit_event_types=[HTTP_RESPONSE,RAW_TEXT,FILESYSTEM,RAW_DNS_RECORD]")
    if os.environ.get("AGENT_BBOT_INTERACTSH", "").strip() not in ("1", "true", "yes"):
        config.append("interactsh_disable=true")
    if spider_depth > 0:
        depth = min(int(spider_depth), 4)
        config += [f"web.spider_distance={min(depth, 2)}", f"web.spider_depth={depth}",
                   "web.spider_links_per_page=20"]
    cmd += ["-c", *config]
    if left_out and not check.get("modules"):
        cmd += ["-em", *sorted(left_out)]
    if user_agent:
        cmd += ["--user-agent", re.sub(r"[^\x20-\x7e]", "", user_agent)[:200]]
    if os.environ.get("AGENT_BBOT_ALLOW_DEPS", "").strip() not in ("1", "true", "yes"):
        cmd.append("--no-deps")
    denied = [h for h in blacklist if isinstance(h, str) and _HOST.fullmatch(h.lower())][:50]
    denied += _avoid(avoid)
    if block_internal and mode != PASSIVE:
        denied += INTERNAL_RANGES
    if spider_depth > 0:
        denied.append(LOGOUT_LINKS)
    if denied:
        cmd += ["-b", *denied]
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
    if event["type"] == "EMAIL_ADDRESS" and isinstance(data, str) and _EMAIL.fullmatch(data):
        event["email"] = data.lower()
    if event["type"] == "IP_ADDRESS" and not event["host"] and isinstance(data, str) and \
            _HOST.fullmatch(data.lower()):
        event["host"] = data.lower()
    if event["type"] == "WEB_PARAMETER" and isinstance(data, dict):
        for key in ("name", "type"):
            value = data.get(key)
            if isinstance(value, str) and _TOKEN.fullmatch(value):
                event[f"parameter_{key}"] = value
    if isinstance(tags, list):
        event["edge"] = sorted({t for t in tags if isinstance(t, str) and re.fullmatch(
            r"(?:cdn|waf|cloud)-[a-z0-9-]{1,40}", t)})[:4]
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


def _write_keys(home: Path, api_keys: Dict[str, str]) -> None:
    """Keys go to bbot in a private file of this scan, never on its command line."""
    options: Dict[str, Dict[str, str]] = {}
    for service, key in api_keys.items():
        for option in KEY_OPTIONS.get(service, ()):
            module, name = option.split(".")
            options.setdefault(module, {})[name] = key
    directory = home / ".config" / "bbot"
    directory.mkdir(parents=True, mode=0o700)
    path = directory / "secrets.yml"
    path.touch(mode=0o600)
    path.write_text(json.dumps({"modules": options}))  # JSON is YAML


def failed_modules(stderr: str) -> List[str]:
    """Modules bbot could not start, so their silence means nothing."""
    plain = re.sub(r"\x1b\[[0-9;]*m", "", stderr)
    return sorted(set(re.findall(r"(?:Setup (?:hard|soft)-failed for|Error loading module) "
                                 r"([a-z0-9_]{1,40}):", plain)))[:40]


async def _execute(command: List[str], work: str, env: Dict[str, str],
                   timeout: float) -> Tuple[Optional[int], bool, str]:
    """Exit code, whether time ran out, and the end of what bbot printed."""
    proc = await asyncio.create_subprocess_exec(
        *command, cwd=work, env=env, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        _none, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        _none, stderr = await proc.communicate()
    except asyncio.CancelledError:
        os.killpg(proc.pid, signal.SIGKILL)
        raise
    text = (stderr or b"").decode("utf-8", "replace").replace(work, "<work>")
    return proc.returncode, timed_out, text


async def run_bbot(targets: List[str], *, preset: str, scope_hosts: Iterable[str],
                   timeout: int = DEFAULT_TIMEOUT, blacklist: Iterable[str] = (),
                   rate_limit: int = 0, exclude_modules: Iterable[str] = (),
                   checks: Optional[Dict[str, Dict[str, Any]]] = None, modules: Iterable[str] = (),
                   max_targets: int = MAX_TARGETS, api_keys: Optional[Dict[str, str]] = None,
                   **options: Any) -> Dict[str, Any]:
    """Run bbot once and return its parsed events (no brain changes).

    Only PRESETS may be named unless the caller passes ``checks``; one that does,
    or that gives ``modules``, has settled that the scan's mode is allowed."""
    allowed = PRESETS if checks is None else checks
    binary = bbot_binary()
    if not binary:
        return {"ok": False, "installed": False, "error": "bbot_not_installed", "install": INSTALL_HINT}
    if preset not in allowed:
        return {"ok": False, "installed": True, "error": f"preset must be one of {', '.join(allowed)}"}
    scope_hosts = tuple(scope_hosts)
    if not scope_hosts:
        return {"ok": False, "installed": True, "error": "no network scope is registered for this run"}
    if isinstance(targets, str):
        targets = [t for t in re.split(r"[\s,]+", targets) if t]
    targets = list(dict.fromkeys(targets or []))[:max_targets]
    if not targets:
        return {"ok": False, "installed": True, "error": "at least one in-scope target is required"}
    modules = list(modules)
    try:
        active = scan_mode(preset, modules) != PASSIVE
        checked = [_scope_target(t, scope_hosts, active=active) for t in targets]
    except ValueError as exc:
        return {"ok": False, "installed": True, "error": str(exc)}
    timeout = max(30, min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT))
    name = f"prowl_{int(time.time())}"
    with tempfile.TemporaryDirectory(prefix="prowl-bbot-") as work:
        if api_keys and not active:
            _write_keys(Path(work), api_keys)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": work,
               "LANG": "C.UTF-8", "BBOT_HOME": str(Path(work) / "home")}
        started = time.time()
        left_out = set(exclude_modules)
        broken: set = set()
        while True:
            try:
                command = build_command(binary, checked, preset, str(Path(work) / "out"), name,
                                        blacklist=blacklist, rate_limit=rate_limit, modules=modules,
                                        exclude_modules=left_out | broken, **options)
            except ValueError as exc:
                return {"ok": False, "installed": True, "error": str(exc),
                        "failed_modules": sorted(broken)}
            code, timed_out, said = await _execute(command, work, env,
                                                   max(5.0, timeout - (time.time() - started)))
            for key in (api_keys or {}).values():
                said = said.replace(key, "<key>")
            # A module whose dependency is missing ends the whole scan before it
            # starts, without an error code: go on without that module.
            missing = {m for m in failed_modules(said) if m in MODULES} - broken
            if timed_out or not missing or list(Path(work, "out").rglob("output.json")):
                break
            broken |= missing
        files = sorted(Path(work, "out").rglob("output.json")) + sorted(Path(work, "out").rglob("*.ndjson"))
        text = ""
        for path in files[:1]:
            with open(path, "rb") as stream:
                text = stream.read(MAX_OUTPUT_BYTES).decode("utf-8", "replace")
        parsed = parse_events(text)
        return {
            "ok": bool(text) and (code == 0 or timed_out),
            "installed": True, "preset": preset, "targets": checked,
            "command": " ".join(c for c in command if c != binary).replace(work, "<work>"),
            "exit_code": code, "timed_out": timed_out,
            "elapsed_sec": round(time.time() - started, 1),
            "stderr_tail": said[-800:], "failed_modules": sorted(broken | set(failed_modules(said))),
            "parsed": parsed,
        }


__all__ = ["CHECKS", "INSTALL_HINT", "KEY_OPTIONS", "MODULES", "PRESETS", "WRITING_MODULES",
           "bbot_binary", "build_command", "ingest_events",
           "failed_modules", "parse_events", "run_bbot", "scan_mode"]
