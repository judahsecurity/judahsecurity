"""Hold network CLIs the backend launches to the job's scope (r2).

Every scanner the backend or the scanner worker starts outside the probe
sandbox is classified in :data:`TOOLS`:

=================  ==========================================================
``env``            honours ``HTTP(S)_PROXY`` / ``ALL_PROXY``: the job's
                   pinning proxy goes in its environment.
``flag``           needs its own proxy flag (Go scanners, Ruby tools ...):
                   :func:`wire` adds it, and the environment is set too.
``addresses``      cannot be proxied (raw TCP / TLS / ICMP scanners). Under a
                   scope it runs only on IP / CIDR targets the scope covers;
                   :func:`apin_argv` replaces host names in its targets by
                   the addresses the proxy's pinner resolved and checked.
``refuse``         cannot be proxied and takes names: refused under a scope
                   (run it in the probe sandbox, ``sandbox_shell``, instead).
``third_party``    talks only to fixed third-party services (passive
                   sources, update servers), never to the target.
``dns``            sends DNS queries to resolvers only.
``local``          no network.
=================  ==========================================================

A *job* (:func:`job`, :func:`org_job`, :func:`agent_job`) carries the
:class:`~app.services.cli_egress_proxy.EgressPolicy` of an agent tool call
(run scope) or a platform scan job (organization scope). The proxy starts the
first time a tool needs it and is closed when the job ends.

``subprocess_env.scanner_env`` calls :func:`apply_env` for every launch, so a
tool started inside a job gets the proxy variables, and is refused when its
wiring is missing: a ``flag`` tool whose argv lacks the proxy flag, an
``addresses`` tool with a host name target, a ``refuse`` tool, or any network
tool in a job whose scope could not be loaded. Outside a job nothing changes.
"""

from __future__ import annotations

import contextlib
import contextvars
import ipaddress
import logging
import os
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from app.services.cli_egress_proxy import EgressPolicy, PinningProxy, Refused, scope_policy

logger = logging.getLogger(__name__)

ENV = "env"
FLAG = "flag"
ADDRESSES = "addresses"
REFUSE = "refuse"
THIRD_PARTY = "third_party"
DNS_ONLY = "dns"
LOCAL = "local"
NETWORK_MODES = (ENV, FLAG, ADDRESSES, REFUSE)
ALL_MODES = NETWORK_MODES + (THIRD_PARTY, DNS_ONLY, LOCAL)


class EgressRefused(RuntimeError):
    """A network CLI may not run (or not this way) under the job's scope."""


# ---------------------------------------------------------------------------
# the wrapper table
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Wiring:
    mode: str
    #: ``flag`` tools: the argv tokens that point the tool at the proxy.
    flags: Optional[Callable[[PinningProxy], List[str]]] = None
    #: flags the caller may not set itself (they would replace the proxy).
    own_proxy_flags: Tuple[str, ...] = ()
    note: str = ""


def _hostport(p: PinningProxy) -> str:
    return f"127.0.0.1:{p.port}"


# Nuclei protocols that do not use the HTTP proxy and connect by themselves.
NUCLEI_DIRECT_PROTOCOLS = "tcp,ssl,websocket,javascript"
# s4: excluded even when every target is a checked address. websocket
# templates resolve and dial ``{{Hostname}}`` URLs themselves, and javascript
# templates can open connections to any host the script names.
NUCLEI_NEVER_DIRECT = "websocket,javascript"

TOOLS: Dict[str, Wiring] = {
    # -- env: the tool's HTTP stack honours the proxy variables -------------------
    "curl": Wiring(ENV, own_proxy_flags=("-x", "--proxy", "--preproxy", "--socks4", "--socks4a",
                                         "--socks5", "--socks5-hostname", "--noproxy", "-K",
                                         "--config", "--connect-to", "--resolve", "--doh-url"),
                   note="libcurl: http_proxy / HTTPS_PROXY / ALL_PROXY"),
    "wget": Wiring(ENV, own_proxy_flags=("--no-proxy", "-e", "--execute"), note="http_proxy / https_proxy"),
    "arjun": Wiring(ENV, note="python requests"),
    "xsstrike": Wiring(ENV, note="python requests"),
    "wafw00f": Wiring(ENV, note="python requests"),
    "cmseek": Wiring(ENV, note="python requests"),
    "jwt_tool": Wiring(ENV, note="python requests"),
    "schemathesis": Wiring(ENV, note="python requests"),
    "knockpy": Wiring(ENV, note="python requests (its DNS brute force is DNS only)"),
    "commix": Wiring(ENV, own_proxy_flags=("--proxy",), note="python urllib (env proxies)"),
    "graphql-cop": Wiring(ENV, own_proxy_flags=("-x", "--proxy"), note="python requests"),
    # -- flag: the tool ignores (or only partly honours) env proxies --------------
    "nuclei": Wiring(FLAG, flags=lambda p: ["-proxy", p.http_url(), "-ept", NUCLEI_DIRECT_PROTOCOLS],
                     own_proxy_flags=("-p", "-proxy", "-pi", "-proxy-internal"),
                     note=("-proxy; tcp/ssl/websocket/javascript templates excluded (they dial "
                           "directly); s4: tcp/ssl run when every target is a checked address")),
    "httpx": Wiring(FLAG, flags=lambda p: ["-http-proxy", p.http_url()],
                    own_proxy_flags=("-http-proxy", "-proxy"), note="ProjectDiscovery httpx -http-proxy"),
    "pd-httpx": Wiring(FLAG, flags=lambda p: ["-http-proxy", p.http_url()],
                       own_proxy_flags=("-http-proxy", "-proxy"), note="ProjectDiscovery httpx -http-proxy"),
    "katana": Wiring(FLAG, flags=lambda p: ["-proxy", p.http_url()], own_proxy_flags=("-proxy",),
                     note="-proxy (also handed to headless Chrome)"),
    "ffuf": Wiring(FLAG, flags=lambda p: ["-x", p.http_url()], own_proxy_flags=("-x", "-replay-proxy"),
                   note="-x"),
    "feroxbuster": Wiring(FLAG, flags=lambda p: ["--proxy", p.http_url()],
                          own_proxy_flags=("-p", "--proxy", "-P", "--replay-proxy"), note="--proxy"),
    "dalfox": Wiring(FLAG, flags=lambda p: ["--proxy", p.http_url()], own_proxy_flags=("--proxy",),
                     note="--proxy"),
    "whatweb": Wiring(FLAG, flags=lambda p: ["--proxy", _hostport(p), "--proxy-user", p.credential],
                      own_proxy_flags=("--proxy", "--proxy-user"), note="--proxy / --proxy-user"),
    "wpscan": Wiring(FLAG, flags=lambda p: ["--proxy", f"http://{_hostport(p)}", "--proxy-auth", p.credential],
                     own_proxy_flags=("--proxy", "--proxy-auth"), note="--proxy / --proxy-auth"),
    "sqlmap": Wiring(FLAG, flags=lambda p: ["--proxy", f"http://{_hostport(p)}", "--proxy-cred", p.credential],
                     own_proxy_flags=("--proxy", "--proxy-cred", "--proxy-file", "--tor"),
                     note="--proxy / --proxy-cred"),
    "sslyze": Wiring(FLAG, flags=lambda p: ["--https_tunnel", p.http_url()],
                     own_proxy_flags=("--https_tunnel",), note="--https_tunnel (HTTP CONNECT)"),
    # -- addresses: cannot be proxied; only checked addresses as targets ----------
    "nmap": Wiring(ADDRESSES, note="raw / connect scans and NSE cannot use an authenticated proxy"),
    "masscan": Wiring(ADDRESSES, note="raw packets; IP / CIDR input only"),
    "naabu": Wiring(ADDRESSES, note="SYN / connect scans resolve and dial by themselves"),
    "rustscan": Wiring(ADDRESSES, note="raw connect scans"),
    "ping": Wiring(ADDRESSES, note="ICMP"),
    "tlsx": Wiring(ADDRESSES, note="TLS handshakes; no proxy option"),
    # -- refuse: cannot be proxied and takes names --------------------------------
    "nikto": Wiring(REFUSE, note="proxy credentials only via its config file"),
    "testssl": Wiring(REFUSE, note="openssl s_client; no authenticated proxy"),
    "testssl.sh": Wiring(REFUSE, note="openssl s_client; no authenticated proxy"),
    "hydra": Wiring(REFUSE, note="raw protocol clients; proxy for HTTP modules only"),
    "kr": Wiring(REFUSE, note="kiterunner: no proxy option"),
    "subjack": Wiring(REFUSE, note="fasthttp client; no proxy option"),
    "astf": Wiring(REFUSE, note="JVM: proxy credentials cannot be passed"),
    "java": Wiring(REFUSE, note="JVM: proxy credentials cannot be passed"),
    "zap.sh": Wiring(REFUSE, note="JVM: proxy credentials cannot be passed"),
    "zap-baseline.py": Wiring(REFUSE, note="JVM: proxy credentials cannot be passed"),
    "zap-full-scan.py": Wiring(REFUSE, note="JVM: proxy credentials cannot be passed"),
    "amass": Wiring(REFUSE, note="active mode connects by itself; -passive is third-party only"),
    "eyewitness": Wiring(REFUSE, note="its browser resolves names itself and cannot take proxy "
                         "credentials; scoped captures use the pinned Playwright path"),
    "gowitness": Wiring(REFUSE, note="headless browser"),
    "docker": Wiring(REFUSE, note="a scanner image's own network (ZAP fallback); prowler image is third-party"),
    "nerva": Wiring(ADDRESSES, note="service fingerprinting over raw TCP (asm_scanner_core check)"),
    "aquatone": Wiring(REFUSE, note="headless browser"),
    # -- third party: never the target ---------------------------------------------
    "subfinder": Wiring(THIRD_PARTY, note="passive sources"),
    "subfaster": Wiring(THIRD_PARTY, note="passive sources"),
    "subcat": Wiring(THIRD_PARTY, note="passive sources"),
    "chaos": Wiring(THIRD_PARTY, note="ProjectDiscovery Chaos API"),
    "uncover": Wiring(THIRD_PARTY, note="search engine APIs"),
    "tldfinder": Wiring(THIRD_PARTY, note="passive sources"),
    "waybackurls": Wiring(THIRD_PARTY, note="web.archive.org"),
    "gau": Wiring(THIRD_PARTY, note="archives and URL indexes"),
    "paramspider": Wiring(THIRD_PARTY, note="web.archive.org"),
    "vulnx": Wiring(THIRD_PARTY, note="ProjectDiscovery API"),
    "interactsh-client": Wiring(THIRD_PARTY, note="OOB interaction server"),
    "prowler": Wiring(THIRD_PARTY, note="cloud provider APIs"),
    "trivy": Wiring(THIRD_PARTY, note="vulnerability DB and registries"),
    "retire": Wiring(THIRD_PARTY, note="vulnerability repository download; scans local files"),
    "pius": Wiring(THIRD_PARTY, note="passive asset discovery"),
    "titus": Wiring(THIRD_PARTY, note="secrets scanning of sources it is given"),
    "trufflehog": Wiring(THIRD_PARTY, note="code hosts and cloud storage (github, gitlab, s3, git URLs)"),
    "interceptor": Wiring(THIRD_PARTY, note="drives the operator's Interceptor browser service"),
    # -- DNS only -------------------------------------------------------------------
    "dnsx": Wiring(DNS_ONLY), "puredns": Wiring(DNS_ONLY), "massdns": Wiring(DNS_ONLY),
    "shuffledns": Wiring(DNS_ONLY), "dig": Wiring(DNS_ONLY), "host": Wiring(DNS_ONLY),
    "nslookup": Wiring(DNS_ONLY),
    # -- local -----------------------------------------------------------------------
    "jsluice": Wiring(LOCAL), "semgrep": Wiring(LOCAL), "gitleaks": Wiring(LOCAL),
    "git": Wiring(LOCAL, note="local diffs; clone / fetch / ls-remote go through env proxies"),
    "which": Wiring(LOCAL), "grep": Wiring(LOCAL), "sgrep": Wiring(LOCAL), "node": Wiring(LOCAL),
    "python": Wiring(LOCAL, note="custom probes run their own pinned clients"),
    "python3": Wiring(LOCAL, note="custom probes run their own pinned clients"),
    "garak": Wiring(THIRD_PARTY, note="model provider APIs"),
}

#: Tokens that make any run informational (help, version, template updates).
INFO_TOKENS = frozenset({"-h", "--help", "-help", "-version", "--version",
                         "-V", "-update-templates", "-ut", "-update", "-up", "-validate",
                         "-tl", "--list-plugins", "-hc", "-health-check"})
_NUCLEI_TARGET_FLAGS = frozenset({"-u", "-target", "-l", "-list", "-resume", "-uncover", "-uc"})
_WRAPPER_BINARIES = ("xvfb-run", "timeout", "nice", "ionice", "stdbuf")
_ALIASES = {"testssl.sh": "testssl.sh", "pd-httpx": "pd-httpx"}


def _base(token: Any) -> str:
    return os.path.basename(str(token or "")).strip().lower()


def effective_argv(argv: Sequence[str]) -> List[str]:
    """``argv`` without launcher prefixes (``xvfb-run -a``, ``timeout 30``,
    ``python script.py`` -> ``script``)."""
    items = [str(a) for a in argv]
    i = 0
    while i < len(items) and _base(items[i]) in _WRAPPER_BINARIES:
        i += 1
        while i < len(items) and (items[i].startswith("-") or items[i][:1].isdigit()):
            i += 1
    rest = items[i:]
    if rest and _base(rest[0]).startswith("python") and "-m" in rest[1:3]:
        k = rest.index("-m")
        if k + 1 < len(rest):
            return [rest[k + 1]] + rest[k + 2:]
    if rest and _base(rest[0]).startswith("python") and len(rest) > 1:
        j = 1
        while j < len(rest) and rest[j].startswith("-"):
            j += 1
        if j < len(rest) and rest[j].endswith(".py"):
            script = _base(rest[j])[:-3]
            return [script] + rest[j + 1:]
    return rest


def tool_of(command: Any) -> str:
    argv = list(command) if isinstance(command, (list, tuple)) else [str(command or "")]
    eff = effective_argv(argv)
    return _base(eff[0]) if eff else ""


def mode_for(command: Any) -> str:
    """The wiring mode for an argv (or a bare tool name). Unknown tools are
    ``refuse``: a new network CLI has to be classified here first."""
    argv = list(command) if isinstance(command, (list, tuple)) else [str(command or "")]
    eff = effective_argv(argv)
    tool = _base(eff[0]) if eff else ""
    entry = TOOLS.get(tool)
    if entry is None:
        return REFUSE
    rest = eff[1:]
    if entry.mode in NETWORK_MODES and rest and all(t in INFO_TOKENS for t in rest):
        return LOCAL  # help, version, template update
    if tool == "nuclei" and "-validate" in rest and not any(
            t.split("=", 1)[0] in _NUCLEI_TARGET_FLAGS or "://" in t for t in rest):
        return LOCAL  # template validation
    if tool == "amass" and ("-passive" in rest or (rest and rest[0] in ("intel", "track", "db"))):
        return THIRD_PARTY
    if tool == "docker" and any("prowler" in t for t in rest):
        return THIRD_PARTY
    if tool == "git" and any(t in ("clone", "fetch", "ls-remote", "pull") for t in rest):
        return ENV
    return entry.mode


def wiring_table() -> List[Dict[str, str]]:
    """The table for docs and the API: ``tool``, ``mode``, ``note``."""
    return [{"tool": k, "mode": v.mode, "note": v.note} for k, v in sorted(TOOLS.items())]


# ---------------------------------------------------------------------------
# jobs
# ---------------------------------------------------------------------------


def enabled() -> bool:
    try:
        from app.core.config import settings
        from app.services.pinned_transport import enabled as pinning_enabled

        return bool(getattr(settings, "CLI_EGRESS_PINNING", True)) and pinning_enabled()
    except Exception:
        return True


def _setting(name: str, default: float) -> float:
    try:
        from app.core.config import settings

        return float(getattr(settings, name, default))
    except Exception:
        return float(default)


@dataclass
class EgressJob:
    """One job's egress: its policy and, once needed, its proxy."""

    policy: Optional[EgressPolicy]
    unavailable: str = ""
    label: str = "job"
    _proxy: Optional[PinningProxy] = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _closed: bool = False

    def proxy(self) -> PinningProxy:
        if self.policy is None:
            raise EgressRefused(self.unavailable or "the job's target scope could not be loaded")
        with self._lock:
            if self._closed:
                raise EgressRefused("the job has ended; its egress proxy is closed")
            if self._proxy is None:
                # s4: chain to the configured upstream proxy; a setting that
                # cannot be used refuses every connection (never direct).
                from app.services.cli_egress_proxy import upstream_from_settings

                upstream, upstream_error = None, ""
                try:
                    upstream = upstream_from_settings()
                except ValueError as exc:
                    upstream_error = str(exc)
                    logger.warning("cli egress (%s): %s", self.label, exc)
                self._proxy = PinningProxy(
                    self.policy,
                    max_connections=int(_setting("CLI_EGRESS_MAX_CONNECTIONS", 64)),
                    idle_timeout=_setting("CLI_EGRESS_IDLE_SECONDS", 120),
                    lifetime=_setting("CLI_EGRESS_MAX_LIFETIME_SECONDS", 6 * 3600),
                    upstream=upstream, upstream_error=upstream_error).start()
            return self._proxy

    @property
    def started(self) -> Optional[PinningProxy]:
        return self._proxy

    def close(self) -> None:
        with self._lock:
            self._closed = True
            proxy, self._proxy = self._proxy, None
        if proxy is not None:
            if proxy.refusals:
                logger.info("cli egress (%s): %d destination(s) refused, e.g. %s", self.label,
                            len(proxy.refusals), proxy.refusals[-1])
            proxy.close()


_current: "contextvars.ContextVar[Optional[EgressJob]]" = contextvars.ContextVar(
    "cli_egress_job", default=None)


def current() -> Optional[EgressJob]:
    return _current.get()


@contextlib.contextmanager
def job(policy: Optional[EgressPolicy], *, unavailable: str = "", label: str = "job"):
    """Hold network CLIs launched inside the block to ``policy`` (None with
    ``unavailable``: every network CLI is refused). With pinning off this is a
    no-op and yields None."""
    if not enabled():
        yield None
        return
    egress = EgressJob(policy, unavailable=unavailable, label=label)
    token = _current.set(egress)
    try:
        yield egress
    finally:
        _current.reset(token)
        egress.close()


def scope_job(scope, *, extra_hosts: Iterable[str] = (), run_hosts: Optional[Iterable[str]] = None,
              label: str = "job", unavailable: str = ""):
    """:func:`job` for an ``OrgTargetScope`` (None: refuse network CLIs)."""
    if scope is None:
        return job(None, unavailable=unavailable or "the organization's target scope could not be "
                   "loaded; no network scanner was started", label=label)
    return job(scope_policy(scope, extra_hosts=extra_hosts, run_hosts=run_hosts), label=label)


@contextlib.asynccontextmanager
async def org_job(organization_id: Any, *, label: str = "platform job"):
    """A platform job held to the organization's scope (loaded off the event
    loop). Without an organization, network CLIs are refused."""
    import asyncio

    if not enabled():
        yield None
        return
    from app.services.target_scope import load_org_scope

    scope = None
    reason = "no organization to hold the scan to; no network scanner was started"
    if organization_id not in (None, ""):
        scope = await asyncio.to_thread(load_org_scope, organization_id)
        reason = ""
    with scope_job(scope, label=label, unavailable=reason) as egress:
        yield egress


# ---------------------------------------------------------------------------
# wiring
# ---------------------------------------------------------------------------


def _flag_present(argv: Sequence[str], flags: Iterable[str]) -> Optional[str]:
    names = set(flags)
    for tok in argv:
        name = str(tok).split("=", 1)[0]
        if name in names:
            return name
    return None


def wire(argv: Sequence[str]) -> List[str]:
    """``argv`` pointed at the current job's proxy (``flag`` tools get their
    flags; other modes are returned unchanged). Raises :class:`EgressRefused`
    for a ``refuse`` tool, a tool that names its own proxy, or a job whose
    scope is unavailable. No job: unchanged."""
    argv = [str(a) for a in argv]
    egress = current()
    if egress is None:
        return argv
    mode = mode_for(argv)
    if mode not in NETWORK_MODES:
        return argv
    tool = tool_of(argv)
    if egress.policy is None:
        raise EgressRefused(f"{tool}: {egress.unavailable}")
    if mode == REFUSE:
        raise EgressRefused(refuse_message(tool))
    entry = TOOLS[tool]
    own = _flag_present(effective_argv(argv)[1:], entry.own_proxy_flags)
    if own:
        raise EgressRefused(f"{tool}: its own proxy option {own} is not allowed while CLI egress "
                            "pinning holds scanners to the scope")
    if mode != FLAG:
        return argv
    proxy = egress.proxy()
    prefix_len = len(argv) - len(effective_argv(argv)) + 1
    if tool == "nuclei":
        return _wire_nuclei(argv, prefix_len, proxy, egress)
    flags = entry.flags(proxy)
    return argv[:prefix_len] + flags + argv[prefix_len:]


# ---------------------------------------------------------------------------
# nuclei: tcp / ssl templates on checked addresses (s4)
# ---------------------------------------------------------------------------

_NUCLEI_EXCLUDE = ("-ept", "-exclude-type")
_NUCLEI_TYPE = ("-pt", "-type")
_NUCLEI_TARGET_FILES = ("-l", "-list")
_NUCLEI_TARGET_VALUES = ("-u", "-target")
_NUCLEI_ALL_DIRECT = tuple(NUCLEI_DIRECT_PROTOCOLS.split(","))


def nuclei_network_on_addresses() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "CLI_EGRESS_NUCLEI_NETWORK_TEMPLATES", True))
    except Exception:
        return True


def _nuclei_occurrences(rest: Sequence[str], names: Iterable[str]) -> List[Tuple[int, int, List[str]]]:
    """``(start, length, values)`` of every occurrence of a comma-list flag."""
    names = set(names)
    out = []
    i = 0
    while i < len(rest):
        name, eq, attached = str(rest[i]).partition("=")
        if name in names:
            if eq:
                out.append((i, 1, [v.strip().lower() for v in attached.split(",") if v.strip()]))
            elif i + 1 < len(rest):
                out.append((i, 2, [v.strip().lower() for v in rest[i + 1].split(",") if v.strip()]))
                i += 1
            else:
                out.append((i, 1, []))
        i += 1
    return out


def nuclei_direct_protocols(argv: Sequence[str]) -> set:
    """Protocols of ``_NUCLEI_ALL_DIRECT`` a nuclei argv may still run. Read
    pessimistically, whatever nuclei does with repeated flags: a protocol
    counts as excluded only when every ``-ept`` names it, and as selected
    when any ``-pt`` does."""
    rest = effective_argv(argv)[1:]
    excludes = [set(v) for _s, _n, v in _nuclei_occurrences(rest, _NUCLEI_EXCLUDE)]
    excluded = set.intersection(*excludes) if excludes else set()
    types = _nuclei_occurrences(rest, _NUCLEI_TYPE)
    selected = set().union(*(set(v) for _s, _n, v in types)) if types else set(_NUCLEI_ALL_DIRECT)
    if "network" in selected:  # the template section name of tcp templates
        selected.add("tcp")
    return {p for p in _NUCLEI_ALL_DIRECT if p in selected and p not in excluded}


def _nuclei_targets(rest: Sequence[str]) -> Tuple[List[str], Optional[str]]:
    targets: List[str] = []
    i = 0
    while i < len(rest):
        name, eq, attached = str(rest[i]).partition("=")
        if name in _NUCLEI_TARGET_FILES or name in _NUCLEI_TARGET_VALUES:
            value = attached if eq else (rest[i + 1] if i + 1 < len(rest) else "")
            if not eq:
                i += 1
            if name in _NUCLEI_TARGET_FILES:
                try:
                    if os.path.getsize(value) > _MAX_TARGET_FILE:
                        return [], f"the target file {value} is too large to check"
                    with open(value, "r", encoding="utf-8", errors="replace") as fh:
                        targets += [ln.strip() for ln in fh
                                    if ln.strip() and not ln.strip().startswith("#")]
                except OSError:
                    return [], f"the target file {value} cannot be read to check it"
            else:
                targets += [v.strip() for v in value.split(",") if v.strip()]
        i += 1
    return targets, None


def nuclei_address_targets_problem(argv: Sequence[str], egress: "EgressJob") -> Optional[str]:
    """Why nuclei's tcp / ssl templates may not run on this argv's targets
    (None: every target is an IP, ``ip:port`` or in-scope range this job
    checked). tcp / ssl templates dial their target themselves, so they are
    held only when nuclei is given no name to resolve."""
    targets, problem = _nuclei_targets(effective_argv(argv)[1:])
    if problem:
        return problem
    if not targets:
        return "no target list to check (stdin or resume input)"
    proxy = egress.proxy()
    for target in targets:
        text = target.split("://", 1)[1].split("/", 1)[0] if "://" in target else target
        address = _is_address(text)
        if address is None:
            return f"the target {target[:200]} is a name, not a checked address"
        if "/" in address:
            why = egress.policy.refusal(address)
            if why:
                return f"the range {address} is refused ({why})"
            continue
        try:
            proxy.admit(address, 1)
        except Refused as exc:
            return f"the target {address} is refused ({exc})"
    return None


def _wire_nuclei(argv: List[str], prefix_len: int, proxy: PinningProxy,
                 egress: "EgressJob") -> List[str]:
    """nuclei gets ``-proxy`` and one ``-ept``: the caller's exclusions plus
    tcp/ssl/websocket/javascript, or only websocket/javascript when every
    target is a checked address (then tcp / ssl templates dial exactly those
    addresses: s4)."""
    head, rest = argv[:prefix_len], argv[prefix_len:]
    found = _nuclei_occurrences(rest, _NUCLEI_EXCLUDE)
    excluded: List[str] = []
    for _start, _n, values in found:
        excluded += [v for v in values if v not in excluded]
    drop = set()
    for start, n, _values in found:
        drop.update(range(start, start + n))
    rest = [t for k, t in enumerate(rest) if k not in drop]
    held = (nuclei_network_on_addresses()
            and nuclei_address_targets_problem(head + rest, egress) is None)
    required = NUCLEI_NEVER_DIRECT if held else NUCLEI_DIRECT_PROTOCOLS
    for value in required.split(","):
        if value not in excluded:
            excluded.append(value)
    order = [p for p in NUCLEI_DIRECT_PROTOCOLS.split(",") if p in excluded]
    order += [p for p in excluded if p not in order]
    return head + ["-proxy", proxy.http_url(), "-ept", ",".join(order)] + rest


def nuclei_launch_problem(argv: Sequence[str], egress: "EgressJob") -> Optional[str]:
    """At launch (``apply_env``): websocket / javascript templates never run
    in a job, and tcp / ssl templates only on checked addresses."""
    direct = nuclei_direct_protocols(argv)
    never = sorted(direct & set(NUCLEI_NEVER_DIRECT.split(",")))
    if never:
        return (f"{','.join(never)} templates dial directly and cannot be held to the scope "
                "(exclude them with -ept, or use cli_egress.wire)")
    if direct & {"tcp", "ssl"}:
        if not nuclei_network_on_addresses():
            return "tcp / ssl templates are off (CLI_EGRESS_NUCLEI_NETWORK_TEMPLATES)"
        problem = nuclei_address_targets_problem(argv, egress)
        if problem:
            return (f"tcp / ssl templates dial their targets directly; {problem}. "
                    "Exclude them with -ept tcp,ssl or give checked addresses")
    return None


def refuse_message(tool: str) -> str:
    note = TOOLS.get(tool).note if tool in TOOLS else "not classified in cli_egress.TOOLS"
    return (f"{tool} cannot be held to the scope outside the probe sandbox ({note}); "
            "it is not run here. Run it in the sandbox (sandbox_shell / custom_probe), "
            "where probe-egress pins every connection.")


def apply_env(command: Any, env: Dict[str, str]) -> Dict[str, str]:
    """Called by ``scanner_env`` for every launch: inside a job, add the proxy
    variables for ``env`` / ``flag`` tools and refuse launches whose wiring
    is missing. ``command`` should be the full argv (a bare name is accepted
    for non-network tools only)."""
    egress = current()
    if egress is None:
        return env
    argv = list(command) if isinstance(command, (list, tuple)) else [str(command or "")]
    mode = mode_for(argv)
    if mode not in NETWORK_MODES:
        return env
    tool = tool_of(argv)
    if egress.policy is None:
        raise EgressRefused(f"{tool}: {egress.unavailable}")
    if mode == REFUSE:
        raise EgressRefused(refuse_message(tool))
    if len(effective_argv(argv)) < 2 and mode != ENV:
        raise EgressRefused(f"{tool}: pass the full argv to scanner_env so its targets and proxy "
                            "wiring can be checked")
    own = _flag_present(effective_argv(argv)[1:], TOOLS[tool].own_proxy_flags)
    if mode == ADDRESSES:
        problem = address_targets_problem(argv, egress)
        if problem:
            raise EgressRefused(f"{tool}: {problem}")
        return env
    proxy = egress.proxy()
    if mode == FLAG and proxy.http_url() not in argv and proxy.credential not in argv:
        raise EgressRefused(f"{tool}: launched without the job's proxy flag (use cli_egress.wire)")
    if tool == "nuclei":
        problem = nuclei_launch_problem(argv, egress)
        if problem:
            raise EgressRefused(f"nuclei: {problem}")
    if mode == ENV and own:
        raise EgressRefused(f"{tool}: its own proxy option {own} is not allowed while CLI egress "
                            "pinning holds scanners to the scope")
    out = dict(env)
    out.update(proxy.env())
    return out


# ---------------------------------------------------------------------------
# address-only tools
# ---------------------------------------------------------------------------

#: Per tool: flags whose value is a target file, a target list, or another
#: value (skipped). Every other non-flag token is a positional target.
_TARGET_FILE_FLAGS = {
    "nmap": ("-iL",), "masscan": ("-iL", "--includefile"), "naabu": ("-l", "-list"),
    "tlsx": ("-l", "-list"), "rustscan": (),
}
_TARGET_VALUE_FLAGS = {
    "naabu": ("-host",), "tlsx": ("-u", "-host"), "rustscan": ("-a", "--addresses"),
    "masscan": ("--range",),
}
_POSITIONAL = {"nmap", "masscan", "ping", "nerva"}
#: Flags that send traffic to (or through) another host: never allowed here.
_FORBIDDEN = {
    "nmap": ("--proxies", "--proxy", "-b", "-sI", "-D", "-S", "--dns-servers", "-iR", "--resolve-all"),
    "naabu": ("-proxy", "-r", "-resolvers", "-sa", "-stream"),
    "masscan": ("--router-ip", "--adapter-ip"),
    "tlsx": ("-r", "-resolvers", "-proxy"),
    "ping": (),
    "rustscan": ("--resolver",),
    "nerva": (),
}
_VALUE_FLAGS = {
    "nmap": {"-p", "-oX", "-oN", "-oG", "-oA", "-oS", "-oM", "--script", "--script-args",
             "--script-args-file", "--exclude", "--excludefile", "-e", "-g", "--source-port",
             "--data", "--data-string", "--data-length", "--ttl", "--spoof-mac", "--max-retries",
             "--host-timeout", "--scan-delay", "--max-scan-delay", "--min-rate", "--max-rate",
             "--min-parallelism", "--max-parallelism", "--min-hostgroup", "--max-hostgroup",
             "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout",
             "--version-intensity", "--top-ports", "--port-ratio", "--datadir", "--servicedb",
             "--versiondb", "--stylesheet", "--mtu", "--resume", "--exclude-ports", "-PS", "-PA",
             "-PU", "-PY", "-PO", "--script-timeout", "--stats-every", "-iL"},
    "masscan": {"-p", "--ports", "--rate", "--wait", "-oJ", "-oX", "-oL", "-oG", "-oB", "-iL",
                "--includefile", "--excludefile", "--exclude", "--banners-timeout", "--retries",
                "--source-port", "--source-ip", "--range", "--seed", "--shard", "--ttl"},
    "ping": {"-c", "-W", "-w", "-i", "-s", "-t", "-I", "-Q", "-m", "-l", "-p"},
}
_MAX_TARGET_FILE = 4 * 1024 * 1024


def _target_tokens(argv: Sequence[str]) -> Tuple[List[str], Optional[str]]:
    """``(targets, problem)`` named by an address-only tool's argv."""
    eff = effective_argv(argv)
    tool = _base(eff[0]) if eff else ""
    rest = eff[1:]
    files = set(_TARGET_FILE_FLAGS.get(tool, ()))
    lists = set(_TARGET_VALUE_FLAGS.get(tool, ()))
    forbidden = set(_FORBIDDEN.get(tool, ()))
    values = _VALUE_FLAGS.get(tool, set())
    targets: List[str] = []
    i = 0
    positional_only = False
    while i < len(rest):
        tok = rest[i]
        if not positional_only and tok == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and tok.startswith("-"):
            name, eq, attached = tok.partition("=")
            if name in forbidden:
                return [], f"the option {name} is not allowed under CLI egress pinning"
            takes_value = name in files or name in lists or name in values
            value = attached if eq else (rest[i + 1] if takes_value and i + 1 < len(rest) else None)
            if takes_value and not eq:
                i += 1
            if name in files and value is not None:
                try:
                    if os.path.getsize(value) > _MAX_TARGET_FILE:
                        return [], f"the target file {value} is too large to check"
                    with open(value, "r", encoding="utf-8", errors="replace") as fh:
                        targets += [line.strip() for line in fh
                                    if line.strip() and not line.strip().startswith("#")]
                except OSError:
                    return [], f"the target file {value} cannot be read to check it"
            elif name in lists and value is not None:
                targets += [v.strip() for v in value.split(",") if v.strip()]
            i += 1
            continue
        if tool in _POSITIONAL or positional_only:
            targets.append(tok)
        i += 1
    return targets, None


def _is_address(token: str) -> Optional[str]:
    """The address or network text of an IP / CIDR target (``host:port`` and
    ``[v6]:port`` allowed), else None."""
    text = token.strip()
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def address_targets_problem(argv: Sequence[str], egress: "EgressJob") -> Optional[str]:
    """Why an address-only tool's targets may not run in ``egress`` (None: fine).

    An address must be covered by the scope itself, or have been resolved for
    an in-scope name in this job (:func:`pin_targets`) or vouched for as the
    stored address of an in-scope asset (:func:`vouch`); it passes the
    address policy either way. A range must be inside the scope."""
    targets, problem = _target_tokens(argv)
    if problem:
        return problem
    proxy = egress.proxy()
    for target in targets:
        address = _is_address(target)
        if address is None:
            return (f"the target {target[:200]} is not an address; this scanner resolves names "
                    "itself and cannot be pinned, so it runs only on scope-checked addresses "
                    "(cli_egress.apin_argv resolves and checks names first)")
        if "/" in address:
            why = egress.policy.refusal(address)
            if why:
                return f"the target {address} is refused ({why})"
            continue
        try:
            proxy.admit(address, 1)
        except Refused as exc:
            return f"the target {address} is refused ({exc})"
    return None


def vouch(address: str, name: str) -> bool:
    """Let an address-only tool in the current job scan ``address`` as the
    stored address of the in-scope asset ``name`` (a port record's scanned IP).
    The name must pass the job's scope and the address the address policy.
    No job: True (nothing to hold)."""
    egress = current()
    if egress is None:
        return True
    if egress.policy is None:
        return False
    ip = _is_address(str(address or ""))
    if ip is None or "/" in ip or not name:
        return False
    if egress.policy.refusal(str(name)):
        return False
    return egress.proxy().vouch(ip, str(name))


@dataclass
class PinnedArgv:
    argv: List[str]
    #: address -> host names it was resolved for (to map results back).
    names: Dict[str, List[str]]
    refused: List[str]
    temp_files: List[str]

    def cleanup(self) -> None:
        for path in self.temp_files:
            try:
                os.unlink(path)
            except OSError:
                pass

    def host_for(self, address: str) -> str:
        found = self.names.get(str(address))
        return found[0] if found else str(address)


def pin_targets(targets: Iterable[str]) -> Tuple[List[str], Dict[str, List[str]], List[str]]:
    """Blocking. ``(addresses, address -> names, refused)`` for an address-only
    tool's targets in the current job: names are resolved once through the
    job's proxy pinner and every address checked; IP / CIDR targets are kept
    when the policy allows them. Without a job: targets unchanged."""
    egress = current()
    targets = [str(t).strip() for t in targets if str(t).strip()]
    if egress is None:
        return targets, {}, []
    proxy = egress.proxy()
    out: List[str] = []
    names: Dict[str, List[str]] = {}
    refused: List[str] = []
    for target in targets:
        if _is_address(target) is not None:
            if target not in out:
                out.append(target)
            continue
        host = target.split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0] \
            if (target.count(":") <= 1 or "://" in target) else target
        try:
            addresses, _name = proxy.admit(host, 443)
        except Refused as exc:
            refused.append(f"{host}: {exc}")
            continue
        for address in addresses:
            names.setdefault(address, [])
            if host not in names[address]:
                names[address].append(host)
            if address not in out:
                out.append(address)
    return out, names, refused


def pin_argv(argv: Sequence[str]) -> PinnedArgv:
    """Blocking. An address-only tool's argv with host-name targets replaced by
    checked addresses (target files are rewritten to new temp files). Other
    tools, or no job: unchanged."""
    import tempfile

    argv = [str(a) for a in argv]
    egress = current()
    if egress is None or mode_for(argv) != ADDRESSES:
        return PinnedArgv(argv, {}, [], [])
    eff = effective_argv(argv)
    offset = len(argv) - len(eff)
    tool = _base(eff[0])
    files = set(_TARGET_FILE_FLAGS.get(tool, ()))
    lists = set(_TARGET_VALUE_FLAGS.get(tool, ()))
    values = _VALUE_FLAGS.get(tool, set())
    out = list(argv)
    names: Dict[str, List[str]] = {}
    refused: List[str] = []
    temps: List[str] = []

    def pin(items):
        addresses, found, bad = pin_targets(items)
        for k, v in found.items():
            names.setdefault(k, [])
            names[k] += [n for n in v if n not in names[k]]
        refused.extend(bad)
        return addresses

    i = offset + 1
    positional_only = False
    replaced: Dict[int, List[str]] = {}
    while i < len(out):
        tok = out[i]
        if not positional_only and tok == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and tok.startswith("-"):
            name, eq, attached = tok.partition("=")
            takes_value = name in files or name in lists or name in values
            vi = i if eq else i + 1
            if takes_value and vi < len(out):
                value = attached if eq else out[vi]
                if name in files:
                    try:
                        with open(value, "r", encoding="utf-8", errors="replace") as fh:
                            items = [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]
                    except OSError:
                        items = None
                    if items is not None:
                        fd, path = tempfile.mkstemp(prefix="cli-egress-", suffix=".txt")
                        with os.fdopen(fd, "w") as fh:
                            fh.write("\n".join(pin(items)) + "\n")
                        temps.append(path)
                        out[vi] = f"{name}={path}" if eq else path
                elif name in lists:
                    pinned = ",".join(pin([v for v in value.split(",") if v.strip()]))
                    out[vi] = f"{name}={pinned}" if eq else pinned
                i = vi + 1
                continue
            i += 1
            continue
        if tool in _POSITIONAL or positional_only:
            if _is_address(tok) is None:
                replaced[i] = pin([tok])
        i += 1
    for index in sorted(replaced, reverse=True):
        out[index:index + 1] = replaced[index]
    return PinnedArgv(out, names, refused, temps)


async def apin_argv(argv: Sequence[str]) -> PinnedArgv:
    """:func:`pin_argv` off the event loop (the job context goes along)."""
    import asyncio

    ctx = contextvars.copy_context()
    return await asyncio.to_thread(ctx.run, pin_argv, argv)


async def apin_targets(targets: Iterable[str]):
    import asyncio

    ctx = contextvars.copy_context()
    return await asyncio.to_thread(ctx.run, pin_targets, list(targets))


def pin_network_targets(targets: Iterable[str]) -> Tuple[List[str], Dict[str, List[str]], List[str]]:
    """Blocking. Targets for a nuclei tcp / ssl pass (s4): each name (bare,
    ``host:port`` or URL) resolved once through the job's pinner and replaced
    by its checked addresses, an explicit port kept (``ip:port`` /
    ``[v6]:port``); IP and range targets kept when the policy allows them.
    ``(targets, address -> names, refused)``. Without a job: unchanged."""
    from urllib.parse import urlsplit

    egress = current()
    items = [str(t).strip() for t in targets if str(t).strip()]
    if egress is None:
        return items, {}, []
    proxy = egress.proxy()
    out: List[str] = []
    names: Dict[str, List[str]] = {}
    refused: List[str] = []
    for target in items:
        cidr = _is_address(target) if "://" not in target and "/" in target else None
        if cidr is not None:
            why = egress.policy.refusal(cidr)
            if why:
                refused.append(f"{cidr}: {why}")
            elif cidr not in out:
                out.append(cidr)
            continue
        try:
            parts = urlsplit(target if "://" in target else f"//{target}")
            host, port = (parts.hostname or "").lower(), parts.port
        except ValueError:
            refused.append(f"{target[:200]}: not a host, URL or address")
            continue
        if not host:
            refused.append(f"{target[:200]}: no host")
            continue
        try:
            addresses, _name = proxy.admit(host, port or 443)
        except Refused as exc:
            refused.append(f"{host}: {exc}")
            continue
        for address in addresses:
            text = address if port is None else (
                f"[{address}]:{port}" if ":" in address else f"{address}:{port}")
            if _is_address(host) is None:
                names.setdefault(address, [])
                if host not in names[address]:
                    names[address].append(host)
            if text not in out:
                out.append(text)
    return out, names, refused


async def apin_network_targets(targets: Iterable[str]):
    import asyncio

    ctx = contextvars.copy_context()
    return await asyncio.to_thread(ctx.run, pin_network_targets, list(targets))


def _register_package_hook() -> None:
    """asm_scanner_core launches (ZAP, nerva, prowler, ...) get the same check."""
    try:
        from asm_scanner_core import runner as asm_runner
    except Exception:
        return
    if hasattr(asm_runner, "set_launch_hook"):
        asm_runner.set_launch_hook(apply_env)


_register_package_hook()

__all__ = ["ADDRESSES", "ALL_MODES", "DNS_ONLY", "ENV", "EgressJob", "EgressRefused", "FLAG", "LOCAL",
           "NETWORK_MODES", "PinnedArgv", "REFUSE", "THIRD_PARTY", "TOOLS", "Wiring", "apin_argv",
           "apin_targets", "apply_env", "current", "vouch", "effective_argv", "enabled", "job", "mode_for",
           "org_job", "pin_argv", "pin_targets", "scope_job", "tool_of", "wire", "wiring_table",
           "NUCLEI_NEVER_DIRECT", "apin_network_targets", "nuclei_address_targets_problem",
           "nuclei_direct_protocols", "nuclei_launch_problem", "pin_network_targets"]
