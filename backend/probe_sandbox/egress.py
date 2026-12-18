"""probe-egress: job relay and recording, scope-enforcing proxy for probe-runner.

Two listeners:

* Relay (PROBE_RELAY_PORT, default 9000), reached by the backend. POST /run
  with ``Authorization: Bearer $PROBE_RELAY_TOKEN`` registers a one-job scope,
  forwards the script to probe-runner with a per-job proxy credential and this
  proxy's CA certificate, waits for the result, and returns it with the job's
  egress log and recorded HTTP exchanges.
* Proxy (PROBE_PROXY_PORT, default 3128), reached by probe-runner over an
  internal network with no other route out. Every CONNECT or absolute-URI
  request must carry the job credential, name an in-scope host (or an OAST
  suffix), and resolve to a public address. The proxy connects to the address
  it checked, so DNS rebinding cannot swap the destination afterwards.

HTTPS is intercepted: the proxy terminates TLS with a per-host certificate from
an ephemeral CA generated at startup (the private key never leaves this
process), verifies the real server's certificate upstream, and records each
request/response. One request is served per connection (``Connection: close``)
and HTTP/1.1 is forced through ALPN, so every exchange is parsed exactly.
"""

from __future__ import annotations

import base64
import datetime
import gzip
import hmac
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


def _load_sibling(name: str, alias: str):
    """Import a module next to this file (``python -I`` does not add the dir)."""
    import importlib.util

    if alias in sys.modules:
        return sys.modules[alias]
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), f"{name}.py")
    spec = importlib.util.spec_from_file_location(alias, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


adb_proto = _load_sibling("adb_proto", "prowl_adb_proto")
never_list = _load_sibling("never_list", "prowl_never_list")
# f8: the platform's rewrite-rule and signing-hook evaluator (byte copies of
# app/services/agent/safe_regex.py and traffic_rules_core.py; the second
# imports the first from sys.modules, so the order matters).
safe_regex = _load_sibling("safe_regex", "prowl_safe_regex")
rules_core = _load_sibling("traffic_rules_core", "prowl_traffic_rules_core")
_shaping_log = logging.getLogger("probe-egress.shaping")

RELAY_TOKEN = os.environ.get("PROBE_RELAY_TOKEN", "")
RUNNER_TOKEN = os.environ.get("PROBE_RUNNER_TOKEN", "")
RUNNER_URL = os.environ.get("PROBE_RUNNER_URL", "http://probe-runner:8000").rstrip("/")
PROXY_HOST = os.environ.get("PROBE_PROXY_HOST", "probe-egress")
RELAY_PORT = int(os.environ.get("PROBE_RELAY_PORT", "9000"))
PROXY_PORT = int(os.environ.get("PROBE_PROXY_PORT", "3128"))
# Lab only: let scope entries resolve to private/loopback addresses.
ALLOW_PRIVATE = os.environ.get("PROBE_ALLOW_PRIVATE_TARGETS", "").lower() in ("1", "true", "yes")
# f1: the never-list (never_list.py: metadata, link-local, loopback,
# unspecified, multicast and their IPv6 embeddings) applies whatever the scope
# and ALLOW_PRIVATE say. Unit tests that run the relay against servers on
# 127.0.0.1 flip this module attribute; it has no environment variable.
ALLOW_LOOPBACK_FOR_TESTS = False
# Lab only: accept self-signed or mismatched upstream certificates.
UPSTREAM_VERIFY = os.environ.get("PROBE_UPSTREAM_VERIFY_TLS", "true").lower() not in ("0", "false", "no")
MAX_REQUESTS_PER_JOB = int(os.environ.get("PROBE_MAX_REQUESTS_PER_JOB", "300"))
SOCKS_PORT = int(os.environ.get("PROBE_SOCKS_PORT", "1080"))
# Raw TCP connections (port scans) per job, logged but counted separately.
MAX_TCP_PER_JOB = int(os.environ.get("PROBE_MAX_TCP_PER_JOB", "4000"))
# SOCKS evidence: first bytes of each TCP stream per direction (redacted),
# kept for at most MAX_STREAMS_PER_JOB connections.
TCP_PREVIEW_BYTES = max(0, min(int(os.environ.get("PROBE_TCP_PREVIEW_BYTES", "256")), 4096))
MAX_STREAMS_PER_JOB = 200
# f7 (T11): optional raw payload per direction of each SOCKS stream, asked
# for per job by the backend ("tcp_capture" bytes; 0 = off, the default) and
# returned base64 for the backend to store as an evidence blob. Clamped here.
TCP_CAPTURE_MAX = max(0, min(int(os.environ.get("PROBE_TCP_CAPTURE_MAX", str(1024 * 1024))),
                             4 * 1024 * 1024))
MAX_TCP_CAPTURE_PER_JOB = 16 * 1024 * 1024
# UDP ASSOCIATE (DNS and other datagrams to in-scope hosts); off by default.
SOCKS_UDP = os.environ.get("PROBE_SOCKS_UDP", "").lower() in ("1", "true", "yes")
MAX_UDP_PER_JOB = int(os.environ.get("PROBE_MAX_UDP_PER_JOB", "2000"))
MAX_UDP_LOG = 500
# s2 (T12): optional datagram previews per job ("udp_capture" bytes per
# datagram, asked for by the backend; 0 = off, the default). Each relayed
# datagram (out and in) keeps a capped, redacted preview, grouped by flow
# (host:port), returned for the backend to store as evidence rows.
UDP_CAPTURE_MAX = max(0, min(int(os.environ.get("PROBE_UDP_CAPTURE_MAX", "4096")), 65535))
MAX_UDP_FLOWS = 100
MAX_UDP_PREVIEWS_PER_FLOW = 50
MAX_UDP_CAPTURE_PER_JOB = 1024 * 1024
# Scope-checking DNS resolver for transparent capture (runner PROBE_TRANSPARENT=1):
# a job's SOCKS UDP datagram to RESOLVER_NAME:53 is answered here, A/AAAA only
# for in-scope names, REFUSED otherwise. Off by default; works without
# PROBE_SOCKS_UDP (the association then reaches only the resolver).
DNS_RESOLVER = os.environ.get("PROBE_DNS_RESOLVER", "").lower() in ("1", "true", "yes")
RESOLVER_NAME = "dns.prowl-egress.internal"
DNS_TTL = 30
MAX_SCRIPT_BYTES = 200_000
MAX_TIMEOUT = 45.0
MAX_SHELL_TIMEOUT = 120.0
MAX_HEAD_BYTES = 64 * 1024
MAX_MESSAGE_BODY = 32 * 1024 * 1024       # relayed in full up to this size
MAX_RECORDED_BODY = 256 * 1024             # stored per request or response body
MAX_RECORDED_PER_JOB = 8 * 1024 * 1024     # stored across one job
SOCKET_TIMEOUT = 20
# f7 (T14): WebSocket upgrades through the HTTP proxy (plain and CONNECT/TLS)
# are tunnelled and their frames recorded. Off: the Upgrade header is
# stripped as before and the request goes out as a plain GET.
WEBSOCKET_ENABLED = os.environ.get("PROBE_WEBSOCKET", "true").lower() not in ("0", "false", "no")
WS_IDLE_SECONDS = max(5.0, min(float(os.environ.get("PROBE_WS_IDLE_SECONDS", "60")), 600.0))
WS_MAX_SECONDS = max(10.0, min(float(os.environ.get("PROBE_WS_MAX_SECONDS", "300")), 3600.0))
MAX_WS_PER_JOB = 20
MAX_WS_FRAMES = 500              # recorded frames per connection (both directions)
MAX_WS_FRAME_PAYLOAD = 4096      # recorded bytes per frame
MAX_WS_RECORDED_BYTES = 256 * 1024  # recorded payload bytes per connection
# s2 (T14): streaming responses. text/event-stream, and chunked or
# length-less responses no response-body rule needs, are relayed to the
# client as they arrive instead of being buffered whole (which delivered SSE
# only on close, or failed after SOCKET_TIMEOUT of quiet). The recorder gets
# a capped tee (MAX_RECORDED_BODY) and, for SSE, one entry per event. The
# backend can switch it off per job ("http_streaming": false).
HTTP_STREAMING = os.environ.get("PROBE_HTTP_STREAMING", "true").lower() not in ("0", "false", "no")
STREAM_IDLE_SECONDS = max(5.0, min(float(os.environ.get("PROBE_STREAM_IDLE_SECONDS", "60")), 600.0))
STREAM_MAX_SECONDS = max(10.0, min(float(os.environ.get("PROBE_STREAM_MAX_SECONDS", "300")), 3600.0))
MAX_SSE_EVENTS = 500              # recorded events per stream
MAX_SSE_EVENT_DATA = 4096         # recorded characters per event field
MAX_SSE_RECORDED = 256 * 1024     # recorded event characters per stream

_jobs: dict[str, dict] = {}
_jobs_lock = threading.Lock()


# --------------------------------------------------------------------------
# scope
# --------------------------------------------------------------------------

def _norm_host(value: str) -> str:
    return (value or "").strip().lower().rstrip(".").strip("[]")


def host_in_scope(host: str, allowed: list[str], oob: list[str]) -> bool:
    host = _norm_host(host)
    if not host:
        return False
    for raw in list(allowed) + list(oob):
        item = _norm_host(raw).lstrip(".")
        if item and (host == item or host.endswith("." + item)):
            return True
    return False


_WRITE_POLICY_METHODS = ("POST", "DELETE")


def parse_method_policy(raw) -> dict | None:
    """Normalise an operator method policy sent with a job; None means no policy.

    The backend applies one in every Prowl-mode run: GET/HEAD are free, and a
    write is allowed only as POST or DELETE to an exact approved path.
    """
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("method policy must be an object")
    def paths(key):
        values = raw.get(key) or []
        if not isinstance(values, list) or len(values) > 32:
            raise ValueError(f"{key} must be a short list")
        out = set()
        for value in values:
            if (not isinstance(value, str) or not value.startswith("/") or value.startswith("//")
                    or len(value) > 256 or any(c in value for c in "?#\\\r\n\t ")):
                raise ValueError(f"invalid path in {key}")
            out.add(value)
        return out
    return {"post_paths": paths("approved_post_paths"),
            "delete_paths": paths("approved_delete_paths"),
            # POST/PUT/PATCH anywhere in scope; DELETE still only to delete_paths.
            "allow_writes": bool(raw.get("allow_writes"))}


def method_allowed(policy: dict | None, method: str, target: str) -> tuple[bool, str]:
    """Mirror assessment_scope.assert_method_allowed for proxied traffic."""
    if policy is None:
        return True, ""
    method = (method or "").upper()
    path = urlsplit(target if "://" in target else "http://x" + (target or "/")).path or "/"
    if method in ("GET", "HEAD"):
        return True, ""
    if method == "DELETE":
        if path in policy["delete_paths"]:
            return True, ""
        return False, f"DELETE {path} needs operator approval (request_delete_approval)"
    if policy.get("allow_writes"):
        return True, ""
    if method == "POST" and path in policy["post_paths"]:
        return True, ""
    return False, f"{method} {path} requires an exact operator-approved path"


# Raw TCP could carry an HTTP DELETE past the method policy, so under a policy
# the SOCKS lane stays closed to web ports; with allow_writes, other ports
# (databases, mail, SSH...) are reachable for connect scans and banner reads.
WEB_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443})


def tcp_allowed(policy: dict | None, port: int) -> tuple[bool, str]:
    if policy is None:
        return True, ""
    if policy.get("allow_writes") and int(port) not in WEB_PORTS:
        return True, ""
    if policy.get("allow_writes"):
        return False, "raw TCP to web ports goes through the HTTP proxy, where deletes need approval"
    return False, "raw TCP is unavailable under the operator method policy"


def _public(ip) -> bool:
    return never_list.is_public(ip)


def address_refusal(ip) -> str:
    """"" when the relay may connect to ``ip``, else the reason (f1 never-list first)."""
    return never_list.refusal(ip, allow_private=ALLOW_PRIVATE,
                              loopback=not ALLOW_LOOPBACK_FOR_TESTS) or ""


def resolve_checked_all(host: str, port: int, allowed: list[str]) -> tuple[list[str], str]:
    """Return (addresses, "") for an allowed destination, else ([], reason).

    Every resolved address that passes the address policy is returned, in
    resolver order, so callers can fall back across address families. A
    dual-stack name usually resolves to its IPv6 address first; when that path
    is closed (no IPv6 route, or a service bound to IPv4 only) the IPv4
    address must still be tried. Callers connect only to these checked
    addresses and never re-resolve the name.
    """
    host = _norm_host(host)
    if never_list.is_metadata_name(host):
        return [], "cloud metadata name is never reachable"
    literal = never_list.parse_ip(host) if host else None
    if literal is not None:
        if host not in {_norm_host(item) for item in allowed}:
            return [], "IP destinations need an exact scope entry"
        why = address_refusal(literal)
        if why:
            return [], why
        return [str(literal)], ""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return [], "DNS resolution failed"
    addresses: list[str] = []
    reasons: list[str] = []
    for info in infos:
        ip = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
        why = address_refusal(ip)
        if why:
            reasons.append(why)
        elif str(ip) not in addresses:
            addresses.append(str(ip))
    if not addresses:
        never = next((r for r in reasons if "never reachable" in r), "")
        return [], f"resolves only to blocked addresses ({never})" if never else \
            "resolves only to non-public addresses"
    return addresses, ""


def resolve_checked(host: str, port: int, allowed: list[str]) -> tuple[str | None, str]:
    """Return (ip, "") for an allowed destination, else (None, reason)."""
    addresses, reason = resolve_checked_all(host, port, allowed)
    return (addresses[0], "") if addresses else (None, reason)


def connect_checked(addresses: list[str], port: int, timeout: float) -> tuple[socket.socket, str]:
    """Connect to the first reachable checked address; return (socket, address).

    Raises the last connection error when none is reachable.
    """
    error: OSError = OSError("no checked address")
    for address in addresses:
        try:
            return socket.create_connection((address, port), timeout=timeout), address
        except OSError as exc:
            error = exc
    raise error


# --------------------------------------------------------------------------
# n2: DNS pins and operator host mappings (P77)
# --------------------------------------------------------------------------
# Every address the scope-checking resolver (scoped_dns_answer) hands a job is
# pinned to the name it answered for: per session (all jobs of one agent
# session share a worker and its resolver) or, without a session, per job.
# A later connection to that address (SOCKS, HTTP CONNECT, absolute-URI
# proxying, UDP) is admitted as that name: the name must be in the
# connecting job's scope, the address passes the address policy again, and
# the connection goes to exactly that address. A connection by name for which
# pins exist goes to the pinned addresses instead of a fresh lookup, so the
# job and the relay agree on the destination (no rebinding in between).
#
# A host mapping (``host_map`` in the job, set by an admin per organization,
# validated by the backend) replaces DNS for that name: the resolver answers
# with the mapped addresses and connections by name go there. Mapped private
# addresses are allowed only where the backend marked the entry
# ``private_ok`` (the organization's scope covers that address); the
# never-list applies whatever the entry says.
DNS_PIN_TTL = max(float(DNS_TTL), min(float(os.environ.get("PROBE_DNS_PIN_TTL", "600") or 600), 3600.0))
MAX_PINS_PER_KEY = 4096
MAX_HOST_MAP = 64
MAX_HOST_MAP_ADDRESSES = 8
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")
_session_pins: dict[str, dict[str, tuple[str, float]]] = {}  # session key -> ip -> (name, expiry)
_pins_lock = threading.Lock()


def parse_host_map(raw) -> dict:
    """``{name: {"addresses": [ip, ...], "private_ok": bool}}``; raises ValueError."""
    if raw in (None, {}, []):
        return {}
    if not isinstance(raw, dict) or len(raw) > MAX_HOST_MAP:
        raise ValueError("host_map must be a small object")
    out: dict = {}
    for name, entry in raw.items():
        host = _norm_host(str(name))
        if not _HOSTNAME.match(host) or never_list.parse_ip(host) is not None:
            raise ValueError(f"invalid mapped host name {str(name)[:80]!r}")
        if never_list.is_metadata_name(host) or host == "localhost" or host.endswith(".localhost"):
            raise ValueError(f"{host} can never be mapped")
        if not isinstance(entry, dict):
            raise ValueError("host_map entries must be objects")
        addresses = entry.get("addresses")
        if not isinstance(addresses, list) or not 0 < len(addresses) <= MAX_HOST_MAP_ADDRESSES:
            raise ValueError(f"{host}: 1 to {MAX_HOST_MAP_ADDRESSES} addresses")
        private_ok = entry.get("private_ok") is True
        checked = []
        for value in addresses:
            ip = never_list.parse_ip(str(value))
            if ip is None:
                raise ValueError(f"{host}: {str(value)[:60]!r} is not an IP address")
            why = never_list.refusal(ip, allow_private=ALLOW_PRIVATE or private_ok,
                                     loopback=not ALLOW_LOOPBACK_FOR_TESTS)
            if why:
                raise ValueError(f"{host} -> {ip}: {why}")
            if str(ip) not in checked:
                checked.append(str(ip))
        out[host] = {"addresses": checked, "private_ok": private_ok}
    return out


def _mapped(job: dict, name: str) -> dict | None:
    host_map = job.get("host_map") or {}
    return host_map.get(_norm_host(name)) if host_map else None


def _refusal_for(job: dict, name: str, ip) -> str:
    """Address policy for ``ip`` reached as ``name`` (a mapping may allow private)."""
    entry = _mapped(job, name)
    if entry is not None and str(ip) in entry["addresses"]:
        return never_list.refusal(ip, allow_private=ALLOW_PRIVATE or entry["private_ok"],
                                  loopback=not ALLOW_LOOPBACK_FOR_TESTS) or ""
    return address_refusal(ip)


def _pin_table(job: dict, create: bool = False) -> dict | None:
    key = job.get("session_key") or ""
    if not key:
        if create:
            job.setdefault("pins", {})
        return job.get("pins")
    table = _session_pins.get(key)
    if table is None and create:
        table = _session_pins[key] = {}
    return table


def record_pins(job: dict, name: str, addresses: list) -> None:
    name = _norm_host(name)
    expiry = time.monotonic() + DNS_PIN_TTL
    with _pins_lock:
        table = _pin_table(job, create=True)
        now = time.monotonic()
        if len(table) >= MAX_PINS_PER_KEY:
            for ip in [ip for ip, (_n, exp) in table.items() if exp < now]:
                table.pop(ip, None)
        for address in addresses:
            if len(table) < MAX_PINS_PER_KEY or str(address) in table:
                table[str(address)] = (name, expiry)


def pinned_name(job: dict, ip: str) -> str:
    with _pins_lock:
        table = _pin_table(job) or {}
        hit = table.get(str(ip))
    if hit is None or hit[1] < time.monotonic():
        return ""
    return hit[0]


def pinned_addresses(job: dict, name: str) -> list[str]:
    name, now = _norm_host(name), time.monotonic()
    with _pins_lock:
        table = _pin_table(job) or {}
        return [ip for ip, (pinned, exp) in table.items() if pinned == name and exp >= now]


def forget_session_pins(session_keys: list) -> None:
    with _pins_lock:
        for key in session_keys or []:
            _session_pins.pop(key, None)


def admit_destination(job: dict, host: str, port: int) -> tuple[list[str], str, str]:
    """Scope check plus the addresses to connect to: ``(addresses, reason, name)``.

    ``name`` is what the scope check saw: the host itself, or for an address
    the job's resolver handed out, the name it was pinned to. ``addresses``
    is empty when refused, with ``reason``.
    """
    host = _norm_host(host)
    name = host
    literal = never_list.parse_ip(host) if host else None
    if literal is not None and host not in {_norm_host(item) for item in job["allowed"]}:
        name = pinned_name(job, str(literal)) or host
    if not host_in_scope(name, job["allowed"], job["oob"]):
        return [], "host not in scope", name
    if name != host:  # an address handed out by the scoped resolver
        why = _refusal_for(job, name, literal)
        return ([], why, name) if why else ([str(literal)], "", name)
    if literal is None and never_list.is_metadata_name(host):
        return [], "cloud metadata name is never reachable", name
    entry = _mapped(job, host)
    if entry is not None:
        addresses = [ip for ip in entry["addresses"] if not _refusal_for(job, host, ip)]
        return (addresses, "", name) if addresses else ([], "mapped addresses are not reachable", name)
    if literal is None:
        pinned = [ip for ip in pinned_addresses(job, host) if not address_refusal(ip)]
        if pinned:
            return pinned, "", name
    addresses, reason = resolve_checked_all(host, port, job["allowed"])
    return addresses, reason, name


# --------------------------------------------------------------------------
# per-host pacing (d4): the backend sends the org's egress profile with each
# job ("pace"); every job of the org (same pace key) shares one bucket per
# host in this relay, so parallel sandbox jobs cannot multiply the load.
# --------------------------------------------------------------------------

PACE_MAX_WAIT = max(1.0, min(float(os.environ.get("PROBE_PACE_MAX_WAIT", "30")), 120.0))
PACED_TCP_PORTS = (80, 443, 8000, 8008, 8080, 8443, 8888)
_pace_lock = threading.Lock()
_pace_hosts: dict = {}  # (pace key, host) -> state


def parse_pace(raw) -> dict | None:
    if not isinstance(raw, dict):
        return None
    key = str(raw.get("key") or "")
    if not re.fullmatch(r"[0-9a-f]{8,64}", key):
        return None

    def num(name, low, high, default=0.0):
        try:
            value = float(raw.get(name, default) or 0.0)
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))

    return {"key": key,
            "rate": num("rate_per_second", 0.0, 1000.0),
            "burst": max(1, int(num("burst", 1, 1000, 1))),
            "max_concurrent": int(num("max_concurrent", 0, 1000)),
            "backoff_base": num("backoff_base_seconds", 0.0, 60.0),
            "backoff_cap": num("backoff_cap_seconds", 0.0, 300.0),
            "checkpoint_backoff": bool(raw.get("checkpoint_backoff", True)),
            "checkpoint_cooldown": num("checkpoint_cooldown_seconds", 1.0, 300.0, 30.0)}


def _pace_state(pace: dict, host: str, now: float) -> dict:
    key = (pace["key"], _norm_host(host))
    state = _pace_hosts.get(key)
    if state is None:
        state = _pace_hosts[key] = {"tokens": float(pace["burst"]), "updated": now,
                                    "in_flight": 0, "blocked_until": 0.0, "slow_until": 0.0,
                                    "failures": 0, "used": now}
        if len(_pace_hosts) > 4096:  # bounded: drop the least recently used
            for stale in sorted(_pace_hosts, key=lambda k: _pace_hosts[k]["used"])[:1024]:
                _pace_hosts.pop(stale, None)
    state["used"] = now
    return state


def _pace_try(pace: dict, host: str, concurrent: bool) -> float:
    now = time.monotonic()
    with _pace_lock:
        state = _pace_state(pace, host, now)
        if state["blocked_until"] > now:
            return state["blocked_until"] - now
        if concurrent and pace["max_concurrent"] and state["in_flight"] >= pace["max_concurrent"]:
            return 0.02
        rate = pace["rate"] / 2.0 if state["slow_until"] > now else pace["rate"]
        if rate > 0:
            state["tokens"] = min(float(pace["burst"]), state["tokens"] + (now - state["updated"]) * rate)
            state["updated"] = now
            if state["tokens"] < 1.0:
                return (1.0 - state["tokens"]) / rate
            state["tokens"] -= 1.0
        if concurrent:
            state["in_flight"] += 1
        return 0.0


def pace_acquire(job: dict, host: str, *, concurrent: bool = True,
                 sleep=time.sleep) -> tuple[bool, float]:
    """Wait for the host's next slot: (admitted, seconds waited). Refused
    when the wait would exceed PACE_MAX_WAIT (a long cooldown)."""
    pace = job.get("pace")
    if not pace:
        return True, 0.0
    waited = 0.0
    while True:
        wait = _pace_try(pace, host, concurrent)
        if wait <= 0:
            break
        if waited + wait > PACE_MAX_WAIT:
            return False, waited
        step = min(wait, 0.5)
        sleep(step)
        waited += step
    if waited:
        with _jobs_lock:
            job["paced_wait"] = job.get("paced_wait", 0.0) + waited
    return True, waited


def pace_release(job: dict, host: str, status: int | None, retry_after: str = "") -> None:
    pace = job.get("pace")
    if not pace:
        return
    now = time.monotonic()
    with _pace_lock:
        state = _pace_state(pace, host, now)
        state["in_flight"] = max(0, state["in_flight"] - 1)
        if status not in (429, 503):
            if status:
                state["failures"] = 0
            return
        state["failures"] += 1
        delay = None
        if str(retry_after or "").strip().isdigit():
            delay = min(float(retry_after), 300.0)
        if delay is None:
            delay = min(pace["backoff_cap"], pace["backoff_base"] * (2 ** (state["failures"] - 1)))
        state["blocked_until"] = max(state["blocked_until"], now + delay)


def pace_checkpoint(job: dict, host: str) -> float:
    """A bot checkpoint: cool the host down and halve its rate. Returns the cooldown."""
    pace = job.get("pace")
    if not pace or not pace.get("checkpoint_backoff"):
        return 0.0
    now = time.monotonic()
    cooldown = pace["checkpoint_cooldown"]
    with _pace_lock:
        state = _pace_state(pace, host, now)
        state["blocked_until"] = max(state["blocked_until"], now + cooldown)
        state["slow_until"] = max(state["slow_until"], now + cooldown * 10)
        state["tokens"] = 0.0
    return cooldown


# --------------------------------------------------------------------------
# bot checkpoints: same table and rules as app/services/agent/bot_checkpoint.py
# (this process cannot import the backend; test_d4_egress keeps them equal)
# --------------------------------------------------------------------------

CHECKPOINT_SCAN_BYTES = 64 * 1024
CHECKPOINT_STATUSES = (200, 403, 405, 429, 503)
CHECKPOINT_SMALL_PAGE = 20_000
CHECKPOINT_WEAK_HEADER_VENDORS = ("akamai", "imperva", "datadome")
CHECKPOINT_SENSOR_ONLY = ("/cdn-cgi/challenge-platform/",)
CHECKPOINT_MARKERS: dict = {
    "cloudflare": (("cf-mitigated:challenge", "cf-chl-bypass"),
                   ("/cdn-cgi/challenge-platform/", "cf_chl_opt", "cf-browser-verification",
                    "<title>just a moment...</title>", "attention required! | cloudflare")),
    "akamai": (("akamai-grn",),
               ("/_sec/cp_challenge/", "sec-if-cpt-container", "bm-verify=",
                "ak_bmsc_challenge")),
    "perimeterx": (("x-px-block",),
                   ("_pxcaptcha", "px-captcha", "window._pxappid", "captcha.px-cdn.net",
                    "/px/captcha")),
    "datadome": (("x-datadome", "x-dd-b"),
                 ("geo.captcha-delivery.com", "ct.captcha-delivery.com", "datadome captcha")),
    "imperva": (("x-iinfo",),
                ("_incapsula_resource", "incapsula incident id")),
}


def detect_checkpoint(status: int, headers, body) -> dict | None:
    try:
        status = int(status or 0)
    except (TypeError, ValueError):
        status = 0
    if status not in CHECKPOINT_STATUSES:
        return None
    items = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
    pairs = [(str(k).lower(), str(v).lower()) for k, v in items]
    if isinstance(body, (bytes, bytearray)):
        text = bytes(body[:CHECKPOINT_SCAN_BYTES]).decode("utf-8", "replace").lower()
    else:
        text = str(body or "")[:CHECKPOINT_SCAN_BYTES].lower()
    body_ok = status != 200 or len(text) < CHECKPOINT_SMALL_PAGE
    for vendor, (header_markers, body_markers) in CHECKPOINT_MARKERS.items():
        hit = None
        for marker in header_markers:
            name, _, value = marker.partition(":")
            if any(key == name and (not value or value in val.replace(" ", "")) for key, val in pairs):
                hit = f"header {marker}"
                break
        if hit is not None and status == 200 and vendor in CHECKPOINT_WEAK_HEADER_VENDORS:
            hit = None
        if hit is None and body_ok and text:
            for marker in body_markers:
                if status == 200 and marker in CHECKPOINT_SENSOR_ONLY:
                    continue
                if marker in text:
                    hit = f"body {marker}"
                    break
        if hit is not None:
            return {"vendor": vendor, "marker": hit, "status": status}
    return None


def _reserve_sent(job: dict) -> bool:
    """Count one upstream request or connection against the job's cap."""
    with _jobs_lock:
        sent = int(job.get("sent") or 0)
        if sent >= job.get("max_requests", MAX_REQUESTS_PER_JOB):
            return False
        job["sent"] = sent + 1
        return True


def _job_for(header: str | None) -> tuple[str, dict] | tuple[None, None]:
    if not header or not header.lower().startswith("basic "):
        return None, None
    try:
        user, _, token = base64.b64decode(header[6:].strip()).decode().partition(":")
    except (ValueError, UnicodeDecodeError):
        return None, None
    if user != "job" or not token:
        return None, None
    with _jobs_lock:
        job = _jobs.get(token)
    return (token, job) if job else (None, None)


# --------------------------------------------------------------------------
# header shaping (rewrite rules and engagement identification from the backend)
# --------------------------------------------------------------------------

_PROTECTED = {"host", "content-length", "transfer-encoding", "connection", "keep-alive", "te",
              "trailer", "upgrade", "expect"}


def _header_ok(name: str) -> bool:
    lowered = str(name).strip().lower()
    return (bool(re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}", str(name)))
            and lowered not in _PROTECTED and not lowered.startswith("proxy-"))


def _value_ok(value: str) -> bool:
    return len(value) <= 4096 and not any(ch in value for ch in "\r\n\0")


def _identification(raw: dict) -> dict:
    ua = str(raw.get("user_agent") or "")
    name = str(raw.get("header_name") or "")
    value = str(raw.get("header_value") or "")
    return {"user_agent": ua if _value_ok(ua) else "",
            "header_name": name if name and _header_ok(name) else "",
            "header_value": value if _value_ok(value) else "",
            "defaults": [str(v).lower() for v in raw.get("default_user_agents") or []][:50]}


def parse_shaping(raw, job_id: str = "") -> dict | None:
    """The job's shaping: identification plus either the legacy header-only
    rules (version 1) or, from f8, the organization's full rule set and
    signing hooks (version 2, ``traffic_rules_core`` wire format, re-validated
    here; secrets sealed to this relay's token and the job id). Anything
    malformed is dropped; nothing here raises."""
    if not isinstance(raw, dict):
        return None
    if raw.get("version") == rules_core.WIRE_VERSION:
        wire = rules_core.parse_wire(raw, token=RELAY_TOKEN, job_id=job_id)
        for error in wire.errors[:20]:
            _shaping_log.warning("job %s: rule set entry dropped: %s", job_id or "-",
                                 rules_core.scrub(error, wire.secret_values))
        return {"version": rules_core.WIRE_VERSION, "rules": [], "wire": wire,
                "redact_headers": rules_core.hook_headers(wire.hooks),
                "errors": [rules_core.scrub(e, wire.secret_values) for e in wire.errors[:20]],
                **_identification(raw)}
    rules = []
    for rule in (raw.get("rules") or [])[:200]:
        if not isinstance(rule, dict):
            continue
        match = rule.get("match") if isinstance(rule.get("match"), dict) else {}
        try:
            path = re.compile(match["path_regex"]) if match.get("path_regex") else None
        except (re.error, TypeError):
            continue
        actions = []
        for action in rule.get("actions") or []:
            if (isinstance(action, dict) and action.get("type") in ("set_header", "remove_header")
                    and _header_ok(action.get("name", ""))
                    and _value_ok(str(action.get("value") or ""))):
                actions.append({"type": action["type"], "name": str(action["name"]),
                                "value": str(action.get("value") or "")})
        if actions:
            rules.append({"id": rule.get("id"), "priority": int(rule.get("priority") or 0),
                          "host": str(match.get("host") or "").lower(), "path": path,
                          "methods": [str(m).upper() for m in match.get("methods") or []],
                          "actions": actions})
    rules.sort(key=lambda r: (r["priority"], str(r["id"])))
    return {"version": 1, "rules": rules, **_identification(raw)}


def _without(items, name):
    return [(k, v) for k, v in items if k.lower() != name.lower()]


def identify_headers(shaping: dict | None, headers: list[tuple[str, str]]) -> list:
    """The engagement's User-Agent (replacing a tool default) and identification header."""
    if not shaping:
        return headers
    current = next((v for k, v in headers if k.lower() == "user-agent"), "").strip().lower()
    if shaping["user_agent"] and (not current or current in shaping["defaults"]
                                  or current.startswith(("python-", "curl/", "go-http-client/"))):
        headers = _without(headers, "User-Agent") + [("User-Agent", shaping["user_agent"])]
    if shaping["header_name"] and shaping["header_value"]:
        headers = _without(headers, shaping["header_name"]) + [
            (shaping["header_name"], shaping["header_value"])]
    return headers


def shape_headers(shaping: dict | None, host: str, method: str, target: str,
                  headers: list[tuple[str, str]]) -> tuple[list[tuple[str, str]], list]:
    """Version 1: apply header rules and identification; returns (headers, rule ids applied)."""
    import fnmatch

    if not shaping:
        return headers, []
    applied = []
    host = _norm_host(host)
    path = target.split("?", 1)[0] or "/"
    for rule in shaping.get("rules") or []:
        if rule["host"] and not fnmatch.fnmatchcase(host, rule["host"]):
            continue
        if rule["path"] is not None and not rule["path"].search(path):
            continue
        if rule["methods"] and method.upper() not in rule["methods"]:
            continue
        before = list(headers)
        for action in rule["actions"]:
            headers = _without(headers, action["name"])
            if action["type"] == "set_header":
                headers.append((action["name"], action["value"]))
        if headers != before:
            applied.append(rule["id"])
    return identify_headers(shaping, headers), applied


# --------------------------------------------------------------------------
# full rule set and signing hooks (f8: T9, T10 on sandbox traffic)
# --------------------------------------------------------------------------

MAX_SHAPING_ERRORS = 50


class ShapingRefused(Exception):
    """A fail-closed signing hook could not sign: the request is not sent."""


def _url_of(scheme: str, host: str, port: int, target: str) -> str:
    default = 443 if scheme == "https" else 80
    name = _norm_host(host)
    if ":" in name:
        name = f"[{name}]"
    return f"{scheme}://{name}{'' if port == default else f':{port}'}{target or '/'}"


def _target_of(url: str) -> str:
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def rewritten_request_refusal(job: dict, scheme: str, host: str, port: int, method: str,
                              url: str, *, websocket: bool = False) -> str:
    """"" when a rewritten request may still go out, else why not.

    The original request already passed scope, the never-list and the method
    policy. A rule can change the method, path, query, headers and body but
    never the destination; this checks that again on the rewritten request
    (same scheme, host and port; host in scope and not on the never-list;
    the method policy on the new method and path), so no rewrite can reach
    a host or a write the original could not."""
    try:
        parts = urlsplit(url)
        new_port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return "the rewritten URL is not valid"
    new_host = _norm_host(parts.hostname or "")
    if parts.scheme != scheme or new_host != _norm_host(host) or new_port != int(port):
        return "a rewrite cannot change the destination"
    if not host_in_scope(new_host, job.get("allowed") or [], job.get("oob") or []):
        return "host not in engagement scope"
    if never_list.is_metadata_name(new_host):
        return "cloud metadata name is never reachable"
    literal = never_list.parse_ip(new_host) if new_host else None
    if literal is not None:
        if new_host not in {_norm_host(item) for item in job.get("allowed") or []}:
            return "IP destinations need an exact scope entry"
        why = address_refusal(literal)
        if why:
            return why
    if websocket and str(method).upper() != "GET":
        return "a WebSocket upgrade stays a GET"
    ok, why = method_allowed(job.get("policy"), method, _target_of(url))
    return "" if ok else why


def _shaping_error(job: dict, kind: str, item_id, text: str) -> None:
    """Logged (ids and reasons only, secret values scrubbed) and returned with the job."""
    shaping = job.get("shaping") or {}
    wire = shaping.get("wire")
    clean = rules_core.scrub(str(text)[:300], wire.secret_values if wire else [])
    _shaping_log.warning("job %s: %s %s: %s", job.get("job_id") or "-", kind, item_id, clean)
    with _jobs_lock:
        errors = job.setdefault("shaping_errors", [])
        if len(errors) < MAX_SHAPING_ERRORS:
            errors.append({kind: item_id, "error": clean, "at": round(time.time(), 3)})


def _trace_digest(wire):
    if wire is not None and wire.fingerprint_key:
        return rules_core.keyed_digest(wire.fingerprint_key)
    return rules_core.plain_digest


def _reframe(headers: list, body: bytes) -> list:
    """Headers for a message whose body the relay replaced (sent with a length)."""
    out = [(k, v) for k, v in headers if k.lower() not in ("content-length", "transfer-encoding")]
    return out + [("Content-Length", str(len(body)))]


def shape_request(job: dict, scheme: str, host: str, port: int, method: str, target: str,
                  request, *, websocket: bool = False) -> tuple[str, str, dict]:
    """Rewrite, identify and sign one admitted request, in the platform
    transport's order (rules, identification, hooks last). Changes
    ``request`` in place; returns (method, target, provenance). Raises
    ``ShapingRefused`` when a fail-closed hook cannot sign."""
    shaping = job.get("shaping")
    if not shaping:
        return method, target, {}
    if shaping.get("version") != rules_core.WIRE_VERSION:
        request.headers, applied = shape_headers(shaping, host, method, target, request.headers)
        return method, target, ({"rewritten_by": applied} if applied else {})
    wire = shaping["wire"]
    url = _url_of(scheme, host, port, target)
    message = rules_core.Message(method, url, list(request.headers), request.body)
    trace: list = []

    def guard(new_method: str, new_url: str) -> str:
        return rewritten_request_refusal(job, scheme, host, port, new_method, new_url,
                                         websocket=websocket)

    shaped, applied = rules_core.apply_rules(
        wire.rules, message, "request", trace=trace, request_guard=guard,
        digest=_trace_digest(wire),
        on_error=lambda rule_id, text: _shaping_error(job, "rule", rule_id, text))
    shaped = rules_core.Message(shaped.method, shaped.url,
                                identify_headers(shaping, list(shaped.headers)), shaped.body)
    try:
        shaped, signed_by, signing_errors = rules_core.run_hooks(wire.hooks, shaped)
    except rules_core.SigningRefused as exc:
        reason = rules_core.scrub(str(exc), wire.secret_values)[:300]
        _shaping_log.warning("job %s: %s", job.get("job_id") or "-", reason)
        raise ShapingRefused(reason) from None
    for error in signing_errors:
        _shaping_error(job, "hook", error.get("hook"), error.get("error", ""))
    # Belt and braces: the evaluator already refuses a destination change.
    final = guard(shaped.method, shaped.url) if (shaped.method, shaped.url) != (method, url) else ""
    if final:
        raise ShapingRefused(f"rewritten request refused: {final}")
    request.headers = list(shaped.headers)
    if shaped.body is not None and shaped.body != request.body:
        request.body = request.raw_body = shaped.body
        request.headers = _reframe(request.headers, shaped.body)
    provenance: dict = {}
    if applied:
        provenance["rewritten_by"] = list(applied)
        provenance["rewrite_trace"] = trace[:100]
    if signed_by:
        provenance["signed_by"] = signed_by
    if signing_errors:
        provenance["signing_errors"] = [
            {**e, "error": rules_core.scrub(e.get("error", ""), wire.secret_values)}
            for e in signing_errors]
    return shaped.method, _target_of(shaped.url), provenance


def shape_response(job: dict, scheme: str, host: str, port: int, method: str, target: str,
                   response, *, streaming: bool = False) -> dict:
    """Apply the response rules to ``response`` (in place) before the client
    sees it; returns provenance ({} when nothing changed).

    ``streaming`` (s2): the body is relayed as it arrives, so it is never
    available to the rules (a rule with body actions skips; header and
    status actions apply)."""
    shaping = job.get("shaping") or {}
    wire = shaping.get("wire")
    if wire is None or not any(r.phase == "response" for r in wire.rules):
        return {}
    parts = response.start.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        return {}
    status = int(parts[1])
    url = _url_of(scheme, host, port, target)
    headers = list(response.headers)
    probe = rules_core.Message(method, url, headers, None, status)
    if not any(r.phase == "response" and r.matches(probe, body_pending=True) for r in wire.rules):
        return {}
    body = None
    if (not streaming and str(method).upper() != "HEAD" and len(response.body) <= rules_core.MAX_BODY_BYTES
            and any(r.phase == "response" and r.needs_body
                    and r.matches(probe, body_pending=True) for r in wire.rules)):
        decoded, note = _decoded(response.body, response.header("Content-Encoding"))
        if not note:
            body = decoded
            headers = [(k, v) for k, v in headers if k.lower() != "content-encoding"]
    trace: list = []
    shaped, applied = rules_core.apply_rules(
        wire.rules, rules_core.Message(method, url, headers, body, status), "response",
        trace=trace, digest=_trace_digest(wire),
        on_error=lambda rule_id, text: _shaping_error(job, "rule", rule_id, text))
    if not applied:
        return {}
    response.headers = list(shaped.headers)
    if body is not None:
        out = shaped.body if shaped.body is not None else body
        response.body = response.raw_body = out
        response.headers = _reframe(response.headers, out)
    if shaped.status is not None and shaped.status != status:
        response.start = f"{parts[0]} {int(shaped.status)} {parts[2] if len(parts) > 2 else ''}".rstrip()
    return {"rewritten_by": list(applied), "rewrite_trace": trace[:100]}


def _merge_provenance(request_side: dict, response_side: dict) -> dict:
    if not response_side:
        return request_side
    out = dict(request_side)
    out["rewritten_by"] = list(dict.fromkeys(list(out.get("rewritten_by") or [])
                                             + list(response_side.get("rewritten_by") or [])))
    out["rewrite_trace"] = (list(out.get("rewrite_trace") or [])
                            + list(response_side.get("rewrite_trace") or []))[:100]
    return out


def shaping_summary(job: dict) -> dict:
    """What the job ran with (counts, dropped entries) and the rule errors."""
    shaping = job.get("shaping")
    out: dict = {}
    if isinstance(shaping, dict):
        wire = shaping.get("wire")
        out["shaping"] = {"version": shaping.get("version"),
                          "rules": len(wire.rules) if wire else len(shaping.get("rules") or []),
                          "hooks": len(wire.hooks) if wire else 0,
                          "dropped": list(shaping.get("errors") or [])[:20]}
    with _jobs_lock:
        errors = list(job.get("shaping_errors") or [])
    if errors:
        out["shaping_errors"] = errors
    return out


def forget_secrets(job: dict) -> None:
    """Drop a finished job's hook secrets and sensitive rule values."""
    shaping = job.get("shaping")
    wire = shaping.get("wire") if isinstance(shaping, dict) else None
    if wire is None:
        return
    for hook in wire.hooks:
        hook.secrets = {}
    for rule in wire.rules:
        for action in rule.actions:
            if action.get("sensitive"):
                action["value"] = ""
    wire.fingerprint_key = b""


def redact_recorded_request(job: dict, exchange: dict, provenance: dict) -> dict:
    """Signatures and tokens a hook set are recorded as [redacted]; every
    secret value anywhere in the record as [secret]."""
    shaping = job.get("shaping") or {}
    wire = shaping.get("wire")
    if wire is None:
        return exchange
    names = shaping.get("redact_headers") or set()
    if provenance.get("signed_by") and names:
        headers = exchange["request"].get("headers") or {}
        exchange["request"]["headers"] = {k: ("[redacted]" if k.lower() in names else v)
                                          for k, v in headers.items()}
    return rules_core.scrub(exchange, wire.secret_values)


# --------------------------------------------------------------------------
# certificate authority
# --------------------------------------------------------------------------

class CertificateAuthority:
    """Ephemeral CA; issues and caches one server context per host."""

    def __init__(self) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        self._x509, self._hashes, self._ec, self._oid = x509, hashes, ec, NameOID
        self._key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Judah probe-egress CA")])
        now = datetime.datetime.now(datetime.timezone.utc)
        self._name = name
        self.cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(self._key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._key.public_key()),
                           critical=False)
            .add_extension(x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ), critical=True)
            .sign(self._key, hashes.SHA256())
        )
        from cryptography.hazmat.primitives.serialization import Encoding

        self.cert_pem = self.cert.public_bytes(Encoding.PEM).decode()
        self._contexts: dict[str, ssl.SSLContext] = {}
        self._lock = threading.Lock()
        self._dir = tempfile.mkdtemp(prefix="probe-ca-")
        os.chmod(self._dir, 0o700)

    def context_for(self, host: str) -> ssl.SSLContext:
        host = _norm_host(host)
        with self._lock:
            ctx = self._contexts.get(host)
            if ctx is None:
                ctx = self._issue(host)
                if len(self._contexts) > 2048:
                    self._contexts.clear()
                self._contexts[host] = ctx
            return ctx

    def _issue(self, host: str) -> ssl.SSLContext:
        from cryptography.hazmat.primitives.serialization import (
            Encoding, NoEncryption, PrivateFormat,
        )

        x509 = self._x509
        key = self._ec.generate_private_key(self._ec.SECP256R1())
        try:
            san = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            san = x509.DNSName(host)
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(self._oid.COMMON_NAME, host[:64])]))
            .issuer_name(self._name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                self._key.public_key()), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .sign(self._key, self._hashes.SHA256())
        )
        fd, path = tempfile.mkstemp(dir=self._dir, suffix=".pem")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
                handle.write(cert.public_bytes(Encoding.PEM))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_alpn_protocols(["http/1.1"])
            ctx.load_cert_chain(path)
        finally:
            os.unlink(path)
        return ctx


_ca: CertificateAuthority | None = None


def certificate_authority() -> CertificateAuthority:
    global _ca
    if _ca is None:
        _ca = CertificateAuthority()
    return _ca


def _upstream_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not UPSTREAM_VERIFY:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


# --------------------------------------------------------------------------
# HTTP/1.1 message parsing
# --------------------------------------------------------------------------

class Message:
    def __init__(self, start: str, headers: list[tuple[str, str]], raw_body: bytes, body: bytes):
        self.start, self.headers, self.raw_body, self.body = start, headers, raw_body, body

    def header(self, name: str) -> str:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), "")


def _read_head(rfile) -> tuple[str, list[tuple[str, str]]] | None:
    raw = b""
    while True:
        line = rfile.readline(MAX_HEAD_BYTES + 1)
        if not line:
            return None if not raw else _bad("truncated message head")
        if not raw and line in (b"\r\n", b"\n"):
            continue
        raw += line
        if len(raw) > MAX_HEAD_BYTES:
            _bad("message head too large")
        if line in (b"\r\n", b"\n"):
            break
    lines = raw.decode("latin-1").split("\r\n") if b"\r\n" in raw else raw.decode("latin-1").split("\n")
    headers = []
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep:
            _bad("malformed header line")
        headers.append((name.strip(), value.strip()))
    return lines[0], headers


def _bad(reason: str):
    raise ValueError(reason)


def _read_exact(rfile, n: int) -> bytes:
    data = rfile.read(n)
    if len(data) != n:
        _bad("truncated body")
    return data


def _read_chunked(rfile) -> tuple[bytes, bytes]:
    raw, body = bytearray(), bytearray()
    while True:
        size_line = rfile.readline(1024)
        if not size_line:
            _bad("truncated chunked body")
        raw += size_line
        size = int(size_line.split(b";")[0].strip() or b"0", 16)
        if size == 0:
            while True:  # trailers, ending with an empty line
                trailer = rfile.readline(MAX_HEAD_BYTES)
                raw += trailer
                if trailer in (b"\r\n", b"\n", b""):
                    return bytes(raw), bytes(body)
        chunk = _read_exact(rfile, size)
        raw += chunk
        body += chunk
        raw += rfile.readline(4)
        if len(body) > MAX_MESSAGE_BODY:
            _bad("body too large")


def read_message(rfile, *, response: bool = False, request_method: str = "GET",
                 head: tuple | None = None) -> Message | None:
    """Read one message; ``head`` = an already read (start line, headers)."""
    head = head if head is not None else _read_head(rfile)
    if head is None:
        return None
    start, headers = head
    msg = Message(start, headers, b"", b"")
    te = msg.header("Transfer-Encoding").lower()
    length = msg.header("Content-Length")
    if response:
        parts = start.split(" ", 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        if request_method.upper() == "HEAD" or status in (204, 304) or 100 <= status < 200:
            return msg
    if "chunked" in te:
        msg.raw_body, msg.body = _read_chunked(rfile)
    elif length:
        n = int(length)
        if n < 0 or n > MAX_MESSAGE_BODY:
            _bad("bad content length")
        msg.raw_body = msg.body = _read_exact(rfile, n)
    elif response:
        data = rfile.read(MAX_MESSAGE_BODY + 1)
        if len(data) > MAX_MESSAGE_BODY:
            _bad("body too large")
        msg.raw_body = msg.body = data
    return msg


_HOP_BY_HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authorization",
               "proxy-authenticate", "te", "trailer", "upgrade"}


def _serialize(start: str, headers: list[tuple[str, str]], raw_body: bytes) -> bytes:
    lines = [start] + [f"{k}: {v}" for k, v in headers if k.lower() not in _HOP_BY_HOP]
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + raw_body


def _decoded(body: bytes, encoding: str) -> tuple[bytes, str]:
    encoding = (encoding or "").lower().strip()
    try:
        if encoding in ("gzip", "x-gzip"):
            return gzip.decompress(body), ""
        if encoding == "deflate":
            try:
                return zlib.decompress(body), ""
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS), ""
    except (OSError, zlib.error, EOFError):
        return body, f"could not decode {encoding}"
    if encoding and encoding != "identity":
        return body, f"stored still {encoding}-encoded"
    return body, ""


def _body_record(body: bytes, content_type: str) -> dict:
    clipped = body[:MAX_RECORDED_BODY]
    out = {"length": len(body), "truncated": len(body) > MAX_RECORDED_BODY}
    textual = any(t in (content_type or "").lower() for t in
                  ("text", "json", "xml", "html", "javascript", "form", "graphql", "csv"))
    try:
        text = clipped.decode("utf-8")
        out["body"] = text
    except UnicodeDecodeError:
        if textual:
            out["body"] = clipped.decode("utf-8", "replace")
        else:
            out["body"] = ""
            out["binary"] = True
    return out


# --------------------------------------------------------------------------
# proxy
# --------------------------------------------------------------------------

class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "probe-egress"
    timeout = SOCKET_TIMEOUT

    def log_message(self, *_args) -> None:
        return

    def _deny(self, code: int, reason: str, wfile=None) -> None:
        body = reason.encode()
        # Browsers send proxy credentials only after a challenge (curl and
        # python send them up front), so a 407 must name the scheme.
        challenge = ('Proxy-Authenticate: Basic realm="probe-egress"\r\n'
                     if code == 407 else "")
        head = (f"HTTP/1.1 {code} Denied\r\nContent-Type: text/plain\r\n{challenge}"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
        (wfile or self.wfile).write(head + body)
        self.close_connection = True

    def _admit(self, host: str, port: int) -> tuple[dict | None, str | None, dict | None]:
        _token, job = _job_for(self.headers.get("Proxy-Authorization"))
        if job is None:
            self._deny(407, "job credential required")
            return None, None, None
        entry = {"method": self.command, "host": _norm_host(host), "port": port,
                 "at": round(time.time(), 3)}
        with _jobs_lock:
            over = len(job["log"]) >= MAX_REQUESTS_PER_JOB
            job["log"].append(entry)
        if over:
            entry.update(allowed=False, reason="request budget exhausted")
            self._deny(429, entry["reason"])
            return None, None, None
        addresses, reason, name = admit_destination(job, host, port)
        if name != entry["host"]:
            entry["pinned_name"] = name  # n2: an address the job's resolver handed out
        if reason == "host not in scope":
            entry.update(allowed=False, reason=reason)
            self._deny(403, "host not in engagement scope")
            return None, None, None
        if not addresses:
            entry.update(allowed=False, reason=reason)
            self._deny(403, reason)
            return None, None, None
        entry.update(allowed=True, ip=addresses[0])
        return job, addresses, entry

    def do_CONNECT(self) -> None:
        host, _, port_text = self.path.rpartition(":")
        try:
            port = int(port_text)
        except ValueError:
            self._deny(400, "bad CONNECT target")
            return
        job, addresses, entry = self._admit(host, port)
        if job is None:
            return
        # n2: CONNECT to a pinned address is served (certificate, upstream
        # SNI and verification, recording) as the name it was pinned to.
        host = entry.get("pinned_name") or host
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        self.close_connection = True
        try:
            client = certificate_authority().context_for(host).wrap_socket(
                self.connection, server_side=True,
            )
        except (ssl.SSLError, OSError) as exc:
            entry.update(allowed=False, reason=f"client TLS handshake failed: {type(exc).__name__}")
            return
        client.settimeout(SOCKET_TIMEOUT)
        rfile, wfile = client.makefile("rb"), client.makefile("wb")
        try:
            try:
                request = read_message(rfile)
            except (ValueError, OSError) as exc:
                entry["reason"] = f"bad request: {exc}"
                return
            if request is None:
                return
            method, _, rest = request.start.partition(" ")
            target = rest.rsplit(" ", 1)[0] or "/"
            self._client_sock = client
            self._exchange(job, entry, "https", host, port, addresses, method, target, request, wfile)
        finally:
            for handle in (wfile, rfile):
                try:
                    handle.close()
                except OSError:
                    pass
            try:
                client.close()
            except OSError:
                pass

    def _forward(self) -> None:
        parts = urlsplit(self.path)
        if parts.scheme != "http" or not parts.hostname:
            self._deny(400, "absolute http:// URL required; use CONNECT for https")
            return
        port = parts.port or 80
        job, addresses, entry = self._admit(parts.hostname, port)
        if job is None:
            return
        hostname = entry.get("pinned_name") or parts.hostname
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > MAX_MESSAGE_BODY:
            self._deny(413, "request body too large")
            return
        body = self.rfile.read(length) if length else b""
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        request = Message(f"{self.command} {target} HTTP/1.1", list(self.headers.items()), body, body)
        self.close_connection = True
        self._client_sock = self.connection
        self._exchange(job, entry, "http", hostname, port, addresses, self.command, target,
                       request, self.wfile)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward

    def _exchange(self, job, entry, scheme, host, port, addresses, method, target, request, wfile) -> None:
        ok, why = method_allowed(job.get("policy"), method, target)
        if not ok:
            entry.update(allowed=False, reason=why)
            self._deny(403, why, wfile)
            return
        if websocket_requested(job, method, request.headers):
            ok, why = websocket_allowed(job)
            if not ok:
                entry.update(allowed=False, reason=why)
                self._deny(403, why, wfile)
                return
            entry["websocket"] = True
        admitted, _waited = pace_acquire(job, host)
        if not admitted:
            entry.update(allowed=False, reason="egress pacing: host cooling down")
            self._deny(429, "egress pacing: this host is cooling down (rate limit or bot "
                            "checkpoint); slow down", wfile)
            return
        status_seen = None
        retry_after = ""
        try:
            status_seen, retry_after = self._exchange_paced(
                job, entry, scheme, host, port, addresses, method, target, request, wfile)
        finally:
            if job.get("pace") and not entry.pop("pace_released", False):
                pace_release(job, host, status_seen, retry_after)

    def _exchange_paced(self, job, entry, scheme, host, port, addresses, method, target,
                        request, wfile):
        # f8: the org's rewrite rules, identification and signing hooks, after
        # scope, the never-list and the method policy passed for the original
        # request; the rewritten request is checked against them again.
        try:
            method, target, provenance = shape_request(
                job, scheme, host, port, method, target, request,
                websocket=bool(entry.get("websocket")))
        except ShapingRefused as exc:
            entry.update(allowed=False, reason=str(exc))
            self._deny(403, str(exc), wfile)
            return None, ""
        if provenance.get("rewritten_by"):
            entry["rewritten_by"] = list(provenance["rewritten_by"])
        if provenance.get("signed_by"):
            entry["signed_by"] = [item["hook"] for item in provenance["signed_by"]]
        # Counted only once the request will actually be sent upstream.
        if not _reserve_sent(job):
            entry.update(allowed=False, reason="run request ceiling reached")
            self._deny(429, "the run's request ceiling allows no more requests from this job", wfile)
            return None, ""
        started = time.monotonic()
        try:
            upstream, entry["ip"] = connect_checked(addresses, port, SOCKET_TIMEOUT)
        except OSError:
            entry["reason"] = "upstream connect failed"
            self._deny(502, "upstream connect failed", wfile)
            return None, ""
        try:
            if scheme == "https":
                try:
                    upstream = _upstream_context().wrap_socket(upstream, server_hostname=_norm_host(host))
                except ssl.SSLCertVerificationError:
                    entry["reason"] = "upstream certificate verification failed"
                    self._deny(502, entry["reason"], wfile)
                    return None, ""
                except (ssl.SSLError, OSError):
                    entry["reason"] = "upstream TLS handshake failed"
                    self._deny(502, entry["reason"], wfile)
                    return None, ""
            upstream.settimeout(SOCKET_TIMEOUT)
            if entry.get("websocket"):
                return self._websocket(job, entry, scheme, host, port, method, target, request,
                                       upstream, wfile, started, provenance)
            upstream.sendall(_serialize(f"{method} {target} HTTP/1.1", request.headers, request.raw_body))
            try:
                if HTTP_STREAMING and job.get("http_streaming", True):
                    # s2: read the head off the socket, then decide whether to
                    # stream the body or buffer it as before.
                    start, headers, leftover = read_raw_head(upstream)
                    mode = stream_mode(job, scheme, host, port, method, target, start, headers)
                    if mode:
                        return self._stream(job, entry, scheme, host, port, method, target,
                                            request, upstream, wfile, started, provenance,
                                            start, headers, leftover, mode)
                    response = read_message(io.BufferedReader(_PrefixedRaw(leftover, upstream)),
                                            response=True, request_method=method,
                                            head=(start, headers))
                else:
                    response = read_message(upstream.makefile("rb"), response=True,
                                            request_method=method)
            except (ValueError, OSError) as exc:
                entry["reason"] = f"bad upstream response: {exc}"
                self._deny(502, "bad upstream response", wfile)
                return None, ""
            if response is None:
                entry["reason"] = "upstream closed without a response"
                self._deny(502, entry["reason"], wfile)
                return None, ""
            status_upstream = response.start
            provenance = _merge_provenance(
                provenance, shape_response(job, scheme, host, port, method, target, response))
            if provenance.get("rewritten_by"):
                entry["rewritten_by"] = list(dict.fromkeys(provenance["rewritten_by"]))
            wfile.write(_serialize(response.start, response.headers, response.raw_body))
            wfile.flush()
            self._record(job, entry, scheme, host, port, method, target, request, response,
                         time.monotonic() - started, provenance)
            # Pacing and checkpoints follow what the target answered.
            parts = status_upstream.split(" ", 2)
            status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
            return status, response.header("Retry-After")
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    @staticmethod
    def _record(job, entry, scheme, host, port, method, target, request, response, elapsed,
                provenance=None, stream=None) -> None:
        default = 443 if scheme == "https" else 80
        authority = _norm_host(host) + ("" if port == default else f":{port}")
        url = f"{scheme}://{authority}{target}"
        req_body, _ = _decoded(request.body, request.header("Content-Encoding"))
        if stream is not None:
            # s2: the tee already decoded what it kept.
            resp_body, decode_note = response.body, stream.pop("decode_note", "")
        else:
            resp_body, decode_note = _decoded(response.body, response.header("Content-Encoding"))
        parts = response.start.split(" ", 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        exchange = {
            "request": {"method": method, "url": url, "headers": dict(request.headers),
                        **_body_record(req_body, request.header("Content-Type"))},
            "response": {"status": status, "url": url, "headers": dict(response.headers),
                         "elapsed_s": round(elapsed, 3),
                         **_body_record(resp_body, response.header("Content-Type"))},
        }
        if decode_note:
            exchange["response"]["decode_note"] = decode_note
        if stream is not None:
            exchange["response"]["length"] = int(stream.get("bytes_down") or 0)
            exchange["response"]["truncated"] = bool(stream.get("body_truncated"))
            exchange["response"]["stream"] = stream
        provenance = provenance or {}
        if provenance.get("rewritten_by") or entry.get("rewritten_by"):
            exchange["rewritten_by"] = list(dict.fromkeys(
                provenance.get("rewritten_by") or entry.get("rewritten_by")))
        for key in ("signed_by", "signing_errors", "rewrite_trace"):
            if provenance.get(key):
                exchange[key] = list(provenance[key])
        exchange = redact_recorded_request(job, exchange, provenance)
        checkpoint = detect_checkpoint(status, response.headers, resp_body)
        if checkpoint:
            cooldown = pace_checkpoint(job, host)
            signal = {**checkpoint, "host": _norm_host(host), "url": url,
                      "cooldown_seconds": cooldown}
            exchange["bot_checkpoint"] = signal
            entry["bot_checkpoint"] = checkpoint["vendor"]
            with _jobs_lock:
                if len(job.setdefault("checkpoints", [])) < 20:
                    job["checkpoints"].append(signal)
        size = len(json.dumps(exchange, default=str))
        with _jobs_lock:
            if job["recorded_bytes"] + size > MAX_RECORDED_PER_JOB:
                entry["recorded"] = False
                job["dropped"] += 1
                return
            job["recorded_bytes"] += size
            job["exchanges"].append(exchange)
        entry.update(recorded=True, status=status)


    def _stream(self, job, entry, scheme, host, port, method, target, request, upstream,
                wfile, started, provenance, start, headers, leftover, mode):
        """s2 (T14): relay a streaming response as it arrives and tee it.

        Scope, the never-list, the method policy, the request ceiling and the
        request rules/hooks were applied before; response header/status rules
        apply to the head (body rules cannot: the body is never whole). The
        host's pacing slot is given back once the head is relayed, as for a
        WebSocket. Ends on upstream end, client close, idle or lifetime limit,
        or job end/revocation.
        """
        response = Message(start, list(headers), b"", b"")
        provenance = _merge_provenance(
            provenance, shape_response(job, scheme, host, port, method, target, response,
                                       streaming=True))
        if provenance.get("rewritten_by"):
            entry["rewritten_by"] = list(dict.fromkeys(provenance["rewritten_by"]))
        # Framing stays the upstream's: the body bytes are passed through as is.
        framing = {"content-length", "transfer-encoding"}
        response.headers = ([(k, v) for k, v in response.headers if k.lower() not in framing]
                            + [(k, v) for k, v in headers if k.lower() in framing])
        parts = response.start.split(" ", 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        client = getattr(self, "_client_sock", None) or self.connection
        tee = StreamTee(mode, response.header("Content-Type"), response.header("Content-Encoding"))
        if mode == "length":
            try:
                tee.set_length(int(next(v for k, v in headers if k.lower() == "content-length")))
            except (StopIteration, ValueError):
                tee.set_length(0)
        try:
            wfile.write(_serialize(response.start, response.headers, b""))
            wfile.flush()
        except OSError:
            entry["reason"] = "client closed"
            return status, response.header("Retry-After")
        if job.get("pace"):
            pace_release(job, host, status, response.header("Retry-After"))
            entry["pace_released"] = True
        reason = stream_relay(client, upstream, wfile, tee, job, initial=leftover)
        info = tee.summary(reason, time.monotonic() - started)
        response.body = tee.body_bytes()
        entry["stream"] = mode
        self._record(job, entry, scheme, host, port, method, target, request, response,
                     time.monotonic() - started, provenance, stream=info)
        return status, response.header("Retry-After")

    def _websocket(self, job, entry, scheme, host, port, method, target, request, upstream,
                   wfile, started, provenance=None):
        """f7 (T14): pass a WebSocket upgrade through and record its frames.

        Scope, the never-list, the method policy, pacing and the request
        ceiling were all applied before this point, exactly as for any other
        request. A non-101 answer is relayed and recorded like any exchange.
        """
        upstream.sendall(ws_request_head(method, target, request.headers))
        try:
            start, headers, leftover = read_raw_head(upstream)
        except (ValueError, OSError) as exc:
            entry["reason"] = f"bad upstream response: {exc}"
            self._deny(502, "bad upstream response", wfile)
            return None, ""
        parts = start.split(" ", 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        if status != 101:
            reader = io.BufferedReader(_PrefixedRaw(leftover, upstream))
            try:
                response = read_message(reader, response=True, request_method=method,
                                        head=(start, headers))
            except (ValueError, OSError) as exc:
                entry["reason"] = f"bad upstream response: {exc}"
                self._deny(502, "bad upstream response", wfile)
                return None, ""
            provenance = _merge_provenance(
                provenance, shape_response(job, scheme, host, port, method, target, response))
            if provenance.get("rewritten_by"):
                entry["rewritten_by"] = list(dict.fromkeys(provenance["rewritten_by"]))
            wfile.write(_serialize(response.start, response.headers, response.raw_body))
            wfile.flush()
            self._record(job, entry, scheme, host, port, method, target, request, response,
                         time.monotonic() - started, provenance)
            return status, response.header("Retry-After")
        wfile.write(ws_response_head(start, headers))
        wfile.flush()
        # A tunnel can stay open for minutes: give the host's pacing slot back now.
        if job.get("pace"):
            pace_release(job, host, 101)
            entry["pace_released"] = True
        default = 443 if scheme == "https" else 80
        authority = _norm_host(host) + ("" if port == default else f":{port}")
        ws_scheme = "wss" if scheme == "https" else "ws"
        record = ws_new_record(f"{ws_scheme}://{authority}{target}", request.headers, status,
                               headers)
        # f8: the upgrade request's provenance (frames are never rewritten).
        provenance = provenance or {}
        for key in ("rewritten_by", "signed_by", "signing_errors", "rewrite_trace"):
            if provenance.get(key):
                record[key] = list(provenance[key])
        shaping = job.get("shaping") or {}
        if shaping.get("wire") is not None:
            names = shaping.get("redact_headers") or set()
            if provenance.get("signed_by") and names:
                record["request_headers"] = {k: ("[redacted]" if k.lower() in names else v)
                                             for k, v in record["request_headers"].items()}
            record = rules_core.scrub(record, shaping["wire"].secret_values)
        kept = ws_register(job, record)
        entry.update(recorded=kept, status=101)
        client = getattr(self, "_client_sock", None) or self.connection
        ws_tunnel(client, upstream, record, job, initial_down=leftover)
        return 101, ""


# --------------------------------------------------------------------------
# WebSocket tunnel and frame recording (f7, T14)
# --------------------------------------------------------------------------

def websocket_requested(job: dict, method: str, headers) -> bool:
    """A GET asking for ``Upgrade: websocket`` while the relay and job allow it."""
    if not WEBSOCKET_ENABLED or job.get("websocket") is False or str(method).upper() != "GET":
        return False
    upgrade = connection = ""
    for name, value in headers:
        lowered = str(name).lower()
        if lowered == "upgrade":
            upgrade += "," + str(value).lower()
        elif lowered == "connection":
            connection += "," + str(value).lower()
    return "websocket" in upgrade and "upgrade" in connection


def websocket_allowed(job: dict) -> tuple[bool, str]:
    """Frames can carry writes: closed under an operator method policy that
    forbids writes (the same rule as the raw TCP lane)."""
    policy = job.get("policy")
    if policy is not None and not policy.get("allow_writes"):
        return False, "WebSocket is unavailable under the operator method policy"
    return True, ""


def ws_request_head(method: str, target: str, headers) -> bytes:
    """The upgrade request for the server. Compression is not offered
    (Sec-WebSocket-Extensions dropped) so recorded frames stay readable."""
    lines = [f"{method} {target} HTTP/1.1"]
    for name, value in headers:
        lowered = str(name).lower()
        if lowered in _HOP_BY_HOP or lowered in ("sec-websocket-extensions", "content-length",
                                                 "transfer-encoding"):
            continue
        lines.append(f"{name}: {value}")
    lines += ["Connection: Upgrade", "Upgrade: websocket"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def ws_response_head(start: str, headers) -> bytes:
    lines = [start] + [f"{k}: {v}" for k, v in headers if str(k).lower() not in _HOP_BY_HOP]
    lines += ["Connection: Upgrade", "Upgrade: websocket"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def read_raw_head(sock) -> tuple[str, list, bytes]:
    """Read a response head straight from the socket: (start, headers, bytes after it).

    The bytes after the head may already be WebSocket frames, so no buffered
    reader may swallow them."""
    data = b""
    while b"\r\n\r\n" not in data:
        if len(data) > MAX_HEAD_BYTES:
            _bad("message head too large")
        chunk = sock.recv(8192)
        if not chunk:
            _bad("truncated message head")
        data += chunk
    raw, _, rest = data.partition(b"\r\n\r\n")
    lines = raw.decode("latin-1").split("\r\n")
    headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep:
            _bad("malformed header line")
        headers.append((name.strip(), value.strip()))
    return lines[0], headers, rest


class _PrefixedRaw(io.RawIOBase):
    """Raw stream that yields already-read bytes first, then the socket."""

    def __init__(self, prefix: bytes, sock) -> None:
        super().__init__()
        self._prefix, self._sock = prefix, sock

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        if self._prefix:
            n = min(len(buffer), len(self._prefix))
            buffer[:n] = self._prefix[:n]
            self._prefix = self._prefix[n:]
            return n
        data = self._sock.recv(len(buffer))
        buffer[:len(data)] = data
        return len(data)


def ws_new_record(url: str, request_headers, status: int, response_headers) -> dict:
    return {"url": url[:2000], "request_headers": dict(request_headers),
            "status": status, "response_headers": dict(response_headers),
            "frames": [], "frames_dropped": 0, "recorded_bytes": 0,
            "bytes_up": 0, "bytes_down": 0, "frames_up": 0, "frames_down": 0,
            "opened_at": round(time.time(), 3), "closed_at": None, "duration_s": 0.0,
            "close_code": None, "closed": False, "end_reason": "", "compressed": False}


def ws_register(job: dict, record: dict) -> bool:
    with _jobs_lock:
        sockets = job.setdefault("websockets", [])
        if len(sockets) >= MAX_WS_PER_JOB:
            job["websockets_dropped"] = job.get("websockets_dropped", 0) + 1
            return False
        sockets.append(record)
        return True


_WS_OPCODES = {0: "continuation", 1: "text", 2: "binary", 8: "close", 9: "ping", 10: "pong"}


class WsFrameParser:
    """Incremental RFC 6455 frame reader for one direction of a tunnel.

    It only observes: bytes are forwarded unchanged by the caller. It keeps
    the frame header and at most MAX_WS_FRAME_PAYLOAD unmasked payload bytes
    per frame, so a large frame costs no memory."""

    def __init__(self, record: dict, job: dict, direction: str, started: float) -> None:
        self.record, self.job, self.direction, self.started = record, job, direction, started
        self.head = b""
        self.frame: dict | None = None
        self.remaining = 0
        self.mask = b""
        self.offset = 0
        self.kept = bytearray()
        self.message_opcode = 1

    def _head_size(self) -> int:
        if len(self.head) < 2:
            return 2
        size = 2 + {126: 2, 127: 8}.get(self.head[1] & 0x7F, 0)
        return size + (4 if self.head[1] & 0x80 else 0)

    def feed(self, data: bytes) -> None:
        i = 0
        while i < len(data):
            if self.frame is None:
                need = self._head_size()
                take = min(need - len(self.head), len(data) - i)
                self.head += data[i:i + take]
                i += take
                if len(self.head) < 2 or len(self.head) < self._head_size():
                    continue
                self._start_frame()
                if self.remaining == 0:
                    self._finish()
                continue
            take = min(self.remaining, len(data) - i)
            room = MAX_WS_FRAME_PAYLOAD - len(self.kept)
            if room > 0:
                chunk = data[i:i + min(take, room)]
                if self.mask:
                    chunk = bytes(b ^ self.mask[(self.offset + k) % 4] for k, b in enumerate(chunk))
                self.kept += chunk
            self.offset += take
            self.remaining -= take
            i += take
            if self.remaining == 0:
                self._finish()

    def _start_frame(self) -> None:
        b0, b1 = self.head[0], self.head[1]
        length = b1 & 0x7F
        pos = 2
        if length == 126:
            length = int.from_bytes(self.head[2:4], "big")
            pos = 4
        elif length == 127:
            length = int.from_bytes(self.head[2:10], "big")
            pos = 10
        self.mask = self.head[pos:pos + 4] if b1 & 0x80 else b""
        opcode = b0 & 0x0F
        self.frame = {"fin": bool(b0 & 0x80), "rsv1": bool(b0 & 0x40), "opcode": opcode,
                      "size": length}
        self.remaining = length
        self.offset = 0
        self.kept = bytearray()

    def _finish(self) -> None:
        frame, kept = self.frame or {}, bytes(self.kept)
        self.head, self.frame, self.mask, self.kept = b"", None, b"", bytearray()
        opcode = frame.get("opcode", 0)
        if opcode in (1, 2):
            self.message_opcode = opcode
        record, size = self.record, int(frame.get("size") or 0)
        out = {"direction": self.direction, "opcode": opcode,
               "type": _WS_OPCODES.get(opcode, f"reserved-{opcode}"), "fin": frame.get("fin"),
               "size": size, "t_ms": int((time.monotonic() - self.started) * 1000),
               "at": round(time.time(), 3), "truncated": size > len(kept)}
        if frame.get("rsv1"):
            out["compressed"] = True
        textual = opcode == 1 or (opcode == 0 and self.message_opcode == 1)
        if opcode == 8 and len(kept) >= 2:
            out["close_code"] = int.from_bytes(kept[:2], "big")
            out["payload"] = _ws_redact(kept[2:].decode("utf-8", "replace"))
        elif textual and not frame.get("rsv1"):
            out["payload"] = _ws_redact(kept.decode("utf-8", "replace"))
        elif kept:
            out["payload_b64"] = base64.b64encode(kept).decode("ascii")
        cost = len(kept) + 96
        with _jobs_lock:
            key = "up" if self.direction == "sent" else "down"
            record["frames_" + key] += 1
            if opcode == 8:
                record["close_code"] = out.get("close_code")
            if frame.get("rsv1"):
                record["compressed"] = True
            if (len(record["frames"]) >= MAX_WS_FRAMES
                    or record["recorded_bytes"] + cost > MAX_WS_RECORDED_BYTES
                    or self.job.get("recorded_bytes", 0) + cost > MAX_RECORDED_PER_JOB):
                record["frames_dropped"] += 1
                return
            record["recorded_bytes"] += cost
            self.job["recorded_bytes"] = self.job.get("recorded_bytes", 0) + cost
            record["frames"].append(out)


def _ws_redact(text: str) -> str:
    """Mask credentials in a text frame like SOCKS stream evidence; the
    backend's evidence redaction runs again when the record is stored."""
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    return text


def _poll_ready(items, timeout, writable=False):
    """``select.select`` for a few descriptors, without select's FD_SETSIZE
    limit (s4): in a long-lived process a descriptor numbered 1024 or more
    made ``select`` raise ``ValueError``, which ended the loop as if the peer
    had gone. ``(ready, errored)`` in input order; ``timeout`` in seconds
    (None blocks). A closed descriptor raises as ``select`` would."""
    import errno as _errno
    import select as _select

    poller = _select.poll()
    mask = _select.POLLOUT if writable else (_select.POLLIN | _select.POLLPRI)
    fds = []
    for item in items:
        fd = item if isinstance(item, int) else item.fileno()
        if fd < 0:
            raise ValueError("file descriptor cannot be a negative integer")
        fds.append(fd)
        poller.register(fd, mask)
    wait = None if timeout is None else max(0, int(timeout * 1000 + 0.999))
    events = dict(poller.poll(wait))
    ready, errored = [], []
    for item, fd in zip(items, fds):
        ev = events.get(fd, 0)
        if ev & _select.POLLNVAL:
            raise OSError(_errno.EBADF, "bad file descriptor")
        if ev & _select.POLLERR:
            errored.append(item)
        if ev & (mask | _select.POLLHUP | _select.POLLERR):
            ready.append(item)
    return ready, errored


def ws_tunnel(client, upstream, record: dict, job: dict, *, initial_down: bytes = b"",
              idle: float | None = None, max_seconds: float | None = None) -> None:
    """Pipe frames both ways until a side closes, the job ends, or a limit hits."""

    idle = WS_IDLE_SECONDS if idle is None else idle
    max_seconds = WS_MAX_SECONDS if max_seconds is None else max_seconds
    started = time.monotonic()
    parsers = {"sent": WsFrameParser(record, job, "sent", started),
               "received": WsFrameParser(record, job, "received", started)}
    reason = "closed"
    try:
        if initial_down:
            parsers["received"].feed(initial_down)
            with _jobs_lock:
                record["bytes_down"] += len(initial_down)
            client.sendall(initial_down)
        sockets = [client, upstream]
        last = time.monotonic()
        while True:
            now = time.monotonic()
            if now - last > idle:
                reason = "idle timeout"
                break
            if now - started > max_seconds:
                reason = "duration limit"
                break
            if job.get("revoked") or job.get("done"):
                reason = "job ended"
                break
            ready = [s for s in sockets if isinstance(s, ssl.SSLSocket) and s.pending()]
            if not ready:
                ready, errored = _poll_ready(sockets, 1.0)
                if errored:
                    reason = "socket error"
                    break
            stop = False
            for sock in ready:
                try:
                    data = sock.recv(65536)
                except (ssl.SSLWantReadError, socket.timeout):
                    continue
                except OSError:
                    data = b""
                if not data:
                    reason = "client closed" if sock is client else "server closed"
                    stop = True
                    break
                direction = "sent" if sock is client else "received"
                parsers[direction].feed(data)
                with _jobs_lock:
                    record["bytes_up" if direction == "sent" else "bytes_down"] += len(data)
                try:
                    (upstream if sock is client else client).sendall(data)
                except OSError:
                    reason = "write failed"
                    stop = True
                    break
                last = time.monotonic()
            if stop:
                break
    finally:
        with _jobs_lock:
            record.update(closed=True, end_reason=reason, closed_at=round(time.time(), 3),
                          duration_s=round(time.monotonic() - started, 3))


# --------------------------------------------------------------------------
# streaming responses: SSE and chunked / length-less bodies (s2, T14)
# --------------------------------------------------------------------------

def stream_mode(job: dict, scheme: str, host: str, port: int, method: str, target: str,
                start: str, headers) -> str:
    """"sse", "chunked", "close" when the response body should be streamed,
    "" to buffer it as before. Pure apart from reading the job's rules."""
    parts = start.split(" ", 2)
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    if str(method).upper() == "HEAD" or status in (204, 304) or status < 200:
        return ""

    def header(name: str) -> str:
        return next((v for k, v in headers if k.lower() == name), "")

    te = header("transfer-encoding").lower()
    chunked = "chunked" in te
    if header("content-length") and not chunked:
        sse = "text/event-stream" in header("content-type").lower()
        return "length" if sse else ""
    if te and not chunked:
        return ""  # an encoding we do not frame: buffer (read until close) as before
    if "text/event-stream" in header("content-type").lower():
        return "sse-chunked" if chunked else "sse"
    # A chunked or length-less body streams unless a response-body rule
    # would rewrite it (that needs the whole body: f8).
    wire = (job.get("shaping") or {}).get("wire")
    if wire is not None:
        probe = rules_core.Message(method, _url_of(scheme, host, port, target), list(headers),
                                   None, status)
        if any(r.phase == "response" and r.needs_body and r.matches(probe, body_pending=True)
               for r in wire.rules):
            return ""
    return "chunked" if chunked else "close"


class _ChunkDecoder:
    """Incremental chunked transfer decoding (for the recorder only: the
    client gets the upstream's bytes unchanged)."""

    def __init__(self) -> None:
        self.buf = b""
        self.need = -1        # bytes of chunk data still expected; -1: a size line
        self.trailers = False
        self.done = False
        self.broken = False

    def feed(self, data: bytes) -> bytes:
        if self.done or self.broken:
            return b""
        self.buf += data
        out = bytearray()
        while not self.done and not self.broken:
            if self.trailers:
                line, sep, rest = self.buf.partition(b"\n")
                if not sep:
                    break
                self.buf = rest
                if line.strip() == b"":
                    self.done = True
                continue
            if self.need < 0:
                line, sep, rest = self.buf.partition(b"\n")
                if not sep:
                    if len(self.buf) > 1024:
                        self.broken = True
                    break
                self.buf = rest
                try:
                    size = int(line.split(b";")[0].strip() or b"x", 16)
                except ValueError:
                    self.broken = True
                    break
                if size == 0:
                    self.trailers = True
                else:
                    self.need = size
                continue
            if self.need > 0:
                take = self.buf[:self.need]
                out += take
                self.buf = self.buf[len(take):]
                self.need -= len(take)
                if self.need > 0:
                    break
            # chunk data done: its CRLF
            if len(self.buf) < 2 and not self.buf.startswith(b"\n"):
                break
            self.buf = self.buf[2:] if self.buf.startswith(b"\r\n") else self.buf[1:]
            self.need = -1
        return bytes(out)


class _SseParser:
    """Incremental text/event-stream parser: one record per dispatched event."""

    def __init__(self, started: float) -> None:
        import codecs

        self.started = started
        self.text = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.line = ""
        self.current: dict = {}
        self.events: list = []
        self.dropped = 0
        self.recorded = 0

    def feed(self, data: bytes) -> None:
        self.line += self.text.decode(data)
        while True:
            cut = min([i for i in (self.line.find("\r"), self.line.find("\n")) if i >= 0],
                      default=-1)
            if cut < 0:
                if len(self.line) > 64 * 1024:
                    self.line = self.line[-64 * 1024:]  # a runaway line keeps its tail
                return
            line = self.line[:cut]
            step = 2 if self.line[cut:cut + 2] == "\r\n" else 1
            self.line = self.line[cut + step:]
            self._line(line)

    def _line(self, line: str) -> None:
        if not line:
            self._dispatch()
            return
        if line.startswith(":"):
            return
        name, _, value = line.partition(":")
        value = value[1:] if value.startswith(" ") else value
        if name == "data":
            self.current["data"] = (self.current["data"] + "\n" + value) if "data" in self.current else value
        elif name in ("event", "id", "retry"):
            self.current[name] = value

    def _dispatch(self) -> None:
        if not self.current:
            return
        event, self.current = self.current, {}
        size = sum(len(v) for v in event.values())
        if len(self.events) >= MAX_SSE_EVENTS or self.recorded >= MAX_SSE_RECORDED:
            self.dropped += 1
            return
        record = {"t_ms": int((time.monotonic() - self.started) * 1000), "at": round(time.time(), 3),
                  "size": size}
        for key, value in event.items():
            clipped = value[:MAX_SSE_EVENT_DATA]
            record[key] = _ws_redact(clipped)
            if len(value) > len(clipped):
                record["truncated"] = True
        self.recorded += sum(len(record.get(k) or "") for k in ("data", "event", "id", "retry"))
        self.events.append(record)

    @property
    def full(self) -> bool:
        return len(self.events) >= MAX_SSE_EVENTS or self.recorded >= MAX_SSE_RECORDED

    def finish(self) -> None:
        if self.line:
            self._line(self.line)
            self.line = ""
        self._dispatch()  # an event cut off by the end of the stream still counts


class StreamTee:
    """What the recorder keeps of a streamed body: the first
    MAX_RECORDED_BODY decoded bytes, byte counts, and SSE events."""

    def __init__(self, mode: str, content_type: str, content_encoding: str) -> None:
        self.mode = mode
        self.started = time.monotonic()
        self.chunks = _ChunkDecoder() if mode in ("chunked", "sse-chunked") else None
        self.length = None
        self.body = bytearray()
        self.body_truncated = False
        self.bytes_down = 0      # body bytes after transfer decoding
        self.wire_bytes = 0      # bytes relayed to the client
        sse = mode.startswith("sse") or "text/event-stream" in (content_type or "").lower()
        self.sse = _SseParser(self.started) if sse else None
        encoding = (content_encoding or "").lower().strip()
        self.decode_note = ""
        self.decoder = None
        if encoding in ("gzip", "x-gzip"):
            self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            self.decoder = zlib.decompressobj()
        elif encoding and encoding != "identity":
            self.decode_note = f"stored still {encoding}-encoded"

    def set_length(self, length: int) -> None:
        self.length = length

    @property
    def done(self) -> bool:
        if self.chunks is not None:
            return self.chunks.done
        return self.length is not None and self.bytes_down >= self.length

    def feed(self, raw: bytes) -> None:
        self.wire_bytes += len(raw)
        body = self.chunks.feed(raw) if self.chunks is not None else raw
        if self.chunks is not None and self.chunks.broken and not self.decode_note:
            self.decode_note = "malformed chunked framing: recording stopped"
        self.bytes_down += len(body)
        if not body:
            return
        if self.decoder is None:
            self._keep(body)
            return
        # Compressed: decode in bounded steps, and only while something
        # still wants the text (a decompression bomb costs nothing more).
        data = body
        try:
            while data:
                if not self._wants_more():
                    self.body_truncated = True
                    return
                self._keep(self.decoder.decompress(data, 256 * 1024))
                data = self.decoder.unconsumed_tail
        except zlib.error:
            self.decoder = None
            self.decode_note = "could not decode the stream; the rest was not recorded"
            self.body_truncated = True

    def _wants_more(self) -> bool:
        return len(self.body) < MAX_RECORDED_BODY or (self.sse is not None and not self.sse.full)

    def _keep(self, body: bytes) -> None:
        if not body:
            return
        if len(self.body) < MAX_RECORDED_BODY:
            room = MAX_RECORDED_BODY - len(self.body)
            self.body += body[:room]
            if len(body) > room:
                self.body_truncated = True
        else:
            self.body_truncated = True
        if self.sse is not None:
            self.sse.feed(body)

    def body_bytes(self) -> bytes:
        return bytes(self.body)

    def summary(self, reason: str, elapsed: float) -> dict:
        out = {"mode": self.mode, "end_reason": reason, "bytes_down": self.bytes_down,
               "wire_bytes": self.wire_bytes, "duration_s": round(elapsed, 3),
               "body_truncated": self.body_truncated}
        if self.decode_note:
            out["decode_note"] = self.decode_note
        if self.sse is not None:
            self.sse.finish()
            out["events"] = self.sse.events
            out["events_dropped"] = self.sse.dropped
        return out


def stream_relay(client, upstream, wfile, tee: StreamTee, job: dict, *, initial: bytes = b"",
                 idle: float | None = None, max_seconds: float | None = None) -> str:
    """Copy upstream -> client until the body ends or a limit hits; returns why."""

    idle = STREAM_IDLE_SECONDS if idle is None else idle
    max_seconds = STREAM_MAX_SECONDS if max_seconds is None else max_seconds
    started = time.monotonic()

    def deliver(data: bytes) -> bool:
        tee.feed(data)
        try:
            wfile.write(data)
            wfile.flush()
        except OSError:
            return False
        return True

    if initial and not deliver(initial):
        return "client closed"
    if tee.done:
        return "complete"
    last = time.monotonic()
    sockets = [client, upstream]
    while True:
        now = time.monotonic()
        if now - last > idle:
            return "idle timeout"
        if now - started > max_seconds:
            return "duration limit"
        if job.get("revoked") or job.get("done"):
            return "job ended"
        ready = [s for s in sockets if isinstance(s, ssl.SSLSocket) and s.pending()]
        if not ready:
            try:
                ready, errored = _poll_ready(sockets, 1.0)
            except (OSError, ValueError):
                return "socket error"
            if errored:
                return "socket error"
        for sock in ready:
            try:
                data = sock.recv(65536)
            except (ssl.SSLWantReadError, socket.timeout):
                continue
            except OSError:
                data = b""
            if sock is client:
                if not data:
                    return "client closed"
                continue  # nothing is expected from the client mid-response
            if not data:
                return "complete" if tee.chunks is None and tee.length is None else "server closed"
            if not deliver(data):
                return "client closed"
            last = time.monotonic()
            if tee.done:
                return "complete"


def ws_snapshot(job: dict) -> list:
    """A copy of the job's WebSocket records, safe to serialize while tunnels run."""
    import copy

    with _jobs_lock:
        return copy.deepcopy(job.get("websockets") or [])


# --------------------------------------------------------------------------
# SOCKS5 (raw TCP: nmap -sT, netcat, protocol clients via proxychains)
# --------------------------------------------------------------------------

def _tcp_summary(job: dict) -> dict:
    """Per-destination connection counts; a port scan would flood the log."""
    rows = sorted(job["tcp"].values(), key=lambda r: (-r["allowed"], r["host"], r["port"]))
    out = {"connections": job["tcp_count"], "destinations": rows[:300],
           "truncated": len(rows) > 300}
    if job.get("streams"):
        out["streams"] = job["streams"]
        out["streams_dropped"] = job.get("streams_dropped", 0)
    return out


_REDACTIONS = (
    (re.compile(r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token)"
                r"(\s*:\s*)[^\r\n]*"), r"\1\2[redacted]"),
    (re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [redacted]"),
    (re.compile(r"(?im)^(pass|user|auth(?:\s+(?:plain|login))?|login)\b[ \t]+[^\r\n]+"), r"\1 [redacted]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|api_?key|access_?token)=[^&\s]+"), r"\1=[redacted]"),
    (re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}"), "[redacted-long-token]"),
)


def stream_preview(data: bytes) -> dict:
    """First bytes of a stream as evidence: printable text, secrets masked.

    Mostly-binary data is reported as its length and a short hex prefix only.
    """
    if not data:
        return {"bytes": 0}
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    if printable / len(data) < 0.7:
        return {"bytes": len(data), "binary": True, "hex": data[:32].hex()}
    text = data.decode("latin-1")
    text = "".join(c if (32 <= ord(c) < 127 or c in "\r\n\t") else "." for c in text)
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    return {"bytes": len(data), "text": text}


def tcp_capture_limit(job: dict) -> int:
    """Per-direction capture the job asked for, clamped (0 = off)."""
    try:
        wanted = int(job.get("tcp_capture") or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, min(wanted, TCP_CAPTURE_MAX))


def _note_stream(job: dict, host: str, port: int, ip: str, stats: dict, started: float) -> None:
    record = {"host": host, "port": port, "ip": ip,
              "bytes_up": stats["up"], "bytes_down": stats["down"],
              "duration_s": round(time.monotonic() - started, 3),
              "opened_at": round(time.time() - (time.monotonic() - started), 3)}
    if TCP_PREVIEW_BYTES:
        record["first_up"] = stream_preview(stats["first_up"])
        record["first_down"] = stream_preview(stats["first_down"])
    up, down = bytes(stats.get("cap_up") or b""), bytes(stats.get("cap_down") or b"")
    if up or down:
        with _jobs_lock:
            used = job.get("captured_bytes", 0)
            fits = used + len(up) + len(down) <= MAX_TCP_CAPTURE_PER_JOB
            if fits:
                job["captured_bytes"] = used + len(up) + len(down)
        if fits:
            record["capture"] = {
                "up_b64": base64.b64encode(up).decode("ascii"),
                "down_b64": base64.b64encode(down).decode("ascii"),
                "up_truncated": stats["up"] > len(up),
                "down_truncated": stats["down"] > len(down),
            }
        else:
            record["capture_dropped"] = "job capture budget exhausted"
    with _jobs_lock:
        if len(job["streams"]) < MAX_STREAMS_PER_JOB:
            job["streams"].append(record)
        else:
            job["streams_dropped"] = job.get("streams_dropped", 0) + 1


def _tcp_note(job: dict, host: str, port: int, allowed: bool, reason: str = "") -> None:
    key = f"{host}:{port}"
    with _jobs_lock:
        row = job["tcp"].setdefault(key, {"host": host, "port": port, "allowed": allowed,
                                          "count": 0, "reason": reason})
        row["count"] += 1


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise OSError("client closed")
        data += chunk
    return data


def _relay_tcp(a: socket.socket, b: socket.socket, idle: float = 60.0,
               preview: int = 0, capture: int = 0) -> dict:
    """Pipe a<->b until either side closes; return byte counts and first bytes.

    ``a`` is the client: "up" is client -> target. With ``capture`` the first
    that many raw bytes per direction are kept too (``cap_up``/``cap_down``).
    """

    stats = {"up": 0, "down": 0, "first_up": b"", "first_down": b"",
             "cap_up": bytearray(), "cap_down": bytearray()}
    sockets = [a, b]
    last = time.monotonic()
    while time.monotonic() - last < idle:
        readable, errored = _poll_ready(sockets, 5)
        if errored:
            return stats
        for sock in readable:
            try:
                data = sock.recv(65536)
            except OSError:
                return stats
            if not data:
                return stats
            direction = "up" if sock is a else "down"
            stats[direction] += len(data)
            first = "first_" + direction
            if preview and len(stats[first]) < preview:
                stats[first] += data[: preview - len(stats[first])]
            kept = stats["cap_" + direction]
            if capture and len(kept) < capture:
                kept += data[: capture - len(kept)]
            try:
                (b if sock is a else a).sendall(data)
            except OSError:
                return stats
            last = time.monotonic()
    return stats


def _socks_reply(code: int) -> bytes:
    return bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0])


# --------------------------------------------------------------------------
# ADB broker (T57): the one exact endpoint a job's ADB policy names
# --------------------------------------------------------------------------
# A SOCKS CONNECT to the registered ip:port of a job that carries an ADB
# policy is not relayed as raw TCP: the connection goes through
# adb_proto.relay, which parses the ADB protocol and forwards only what the
# policy allows. The endpoint is usually a private (LAN / lab) address; it is
# reachable only this way, never for HTTP or other ports, and never for a
# job without the policy. Every decision is logged as allow_adb / deny_adb.

def _is_adb_endpoint(policy, host: str, port: int) -> bool:
    try:
        return (port == policy.port
                and ipaddress.ip_address(host.strip("[]")) == ipaddress.ip_address(policy.host))
    except ValueError:
        return False


def _adb_broker(client: socket.socket, job: dict, policy, host: str, port: int) -> None:
    with _jobs_lock:
        job["tcp_count"] += 1
        over = job["tcp_count"] > MAX_TCP_PER_JOB
    log = job.setdefault("adb_log", [])
    if over or not _reserve_sent(job):
        log.append({"decision": "deny_adb", "kind": "connection", "request": "connect",
                    "reason": "connection budget exhausted", "at": round(time.time(), 3)})
        client.sendall(_socks_reply(2))
        return
    # f1: the endpoint is operator-configured and may be private, but never
    # a metadata, link-local, unspecified or multicast address. Loopback only
    # for an endpoint an admin registered as a lab emulator next to the relay
    # (N7 ``lab_loopback``, carried as the policy's allow_loopback).
    never = never_list.never_reason(
        policy.host, loopback=not (getattr(policy, "allow_loopback", False) or ALLOW_LOOPBACK_FOR_TESTS))
    if never:
        log.append({"decision": "deny_adb", "kind": "connection", "request": "connect",
                    "reason": f"{never} is never reachable", "at": round(time.time(), 3)})
        client.sendall(_socks_reply(2))
        return
    try:
        family = socket.AF_INET6 if ":" in policy.host else socket.AF_INET
        upstream = socket.socket(family, socket.SOCK_STREAM)
        upstream.settimeout(10)
        upstream.connect((policy.host, policy.port))
    except OSError:
        log.append({"decision": "deny_adb", "kind": "connection", "request": "connect",
                    "reason": "endpoint unreachable", "at": round(time.time(), 3)})
        client.sendall(_socks_reply(4))
        return
    used = {"done": False}

    def connect():
        # The broker opens the upstream only for an allowed first request.
        if used["done"]:
            raise OSError("one upstream per connection")
        used["done"] = True
        return upstream

    client.sendall(_socks_reply(0))
    _tcp_note(job, host, port, True, "adb broker")
    started = time.monotonic()
    record = adb_proto.Recorder(log)
    try:
        stats = adb_proto.relay(client, connect, policy, record)
    finally:
        try:
            upstream.close()
        except OSError:
            pass
    _note_stream(job, host, port, policy.host,
                 {"up": stats.get("up", 0), "down": stats.get("down", 0),
                  "first_up": b"", "first_down": b""}, started)


def adb_env(policy) -> dict:
    """What the runner exports to a job that may use adb (no secrets)."""
    if policy is None:
        return {}
    return {"endpoint": policy.endpoint, "mode": policy.mode, "serial": policy.serial}


class SocksHandler(socketserver.BaseRequestHandler):
    """RFC 1928 CONNECT with RFC 1929 username/password = job/<token>."""

    def handle(self) -> None:
        client = self.request
        client.settimeout(SOCKET_TIMEOUT)
        try:
            version, count = _recv_exact(client, 2)
            methods = _recv_exact(client, count)
            if version != 5 or 2 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x02")
            _ver, ulen = _recv_exact(client, 2)
            user = _recv_exact(client, ulen).decode("latin-1")
            plen = _recv_exact(client, 1)[0]
            token = _recv_exact(client, plen).decode("latin-1")
            with _jobs_lock:
                job = _jobs.get(token) if user == "job" else None
            if job is None:
                client.sendall(b"\x01\x01")
                return
            client.sendall(b"\x01\x00")
            _ver, cmd, _rsv, atyp = _recv_exact(client, 4)
            if atyp == 1:
                host = socket.inet_ntoa(_recv_exact(client, 4))
            elif atyp == 3:
                raw_name = _recv_exact(client, _recv_exact(client, 1)[0])
                try:
                    host = raw_name.decode("ascii")
                except UnicodeDecodeError:
                    client.sendall(_socks_reply(8))
                    return
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
            else:
                client.sendall(_socks_reply(8))
                return
            port = int.from_bytes(_recv_exact(client, 2), "big")
            host = _norm_host(host)
            if cmd == 3 and (SOCKS_UDP or DNS_RESOLVER):
                _udp_associate(client, job, resolver_only=not SOCKS_UDP)
                return
            if cmd != 1:
                client.sendall(_socks_reply(7))  # CONNECT (and UDP behind a flag); no BIND
                return
            adb_policy = job.get("adb")
            if adb_policy is not None and _is_adb_endpoint(adb_policy, host, port):
                _adb_broker(client, job, adb_policy, host, port)
                return
            with _jobs_lock:
                job["tcp_count"] += 1
                over = job["tcp_count"] > MAX_TCP_PER_JOB
            if over:
                _tcp_note(job, host, port, False, "connection budget exhausted")
                client.sendall(_socks_reply(2))
                return
            tcp_ok, tcp_reason = tcp_allowed(job.get("policy"), port)
            if not tcp_ok:
                # Raw TCP bytes cannot be checked against a method policy (a
                # socket could carry an unapproved write or delete).
                _tcp_note(job, host, port, False, tcp_reason)
                client.sendall(_socks_reply(2))
                return
            addresses, reason, name = admit_destination(job, host, port)
            if not addresses:
                _tcp_note(job, host, port, False, reason)
                client.sendall(_socks_reply(2))
                return
            host = name  # n2: a pinned address is paced and logged as its name
            if port in PACED_TCP_PORTS and not pace_acquire(job, host, concurrent=False)[0]:
                _tcp_note(job, host, port, False, "egress pacing: host cooling down")
                client.sendall(_socks_reply(2))
                return
            if not _reserve_sent(job):
                _tcp_note(job, host, port, False, "run request ceiling reached")
                client.sendall(_socks_reply(2))
                return
            try:
                upstream, address = connect_checked(addresses, port, 10)
            except ConnectionRefusedError:
                _tcp_note(job, host, port, True, "refused")
                client.sendall(_socks_reply(5))
                return
            except OSError:
                _tcp_note(job, host, port, True, "unreachable")
                client.sendall(_socks_reply(4))
                return
            _tcp_note(job, host, port, True, "open")
            client.sendall(_socks_reply(0))
            started = time.monotonic()
            stats = {"up": 0, "down": 0, "first_up": b"", "first_down": b""}
            try:
                stats = _relay_tcp(client, upstream, preview=TCP_PREVIEW_BYTES,
                                   capture=tcp_capture_limit(job))
            finally:
                upstream.close()
                _note_stream(job, host, port, address, stats, started)
        except (OSError, ValueError, IndexError):
            return


# --------------------------------------------------------------------------
# SOCKS5 UDP ASSOCIATE (PROBE_SOCKS_UDP): scope-checked datagrams, each logged
# --------------------------------------------------------------------------

def dns_question(payload: bytes) -> dict:
    """qname/qtype of a DNS query or answer, for the datagram log."""
    try:
        if len(payload) < 17:
            return {}
        pos, labels = 12, []
        while True:
            length = payload[pos]
            if length == 0:
                pos += 1
                break
            if length & 0xC0 or len(labels) > 64:
                return {}
            labels.append(payload[pos + 1: pos + 1 + length].decode("ascii", "replace"))
            pos += 1 + length
        qtype = int.from_bytes(payload[pos:pos + 2], "big")
        flags = int.from_bytes(payload[2:4], "big")
        out = {"qname": ".".join(labels)[:253], "qtype": qtype, "response": bool(flags & 0x8000)}
        if flags & 0x8000:
            out["answers"] = int.from_bytes(payload[6:8], "big")
            out["rcode"] = flags & 0xF
        return out
    except (IndexError, ValueError):
        return {}


def parse_udp_request(data: bytes) -> tuple:
    """(host, port, payload) of a client datagram; raises ValueError."""
    if len(data) < 10 or data[0:2] != b"\x00\x00":
        raise ValueError("bad UDP header")
    if data[2] != 0:
        raise ValueError("fragmented datagrams are not supported")
    atyp, pos = data[3], 4
    if atyp == 1:
        host, pos = socket.inet_ntoa(data[4:8]), 8
    elif atyp == 3:
        length = data[4]
        host, pos = data[5:5 + length].decode("ascii"), 5 + length
    elif atyp == 4:
        host, pos = socket.inet_ntop(socket.AF_INET6, data[4:20]), 20
    else:
        raise ValueError("bad address type")
    if len(data) < pos + 2:
        raise ValueError("truncated header")
    return _norm_host(host), int.from_bytes(data[pos:pos + 2], "big"), data[pos + 2:]


def udp_reply_header(ip: str, port: int) -> bytes:
    try:
        return b"\x00\x00\x00\x01" + socket.inet_aton(ip) + port.to_bytes(2, "big")
    except OSError:
        return b"\x00\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, ip) + port.to_bytes(2, "big")


def _udp_note(job: dict, entry: dict, host: str, port: int, allowed: bool, reason: str) -> None:
    key = f"{host}:{port}"
    with _jobs_lock:
        row = job["udp"].setdefault(key, {"host": host, "port": port, "allowed": allowed,
                                          "count": 0, "reason": reason})
        row["count"] += 1
        if len(job["udp_log"]) < MAX_UDP_LOG:
            job["udp_log"].append(entry)


def _udp_summary(job: dict, *, drain: bool = False) -> dict:
    rows = sorted(job["udp"].values(), key=lambda r: (-r["allowed"], r["host"], r["port"]))
    out = {"datagrams": job["udp_count"], "destinations": rows[:300], "log": job["udp_log"],
           "log_truncated": job["udp_count"] > len(job["udp_log"])}
    with _jobs_lock:
        flows = list((job.get("udp_flows") or {}).values())
        if drain:
            job["udp_flows"] = {}
    if flows:
        out["flows"] = flows
        if job.get("udp_flows_dropped"):
            out["flows_dropped"] = int(job["udp_flows_dropped"])
    return out


def datagram_preview(data: bytes, cap: int) -> dict:
    """A capped, redacted preview of one datagram (s2).

    Mostly-printable payloads become text with credential-shaped values
    masked (same patterns as stream previews); binary payloads become hex of
    the first ``cap`` bytes, with any span the same patterns match inside the
    latin-1 view overwritten by ``*`` first.
    """
    head = bytes(data[:max(0, cap)])
    out: dict = {"bytes": len(data), "truncated": len(data) > len(head)}
    if not head:
        return out
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    if printable / len(head) >= 0.7:
        text = "".join(c if (32 <= ord(c) < 127 or c in "\r\n\t") else "." for c in head.decode("latin-1"))
        for pattern, repl in _REDACTIONS:
            text = pattern.sub(repl, text)
        out["text"] = text
        return out
    view = bytearray(head)
    latin = head.decode("latin-1")
    masked = False
    for pattern, _repl in _REDACTIONS:
        for match in pattern.finditer(latin):
            view[match.start():match.end()] = b"*" * (match.end() - match.start())
            masked = True
    out["hex"] = bytes(view).hex()
    if masked:
        out["redacted"] = True
    return out


def _udp_capture(job: dict, direction: str, host: str, port: int, ip: str, data: bytes,
                 dns: "dict | None" = None) -> None:
    """Keep a preview of one relayed datagram when the job asked for capture."""
    cap = int(job.get("udp_capture") or 0)
    if cap <= 0:
        return
    preview = datagram_preview(data, cap)
    preview.update(dir=direction, at=round(time.time(), 3))
    if dns:
        preview["dns"] = dns
    size = len(preview.get("text") or "") + len(preview.get("hex") or "") // 2
    with _jobs_lock:
        flows = job.setdefault("udp_flows", {})
        key = f"{host}:{port}"
        flow = flows.get(key)
        if flow is None:
            if len(flows) >= MAX_UDP_FLOWS:
                job["udp_flows_dropped"] = job.get("udp_flows_dropped", 0) + 1
                return
            flow = flows[key] = {"host": host, "port": port, "ip": ip, "first_at": preview["at"],
                                 "datagrams_up": 0, "datagrams_down": 0, "bytes_up": 0,
                                 "bytes_down": 0, "datagrams": [], "previews_dropped": 0}
        flow["last_at"] = preview["at"]
        flow["datagrams_up" if direction == "out" else "datagrams_down"] += 1
        flow["bytes_up" if direction == "out" else "bytes_down"] += len(data)
        used = job.get("udp_captured_bytes", 0)
        if len(flow["datagrams"]) >= MAX_UDP_PREVIEWS_PER_FLOW or used + size > MAX_UDP_CAPTURE_PER_JOB:
            flow["previews_dropped"] += 1
            return
        job["udp_captured_bytes"] = used + size
        flow["datagrams"].append(preview)


def udp_check(job: dict, host: str, port: int) -> tuple:
    """(addresses, "") when a datagram to host:port may be sent, else ([], reason)."""
    with _jobs_lock:
        job["udp_count"] += 1
        over = job["udp_count"] > MAX_UDP_PER_JOB
    if over:
        return [], "datagram budget exhausted"
    ok, why = tcp_allowed(job.get("policy"), port)
    if not ok:
        return [], why.replace("raw TCP", "UDP")
    addresses, reason, _name = admit_destination(job, host, port)
    if not addresses:
        return [], reason
    if not _reserve_sent(job):
        return [], "run request ceiling reached"
    return addresses, ""


def scoped_dns_answer(job: dict, query: bytes) -> tuple:
    """(response, qname, allowed, reason) for one DNS query from a job.

    In-scope A/AAAA questions are resolved here (same address policy as
    connections); other types of an in-scope name get an empty answer; names
    outside the scope get REFUSED. Never forwards the query itself.
    """
    if len(query) < 17:
        return b"", "", False, "malformed query"
    flags = int.from_bytes(query[2:4], "big")
    qdcount = int.from_bytes(query[4:6], "big")
    labels, pos = [], 12
    try:
        while True:
            length = query[pos]
            if length == 0:
                pos += 1
                break
            if length & 0xC0 or len(labels) > 64:
                raise ValueError("compressed or long name")
            labels.append(query[pos + 1:pos + 1 + length].decode("ascii"))
            pos += 1 + length
        qtype = int.from_bytes(query[pos:pos + 2], "big")
        qclass = int.from_bytes(query[pos + 2:pos + 4], "big")
        if len(query) < pos + 4:
            raise ValueError("truncated question")
    except (IndexError, ValueError, UnicodeDecodeError):
        return b"", "", False, "malformed query"
    question = query[12:pos + 4]
    qname = _norm_host(".".join(labels))

    def build(rcode: int, records: list | None = None) -> bytes:
        out_flags = 0x8000 | (flags & 0x7800) | (flags & 0x0100) | 0x0080 | rcode
        answers = b"".join(b"\xc0\x0c" + qtype.to_bytes(2, "big") + b"\x00\x01"
                           + DNS_TTL.to_bytes(4, "big") + len(raw).to_bytes(2, "big") + raw
                           for raw in records or [])
        return (query[:2] + out_flags.to_bytes(2, "big") + b"\x00\x01"
                + len(records or []).to_bytes(2, "big") + b"\x00\x00\x00\x00" + question + answers)

    if qdcount != 1 or flags & 0x8000:
        return build(1), qname, False, "malformed query"  # FORMERR
    if (flags >> 11) & 0xF:
        return build(4), qname, False, "only standard queries"  # NOTIMP
    if not qname or not host_in_scope(qname, job["allowed"], job["oob"]):
        return build(5), qname, False, "host not in scope"  # REFUSED
    if never_list.is_metadata_name(qname):
        return build(5), qname, False, "cloud metadata name is never reachable"
    if qclass != 1 or qtype not in (1, 28):
        return build(0), qname, True, "no data for this type"
    entry = _mapped(job, qname)
    if entry is not None:  # n2 (P77): an operator mapping replaces DNS for this name
        version = 4 if qtype == 1 else 6
        mapped = [ipaddress.ip_address(ip) for ip in entry["addresses"]
                  if ipaddress.ip_address(ip).version == version and not _refusal_for(job, qname, ip)]
        record_pins(job, qname, [str(ip) for ip in mapped])
        return build(0, [ip.packed for ip in mapped][:16]), qname, True, "mapped by the operator"
    family = socket.AF_INET if qtype == 1 else socket.AF_INET6
    try:
        infos = socket.getaddrinfo(qname, None, family, socket.SOCK_STREAM)
    except OSError:
        try:
            socket.getaddrinfo(qname, None, 0, socket.SOCK_STREAM)
            return build(0), qname, True, "no data for this type"
        except OSError:
            return build(3), qname, True, "no such name"  # NXDOMAIN
    records, seen = [], set()
    for info in infos:
        ip = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
        if not address_refusal(ip) and ip not in seen:
            seen.add(ip)
            records.append(ip.packed)
    if infos and not records:
        return build(5), qname, False, "resolves only to non-public addresses"
    # n2: the job may now connect to these addresses, and only as this name.
    record_pins(job, qname, [str(ipaddress.ip_address(raw)) for raw in records[:16]])
    return build(0, records[:16]), qname, True, "resolved"


def _udp_associate(client: socket.socket, job: dict, idle: float = 60.0,
                   resolver_only: bool = False) -> None:
    """Serve one UDP association for as long as the control connection lives."""

    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        relay.bind((client.getsockname()[0], 0))
        bound_ip, bound_port = relay.getsockname()[:2]
        client.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(bound_ip) + bound_port.to_bytes(2, "big"))
        client_ip = client.getpeername()[0]
        client_addr = None
        sent_to: dict = {}  # (ip, port) -> host, so replies come only from contacted peers
        last = time.monotonic()
        while time.monotonic() - last < idle:
            readable, _ = _poll_ready([client, relay], 5)
            if client in readable:
                if not client.recv(1):
                    return  # association ends with the control connection
            if relay not in readable:
                continue
            data, source = relay.recvfrom(65535)
            last = time.monotonic()
            if source[0] == client_ip and (client_addr is None or source == client_addr):
                client_addr = source
                try:
                    host, port, payload = parse_udp_request(data)
                except (ValueError, UnicodeDecodeError, OSError):
                    continue
                entry = {"dir": "out", "host": host, "port": port, "bytes": len(payload),
                         "at": round(time.time(), 3)}
                if port == 53:
                    entry["dns"] = dns_question(payload)
                if DNS_RESOLVER and host == RESOLVER_NAME and port == 53:
                    with _jobs_lock:
                        job["udp_count"] += 1
                        over = job["udp_count"] > MAX_UDP_PER_JOB
                    if over:
                        entry.update(allowed=False, reason="datagram budget exhausted")
                        _udp_note(job, entry, host, port, False, "datagram budget exhausted")
                        continue
                    answer, qname, ok, why = scoped_dns_answer(job, payload)
                    entry.update(allowed=ok, reason=why, resolver=True)
                    # Keyed by the name asked for, so a refused name shows as
                    # a denial of that host (egress card, ledger).
                    _udp_note(job, entry, qname or host, port, ok, why)
                    if answer:
                        relay.sendto(udp_reply_header(bound_ip, 53) + answer, client_addr)
                    continue
                if resolver_only:
                    reason = "UDP is off (PROBE_SOCKS_UDP); only the scope resolver answers"
                    entry.update(allowed=False, reason=reason)
                    _udp_note(job, entry, host, port, False, reason)
                    continue
                addresses, reason = udp_check(job, host, port)
                if not addresses:
                    entry.update(allowed=False, reason=reason)
                    _udp_note(job, entry, host, port, False, reason)
                    continue
                entry.update(allowed=True, ip=addresses[0])
                _udp_note(job, entry, host, port, True, "sent")
                sent_to[(addresses[0], port)] = host
                try:
                    relay.sendto(payload, (addresses[0], port))
                except OSError:
                    entry["reason"] = "send failed"
                else:
                    _udp_capture(job, "out", host, port, addresses[0], payload, entry.get("dns"))
            elif (source[0], source[1]) in sent_to and client_addr is not None:
                host = sent_to[(source[0], source[1])]
                entry = {"dir": "in", "host": host, "port": source[1], "bytes": len(data),
                         "at": round(time.time(), 3), "allowed": True, "ip": source[0]}
                if source[1] == 53:
                    entry["dns"] = dns_question(data)
                with _jobs_lock:
                    if len(job["udp_log"]) < MAX_UDP_LOG:
                        job["udp_log"].append(entry)
                _udp_capture(job, "in", host, source[1], source[0], data, entry.get("dns"))
                relay.sendto(udp_reply_header(source[0], source[1]) + data, client_addr)
    except OSError:
        return
    finally:
        relay.close()


class _SocksServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


# --------------------------------------------------------------------------
# relay
# --------------------------------------------------------------------------

class RelayHandler(BaseHTTPRequestHandler):
    server_version = "probe-relay"

    def log_message(self, *_args) -> None:
        return

    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        supplied = self.headers.get("Authorization", "")
        if not hmac.compare_digest(supplied.encode(), f"Bearer {RELAY_TOKEN}".encode()):
            self._json(401, {"error": "unauthorized"})
            return False
        return True

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._json(200, {"ok": True})
        elif self.path == "/ca.pem":
            # Public certificate only, for operator browsers (the key never
            # leaves this process). Same bearer token as /run.
            if not self._authorized():
                return
            body = certificate_authority().cert_pem.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-pem-file")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/status":
            if not self._authorized():
                return
            with _jobs_lock:
                active = len(_jobs)
            runner = _runner_call("GET", "/backend", None, 10)
            self._json(200, {"ok": True, "active_jobs": active, "runner": runner,
                             "socks_udp": SOCKS_UDP, "tcp_stream_bytes": TCP_PREVIEW_BYTES})
        else:
            self._json(404, {"error": "not found"})

    def _cancel(self) -> None:
        """Kill switch: drop job credentials now, then have the runner kill the jobs."""
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 64_000:
            self._json(413, {"error": "bad request size"})
            return
        try:
            req = json.loads(self.rfile.read(length))
            job_ids = [str(j) for j in req.get("job_ids") or []][:500]
            keys = [str(k) for k in req.get("session_keys") or []][:100]
        except (ValueError, TypeError, AttributeError):
            self._json(400, {"error": "invalid cancel"})
            return
        revoked = revoke_jobs(job_ids, keys)
        forget_session_pins(keys)  # n2: a stopped session's pins go with it
        runner = _runner_call("POST", "/cancel", {"job_ids": job_ids, "session_keys": keys,
                                                 "end_session": bool(req.get("end_session"))}, 20)
        self._json(200, {"ok": True, "revoked": revoked, "runner": runner})

    def _mcp(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 1_000_000:
            self._json(413, {"error": "bad request size"})
            return
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            self._json(400, {"error": "invalid JSON"})
            return
        parts = self.path.strip("/").split("/")
        if not (len(parts) == 2 and parts[1] == "start") and not (
                len(parts) == 3 and re.fullmatch(r"[A-Za-z0-9_-]{8,64}", parts[1])
                and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", parts[2])):
            self._json(404, {"error": "not found"})
            return
        reply = _runner_call("POST", self.path, body, 75, raw=True)
        code, payload = reply
        if code == 202:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._json(code, payload)

    def _shell(self) -> None:
        op = self.path[len("/shell/"):].strip("/")
        if op not in SHELL_OPS:
            self._json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 64_000 + rules_core.MAX_WIRE_BYTES:
            self._json(413, {"error": "bad request size"})
            return
        try:
            req = json.loads(self.rfile.read(length))
        except ValueError:
            self._json(400, {"error": "invalid JSON"})
            return
        if not isinstance(req, dict):
            self._json(400, {"error": "invalid shell request"})
            return
        self._json(*shell_request(op, req))

    def do_POST(self) -> None:
        if self.path == "/cancel":
            if self._authorized():
                self._cancel()
            return
        if self.path.startswith("/mcp/"):
            if self._authorized():
                self._mcp()
            return
        if self.path.startswith("/shell/"):
            if self._authorized():
                self._shell()
            return
        if self.path != "/run":
            self._json(404, {"error": "not found"})
            return
        if not self._authorized():
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_SCRIPT_BYTES + 20_000 + rules_core.MAX_WIRE_BYTES:
            self._json(413, {"error": "bad request size"})
            return
        try:
            req = json.loads(self.rfile.read(length))
            command = str(req.get("command") or "")
            script = "" if command else str(req["script"])
            allowed = [str(h) for h in req.get("allowed_hosts") or []]
            oob = [str(h) for h in req.get("oob_suffixes") or []]
            policy = parse_method_policy(req.get("method_policy"))
            pace = parse_pace(req.get("pace"))
            # The backend reserves this many requests from the run's ceiling
            # for the job; requests past it are refused and never sent.
            max_requests = req.get("max_requests")
            max_requests = (MAX_REQUESTS_PER_JOB if max_requests is None
                            else max(0, min(int(max_requests), MAX_REQUESTS_PER_JOB)))
            # A hunt task's persistent workspace (validated again by the runner).
            workspace = str(req.get("workspace") or "")
            if workspace and not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", workspace):
                raise ValueError("invalid workspace")
            browser = bool(req.get("browser")) and not command
            # f7: the backend may switch WebSocket tunnelling off per job.
            websocket = req.get("websocket") is not False
            tcp_capture = max(0, min(int(req.get("tcp_capture") or 0), TCP_CAPTURE_MAX))
            udp_capture = max(0, min(int(req.get("udp_capture") or 0), UDP_CAPTURE_MAX))
            ceiling = MAX_SHELL_TIMEOUT if command or browser else MAX_TIMEOUT
            timeout = max(3.0, min(float(req.get("timeout_sec") or 20), ceiling))
            job_id = str(req.get("job_id") or "")
            session_key = str(req.get("session_key") or "")
            if job_id and not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", job_id):
                raise ValueError("invalid job id")
            if session_key and not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", session_key):
                raise ValueError("invalid session key")
            # f8: sealed secrets are bound to the job id.
            shaping = parse_shaping(req.get("shaping"), job_id)
            try:
                adb = adb_proto.parse_policy(
                    req.get("adb"), refuse_ports=(RELAY_PORT, PROXY_PORT, SOCKS_PORT))
            except adb_proto.PolicyError as exc:
                self._json(400, {"error": f"invalid adb policy: {exc}"})
                return
            # n2 (P77): operator host mappings; a bad entry refuses the job.
            try:
                host_map = parse_host_map(req.get("host_map"))
            except ValueError as exc:
                self._json(400, {"error": f"invalid host_map: {exc}"[:300]})
                return
        except (ValueError, KeyError, TypeError):
            self._json(400, {"error": "invalid job"})
            return
        if not allowed or len(script.encode()) > MAX_SCRIPT_BYTES or len(command.encode()) > 8000:
            self._json(400, {"error": "scope and a bounded script are required"})
            return
        token = secrets.token_urlsafe(24)
        job = {"allowed": allowed, "oob": oob, "log": [], "exchanges": [],
               "recorded_bytes": 0, "dropped": 0, "tcp": {}, "tcp_count": 0,
               "policy": policy, "max_requests": max_requests, "sent": 0,
               "job_id": job_id, "session_key": session_key, "streams": [],
               "udp": {}, "udp_log": [], "udp_count": 0, "shaping": shaping,
               "pace": pace, "checkpoints": [], "paced_wait": 0.0,
               "adb": adb, "adb_log": [], "websocket": websocket, "websockets": [],
               "tcp_capture": tcp_capture, "udp_capture": udp_capture,
               "http_streaming": req.get("http_streaming") is not False,
               "host_map": host_map}
        with _jobs_lock:
            _jobs[token] = job
        try:
            result = _run_on_runner(
                script, timeout, f"http://job:{token}@{PROXY_HOST}:{PROXY_PORT}",
                certificate_authority().cert_pem, command=command,
                socks_url=f"socks5://job:{token}@{PROXY_HOST}:{SOCKS_PORT}",
                workspace=workspace, browser=browser, job_id=job_id, session_key=session_key,
                adb=adb_env(adb),
            )
        finally:
            with _jobs_lock:
                _jobs.pop(token, None)
                job["done"] = True
            forget_secrets(job)
        result["egress"] = job["log"]
        result.update(shaping_summary(job))
        result["exchanges"] = job["exchanges"]
        result["exchanges_dropped"] = job["dropped"]
        # Upstream requests and TCP connections actually sent to targets, so
        # the backend charges exactly that against the run's ceiling.
        result["requests_sent"] = int(job.get("sent") or 0)
        result["tcp"] = _tcp_summary(job)
        if job["checkpoints"]:
            result["bot_checkpoints"] = job["checkpoints"]
        if job["paced_wait"]:
            result["paced_wait_seconds"] = round(job["paced_wait"], 3)
        if job["udp_count"] or job["udp"]:
            result["udp"] = _udp_summary(job)
        if job["websockets"]:
            result["websockets"] = ws_snapshot(job)
            result["websockets_dropped"] = int(job.get("websockets_dropped") or 0)
        if adb is not None:
            result["adb"] = {"endpoint": adb.endpoint, "endpoint_id": adb.endpoint_id,
                             "serial": adb.serial, "decisions": job["adb_log"][:200]}
        if job.get("revoked"):
            result["cancelled"] = True
            result["ok"] = False
            result.setdefault("error", "job cancelled by the kill switch")
        self._json(200, result)


# --------------------------------------------------------------------------
# interactive PTY shells (n5, E64)
# --------------------------------------------------------------------------
# A shell holds one proxy credential for its lifetime, registered here like a
# job's (same scope check, method policy, shaping, pacing and recording). Its
# recorded traffic is handed back in slices: every send/read/close drains
# what was recorded since the previous call. The backend raises the request
# cap per sent line (reserved from the run's ceiling); revoke_jobs by job id
# or session key (kill switch) drops the credential like any job's.
_shells: dict[str, str] = {}  # shell job id -> proxy token
PTY_MAX_REQUESTS = int(os.environ.get("PROBE_PTY_MAX_REQUESTS", "5000"))
SHELL_OPS = ("open", "send", "read", "close", "list")


def _drain_job(job: dict) -> dict:
    """What a shell's credential recorded since the last drain."""
    with _jobs_lock:
        log, job["log"] = job["log"], []
        exchanges, job["exchanges"] = job["exchanges"], []
        dropped, job["dropped"] = job["dropped"], 0
        checkpoints, job["checkpoints"] = job["checkpoints"], []
        shaping_errors, job["shaping_errors"] = job.get("shaping_errors") or [], []
        # Open tunnels keep appending to their record: hand back only closed ones.
        sockets = job.get("websockets") or []
        closed = [w for w in sockets if w.get("closed")]
        job["websockets"] = [w for w in sockets if not w.get("closed")]
        job["recorded_bytes"] = 0
    out = {"egress": log, "exchanges": exchanges, "exchanges_dropped": dropped,
           "requests_sent": int(job.get("sent") or 0), "tcp": _tcp_summary(job)}
    if checkpoints:
        out["bot_checkpoints"] = checkpoints
    if shaping_errors:
        out["shaping_errors"] = shaping_errors
    if job.get("udp_count") or job.get("udp"):
        out["udp"] = _udp_summary(job, drain=True)
    if closed:
        out["websockets"] = closed
    return out


def _shell_job(job_id: str, session_key: str) -> tuple:
    with _jobs_lock:
        token = _shells.get(job_id)
        job = _jobs.get(token) if token else None
    if job is None or job.get("session_key") != session_key:
        return None, None
    return token, job


def shell_request(op: str, req: dict) -> tuple:
    """(status, payload) for /shell/<op>: credential bookkeeping here, the
    process on probe-runner."""
    job_id = str(req.get("job_id") or "")
    session_key = str(req.get("session_key") or "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", session_key) or (
            op != "list" and not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", job_id)):
        return 400, {"error": "invalid shell request"}
    if op == "list":
        return _runner_call("POST", "/shell/list", {"session_key": session_key}, 20, raw=True)
    if op == "open":
        try:
            allowed = [str(h) for h in req.get("allowed_hosts") or []][:500]
            oob = [str(h) for h in req.get("oob_suffixes") or []][:50]
            policy = parse_method_policy(req.get("method_policy"))
            shaping = parse_shaping(req.get("shaping"), job_id)
            pace = parse_pace(req.get("pace"))
            max_requests = req.get("max_requests")
            max_requests = (MAX_REQUESTS_PER_JOB if max_requests is None
                            else max(0, min(int(max_requests), PTY_MAX_REQUESTS)))
            tcp_capture = max(0, min(int(req.get("tcp_capture") or 0), TCP_CAPTURE_MAX))
            udp_capture = max(0, min(int(req.get("udp_capture") or 0), UDP_CAPTURE_MAX))
            host_map = parse_host_map(req.get("host_map"))
        except (ValueError, TypeError):
            return 400, {"error": "invalid shell request"}
        if not allowed:
            return 400, {"error": "scope is required"}
        with _jobs_lock:
            if job_id in _shells:
                return 409, {"error": "shell id in use"}
        token = secrets.token_urlsafe(24)
        job = {"allowed": allowed, "oob": oob, "log": [], "exchanges": [],
               "recorded_bytes": 0, "dropped": 0, "tcp": {}, "tcp_count": 0,
               "policy": policy, "max_requests": max_requests, "sent": 0,
               "job_id": job_id, "session_key": session_key, "streams": [],
               "udp": {}, "udp_log": [], "udp_count": 0, "shaping": shaping,
               "pace": pace, "checkpoints": [], "paced_wait": 0.0, "shell": True,
               "websocket": req.get("websocket") is not False, "websockets": [],
               "tcp_capture": tcp_capture, "udp_capture": udp_capture,
               "http_streaming": req.get("http_streaming") is not False,
               "host_map": host_map}
        with _jobs_lock:
            _jobs[token] = job
            _shells[job_id] = token
        status, payload = _runner_call("POST", "/shell/open", {
            "job_id": job_id, "session_key": session_key, "name": str(req.get("name") or "")[:40],
            "proxy_url": f"http://job:{token}@{PROXY_HOST}:{PROXY_PORT}",
            "socks_url": f"socks5://job:{token}@{PROXY_HOST}:{SOCKS_PORT}",
            "ca_pem": certificate_authority().cert_pem}, 30, raw=True)
        if status != 200 or not (isinstance(payload, dict) and payload.get("ok")):
            with _jobs_lock:
                _jobs.pop(token, None)
                _shells.pop(job_id, None)
            forget_secrets(job)
        elif isinstance(payload, dict):
            payload = {**payload, **shaping_summary(job)}
        return status, payload
    token, job = _shell_job(job_id, session_key)
    if job is None:
        if op == "close":
            # Credential already revoked (kill switch): still end the process.
            return _runner_call("POST", "/shell/close", {"job_id": job_id,
                                                         "session_key": session_key}, 20, raw=True)
        return 404, {"ok": False, "error": "no such shell (closed, expired or revoked)"}
    if op == "send":
        # Scope may have grown since the shell opened (approved hosts); the
        # backend sends its current list and the new request cap with each line.
        try:
            if req.get("allowed_hosts"):
                hosts = [str(h) for h in req["allowed_hosts"]][:500]
                with _jobs_lock:
                    job["allowed"] = hosts
            if req.get("max_requests") is not None:
                with _jobs_lock:
                    job["max_requests"] = max(0, min(int(req["max_requests"]), PTY_MAX_REQUESTS))
        except (TypeError, ValueError):
            return 400, {"error": "invalid shell request"}
    forward = {k: req[k] for k in ("job_id", "session_key", "text", "enter", "wait_ms",
                                   "max_bytes", "strip_ansi") if k in req}
    timeout = 20 + min(max(float(req.get("wait_ms") or 0), 0.0), 30_000.0) / 1000.0
    status, payload = _runner_call("POST", f"/shell/{op}", forward, timeout, raw=True)
    if op == "close" or (status == 404 and op != "close"):
        with _jobs_lock:
            _jobs.pop(token, None)
            _shells.pop(job_id, None)
            job["done"] = True  # ends the shell's open WebSocket tunnels
        forget_secrets(job)
    if isinstance(payload, dict):
        payload = {**payload, **_drain_job(job)}
    return status, payload


def revoke_jobs(job_ids: list, session_keys: list) -> int:
    """Drop the proxy credentials of these jobs (or of these sessions' jobs)."""
    wanted, keys = set(job_ids or []), {k for k in session_keys or [] if k}
    revoked = 0
    with _jobs_lock:
        for token, job in list(_jobs.items()):
            if (job.get("job_id") and job["job_id"] in wanted) or (
                    job.get("session_key") and job["session_key"] in keys):
                _jobs.pop(token, None)
                job["revoked"] = True
                forget_secrets(job)
                revoked += 1
        for job_id, token in list(_shells.items()):
            if token not in _jobs:
                _shells.pop(job_id, None)
    return revoked


def _runner_call(method: str, path: str, body, timeout: float, raw: bool = False):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        f"{RUNNER_URL}{path}", data=data, method=method,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {RUNNER_TOKEN}"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            text = response.read()
            payload = json.loads(text) if text else {}
            return (response.status, payload) if raw else payload
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read() or b"{}")
        except ValueError:
            payload = {"error": f"HTTP {exc.code}"}
        return (exc.code, payload) if raw else {"ok": False, **payload}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        failure = {"ok": False, "error": f"runner failed: {type(exc).__name__}"}
        return (502, failure) if raw else failure


def _run_on_runner(script: str, timeout: float, proxy_url: str, ca_pem: str,
                   *, command: str = "", socks_url: str = "", workspace: str = "",
                   browser: bool = False, job_id: str = "", session_key: str = "",
                   adb: dict | None = None) -> dict:
    body = {"script": script, "command": command, "timeout_sec": timeout,
            "proxy_url": proxy_url, "ca_pem": ca_pem, "socks_url": socks_url,
            "workspace": workspace, "browser": browser,
            "job_id": job_id, "session_key": session_key}
    if adb:
        body["adb"] = adb
    payload = json.dumps(body).encode()
    request = urllib.request.Request(
        f"{RUNNER_URL}/run", data=payload, method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {RUNNER_TOKEN}"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout + 10) as response:
            data = json.loads(response.read())
            return data if isinstance(data, dict) else {"ok": False, "error": "invalid runner reply"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "error": f"runner failed: {type(exc).__name__}"}


def unexpanded_shell_text(value: str) -> bool:
    """True for a token that still holds "$(", "${" or a backtick: a line such as
    TOKEN=$(openssl rand -hex 32) copied into .env, which compose never runs."""
    return "$(" in value or "${" in value or "`" in value


def main() -> None:
    for name, value in (("PROBE_RELAY_TOKEN", RELAY_TOKEN), ("PROBE_RUNNER_TOKEN", RUNNER_TOKEN)):
        if unexpanded_shell_text(value):
            sys.exit(f"{name} holds an unexpanded shell command or variable; "
                     "run `openssl rand -hex 32` in a shell and paste its output")
    if len(RELAY_TOKEN) < 24 or len(RUNNER_TOKEN) < 24:
        sys.exit("PROBE_RELAY_TOKEN and PROBE_RUNNER_TOKEN must each be at least 24 characters")
    certificate_authority()
    proxy = ThreadingHTTPServer(("0.0.0.0", PROXY_PORT), ProxyHandler)
    proxy.daemon_threads = True
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    socks = _SocksServer(("0.0.0.0", SOCKS_PORT), SocksHandler)
    threading.Thread(target=socks.serve_forever, daemon=True).start()
    relay = ThreadingHTTPServer(("0.0.0.0", RELAY_PORT), RelayHandler)
    relay.daemon_threads = True
    relay.serve_forever()


if __name__ == "__main__":
    main()
