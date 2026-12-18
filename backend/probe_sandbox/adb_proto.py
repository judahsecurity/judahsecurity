"""ADB wire protocol: parser, policy and filtering broker (T57). Stdlib only.

Used by probe-egress (the broker) and by the sandbox's ``adb`` shim (the
client side). Two wire formats are handled:

* **Smart-socket protocol** (an adb *server*, normally port 5037): the client
  sends ``<4 hex digits length><request>``; the server answers ``OKAY`` or
  ``FAIL<4 hex length><message>``. Host requests (``host:version``,
  ``host:devices``, ``host:transport:<serial>``, ``host-serial:<s>:...``)
  either answer directly or switch the connection to a device, after which
  one *device service* request (``shell:``, ``exec:``, ``sync:``, ...)
  turns the socket into that service's raw stream.
* **Transport protocol** (a device's adb-over-TCP, normally port 5555):
  24-byte little-endian headers (command, arg0, arg1, length, checksum,
  magic) with ``CNXN`` / ``AUTH`` / ``OPEN`` / ``OKAY`` / ``WRTE`` / ``CLSE``
  messages. Each ``OPEN`` names a device service in its payload.

``Policy`` says what one sandbox job may do on one registered endpoint, and
``classify_host_request`` / ``classify_service`` decide every request. The
broker (``relay_server_mode`` / ``relay_device_mode``) sits between the
sandbox client and the endpoint, forwards only what the policy allows, answers
refusals itself in the protocol's own error form, and reports every decision.

Refused always: foreign serials, ``reboot``, ``tcpip``, ``usb``, ``root`` /
``unroot``, ``remount``, ``disable-verity`` / ``enable-verity``,
``host:kill`` (``kill-server``), connect / disconnect / pair (they make the
server dial elsewhere), server-side ``forward`` and ``reverse`` setup,
``backup`` / ``restore``, ``jdwp``, interactive shells (no command to gate),
TLS upgrade (``STLS``: the stream could no longer be inspected). Refused
unless the job's policy allows it: installs (``allow_install``), device port
streams (``tcp:<port>`` in ``forward_ports``), pushes outside
``push_prefixes``. A ``shell:`` / ``exec:`` / ``abb_exec:`` command must be
one the backend put through the interception gate for this job
(``commands``), compared exactly.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

MAX_REQUEST = 0xFFFF            # 4 hex digits
MAX_TRANSPORT_PAYLOAD = 1 << 20  # adb's own ceiling is 1 MiB (MAX_PAYLOAD)
MAX_SYNC_PATH = 4096
MAX_SYNC_DATA = 64 * 1024
MAX_DECISIONS = 200
SERIAL_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
DEFAULT_PUSH_PREFIXES = ("/data/local/tmp/", "/sdcard/", "/storage/emulated/0/")

# Device services refused whatever the policy says.
DENIED_SERVICE_PREFIXES = (
    "reboot", "tcpip:", "usb:", "root:", "unroot:", "remount:", "disable-verity:",
    "enable-verity:", "reconnect", "backup:", "restore:", "jdwp:", "track-jdwp",
    "track-app", "sideload", "sideload-host:", "reverse:", "dev:", "dev-raw:",
    "localfilesystem:", "localreserved:", "spin", "sink:", "source:",
)
# Shell commands refused whatever the gate said: the same actions as the
# refused services, reached through a shell instead.
_DENIED_COMMANDS = [
    (re.compile(r"(^|[;&|`(\s])(/system/bin/)?reboot(\s|$|;|&|\|)"), "reboot is not allowed"),
    (re.compile(r"(^|[;&|`(\s])(/system/bin/)?svc\s+power\s+(reboot|shutdown)"), "reboot is not allowed"),
    (re.compile(r"setprop\s+(service|persist)\.adb\.tcp\.port"), "switching adbd to TCP is not allowed"),
    (re.compile(r"(^|[;&|`(\s])(stop|start)\s+adbd\b"), "restarting adbd is not allowed"),
    (re.compile(r"setprop\s+ctl\.(re)?(start|stop)\s+adbd"), "restarting adbd is not allowed"),
    (re.compile(r"(^|[;&|`(\s])remount(\s|$)"), "remount is not allowed"),
    (re.compile(r"(^|[;&|`(\s])(disable|enable)-verity\b"), "verity changes are not allowed"),
]
_INSTALL_RE = re.compile(
    r"(^|[;&|`(\s])(pm|cmd\s+package)\s+install(-create|-write|-commit|-multiple|-existing|-abandon)?(\s|$)")


# ---------------------------------------------------------------------------
# policy
# ---------------------------------------------------------------------------

class PolicyError(ValueError):
    pass


def valid_serial(serial: str) -> bool:
    return bool(SERIAL_RE.fullmatch(serial or ""))


def endpoint_address_problem(ip: str, *, allow_loopback: bool = False) -> str:
    """Why an endpoint address may not be used ("" when it may)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "not an IP address"
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    if str(addr) in ("169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200"):
        return "cloud metadata address"
    if addr.is_loopback:
        return "" if allow_loopback else "loopback address (allowed only for a registered lab endpoint)"
    if addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return "unspecified, multicast or reserved address"
    if addr.is_link_local:
        return "link-local address"
    return ""


class Policy:
    """What one sandbox job may do on one ADB endpoint."""

    def __init__(self, *, endpoint: str, mode: str = "server", serials: Optional[List[str]] = None,
                 serial: str = "", commands: Optional[List[str]] = None, allow_install: bool = False,
                 forward_ports: Optional[List[int]] = None,
                 push_prefixes: Optional[List[str]] = None, allow_loopback: bool = False,
                 endpoint_id: Any = None, name: str = "") -> None:
        self.endpoint = endpoint
        self.mode = mode
        self.serials = list(serials or [])
        self.serial = serial
        self.commands = list(commands or [])
        self.allow_install = bool(allow_install)
        self.forward_ports = [int(p) for p in forward_ports or []]
        self.push_prefixes = list(push_prefixes if push_prefixes is not None else DEFAULT_PUSH_PREFIXES)
        self.allow_loopback = bool(allow_loopback)
        self.endpoint_id = endpoint_id
        self.name = name

    @property
    def host(self) -> str:
        return self.endpoint.rsplit(":", 1)[0].strip("[]")

    @property
    def port(self) -> int:
        return int(self.endpoint.rsplit(":", 1)[1])

    def serial_allowed(self, serial: str) -> bool:
        return bool(serial) and serial in self.serials

    def to_dict(self) -> Dict[str, Any]:
        return {"endpoint": self.endpoint, "mode": self.mode, "serials": self.serials,
                "serial": self.serial, "commands": self.commands,
                "allow_install": self.allow_install, "forward_ports": self.forward_ports,
                "push_prefixes": self.push_prefixes, "allow_loopback": self.allow_loopback,
                "endpoint_id": self.endpoint_id, "name": self.name}


def parse_policy(raw: Any, *, refuse_ports: Tuple[int, ...] = ()) -> Optional[Policy]:
    """Validate a job's ``adb`` field (from the backend). None when absent."""
    if raw in (None, "", {}):
        return None
    if not isinstance(raw, dict):
        raise PolicyError("adb policy must be an object")
    endpoint = str(raw.get("endpoint") or "")
    host, sep, port_text = endpoint.rpartition(":")
    host = host.strip("[]")
    if not sep or not port_text.isdigit() or not 0 < int(port_text) < 65536:
        raise PolicyError("adb endpoint must be ip:port")
    allow_loopback = bool(raw.get("allow_loopback"))
    problem = endpoint_address_problem(host, allow_loopback=allow_loopback)
    if problem:
        raise PolicyError(f"adb endpoint refused: {problem}")
    if ipaddress.ip_address(host).is_loopback and int(port_text) in refuse_ports:
        raise PolicyError("adb endpoint refused: a port of this proxy")
    mode = str(raw.get("mode") or "server")
    if mode not in ("server", "device"):
        raise PolicyError("adb mode must be server or device")
    serials = [str(s) for s in raw.get("serials") or []][:64]
    if any(not valid_serial(s) for s in serials):
        raise PolicyError("invalid device serial")
    serial = str(raw.get("serial") or "")
    if serial and serial not in serials:
        raise PolicyError("the job's serial is not one of the endpoint's allowed serials")
    if mode == "server" and not serials:
        raise PolicyError("an adb server endpoint needs at least one allowed serial")
    commands = [str(c) for c in raw.get("commands") or []][:16]
    if any(len(c.encode()) > 8000 or "\x00" in c for c in commands):
        raise PolicyError("invalid approved command")
    ports = []
    for p in raw.get("forward_ports") or []:
        if not str(p).isdigit() or not 0 < int(p) < 65536:
            raise PolicyError("invalid forward port")
        ports.append(int(p))
    prefixes = raw.get("push_prefixes")
    if prefixes is not None:
        prefixes = [str(p) for p in prefixes][:16]
        if any(not p.startswith("/") or not p.endswith("/") or ".." in p for p in prefixes):
            raise PolicyError("push prefixes must be absolute directories ending in /")
    return Policy(endpoint=f"[{host}]:{port_text}" if ":" in host else f"{host}:{port_text}",
                  mode=mode, serials=serials, serial=serial, commands=commands,
                  allow_install=bool(raw.get("allow_install")), forward_ports=ports,
                  push_prefixes=prefixes, allow_loopback=allow_loopback,
                  endpoint_id=raw.get("endpoint_id"), name=str(raw.get("name") or "")[:80])


# ---------------------------------------------------------------------------
# decisions
# ---------------------------------------------------------------------------

class Decision:
    __slots__ = ("allowed", "reason", "kind", "request", "serial", "command", "action", "upstream")

    def __init__(self, allowed: bool, reason: str = "", *, kind: str = "", request: str = "",
                 serial: str = "", command: str = "", action: str = "", upstream: str = "") -> None:
        self.allowed = allowed
        # The request sent to the endpoint when it differs from the client's
        # (s2: an unpinned wait-for rewritten to the task's serial).
        self.upstream = upstream
        self.reason = reason
        self.kind = kind
        self.request = request
        self.serial = serial
        self.command = command
        self.action = action  # host-request handling: transport / devices / list_forward / relay

    def record(self) -> Dict[str, Any]:
        out = {"decision": "allow_adb" if self.allowed else "deny_adb", "kind": self.kind,
               "request": _clip(self.request), "at": round(time.time(), 3)}
        if self.reason:
            out["reason"] = self.reason[:200]
        if self.serial:
            out["serial"] = self.serial
        if self.upstream and self.upstream != self.request:
            out["sent"] = _clip(self.upstream)
        return out


def _clip(text: str, limit: int = 240) -> str:
    text = "".join(ch if ch.isprintable() else "\\x%02x" % ord(ch) for ch in str(text or ""))
    return text if len(text) <= limit else text[:limit] + "..."


def deny(reason: str, **kw: Any) -> Decision:
    return Decision(False, reason, **kw)


def allow(**kw: Any) -> Decision:
    return Decision(True, **kw)


def command_refusal(command: str) -> str:
    """Built-in refusal for a shell command ("" when none applies)."""
    for pattern, reason in _DENIED_COMMANDS:
        if pattern.search(command):
            return reason
    return ""


def is_install_command(command: str) -> bool:
    return bool(_INSTALL_RE.search(command or ""))


def split_shell_service(service: str) -> Optional[Tuple[str, str]]:
    """``shell:cmd`` / ``shell,v2,TERM=x,raw:cmd`` -> ("shell", cmd); also exec/abb."""
    if service.startswith("exec:"):
        return "exec", service[5:]
    if service.startswith("abb_exec:") or service.startswith("abb:"):
        _, _, rest = service.partition(":")
        # abb arguments are NUL separated; "abb_exec:package\0install" runs
        # "cmd package install".
        return "abb", "cmd " + " ".join(rest.split("\x00"))
    match = re.match(r"shell(,[^:]*)?:", service)
    if match:
        return "shell", service[match.end():]
    return None


def classify_service(service: str, policy: Policy, serial: str = "") -> Decision:
    """Decide one device service request (after a transport, or an OPEN)."""
    request = service.rstrip("\x00")
    kw = {"request": request, "serial": serial}
    for prefix in DENIED_SERVICE_PREFIXES:
        if request.startswith(prefix):
            return deny(f"{prefix.rstrip(':')} is not allowed", kind="denied_service", **kw)
    shell = split_shell_service(request)
    if shell is not None:
        kind, command = shell
        command_text = command.strip()
        if not command_text:
            return deny("interactive shells are not allowed (no command to approve)", kind=kind, **kw)
        refusal = command_refusal(command_text)
        if refusal:
            return deny(refusal, kind=kind, command=command_text, **kw)
        if is_install_command(command_text):
            if policy.allow_install:
                return allow(kind="install", command=command_text, **kw)
            return deny("app installs are not allowed for this task", kind="install",
                        command=command_text, **kw)
        if kind == "abb":
            return deny("abb commands other than package install are not allowed", kind=kind, **kw)
        if command in policy.commands or command_text in policy.commands:
            return allow(kind=kind, command=command_text, **kw)
        return deny("command was not approved through the interception gate",
                    kind=kind, command=command_text, **kw)
    if request == "sync:":
        return allow(kind="sync", **kw)
    if request.startswith("framebuffer:"):
        return allow(kind="framebuffer", **kw)
    if request.startswith("tcp:"):
        port = request[4:].split(":")[-1]
        if port.isdigit() and int(port) in policy.forward_ports:
            return allow(kind="forward", **kw)
        return deny("device port is not in the task's forward policy", kind="forward", **kw)
    if request.startswith("localabstract:"):
        return deny("local socket streams are not in the task's forward policy", kind="forward", **kw)
    return deny("device service is not allowed", kind="other", **kw)


_HOST_SERIAL_RE = re.compile(r"host-serial:(.+):([a-z-]+)$")

# s2: ``adb wait-for-device``. The adb client sends
# ``host-serial:<s>:wait-for-<transport>-<state>`` (with -s / ANDROID_SERIAL)
# or ``host:wait-for-<transport>-<state>``. Only the "device" state is
# allowed (recovery / sideload / bootloader / disconnect waits belong to
# reboots, which are refused anyway).
WAIT_FOR_SUBCOMMANDS = ("wait-for-any-device", "wait-for-device", "wait-for-usb-device",
                        "wait-for-local-device")
# How long the broker relays the second status frame of a wait.
WAIT_FOR_DEVICE_SECONDS = 90.0


def wait_serial(policy: Policy) -> str:
    """The serial an unpinned ``host:wait-for-*`` is pinned to ("" when none)."""
    if policy.serial:
        return policy.serial
    return policy.serials[0] if len(policy.serials) == 1 else ""


def classify_host_request(request: str, policy: Policy) -> Decision:
    """Decide the first request on a smart-socket connection."""
    kw = {"request": request}
    if request in ("host:version", "host:features", "host:host-features"):
        return allow(kind="host", action="relay", **kw)
    if request in ("host:devices", "host:devices-l"):
        return allow(kind="host", action="devices", **kw)
    if request == "host:list-forward":
        return allow(kind="host", action="list_forward", **kw)
    if request in ("host:kill", "host:kill-server"):
        return deny("kill-server is not allowed", kind="host", **kw)
    for prefix in ("host:tport:serial:", "host:transport:"):
        if request.startswith(prefix):
            serial = request[len(prefix):]
            if not policy.serial_allowed(serial):
                return deny("device is not allowed for this task", kind="transport", serial=serial, **kw)
            return allow(kind="transport", action="transport", serial=serial, **kw)
    if request.startswith("host:transport") or request.startswith("host:tport:"):
        return deny("select the device by serial (-s); any/usb/local/id transports are not allowed",
                    kind="transport", **kw)
    if request.startswith("host:wait-for-"):
        what = request[len("host:"):]
        if what not in WAIT_FOR_SUBCOMMANDS:
            return deny(f"{what} is not allowed: only wait-for-device (device state) is supported",
                        kind="wait", **kw)
        serial = wait_serial(policy)
        if not serial:
            return deny("wait-for-device needs a device serial (-s): this task allows several",
                        kind="wait", **kw)
        # Pinned to the task's device: never "any device the server knows".
        return allow(kind="wait", action="wait", serial=serial,
                     upstream=f"host-serial:{serial}:{what}", **kw)
    match = _HOST_SERIAL_RE.match(request) or re.match(r"host-serial:(.+?):(forward|killforward|reverse)", request)
    if match:
        serial, what = match.group(1), match.group(2)
        if not policy.serial_allowed(serial):
            return deny("device is not allowed for this task", kind="host", serial=serial, **kw)
        if what in ("features", "get-state", "get-serialno", "get-devpath"):
            return allow(kind="host", action="relay", serial=serial, **kw)
        if what in WAIT_FOR_SUBCOMMANDS:
            return allow(kind="wait", action="wait", serial=serial,
                         upstream=f"host-serial:{serial}:{what}", **kw)
        if what.startswith("wait-for-"):
            return deny(f"{what} is not allowed: only wait-for-device (device state) is supported",
                        kind="wait", serial=serial, **kw)
        if what in ("forward", "killforward", "reverse") or "forward" in what or "reverse" in what:
            return deny(f"{what} is not allowed (forwarding is set up on the remote server)",
                        kind="forward", serial=serial, **kw)
        return deny(f"host-serial {what} is not allowed", kind="host", serial=serial, **kw)
    if "forward" in request or "reverse" in request:
        return deny("forward and reverse setup is outside the task's policy", kind="forward", **kw)
    if request.startswith(("host:connect:", "host:disconnect", "host:pair:", "host:mdns",
                           "host:reconnect", "host:track-devices")):
        return deny("host request is not allowed", kind="host", **kw)
    return deny("host request is not allowed", kind="host", **kw)


# ---------------------------------------------------------------------------
# smart-socket framing
# ---------------------------------------------------------------------------

class ProtocolError(ValueError):
    pass


def recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ProtocolError("connection closed")
        data += chunk
    return data


def encode_request(payload: bytes | str) -> bytes:
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    if len(payload) > MAX_REQUEST:
        raise ProtocolError("request too long")
    return b"%04x" % len(payload) + payload


def read_request(sock: socket.socket) -> bytes:
    head = recv_exact(sock, 4)
    try:
        length = int(head.decode("ascii"), 16)
    except (UnicodeDecodeError, ValueError):
        raise ProtocolError("bad request length") from None
    return recv_exact(sock, length) if length else b""


def okay(payload: Optional[bytes] = None) -> bytes:
    return b"OKAY" if payload is None else b"OKAY" + encode_request(payload)


def fail(message: str) -> bytes:
    return b"FAIL" + encode_request(message.encode("utf-8", "replace")[:MAX_REQUEST])


def read_status(sock: socket.socket) -> Tuple[str, bytes]:
    """OKAY/FAIL; the FAIL message is read too."""
    status = recv_exact(sock, 4).decode("latin-1")
    if status == "FAIL":
        return status, read_request(sock)
    if status != "OKAY":
        raise ProtocolError(f"unexpected status {status!r}")
    return status, b""


def filter_devices(payload: bytes, serials: List[str]) -> bytes:
    lines = payload.decode("utf-8", "replace").splitlines()
    kept = [line for line in lines if line.split() and line.split()[0] in serials]
    return ("".join(line + "\n" for line in kept)).encode()


# ---------------------------------------------------------------------------
# sync stream filter (push targets)
# ---------------------------------------------------------------------------

_SYNC_PATH_IDS = {b"STAT", b"LIST", b"LIS2", b"STA2", b"LST2", b"RECV", b"RCV2", b"SEND", b"SND2"}


class SyncFilter:
    """Incremental parser of the client side of a ``sync:`` stream.

    ``feed`` returns a refusal reason, or "" to forward the bytes. Pushes
    (SEND / SND2) must target one of the policy's prefixes; reads (RECV,
    STAT, LIST) are allowed. Data chunks are skipped without buffering.
    """

    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.buf = b""
        self.state = "req"
        self.skip = 0
        self.pushes: List[str] = []
        self.pulls: List[str] = []

    def _push_ok(self, path: str) -> str:
        norm = re.sub(r"/+", "/", path)
        if ".." in norm.split("/"):
            return "push path must not contain .."
        if any(norm.startswith(prefix) for prefix in self.policy.push_prefixes):
            return ""
        return "push target is outside the allowed directories"

    def feed(self, data: bytes) -> str:
        self.buf += data
        while True:
            if self.skip:
                take = min(self.skip, len(self.buf))
                self.buf = self.buf[take:]
                self.skip -= take
                if self.skip:
                    return ""
            if self.state == "quit":
                return "data after QUIT" if self.buf else ""
            if self.state in ("snd2hdr", "rcv2hdr"):
                need = 12 if self.state == "snd2hdr" else 8
                if len(self.buf) < need:
                    return ""
                self.buf = self.buf[need:]
                self.state = "data" if self.state == "snd2hdr" else "req"
                continue
            if len(self.buf) < 8:
                return ""
            ident, length = self.buf[:4], struct.unpack("<I", self.buf[4:8])[0]
            if self.state == "data":
                if ident == b"DATA":
                    if length > MAX_SYNC_DATA:
                        return "sync data chunk too large"
                    self.buf = self.buf[8:]
                    self.skip = length
                    continue
                if ident == b"DONE":
                    self.buf = self.buf[8:]
                    self.state = "req"
                    continue
                return "unexpected sync message during a push"
            if ident == b"QUIT":
                self.buf = self.buf[8:]
                self.state = "quit"
                continue
            if ident not in _SYNC_PATH_IDS:
                return "unknown sync request"
            if length > MAX_SYNC_PATH:
                return "sync path too long"
            if len(self.buf) < 8 + length:
                return ""
            path = self.buf[8:8 + length].decode("utf-8", "replace")
            self.buf = self.buf[8 + length:]
            if ident == b"SEND":
                path = path.rsplit(",", 1)[0]
            if ident in (b"SEND", b"SND2"):
                reason = self._push_ok(path)
                if reason:
                    return f"{reason}: {_clip(path, 120)}"
                self.pushes.append(path)
                self.state = "data" if ident == b"SEND" else "snd2hdr"
            elif ident in (b"RECV", b"RCV2"):
                self.pulls.append(path)
                if ident == b"RCV2":
                    self.state = "rcv2hdr"


# ---------------------------------------------------------------------------
# broker: smart-socket (adb server) mode
# ---------------------------------------------------------------------------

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


def _pipe(a: socket.socket, b: socket.socket, *, idle: float,
          up_filter: Optional[Callable[[bytes], str]] = None) -> Tuple[int, int, str]:
    """Relay a<->b; ``up_filter`` sees client->endpoint bytes first."""
    up = down = 0
    last = time.monotonic()
    while time.monotonic() - last < idle:
        readable, errored = _poll_ready([a, b], 1.0)
        if errored:
            break
        for sock in readable:
            try:
                data = sock.recv(65536)
            except OSError:
                return up, down, ""
            if not data:
                return up, down, ""
            if sock is a and up_filter is not None:
                reason = up_filter(data)
                if reason:
                    return up, down, reason
            try:
                (b if sock is a else a).sendall(data)
            except OSError:
                return up, down, ""
            if sock is a:
                up += len(data)
            else:
                down += len(data)
            last = time.monotonic()
    return up, down, ""


class Recorder:
    """Bounded list of decisions for one job."""

    def __init__(self, sink: Optional[List[Dict[str, Any]]] = None,
                 on_decision: Optional[Callable[[Decision], None]] = None) -> None:
        self.items: List[Dict[str, Any]] = sink if sink is not None else []
        self.on_decision = on_decision

    def __call__(self, decision: Decision) -> Decision:
        if len(self.items) < MAX_DECISIONS:
            self.items.append(decision.record())
        if self.on_decision is not None:
            self.on_decision(decision)
        return decision


def _relay_status(client: socket.socket, upstream: socket.socket) -> bool:
    """Copy one OKAY or FAIL<len><msg> frame upstream -> client; True on OKAY."""
    status, message = read_status(upstream)
    if status == "FAIL":
        client.sendall(fail(message.decode("utf-8", "replace")))
        return False
    client.sendall(b"OKAY")
    return True


def _relay_wait(client: socket.socket, upstream: socket.socket, wait_timeout: float) -> None:
    """s2: a wait-for-device answers twice: OKAY/FAIL when the server takes
    the wait, then OKAY/FAIL once the device is there. Both frames are
    relayed; nothing else crosses. The second one is bounded: past
    ``wait_timeout`` the broker answers FAIL itself and closes."""
    if not _relay_status(client, upstream):
        return
    upstream.settimeout(max(0.1, wait_timeout))
    try:
        _relay_status(client, upstream)
    except socket.timeout:
        client.sendall(fail(f"prowl-adb: device did not come online within {int(wait_timeout)}s"))


def relay_server_mode(client: socket.socket, connect: Callable[[], socket.socket],
                      policy: Policy, record: Recorder, *, idle: float = 120.0,
                      timeout: float = 15.0,
                      wait_timeout: float = WAIT_FOR_DEVICE_SECONDS) -> Dict[str, int]:
    """Serve one smart-socket connection from the sandbox.

    The upstream connection is opened (``connect``) only once the first
    request is allowed, so a refused request never reaches the endpoint.
    """
    stats = {"up": 0, "down": 0}
    client.settimeout(timeout)
    try:
        request = read_request(client).decode("utf-8", "replace")
    except (ProtocolError, OSError):
        return stats
    decision = record(classify_host_request(request, policy))
    if not decision.allowed:
        client.sendall(fail(f"prowl-adb: {decision.reason}"))
        return stats
    if decision.action == "list_forward":
        client.sendall(okay(b""))
        return stats
    upstream = connect()
    upstream.settimeout(timeout)
    try:
        upstream.sendall(encode_request(decision.upstream or request))
        if decision.action == "wait":
            _relay_wait(client, upstream, wait_timeout)
            return stats
        if decision.action in ("relay", "devices"):
            status, message = read_status(upstream)
            if status == "FAIL":
                client.sendall(fail(message.decode("utf-8", "replace")))
                return stats
            payload = read_request(upstream)
            if decision.action == "devices":
                payload = filter_devices(payload, policy.serials)
            client.sendall(okay(payload))
            stats["down"] += len(payload)
            return stats
        # transport: relay the acknowledgement, then decide the service.
        status, message = read_status(upstream)
        if status == "FAIL":
            client.sendall(fail(message.decode("utf-8", "replace")))
            return stats
        reply = b"OKAY"
        if request.startswith("host:tport:"):
            reply += recv_exact(upstream, 8)  # transport id
        client.sendall(reply)
        service = read_request(client).decode("utf-8", "replace")
        svc = record(classify_service(service, policy, decision.serial))
        if not svc.allowed:
            client.sendall(fail(f"prowl-adb: {svc.reason}"))
            return stats
        upstream.sendall(encode_request(service))
        client.settimeout(None)
        upstream.settimeout(None)
        sync = SyncFilter(policy) if svc.kind == "sync" else None
        up, down, refused = _pipe(client, upstream, idle=idle,
                                  up_filter=sync.feed if sync else None)
        stats["up"] += up
        stats["down"] += down
        if refused:
            record(deny(refused, kind="sync", request="sync:", serial=decision.serial))
        elif sync is not None and (sync.pushes or sync.pulls):
            for path in sync.pushes[:20]:
                record(allow(kind="sync_push", request=f"push {path}", serial=decision.serial))
        return stats
    except (ProtocolError, OSError):
        return stats
    finally:
        try:
            upstream.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# transport protocol (device adb-over-TCP)
# ---------------------------------------------------------------------------

A_SYNC = 0x434E5953
A_CNXN = 0x4E584E43
A_AUTH = 0x48545541
A_OPEN = 0x4E45504F
A_OKAY = 0x59414B4F
A_CLSE = 0x45534C43
A_WRTE = 0x45545257
A_STLS = 0x534C5453
COMMAND_NAMES = {A_SYNC: "SYNC", A_CNXN: "CNXN", A_AUTH: "AUTH", A_OPEN: "OPEN",
                 A_OKAY: "OKAY", A_CLSE: "CLSE", A_WRTE: "WRTE", A_STLS: "STLS"}
HEADER = struct.Struct("<6I")


def pack_message(command: int, arg0: int, arg1: int, payload: bytes = b"") -> bytes:
    checksum = sum(payload) & 0xFFFFFFFF
    return HEADER.pack(command, arg0, arg1, len(payload), checksum, command ^ 0xFFFFFFFF) + payload


def parse_messages(buf: bytes) -> Tuple[List[Tuple[int, int, int, bytes]], bytes]:
    """Complete messages in ``buf`` and the remainder. Raises on a bad header."""
    out = []
    while len(buf) >= HEADER.size:
        command, arg0, arg1, length, _check, magic = HEADER.unpack_from(buf)
        if magic != command ^ 0xFFFFFFFF or command not in COMMAND_NAMES:
            raise ProtocolError("bad adb transport header")
        if length > MAX_TRANSPORT_PAYLOAD:
            raise ProtocolError("adb transport payload too large")
        if len(buf) < HEADER.size + length:
            break
        out.append((command, arg0, arg1, buf[HEADER.size:HEADER.size + length]))
        buf = buf[HEADER.size + length:]
    return out, buf


def read_message(sock: socket.socket) -> Tuple[int, int, int, bytes]:
    header = recv_exact(sock, HEADER.size)
    command, arg0, arg1, length, _check, magic = HEADER.unpack(header)
    if magic != command ^ 0xFFFFFFFF:
        raise ProtocolError("bad adb transport header")
    if length > MAX_TRANSPORT_PAYLOAD:
        raise ProtocolError("adb transport payload too large")
    return command, arg0, arg1, recv_exact(sock, length) if length else b""


def relay_device_mode(client: socket.socket, connect: Callable[[], socket.socket],
                      policy: Policy, record: Recorder, *, idle: float = 120.0) -> Dict[str, int]:
    """Filter one transport-protocol connection (sandbox client <-> device).

    Client -> device: CNXN / AUTH pass; every OPEN is classified (a refused
    one is answered with CLSE and never reaches the device); WRTE is only
    accepted on a stream the broker let open, and sync streams go through
    ``SyncFilter``; STLS ends the connection. Device -> client: the device
    may not open streams towards the sandbox (reverse forwarding), so an
    OPEN from it is answered with CLSE.
    """
    stats = {"up": 0, "down": 0}
    upstream = connect()
    streams: Dict[int, Dict[str, Any]] = {}  # client local id -> {kind, sync}
    pending: Dict[int, Dict[str, Any]] = {}
    up_buf = down_buf = b""
    serial = policy.serial or policy.endpoint
    last = time.monotonic()
    try:
        while time.monotonic() - last < idle:
            readable, errored = _poll_ready([client, upstream], 1.0)
            if errored:
                return stats
            for sock in readable:
                data = sock.recv(65536)
                if not data:
                    return stats
                last = time.monotonic()
                if sock is client:
                    up_buf += data
                    messages, up_buf = parse_messages(up_buf)
                    for command, arg0, arg1, payload in messages:
                        raw = pack_message(command, arg0, arg1, payload)
                        if command in (A_CNXN, A_AUTH):
                            upstream.sendall(raw)
                        elif command == A_STLS:
                            record(deny("TLS on the adb transport is not allowed (it could not be "
                                        "inspected)", kind="transport", request="STLS", serial=serial))
                            return stats
                        elif command == A_OPEN:
                            service = payload.rstrip(b"\x00").decode("utf-8", "replace")
                            decision = record(classify_service(service, policy, serial))
                            if not decision.allowed:
                                client.sendall(pack_message(A_CLSE, 0, arg0))
                                continue
                            pending[arg0] = {"kind": decision.kind,
                                             "sync": SyncFilter(policy) if decision.kind == "sync" else None}
                            upstream.sendall(raw)
                        elif command == A_WRTE:
                            stream = streams.get(arg0)
                            if stream is None:
                                record(deny("write on a stream the broker did not open",
                                            kind="transport", request="WRTE", serial=serial))
                                client.sendall(pack_message(A_CLSE, 0, arg0))
                                continue
                            if stream["sync"] is not None:
                                reason = stream["sync"].feed(payload)
                                if reason:
                                    record(deny(reason, kind="sync", request="sync:", serial=serial))
                                    client.sendall(pack_message(A_CLSE, arg1, arg0))
                                    upstream.sendall(pack_message(A_CLSE, arg0, arg1))
                                    streams.pop(arg0, None)
                                    continue
                            upstream.sendall(raw)
                            stats["up"] += len(payload)
                        elif command in (A_OKAY, A_CLSE):
                            if command == A_CLSE:
                                streams.pop(arg0, None)
                                pending.pop(arg0, None)
                            upstream.sendall(raw)
                        else:
                            record(deny(f"{COMMAND_NAMES.get(command, 'unknown')} message is not allowed",
                                        kind="transport", request=COMMAND_NAMES.get(command, "?"),
                                        serial=serial))
                            return stats
                else:
                    down_buf += data
                    messages, down_buf = parse_messages(down_buf)
                    for command, arg0, arg1, payload in messages:
                        if command == A_OPEN:
                            record(deny("the device may not open streams to the sandbox (reverse)",
                                        kind="forward", request="device OPEN", serial=serial))
                            upstream.sendall(pack_message(A_CLSE, 0, arg0))
                            continue
                        if command == A_STLS:
                            record(deny("TLS on the adb transport is not allowed", kind="transport",
                                        request="device STLS", serial=serial))
                            return stats
                        if command == A_OKAY and arg1 in pending:
                            streams[arg1] = pending.pop(arg1)
                        elif command == A_CLSE:
                            pending.pop(arg1, None)
                            streams.pop(arg1, None)
                        elif command == A_WRTE:
                            stats["down"] += len(payload)
                        client.sendall(pack_message(command, arg0, arg1, payload))
        return stats
    except (ProtocolError, OSError):
        return stats
    finally:
        try:
            upstream.close()
        except OSError:
            pass


def relay(client: socket.socket, connect: Callable[[], socket.socket], policy: Policy,
          record: Recorder, **kw: Any) -> Dict[str, int]:
    if policy.mode == "device":
        return relay_device_mode(client, connect, policy, record, **kw)
    return relay_server_mode(client, connect, policy, record, **kw)
