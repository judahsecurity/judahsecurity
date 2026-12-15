"""``adb`` for sandbox jobs (T57): a pinned client that only talks to the broker.

Installed in the probe-runner image as ``/opt/prowl-adb/bin/adb``; the runner
puts that directory first on PATH for a job that carries an ADB policy and
sets:

* ``PROWL_ADB_ENDPOINT``  ip:port of the registered endpoint
* ``PROWL_ADB_MODE``      ``server`` (an adb server) or ``device`` (adb over TCP)
* ``PROWL_ADB_SERIAL``    the device this job may use
* ``PROBE_SOCKS``         the job's SOCKS5 credential at probe-egress

Every connection goes through SOCKS5 to probe-egress, which recognises the
endpoint and runs the filtering broker (``adb_proto``); the sandbox has no
other route to the device. There is no local adb server and the endpoint
cannot be changed from the command line (``-H``/``-P``/``-L`` and
``ADB_SERVER_SOCKET`` are ignored).

If ``PROWL_ADB_REAL`` names an executable adb client, it is run with
``ADB_SERVER_SOCKET`` pointing at a loopback tunnel that forwards each
connection through the same SOCKS path (server mode only). Otherwise this
built-in client handles: ``devices [-l]``, ``shell CMD``, ``exec-out CMD``,
``install [-r] [-t] [-g] [-d] APK``, ``push LOCAL REMOTE``, ``pull REMOTE
[LOCAL]``, ``logcat`` (``-d`` is forced), ``get-state``, ``get-serialno``,
``wait-for-device`` (pinned to the job's serial), ``forward tcp:L tcp:R``
(server mode: a loopback listener in the job whose connections become
``tcp:R`` device streams through the broker, R in the task's forward_ports),
``version``.
"""

from __future__ import annotations

import importlib.util
import os
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import List, Optional
from urllib.parse import urlsplit


def _proto():
    name = "prowl_adb_proto"
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "adb_proto.py"), "/app/adb_proto.py"):
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location(name, path)
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
            return module
    raise SystemExit("adb: adb_proto.py is missing from the image")


P = _proto()


class AdbError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# connection through the job's SOCKS5 credential
# ---------------------------------------------------------------------------

def socks_connect(socks_url: str, host: str, port: int, timeout: float = 15.0) -> socket.socket:
    parts = urlsplit(socks_url)
    if parts.scheme not in ("socks5", "socks5h") or not parts.hostname:
        raise AdbError("no SOCKS5 proxy for this job (PROBE_SOCKS)")
    sock = socket.create_connection((parts.hostname, parts.port or 1080), timeout=timeout)
    user = (parts.username or "").encode()
    password = (parts.password or "").encode()
    sock.sendall(b"\x05\x01\x02")
    if P.recv_exact(sock, 2) != b"\x05\x02":
        sock.close()
        raise AdbError("SOCKS5 proxy refused username/password authentication")
    sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
    if P.recv_exact(sock, 2)[1] != 0:
        sock.close()
        raise AdbError("SOCKS5 authentication failed (job credential revoked?)")
    try:
        packed = socket.inet_pton(socket.AF_INET, host)
        address = b"\x01" + packed
    except OSError:
        packed = socket.inet_pton(socket.AF_INET6, host)
        address = b"\x04" + packed
    sock.sendall(b"\x05\x01\x00" + address + struct.pack(">H", port))
    reply = P.recv_exact(sock, 4)
    if reply[1] != 0:
        sock.close()
        raise AdbError(f"probe-egress refused the ADB endpoint (SOCKS reply {reply[1]})")
    P.recv_exact(sock, {1: 4, 4: 16}.get(reply[3], 4) + 2)
    sock.settimeout(None)
    return sock


class Config:
    def __init__(self, env=None) -> None:
        env = env if env is not None else os.environ
        endpoint = str(env.get("PROWL_ADB_ENDPOINT") or "")
        host, _, port = endpoint.rpartition(":")
        if not host or not port.isdigit():
            raise AdbError("no Android device endpoint is configured for this job")
        self.host = host.strip("[]")
        self.port = int(port)
        self.mode = str(env.get("PROWL_ADB_MODE") or "server")
        self.serial = str(env.get("PROWL_ADB_SERIAL") or "")
        self.socks = str(env.get("PROBE_SOCKS") or env.get("PROWL_ADB_SOCKS") or "")
        self.real = str(env.get("PROWL_ADB_REAL") or "")

    def connect(self) -> socket.socket:
        return socks_connect(self.socks, self.host, self.port)


# ---------------------------------------------------------------------------
# streams
# ---------------------------------------------------------------------------

class SocketStream:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    def write(self, data: bytes) -> None:
        self.sock.sendall(data)

    def read(self) -> bytes:
        return self.sock.recv(65536)

    def read_exact(self, n: int) -> bytes:
        return P.recv_exact(self.sock, n)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class ServerClient:
    """Smart-socket client for an adb server endpoint."""

    def __init__(self, connect, serial: str) -> None:
        self.connect = connect
        self.serial = serial

    def host(self, request: str) -> bytes:
        sock = self.connect()
        try:
            sock.sendall(P.encode_request(request))
            status, message = P.read_status(sock)
            if status == "FAIL":
                raise AdbError(message.decode("utf-8", "replace"))
            return P.read_request(sock)
        finally:
            sock.close()

    def wait(self, request: str, timeout: float = 120.0) -> None:
        """wait-for-device: two status frames (registered, then online)."""
        sock = self.connect()
        try:
            sock.settimeout(timeout)
            sock.sendall(P.encode_request(request))
            for _ in range(2):
                status, message = P.read_status(sock)
                if status == "FAIL":
                    raise AdbError(message.decode("utf-8", "replace"))
        finally:
            sock.close()

    def open(self, service: str) -> SocketStream:
        if not self.serial:
            raise AdbError("no device serial for this job")
        sock = self.connect()
        try:
            sock.sendall(P.encode_request(f"host:transport:{self.serial}"))
            status, message = P.read_status(sock)
            if status == "FAIL":
                raise AdbError(message.decode("utf-8", "replace"))
            sock.sendall(P.encode_request(service))
            status, message = P.read_status(sock)
            if status == "FAIL":
                raise AdbError(message.decode("utf-8", "replace"))
        except Exception:
            sock.close()
            raise
        return SocketStream(sock)


class TransportStream:
    def __init__(self, client: "DeviceClient", local_id: int, remote_id: int) -> None:
        self.client = client
        self.local_id = local_id
        self.remote_id = remote_id
        self.closed = False
        self.buf = b""

    def write(self, data: bytes) -> None:
        step = max(1024, self.client.max_data)
        for i in range(0, len(data), step):
            chunk = data[i:i + step]
            self.client.send(P.A_WRTE, self.local_id, self.remote_id, chunk)
            self.client.wait_okay(self)

    def read(self) -> bytes:
        if self.buf:
            data, self.buf = self.buf, b""
            return data
        if self.closed:
            return b""
        return self.client.next_data(self)

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            if self.closed:
                raise AdbError("stream closed")
            self.buf += self.client.next_data(self)
            if self.closed and len(self.buf) < n:
                raise AdbError("stream closed")
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            try:
                self.client.send(P.A_CLSE, self.local_id, self.remote_id)
            except OSError:
                pass


class DeviceClient:
    """Transport-protocol client for a device's adb over TCP (one stream at a time)."""

    VERSION = 0x01000001

    def __init__(self, connect) -> None:
        self.sock = connect()
        self.max_data = 4096
        self.next_id = 1
        self.send(P.A_CNXN, self.VERSION, 256 * 1024, b"host::\x00")
        command, arg0, arg1, payload = P.read_message(self.sock)
        if command == P.A_AUTH:
            raise AdbError("the device requires ADB key authentication, which this client does not "
                           "do; register the adb server the device is attached to (mode server)")
        if command != P.A_CNXN:
            raise AdbError("device did not answer CNXN")
        self.max_data = min(arg1 or 4096, 256 * 1024)

    def send(self, command: int, arg0: int, arg1: int, payload: bytes = b"") -> None:
        self.sock.sendall(P.pack_message(command, arg0, arg1, payload))

    def open(self, service: str) -> TransportStream:
        local = self.next_id
        self.next_id += 1
        self.send(P.A_OPEN, local, 0, service.encode() + b"\x00")
        while True:
            command, arg0, arg1, _payload = P.read_message(self.sock)
            if arg1 != local:
                continue
            if command == P.A_OKAY:
                return TransportStream(self, local, arg0)
            if command == P.A_CLSE:
                raise AdbError(f"device or broker refused service: {service[:80]}")

    def wait_okay(self, stream: TransportStream) -> None:
        while True:
            command, _arg0, arg1, payload = P.read_message(self.sock)
            if arg1 != stream.local_id:
                continue
            if command == P.A_OKAY:
                return
            if command == P.A_WRTE:
                stream.buf += payload
                self.send(P.A_OKAY, stream.local_id, stream.remote_id)
            elif command == P.A_CLSE:
                stream.closed = True
                raise AdbError("stream closed by the device or the broker")

    def next_data(self, stream: TransportStream) -> bytes:
        while True:
            command, _arg0, arg1, payload = P.read_message(self.sock)
            if arg1 != stream.local_id:
                continue
            if command == P.A_WRTE:
                self.send(P.A_OKAY, stream.local_id, stream.remote_id)
                return payload
            if command == P.A_CLSE:
                stream.closed = True
                return b""


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def _drain(stream, out) -> None:
    while True:
        data = stream.read()
        if not data:
            return
        out.write(data)
        out.flush()


def _sync_status(stream) -> None:
    try:
        head = stream.read_exact(8)
    except (P.ProtocolError, OSError):
        raise AdbError("sync stream closed (refused by the broker?)") from None
    if head[:4] == b"OKAY":
        return
    if head[:4] == b"FAIL":
        size = struct.unpack("<I", head[4:])[0]
        raise AdbError(stream.read_exact(size).decode("utf-8", "replace"))
    raise AdbError("unexpected sync reply")


def push(opener, local: str, remote: str, out) -> None:
    with open(local, "rb") as handle:
        data = handle.read()
    mode = os.stat(local).st_mode & 0o777
    stream = opener("sync:")
    try:
        _push_body(stream, remote, mode, data)
    except OSError:
        raise AdbError("sync stream closed (refused by the broker?)") from None
    finally:
        stream.close()
    out.write(f"{local}: 1 file pushed, {len(data)} bytes\n".encode())


def _push_body(stream, remote: str, mode: int, data: bytes) -> None:
    spec = f"{remote},{0o100000 | mode}".encode()
    stream.write(b"SEND" + struct.pack("<I", len(spec)) + spec)
    for i in range(0, len(data), 64 * 1024):
        chunk = data[i:i + 64 * 1024]
        stream.write(b"DATA" + struct.pack("<I", len(chunk)) + chunk)
    stream.write(b"DONE" + struct.pack("<I", int(time.time())))
    _sync_status(stream)
    stream.write(b"QUIT" + struct.pack("<I", 0))


def pull(opener, remote: str, local: str, out, limit: int = 512 * 1024 * 1024) -> None:
    stream = opener("sync:")
    total = 0
    try:
        path = remote.encode()
        stream.write(b"RECV" + struct.pack("<I", len(path)) + path)
        with open(local, "wb") as handle:
            while True:
                head = stream.read_exact(8)
                ident, size = head[:4], struct.unpack("<I", head[4:])[0]
                if ident == b"DONE":
                    break
                if ident == b"FAIL":
                    raise AdbError(stream.read_exact(size).decode("utf-8", "replace"))
                if ident != b"DATA" or size > P.MAX_SYNC_DATA:
                    raise AdbError("unexpected sync reply")
                total += size
                if total > limit:
                    raise AdbError("pulled file exceeds the size cap")
                handle.write(stream.read_exact(size))
        stream.write(b"QUIT" + struct.pack("<I", 0))
    finally:
        stream.close()
    out.write(f"{remote}: 1 file pulled, {total} bytes\n".encode())


def install(opener, apk: str, flags: List[str], out) -> int:
    size = os.path.getsize(apk)
    stream = opener("exec:cmd package install -S %d%s" % (size, "".join(" " + f for f in flags)))
    try:
        with open(apk, "rb") as handle:
            while True:
                chunk = handle.read(64 * 1024)
                if not chunk:
                    break
                stream.write(chunk)
        result = b""
        while True:
            data = stream.read()
            if not data:
                break
            result += data
    finally:
        stream.close()
    out.write(result)
    return 0 if b"Success" in result else 1


INSTALL_FLAGS = {"-r", "-t", "-g", "-d"}


# s2: ``adb forward tcp:LOCAL tcp:REMOTE`` (server mode). The adb server's own
# forward setup is refused by the broker (it would listen on the server's
# host). Instead this client listens on the job's loopback and opens, per
# accepted connection, a ``tcp:REMOTE`` device stream through the broker,
# which allows it only for ports in the task's forward_ports (e.g. 27042 for
# frida-server). The listener runs in a background child until the job ends
# (the runner reaps a finished job's leftovers).

def _tcp_spec(spec: str) -> int:
    kind, _, port = spec.partition(":")
    if kind != "tcp" or not port.isdigit() or not 0 <= int(port) < 65536:
        raise AdbError(f"only tcp:<port> forwards are supported (got {spec[:40]!r})")
    return int(port)


def _splice(a: socket.socket, b: socket.socket) -> None:
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for sock in (src, dst):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    t = threading.Thread(target=pump, args=(b, a), daemon=True)
    t.start()
    pump(a, b)
    t.join()
    for sock in (a, b):
        sock.close()


def serve_forward(listener: socket.socket, opener, remote: int, err=None,
                  max_connections: int = 0) -> None:
    """Accept on ``listener``; each connection becomes a tcp:<remote> device stream."""
    served = 0
    while not max_connections or served < max_connections:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        served += 1
        try:
            stream = opener(f"tcp:{remote}")
        except (AdbError, P.ProtocolError, OSError) as exc:
            if err is not None:
                err.write(f"adb: forward to tcp:{remote} refused: {exc}\n")
                err.flush()
            conn.close()
            continue
        threading.Thread(target=_splice, args=(conn, stream.sock), daemon=True).start()


def forward(opener, local_spec: str, remote_spec: str, out, err, *, background: bool = True) -> int:
    local, remote = _tcp_spec(local_spec), _tcp_spec(remote_spec)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", local))  # loopback of the job only
    listener.listen(16)
    port = listener.getsockname()[1]
    out.write(f"{port}\n".encode())
    out.flush()
    if not background:
        serve_forward(listener, opener, remote, err)
        return 0
    if os.fork() != 0:
        listener.close()
        return 0
    # Child: let go of the job's output pipes, then serve until killed.
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    try:
        serve_forward(listener, opener, remote)
    finally:
        os._exit(0)


def parse_args(argv: List[str]) -> List[str]:
    """Drop global options; -s must name the job's serial (checked by the caller)."""
    args: List[str] = []
    i = 0
    serial = None
    while i < len(argv):
        arg = argv[i]
        if arg == "-s" and i + 1 < len(argv):
            serial = argv[i + 1]
            i += 2
            continue
        if arg in ("-H", "-P", "-L") and i + 1 < len(argv):
            i += 2  # the endpoint is fixed by the job
            continue
        if arg in ("-d", "-e") and not args:
            i += 1
            continue
        args.append(arg)
        i += 1
    if serial is not None:
        args = ["--serial=" + serial] + args
    return args


def main(argv: Optional[List[str]] = None, env=None, out=None, err=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    out = out or sys.stdout.buffer
    err = err or sys.stderr
    try:
        cfg = Config(env)
    except AdbError as exc:
        err.write(f"adb: {exc}\n")
        return 1
    args = parse_args(argv)
    if args and args[0].startswith("--serial="):
        wanted = args.pop(0).split("=", 1)[1]
        if cfg.serial and wanted != cfg.serial:
            err.write(f"adb: device '{wanted}' is not allowed for this job (use {cfg.serial})\n")
            return 1
    if not args:
        err.write("adb: no command\n")
        return 1
    if cfg.real and os.access(cfg.real, os.X_OK) and cfg.mode == "server":
        return run_real(cfg, argv)
    cmd, rest = args[0], args[1:]
    try:
        if cmd == "version":
            out.write(b"Prowl sandbox adb client (broker-filtered)\n")
            return 0
        if cfg.mode == "server":
            client = ServerClient(cfg.connect, cfg.serial)
            opener = client.open
            if cmd == "devices":
                request = "host:devices-l" if "-l" in rest else "host:devices"
                out.write(b"List of devices attached\n" + client.host(request) + b"\n")
                return 0
            if cmd in ("get-state", "get-serialno", "get-devpath"):
                out.write(client.host(f"host-serial:{cfg.serial}:{cmd}") + b"\n")
                return 0
            if cmd in P.WAIT_FOR_SUBCOMMANDS:
                client.wait(f"host-serial:{cfg.serial}:{cmd}")
                return 0
            if cmd == "forward":
                if len(rest) != 2 or rest[0].startswith("--"):
                    err.write("adb: only 'forward tcp:LOCAL tcp:REMOTE' is supported in the sandbox\n")
                    return 1
                return forward(client.open, rest[0], rest[1], out, err)
        else:
            device = DeviceClient(cfg.connect)
            opener = device.open
            if cmd == "devices":
                out.write(f"List of devices attached\n{cfg.host}:{cfg.port}\tdevice\n".encode())
                return 0
            if cmd == "get-state":
                out.write(b"device\n")
                return 0
            if cmd in P.WAIT_FOR_SUBCOMMANDS:
                return 0  # the CNXN handshake above succeeded: the device is online
        if cmd in ("shell", "exec-out", "logcat"):
            if cmd == "logcat":
                command = " ".join(["logcat"] + (["-d"] if "-d" not in rest else []) + rest)
                service = "shell:" + command
            else:
                command = " ".join(rest)
                if not command.strip():
                    err.write("adb: interactive shells are not available in the sandbox\n")
                    return 1
                service = ("shell:" if cmd == "shell" else "exec:") + command
            stream = opener(service)
            try:
                _drain(stream, out)
            finally:
                stream.close()
            return 0
        if cmd == "install":
            flags = [a for a in rest if a in INSTALL_FLAGS]
            paths = [a for a in rest if a not in INSTALL_FLAGS]
            if len(paths) != 1 or not paths[0].endswith(".apk"):
                err.write("adb: install takes one .apk file\n")
                return 1
            return install(opener, paths[0], flags, out)
        if cmd == "push" and len(rest) == 2:
            push(opener, rest[0], rest[1], out)
            return 0
        if cmd == "pull" and rest:
            remote = rest[0]
            local = rest[1] if len(rest) > 1 else os.path.basename(remote.rstrip("/")) or "pulled"
            pull(opener, remote, local, out)
            return 0
        err.write(f"adb: '{shlex.join(args)[:120]}' is not supported in the sandbox\n")
        return 1
    except (AdbError, P.ProtocolError, OSError) as exc:
        err.write(f"adb: {exc}\n")
        return 1


# ---------------------------------------------------------------------------
# real adb client behind a loopback tunnel (server mode)
# ---------------------------------------------------------------------------

def _tunnel(cfg: Config) -> int:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)

    def pump(a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
                upstream = cfg.connect()
            except (OSError, AdbError):
                try:
                    conn.close()
                except Exception:
                    pass
                continue
            threading.Thread(target=pump, args=(conn, upstream), daemon=True).start()
            threading.Thread(target=pump, args=(upstream, conn), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


def run_real(cfg: Config, argv: List[str]) -> int:
    port = _tunnel(cfg)
    env = {k: v for k, v in os.environ.items() if k not in ("ADB_SERVER_SOCKET", "ANDROID_SERIAL")}
    env["ADB_SERVER_SOCKET"] = f"tcp:127.0.0.1:{port}"
    env["ANDROID_SERIAL"] = cfg.serial
    clean: List[str] = []
    skip = False
    for arg in argv:
        if skip:
            skip = False
            continue
        if arg in ("-H", "-P", "-L"):
            skip = True  # the endpoint is fixed by the job
            continue
        clean.append(arg)
    return subprocess.call([cfg.real, *clean], env=env)  # noqa: S603 - pinned client path


if __name__ == "__main__":
    sys.exit(main())
