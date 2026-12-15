"""T57: ADB protocol parser, filtering broker, sandbox shim and probe-egress wiring.

No real device: a fake adb server (smart-socket protocol) and a fake device
(transport protocol) run on loopback; the broker sits between them and the
client, over socketpairs or the real probe-egress SOCKS listener.
"""

import importlib.util
import io
import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load(name, alias):
    if alias in sys.modules:
        return sys.modules[alias]
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


P = _load("adb_proto", "prowl_adb_proto")
shim = _load("adb_shim", "prowl_adb_shim_t")
egress = _load("egress", "probe_egress_adb_t")
runner = _load("runner", "probe_runner_adb_t")

SERIAL = "emulator-5554"
CMD = "pm list packages"


def _policy(**over):
    raw = {"endpoint": "127.0.0.1:5037", "mode": "server", "serials": [SERIAL], "serial": SERIAL,
           "commands": [CMD], "allow_loopback": True}
    raw.update(over)
    return P.parse_policy(raw)


# ---------------------------------------------------------------------------
# fakes
# ---------------------------------------------------------------------------

class FakeServer:
    """A minimal adb server: answers host requests and a few device services."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.requests = []
        self.pushed = {}
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            req = P.read_request(conn).decode()
            self.requests.append(req)
            if req == "host:version":
                conn.sendall(P.okay(b"0029"))
            elif req.startswith("host:devices"):
                conn.sendall(P.okay(f"{SERIAL}\tdevice\nother-device\tdevice\n".encode()))
            elif ":wait-for-" in req:
                # s2: registered, then (after wait_delay) online or failed.
                conn.sendall(b"OKAY")
                time.sleep(getattr(self, "wait_delay", 0))
                if getattr(self, "wait_fail", ""):
                    conn.sendall(P.fail(self.wait_fail))
                else:
                    conn.sendall(b"OKAY")
            elif req.startswith("host-serial:"):
                conn.sendall(P.okay(b"device"))
            elif req.startswith(("host:transport:", "host:tport:serial:")):
                conn.sendall(b"OKAY" + (b"\x01" + b"\x00" * 7 if "tport" in req else b""))
                service = P.read_request(conn).decode()
                self.requests.append(service)
                conn.sendall(b"OKAY")
                self._service(conn, service)
            else:
                conn.sendall(P.fail("unknown"))
        except (P.ProtocolError, OSError):
            pass
        finally:
            conn.close()

    def _service(self, conn, service):
        if service.startswith("exec:cmd package install -S "):
            size = int(service.split("-S ")[1].split()[0])
            P.recv_exact(conn, size)
            conn.sendall(b"Success\n")
        elif service.startswith(("shell:", "exec:")):
            conn.sendall(f"ran:{service.split(':', 1)[1]}\n".encode())
        elif service == "sync:":
            self._sync(conn)

    def _sync(self, conn):
        while True:
            head = P.recv_exact(conn, 8)
            ident, n = head[:4], struct.unpack("<I", head[4:])[0]
            if ident == b"QUIT":
                return
            path = P.recv_exact(conn, n).decode()
            if ident == b"SEND":
                data = b""
                while True:
                    h = P.recv_exact(conn, 8)
                    if h[:4] == b"DONE":
                        break
                    data += P.recv_exact(conn, struct.unpack("<I", h[4:])[0])
                self.pushed[path.rsplit(",", 1)[0]] = data
                conn.sendall(b"OKAY" + b"\x00" * 4)
            elif ident == b"RECV":
                body = b"file:" + path.encode()
                conn.sendall(b"DATA" + struct.pack("<I", len(body)) + body + b"DONE" + b"\x00" * 4)

    def close(self):
        self.sock.close()


class FakeDevice:
    """A device speaking the adb transport protocol (no auth)."""

    def __init__(self, auth=False):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.opened = []
        self.auth = auth
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        next_id = 100
        try:
            cmd, *_ = P.read_message(conn)
            assert cmd == P.A_CNXN
            if self.auth:
                conn.sendall(P.pack_message(P.A_AUTH, 1, 0, b"x" * 20))
                return
            conn.sendall(P.pack_message(P.A_CNXN, 0x01000001, 4096, b"device::ro.product.name=fake;"))
            while True:
                cmd, a0, a1, payload = P.read_message(conn)
                if cmd == P.A_OPEN:
                    service = payload.rstrip(b"\x00").decode()
                    self.opened.append(service)
                    remote = next_id
                    next_id += 1
                    conn.sendall(P.pack_message(P.A_OKAY, remote, a0))
                    if service.startswith("shell:"):
                        conn.sendall(P.pack_message(P.A_WRTE, remote, a0, f"dev:{service[6:]}".encode()))
                        P.read_message(conn)  # OKAY
                        conn.sendall(P.pack_message(P.A_CLSE, remote, a0))
                elif cmd == P.A_WRTE:
                    conn.sendall(P.pack_message(P.A_OKAY, a1, a0))
                elif cmd == P.A_CLSE:
                    continue
        except (P.ProtocolError, OSError, AssertionError):
            pass
        finally:
            conn.close()

    def close(self):
        self.sock.close()


def _broker_pair(policy, endpoint_port, decisions):
    """Client socket whose other end is served by the broker."""
    client, broker_side = socket.socketpair()

    def connect():
        return socket.create_connection(("127.0.0.1", endpoint_port), timeout=5)

    threading.Thread(target=P.relay, args=(broker_side, connect, policy, P.Recorder(decisions)),
                     kwargs={"idle": 5}, daemon=True).start()
    client.settimeout(5)
    return client


@pytest.fixture
def server():
    srv = FakeServer()
    yield srv
    srv.close()


# ---------------------------------------------------------------------------
# parser and policy
# ---------------------------------------------------------------------------

def test_framing_roundtrip():
    a, b = socket.socketpair()
    a.sendall(P.encode_request("host:version") + P.fail("nope"))
    assert P.read_request(b) == b"host:version"
    assert P.read_status(b) == ("FAIL", b"nope")
    a.sendall(b"0zzz")
    with pytest.raises(P.ProtocolError):
        P.read_request(b)
    msg = P.pack_message(P.A_OPEN, 1, 0, b"shell:id\x00")
    messages, rest = P.parse_messages(msg + msg[:10])
    assert messages == [(P.A_OPEN, 1, 0, b"shell:id\x00")] and rest == msg[:10]
    with pytest.raises(P.ProtocolError):
        P.parse_messages(b"\x00" * 24)
    a.close(), b.close()


@pytest.mark.parametrize("raw,error", [
    ({"endpoint": "169.254.169.254:5037", "serials": ["a"]}, "metadata"),
    ({"endpoint": "127.0.0.1:5037", "serials": ["a"]}, "loopback"),
    ({"endpoint": "0.0.0.0:5037", "serials": ["a"]}, "unspecified"),
    ({"endpoint": "169.254.1.1:5555", "mode": "device"}, "link-local"),
    ({"endpoint": "10.0.0.5", "serials": ["a"]}, "ip:port"),
    ({"endpoint": "adb.example:5037", "serials": ["a"]}, "not an IP"),
    ({"endpoint": "10.0.0.5:5037"}, "at least one allowed serial"),
    ({"endpoint": "10.0.0.5:5037", "serials": ["a b"]}, "invalid device serial"),
    ({"endpoint": "10.0.0.5:5037", "serials": ["a"], "serial": "b"}, "not one of"),
    ({"endpoint": "10.0.0.5:5037", "serials": ["a"], "mode": "x"}, "mode"),
    ({"endpoint": "10.0.0.5:5037", "serials": ["a"], "push_prefixes": ["/data/../"]}, "push"),
])
def test_policy_validation(raw, error):
    with pytest.raises(P.PolicyError, match=error):
        P.parse_policy(raw)


def test_policy_refuses_proxy_ports_on_loopback():
    with pytest.raises(P.PolicyError, match="port of this proxy"):
        P.parse_policy({"endpoint": "127.0.0.1:9000", "serials": ["a"], "allow_loopback": True},
                       refuse_ports=(9000,))
    assert P.parse_policy({"endpoint": "10.1.2.3:5555", "mode": "device"}).mode == "device"


@pytest.mark.parametrize("request_,allowed,reason", [
    ("host:version", True, ""),
    ("host:devices-l", True, ""),
    ("host:kill", False, "kill-server"),
    (f"host:transport:{SERIAL}", True, ""),
    (f"host:tport:serial:{SERIAL}", True, ""),
    ("host:transport:other-device", False, "not allowed for this task"),
    ("host:transport-any", False, "by serial"),
    ("host:tport:any", False, "by serial"),
    ("host:transport-id:3", False, "by serial"),
    (f"host-serial:{SERIAL}:get-state", True, ""),
    ("host-serial:other:get-state", False, "not allowed"),
    (f"host-serial:{SERIAL}:forward:tcp:1234;tcp:27042", False, "forward"),
    (f"host-serial:{SERIAL}:killforward-all", False, "forward"),
    ("host:connect:10.9.9.9:5555", False, "not allowed"),
    ("host:disconnect:", False, "not allowed"),
    ("host:pair:123456:10.0.0.1:4444", False, "not allowed"),
    ("host:track-devices", False, "not allowed"),
])
def test_host_requests(request_, allowed, reason):
    decision = P.classify_host_request(request_, _policy())
    assert decision.allowed is allowed
    assert reason in decision.reason


@pytest.mark.parametrize("service,allowed,reason", [
    (f"shell:{CMD}", True, ""),
    (f"shell,v2,TERM=xterm,raw:{CMD}", True, ""),
    (f"exec:{CMD}", True, ""),
    ("shell:id", False, "interception gate"),
    ("shell:", False, "interactive"),
    ("shell,v2,pty:", False, "interactive"),
    ("shell:reboot", False, "reboot"),
    ("shell:ls; reboot", False, "reboot"),
    ("shell:setprop service.adb.tcp.port 5555", False, "TCP"),
    ("shell:stop adbd", False, "adbd"),
    ("reboot:", False, "reboot"),
    ("reboot:bootloader", False, "reboot"),
    ("tcpip:5555", False, "tcpip"),
    ("usb:", False, "usb"),
    ("root:", False, "root"),
    ("unroot:", False, "unroot"),
    ("remount:", False, "remount"),
    ("disable-verity:", False, "disable-verity"),
    ("reverse:forward:tcp:8080;tcp:8080", False, "reverse"),
    ("backup:-all", False, "backup"),
    ("jdwp:1234", False, "jdwp"),
    ("shell:pm install /data/local/tmp/a.apk", False, "installs are not allowed"),
    ("exec:cmd package install -S 100", False, "installs are not allowed"),
    ("abb_exec:package\x00install\x00-S\x00100", False, "installs are not allowed"),
    ("abb_exec:package\x00list\x00packages", False, "abb"),
    ("sync:", True, ""),
    ("framebuffer:", True, ""),
    ("tcp:27042", False, "forward policy"),
    ("localabstract:frida", False, "forward policy"),
    ("weird:thing", False, "not allowed"),
])
def test_device_services(service, allowed, reason):
    decision = P.classify_service(service, _policy())
    assert decision.allowed is allowed, decision.reason
    assert reason in decision.reason


def test_install_and_forward_when_the_task_allows():
    policy = _policy(allow_install=True, forward_ports=[27042])
    assert P.classify_service("exec:cmd package install -S 100 -r", policy).kind == "install"
    assert P.classify_service("abb_exec:package\x00install-create", policy).allowed
    assert P.classify_service("shell:pm install-commit 12", policy).allowed
    assert P.classify_service("tcp:27042", policy).allowed
    assert not P.classify_service("tcp:22", policy).allowed
    # An install-allowed task still cannot reboot through a shell.
    assert not P.classify_service("shell:pm install x.apk && reboot", policy).allowed


def test_sync_filter_allows_pulls_and_bounded_pushes():
    policy = _policy()
    f = P.SyncFilter(policy)
    path = b"/data/local/tmp/x.bin,33188"
    stream = (b"RECV" + struct.pack("<I", 7) + b"/etc/hosts"[:7]
              + b"SEND" + struct.pack("<I", len(path)) + path
              + b"DATA" + struct.pack("<I", 5) + b"hello" + b"DONE" + struct.pack("<I", 0)
              + b"QUIT" + struct.pack("<I", 0))
    for i in range(0, len(stream), 3):  # byte-wise arrival
        assert f.feed(stream[i:i + 3]) == ""
    assert f.pushes == ["/data/local/tmp/x.bin"] and f.pulls == ["/etc/ho"]
    bad = P.SyncFilter(policy)
    target = b"/system/bin/sh,33261"
    assert "outside" in bad.feed(b"SEND" + struct.pack("<I", len(target)) + target)
    dots = P.SyncFilter(policy)
    sneaky = b"/data/local/tmp/../../system/x,1"
    assert ".." in dots.feed(b"SEND" + struct.pack("<I", len(sneaky)) + sneaky)
    v2 = P.SyncFilter(policy)
    p2 = b"/sdcard/a"
    assert v2.feed(b"SND2" + struct.pack("<I", len(p2)) + p2 + b"SND2" + b"\x00" * 8
                   + b"DATA" + struct.pack("<I", 1) + b"z" + b"DONE" + b"\x00" * 4) == ""
    assert "unknown" in P.SyncFilter(policy).feed(b"XXXX" + b"\x00" * 4)


def test_devices_filter():
    out = P.filter_devices(b"emulator-5554\tdevice product:x\nother\tdevice\n", ["emulator-5554"])
    assert out == b"emulator-5554\tdevice product:x\n"


# ---------------------------------------------------------------------------
# broker, server mode
# ---------------------------------------------------------------------------

def test_broker_relays_allowed_shell_and_filters_devices(server):
    decisions = []
    client = _broker_pair(_policy(), server.port, decisions)
    client.sendall(P.encode_request(f"host:transport:{SERIAL}"))
    assert P.recv_exact(client, 4) == b"OKAY"
    client.sendall(P.encode_request(f"shell:{CMD}"))
    assert P.recv_exact(client, 4) == b"OKAY"
    assert client.recv(100) == f"ran:{CMD}\n".encode()
    client.close()

    client = _broker_pair(_policy(), server.port, decisions)
    client.sendall(P.encode_request("host:devices"))
    status, _ = P.read_status(client)
    assert status == "OKAY" and P.read_request(client) == f"{SERIAL}\tdevice\n".encode()
    assert [d["decision"] for d in decisions] == ["allow_adb", "allow_adb", "allow_adb"]


def test_refused_requests_never_reach_the_endpoint(server):
    decisions = []
    for first in ("host:kill", "host:transport:other-device", "host:connect:1.2.3.4:5555",
                  f"host-serial:{SERIAL}:forward:tcp:1;tcp:2"):
        client = _broker_pair(_policy(), server.port, decisions)
        client.sendall(P.encode_request(first))
        status, message = P.read_status(client)
        assert status == "FAIL" and message.startswith(b"prowl-adb:")
        client.close()
    time.sleep(0.1)
    assert server.requests == []
    assert all(d["decision"] == "deny_adb" for d in decisions) and len(decisions) == 4


def test_unapproved_service_after_transport_is_refused(server):
    decisions = []
    for service in ("shell:id", "reboot:", "root:", "tcpip:5555", "shell:"):
        client = _broker_pair(_policy(), server.port, decisions)
        client.sendall(P.encode_request(f"host:transport:{SERIAL}"))
        assert P.recv_exact(client, 4) == b"OKAY"
        client.sendall(P.encode_request(service))
        assert P.read_status(client)[0] == "FAIL"
        client.close()
    time.sleep(0.1)
    assert not [r for r in server.requests if not r.startswith("host:transport")]
    denied = [d for d in decisions if d["decision"] == "deny_adb"]
    assert len(denied) == 5 and all(d["serial"] == SERIAL for d in denied)


def test_tport_transport_id_is_relayed(server):
    client = _broker_pair(_policy(), server.port, [])
    client.sendall(P.encode_request(f"host:tport:serial:{SERIAL}"))
    assert P.recv_exact(client, 12) == b"OKAY\x01" + b"\x00" * 7
    client.sendall(P.encode_request(f"exec:{CMD}"))
    assert P.recv_exact(client, 4) == b"OKAY"


def test_list_forward_is_answered_locally(server):
    client = _broker_pair(_policy(), server.port, [])
    client.sendall(P.encode_request("host:list-forward"))
    assert P.read_status(client)[0] == "OKAY" and P.read_request(client) == b""
    assert server.requests == []


def test_sync_push_outside_policy_is_cut(server):
    decisions = []
    client = _broker_pair(_policy(), server.port, decisions)
    client.sendall(P.encode_request(f"host:transport:{SERIAL}"))
    P.recv_exact(client, 4)
    client.sendall(P.encode_request("sync:"))
    assert P.recv_exact(client, 4) == b"OKAY"
    target = b"/system/xbin/su,33261"
    client.sendall(b"SEND" + struct.pack("<I", len(target)) + target)
    assert client.recv(10) == b""  # the broker closed the stream
    assert decisions[-1]["decision"] == "deny_adb" and "outside" in decisions[-1]["reason"]
    assert "/system/xbin/su" not in server.pushed


# ---------------------------------------------------------------------------
# broker, device (transport) mode
# ---------------------------------------------------------------------------

def _transport(client, command, a0, a1, payload=b""):
    client.sendall(P.pack_message(command, a0, a1, payload))


def test_device_mode_filters_open_and_reverse():
    device = FakeDevice()
    decisions = []
    policy = P.parse_policy({"endpoint": f"127.0.0.1:{device.port}", "mode": "device",
                             "commands": [CMD], "allow_loopback": True})
    client = _broker_pair(policy, device.port, decisions)
    _transport(client, P.A_CNXN, 0x01000001, 4096, b"host::\x00")
    assert P.read_message(client)[0] == P.A_CNXN
    # refused: answered with CLSE by the broker, never opened on the device
    _transport(client, P.A_OPEN, 1, 0, b"reboot:\x00")
    assert P.read_message(client)[:3] == (P.A_CLSE, 0, 1)
    _transport(client, P.A_OPEN, 2, 0, b"shell:id\x00")
    assert P.read_message(client)[:3] == (P.A_CLSE, 0, 2)
    # write on a stream that was never allowed
    _transport(client, P.A_WRTE, 2, 7, b"x")
    assert P.read_message(client)[0] == P.A_CLSE
    # allowed command
    _transport(client, P.A_OPEN, 3, 0, f"shell:{CMD}\x00".encode())
    cmd, remote, local, _ = P.read_message(client)
    assert (cmd, local) == (P.A_OKAY, 3)
    cmd, _, _, payload = P.read_message(client)
    assert cmd == P.A_WRTE and payload == f"dev:{CMD}".encode()
    _transport(client, P.A_OKAY, 3, remote)
    assert P.read_message(client)[0] == P.A_CLSE
    # STLS ends the connection
    _transport(client, P.A_STLS, 0x01000000, 0)
    assert client.recv(10) == b""
    assert device.opened == [f"shell:{CMD}"]
    kinds = [(d["decision"], d["request"]) for d in decisions]
    assert ("deny_adb", "reboot:") in kinds and ("deny_adb", "STLS") in kinds
    assert ("allow_adb", f"shell:{CMD}") in kinds
    device.close()


# ---------------------------------------------------------------------------
# sandbox shim against the broker (no SOCKS)
# ---------------------------------------------------------------------------

class _Cfg:
    def __init__(self, policy, port):
        self.policy, self.port_, self.decisions = policy, port, []

    def connect(self):
        return _broker_pair(self.policy, self.port_, self.decisions)


def test_shim_server_mode_commands(server, tmp_path):
    cfg = _Cfg(_policy(allow_install=True), server.port)
    client = shim.ServerClient(cfg.connect, SERIAL)
    assert client.host("host:devices") == f"{SERIAL}\tdevice\n".encode()
    out = io.BytesIO()
    stream = client.open(f"shell:{CMD}")
    shim._drain(stream, out)
    assert out.getvalue() == f"ran:{CMD}\n".encode()
    with pytest.raises(shim.AdbError, match="interception gate"):
        client.open("shell:cat /data/system/users/0/settings_secure.xml")
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK" + b"\x00" * 100)
    assert shim.install(client.open, str(apk), ["-r"], io.BytesIO()) == 0
    local = tmp_path / "f.bin"
    local.write_bytes(b"payload")
    shim.push(client.open, str(local), "/data/local/tmp/f.bin", io.BytesIO())
    assert server.pushed["/data/local/tmp/f.bin"] == b"payload"
    dest = tmp_path / "pulled"
    shim.pull(client.open, "/sdcard/x", str(dest), io.BytesIO())
    assert dest.read_bytes() == b"file:/sdcard/x"
    with pytest.raises(shim.AdbError):
        shim.push(client.open, str(local), "/system/bin/f", io.BytesIO())


def test_shim_main_refuses_foreign_serial_and_interactive(tmp_path):
    env = {"PROWL_ADB_ENDPOINT": "10.0.0.5:5037", "PROWL_ADB_SERIAL": SERIAL,
           "PROBE_SOCKS": "socks5://job:t@127.0.0.1:1"}
    err = io.StringIO()
    assert shim.main(["-s", "other", "shell", "id"], env=env, out=io.BytesIO(), err=err) == 1
    assert "not allowed" in err.getvalue()
    err = io.StringIO()
    assert shim.main(["shell"], env=env, out=io.BytesIO(), err=err) == 1
    assert shim.main(["shell", "id"], env={}, out=io.BytesIO(), err=io.StringIO()) == 1
    assert shim.parse_args(["-H", "evil", "-P", "1", "-s", SERIAL, "shell", "id"]) == \
        [f"--serial={SERIAL}", "shell", "id"]


def test_shim_device_mode_auth_is_reported():
    device = FakeDevice(auth=True)
    with pytest.raises(shim.AdbError, match="key authentication"):
        shim.DeviceClient(lambda: socket.create_connection(("127.0.0.1", device.port), timeout=5))
    device.close()


# ---------------------------------------------------------------------------
# probe-egress: SOCKS CONNECT to the registered endpoint goes to the broker
# ---------------------------------------------------------------------------

def _job(adb=None):
    return {"allowed": ["target.example"], "oob": [], "log": [], "exchanges": [], "recorded_bytes": 0,
            "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None, "max_requests": 100,
            "sent": 0, "job_id": "job-adb-00001", "session_key": "s-adb-00001", "streams": [],
            "udp": {}, "udp_log": [], "udp_count": 0, "adb": adb, "adb_log": []}


@pytest.fixture
def socks_server():
    server = egress._SocksServer(("127.0.0.1", 0), egress.SocksHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


def _register(job):
    token = "tok-" + os.urandom(8).hex()
    with egress._jobs_lock:
        egress._jobs[token] = job
    return token


def test_egress_brokers_the_registered_endpoint_end_to_end(server, socks_server, monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", False)
    policy = _policy(endpoint=f"127.0.0.1:{server.port}")
    job = _job(policy)
    token = _register(job)
    env = {"PROWL_ADB_ENDPOINT": f"127.0.0.1:{server.port}", "PROWL_ADB_MODE": "server",
           "PROWL_ADB_SERIAL": SERIAL, "PROBE_SOCKS": f"socks5://job:{token}@127.0.0.1:{socks_server}"}
    out, err = io.BytesIO(), io.StringIO()
    assert shim.main(["shell", CMD], env=env, out=out, err=err) == 0, err.getvalue()
    assert out.getvalue() == f"ran:{CMD}\n".encode()
    out, err = io.BytesIO(), io.StringIO()
    assert shim.main(["shell", "id"], env=env, out=out, err=err) == 1
    assert "interception gate" in err.getvalue()
    assert shim.main(["devices"], env=env, out=io.BytesIO(), err=io.StringIO()) == 0
    decisions = [d["decision"] for d in job["adb_log"]]
    assert decisions.count("deny_adb") == 1 and decisions.count("allow_adb") >= 3
    assert any(s["port"] == server.port for s in job["streams"])
    assert "shell:id" not in server.requests


def test_egress_refuses_the_endpoint_without_a_policy(server, socks_server, monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", False)
    token = _register(_job(None))
    env = {"PROWL_ADB_ENDPOINT": f"127.0.0.1:{server.port}", "PROWL_ADB_SERIAL": SERIAL,
           "PROBE_SOCKS": f"socks5://job:{token}@127.0.0.1:{socks_server}"}
    err = io.StringIO()
    assert shim.main(["devices"], env=env, out=io.BytesIO(), err=err) == 1
    assert "refused the ADB endpoint" in err.getvalue()
    assert server.requests == []


def test_egress_policy_endpoint_is_exact(server, socks_server):
    other = FakeServer()
    policy = _policy(endpoint=f"127.0.0.1:{server.port}")
    token = _register(_job(policy))
    env = {"PROWL_ADB_ENDPOINT": f"127.0.0.1:{other.port}", "PROWL_ADB_SERIAL": SERIAL,
           "PROBE_SOCKS": f"socks5://job:{token}@127.0.0.1:{socks_server}"}
    assert shim.main(["devices"], env=env, out=io.BytesIO(), err=io.StringIO()) == 1
    assert other.requests == []
    other.close()


def test_runner_exports_the_pinned_shim_env():
    assert runner.parse_adb(None) is None
    adb = runner.parse_adb({"endpoint": "10.0.0.5:5037", "mode": "server", "serial": SERIAL})
    env = runner.adb_job_env(adb, "socks5://job:t@egress:1080")
    assert env["PROWL_ADB_ENDPOINT"] == "10.0.0.5:5037" and env["ANDROID_SERIAL"] == SERIAL
    assert env["PROWL_ADB_SOCKS"].startswith("socks5://")
    for bad in ({"endpoint": "evil.example:5037"}, {"endpoint": "10.0.0.5:5037", "mode": "x"},
                {"endpoint": "10.0.0.5:5037", "serial": "a;b"}):
        with pytest.raises(ValueError):
            runner.parse_adb(bad)
    assert egress.adb_env(_policy()) == {"endpoint": "127.0.0.1:5037", "mode": "server", "serial": SERIAL}


# ---------------------------------------------------------------------------
# s2: wait-for-device
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("request_,allowed,sent,reason", [
    (f"host-serial:{SERIAL}:wait-for-any-device", True, f"host-serial:{SERIAL}:wait-for-any-device", ""),
    (f"host-serial:{SERIAL}:wait-for-usb-device", True, f"host-serial:{SERIAL}:wait-for-usb-device", ""),
    ("host:wait-for-any-device", True, f"host-serial:{SERIAL}:wait-for-any-device", ""),
    ("host:wait-for-local-device", True, f"host-serial:{SERIAL}:wait-for-local-device", ""),
    ("host-serial:other-device:wait-for-any-device", False, "", "not allowed for this task"),
    (f"host-serial:{SERIAL}:wait-for-any-recovery", False, "", "only wait-for-device"),
    ("host:wait-for-any-bootloader", False, "", "only wait-for-device"),
    (f"host-serial:{SERIAL}:wait-for-any-disconnect", False, "", "only wait-for-device"),
    (f"host-serial:{SERIAL}:reboot", False, "", "host-serial reboot is not allowed"),
])
def test_wait_for_requests_are_pinned_to_the_task_serial(request_, allowed, sent, reason):
    decision = P.classify_host_request(request_, _policy())
    assert decision.allowed is allowed, decision.reason
    assert reason in decision.reason
    if allowed:
        assert decision.action == "wait" and decision.upstream == sent
        assert "forward" not in decision.reason


def test_unpinned_wait_needs_a_single_serial():
    several = _policy(serials=[SERIAL, "other-device"], serial="")
    decision = P.classify_host_request("host:wait-for-any-device", several)
    assert not decision.allowed and "-s" in decision.reason
    one = _policy(serials=[SERIAL], serial="")
    assert P.classify_host_request("host:wait-for-any-device", one).upstream == \
        f"host-serial:{SERIAL}:wait-for-any-device"


def _wait_pair(policy, port, decisions, wait_timeout):
    client, broker_side = socket.socketpair()

    def connect():
        return socket.create_connection(("127.0.0.1", port), timeout=5)

    threading.Thread(target=P.relay_server_mode,
                     args=(broker_side, connect, policy, P.Recorder(decisions)),
                     kwargs={"idle": 5, "wait_timeout": wait_timeout}, daemon=True).start()
    client.settimeout(10)
    return client


def test_broker_relays_both_wait_frames_and_rewrites_the_request(server):
    decisions = []
    server.wait_delay = 0.3
    client = _wait_pair(_policy(), server.port, decisions, 5)
    client.sendall(P.encode_request("host:wait-for-any-device"))
    assert P.read_status(client) == ("OKAY", b"")
    assert P.read_status(client) == ("OKAY", b"")
    assert server.requests[-1] == f"host-serial:{SERIAL}:wait-for-any-device"
    assert decisions[-1]["kind"] == "wait" and decisions[-1]["sent"].startswith("host-serial:")
    server.wait_delay, server.wait_fail = 0, "device offline"
    client = _wait_pair(_policy(), server.port, decisions, 5)
    client.sendall(P.encode_request(f"host-serial:{SERIAL}:wait-for-device"))
    assert P.read_status(client) == ("OKAY", b"")
    assert P.read_status(client) == ("FAIL", b"device offline")


def test_broker_bounds_the_wait(server):
    server.wait_delay = 3
    client = _wait_pair(_policy(), server.port, [], 0.3)
    client.sendall(P.encode_request(f"host-serial:{SERIAL}:wait-for-any-device"))
    started = time.monotonic()
    assert P.read_status(client)[0] == "OKAY"
    status, message = P.read_status(client)
    assert status == "FAIL" and b"did not come online" in message
    assert time.monotonic() - started < 2.5
    assert P.WAIT_FOR_DEVICE_SECONDS == 90.0


def test_shim_wait_for_device(server):
    cfg = _Cfg(_policy(), server.port)
    client = shim.ServerClient(cfg.connect, SERIAL)
    client.wait(f"host-serial:{SERIAL}:wait-for-any-device")
    server.wait_fail = "no device"
    with pytest.raises(shim.AdbError, match="no device"):
        client.wait(f"host-serial:{SERIAL}:wait-for-any-device")


def test_shim_forward_reaches_allowed_device_ports_only(server):
    """s2: adb forward tcp:L tcp:R = a job-loopback listener over tcp:R streams."""
    original = server._service

    def service(conn, svc):
        if svc == "tcp:27042":
            conn.sendall(b"frida:" + conn.recv(100))
        else:
            original(conn, svc)

    server._service = service
    cfg = _Cfg(_policy(forward_ports=[27042]), server.port)
    client = shim.ServerClient(cfg.connect, SERIAL)
    out, err = io.BytesIO(), io.StringIO()
    real_socket = socket.socket

    def run():
        shim.forward(client.open, "tcp:0", "tcp:27042", out, err, background=False)

    # Serve in a thread; read the chosen port from the output.
    threading.Thread(target=run, daemon=True).start()
    deadline = time.monotonic() + 5
    while not out.getvalue() and time.monotonic() < deadline:
        time.sleep(0.01)
    port = int(out.getvalue().split()[0])
    conn = real_socket()
    conn.settimeout(5)
    conn.connect(("127.0.0.1", port))
    conn.sendall(b"hello")
    assert conn.recv(100) == b"frida:hello"
    conn.close()
    assert "tcp:27042" in server.requests
    # A port outside forward_ports is refused by the broker, per connection.
    cfg2 = _Cfg(_policy(forward_ports=[]), server.port)
    client2 = shim.ServerClient(cfg2.connect, SERIAL)
    out2, err2 = io.BytesIO(), io.StringIO()
    threading.Thread(target=lambda: shim.forward(client2.open, "tcp:0", "tcp:27042", out2, err2,
                                                 background=False), daemon=True).start()
    while not out2.getvalue() and time.monotonic() < deadline + 5:
        time.sleep(0.01)
    conn = real_socket()
    conn.settimeout(5)
    conn.connect(("127.0.0.1", int(out2.getvalue().split()[0])))
    assert conn.recv(10) == b""  # closed: refused
    for _ in range(100):
        if "forward policy" in err2.getvalue():
            break
        time.sleep(0.02)
    assert "forward policy" in err2.getvalue()
    with pytest.raises(shim.AdbError, match="only tcp"):
        shim.forward(client.open, "localabstract:x", "tcp:1", io.BytesIO(), io.StringIO())
