"""Shared test fixtures/config for the backend test suite.

Sets the minimum environment required to import `app.*` modules. `SECRET_KEY`
has no default in `app.core.config.Settings`, so it must be present before any
module that imports `settings` is loaded.
"""

import os

os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
# Most pipeline tests pin the crawl/first-pass/enrichment/fireteam order. The
# once-per-target exposure check (on by default in production) sits between
# first pass and enrichment; test_exposure_check.py turns it on where tested.
os.environ.setdefault("AGENT_EXPOSURE_CHECK", "false")
# Per-call llm_usage rows are written by a background thread to the app DB;
# tests that cover the write path turn it on against their own sqlite engine.
os.environ.setdefault("LLM_USAGE_LOG_ENABLED", "false")
# Notification channel emission writes delivery rows from a background pool;
# tests that cover it switch it on explicitly (test_notification_channels.py).
os.environ.setdefault("NOTIFICATION_CHANNELS_ENABLED", "false")
# Event triggers match every emitted event on a background pool against the
# app DB; test_run_triggers.py drives matching directly.
os.environ.setdefault("AGENT_RUN_TRIGGERS_ENABLED", "false")
# The run queue admission worker (f4a); test_run_queue.py drives admission directly.
os.environ.setdefault("AGENT_RUN_QUEUE_WORKER", "false")
# Control-plane state stays process-local unless a test builds its own
# coordinators (test_coordination.py), even when REDIS_URL is set in the env.
os.environ.setdefault("COORDINATION_BACKEND", "memory")
# s3: agent runs are held to the organization's scope (on by default in
# production). Most agent tests set an organization context without modelling
# its assets; test_s3_agent_target_scope.py turns the check on where tested.
os.environ.setdefault("AGENT_RUN_ORG_SCOPE", "false")
# m3: the startup re-check of scan schedules; test_m3_schedule_scope.py drives it.
os.environ.setdefault("SCAN_SCHEDULE_SCOPE_STARTUP_CHECK", "false")
os.environ.setdefault("LEGACY_DISCOVERY_SCOPE_STARTUP_CHECK", "false")
# q4: the startup scan of stored secrets is exercised by its own tests.
os.environ.setdefault("STARTUP_SECRET_CHECK", "false")
# s4: the default service hosts ("db", "neo4j") are compose names. Code that
# reaches for them in a test (a real SessionLocal, the Neo4j driver) would
# look the names up: the network guard refuses that for Python lookups and
# cannot see libpq's. Point them at a closed loopback port: refused at once.
os.environ.setdefault("DATABASE_URL", "postgresql://asm_user:asm_password@127.0.0.1:1/asm_db")
os.environ.setdefault("NEO4J_URI", "bolt://127.0.0.1:1")


import sys as _sys

import pytest as _pytest


_kill_switch_factory = None


@_pytest.fixture(autouse=True)
def _kill_switch_off_the_app_database(tmp_path_factory):
    """Point the emergency-stop reads at a local, empty table.

    Any test that runs a specialist or a gate with an organization set reads
    the kill switch. Without this it opened the app database (host "db"),
    which does not exist here: the name lookup could take longer than the
    test's own timeouts on a loaded machine. Tests of the kill switch itself
    still set ``kill_switch._session`` with monkeypatch.
    """
    global _kill_switch_factory
    try:
        from app.services.agent import kill_switch
    except Exception:  # harness-only runs without the backend importable
        yield
        return
    if _kill_switch_factory is None:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        from app.models.sandbox_control import AgentEmergencyStop

        path = tmp_path_factory.mktemp("kill_switch") / "kill_switch.db"
        engine = create_engine(f"sqlite:///{path}", connect_args={"check_same_thread": False,
                                                                  "timeout": 30})
        AgentEmergencyStop.__table__.create(engine, checkfirst=True)
        _kill_switch_factory = sessionmaker(bind=engine)
    previous = kill_switch._session
    kill_switch._session = _kill_switch_factory
    kill_switch._cache.clear()
    try:
        yield
    finally:
        kill_switch._session = previous
        kill_switch._cache.clear()


@_pytest.fixture(autouse=True)
def _reset_agent_tenant_context():
    """Start each test without a tenant or ledger run left behind by an earlier test.

    Sync tests share one context, so a ``set_tenant_context`` call in one test
    would otherwise make later tests in the same worker run real per-user
    permission checks against the app database.
    """
    tools = _sys.modules.get("app.services.agent.tools")
    if tools is not None:
        for name in ("current_user_id", "current_organization_id", "current_session_id", "current_seed_target"):
            var = getattr(tools, name, None)
            if var is not None:
                var.set(None)
    for module, names in (("app.services.agent.write_ledger", ("current_write_run",)),
                          ("app.services.agent.action_ledger", ("active_run_id",))):
        mod = _sys.modules.get(module)
        for name in names:
            var = getattr(mod, name, None) if mod is not None else None
            if var is not None:
                var.set(None)
    yield


# ---------------------------------------------------------------------------
# r1: no test reaches the network
# ---------------------------------------------------------------------------
#
# Each test process gets a refusing proxy on loopback. The proxy variables
# (HTTP(S)_PROXY, ALL_PROXY, both cases) and the JVM proxy properties point
# at it, so any client or subprocess (curl, Go scanners, java, httpx/requests
# with trust_env) that would have gone through the machine's outbound proxy
# lands there instead and is refused. In-process TCP connections (and UDP
# datagrams) to a non-loopback address are refused at the socket. Either
# fails the test that was running. A test that truly needs the network says
# so with ``@pytest.mark.allow_network``. s4: lookups of non-loopback names
# (getaddrinfo, gethostbyname[_ex], gethostbyaddr) are refused and fail the
# test the same way.

import socket as _socket
import threading as _threading
from types import SimpleNamespace

_net_violations: list = []
_net_lock = _threading.Lock()
_net_state = {"test": None, "allowed": False}
_LOOPBACK_NAMES = {"localhost", "ip6-localhost", "ip6-loopback"}


def _net_record(kind: str, detail: str) -> None:
    with _net_lock:
        _net_violations.append((_net_state["test"], kind, detail[:300]))


def _is_loopback(address) -> bool:
    import ipaddress

    if not isinstance(address, tuple) or not address:
        return True  # AF_UNIX paths and the like
    host = str(address[0]).split("%", 1)[0].strip("[]").lower()
    if host in _LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # a name: it would be resolved and reached off-box
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return ip.is_loopback


_net_proxy = {"port": None}


def _proxy_client_stack(address) -> None:
    """An in-process client dialled the guard proxy: keep where from, so the
    failure names the code (the proxy itself sees only the request line)."""
    if (isinstance(address, tuple) and len(address) >= 2 and address[1] == _net_proxy["port"]
            and str(address[0]) in ("127.0.0.1", "localhost")):
        import traceback

        frames = [f for f in traceback.extract_stack()[:-2]
                  if "/site-packages/" not in f.filename and "/lib/python3" not in f.filename]
        where = " <- ".join(f"{f.filename.rsplit('/', 1)[-1]}:{f.lineno}" for f in frames[-6:][::-1])
        _net_record("proxy-client", f"thread={_threading.current_thread().name} {where}")


def _guarded(real, kind):
    def method(self, address, *args):
        _proxy_client_stack(address)
        if (self.family in (_socket.AF_INET, _socket.AF_INET6) and not _net_state["allowed"]
                and not _is_loopback(address)):
            # A UDP connect() sends nothing (it only picks a route); sending does.
            if not (kind == "connect" and self.type & _socket.SOCK_DGRAM):
                _net_record(kind, f"{address!r}")
                raise OSError(101, f"blocked by the test network guard: {address!r}")
        return real(self, address, *args)
    return method


def _guard_sendto(real):
    def sendto(self, data, *args):
        address = args[-1] if args else None
        if (address is not None and self.family in (_socket.AF_INET, _socket.AF_INET6)
                and not _net_state["allowed"] and not _is_loopback(address)):
            _net_record("sendto", f"{address!r}")
            raise OSError(101, f"blocked by the test network guard: {address!r}")
        return real(self, data, *args)
    return sendto


# s4: name lookups. A lookup of a non-loopback name is itself a network
# request (and the first half of a connection); it is refused and recorded
# like a connection. Loopback names, literal addresses, this machine's own
# name and the in-process ASGI test client's ``testserver`` are allowed.
_DNS_ALLOWED = set(_LOOPBACK_NAMES) | {"testserver", "testclient"}


def _dns_allowed(host) -> bool:
    import ipaddress

    if host is None:
        return True
    if isinstance(host, (bytes, bytearray)):
        host = bytes(host).decode("ascii", "replace")
    name = str(host).strip().strip("[]").split("%", 1)[0].lower().rstrip(".")
    if not name or name in _DNS_ALLOWED or name.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True  # a literal address: no lookup (connecting to it is guarded)


def _guard_lookup(real, kind, *, address_only=False):
    def lookup(host, *args, **kwargs):
        if not _net_state["allowed"]:
            if address_only:
                # reverse lookups query DNS for any address except loopback
                blocked = not _is_loopback((host, 0)) and not _dns_allowed_name(host)
            else:
                blocked = not _dns_allowed(host)
            if blocked:
                _net_record(kind, f"{host!r}")
                raise _socket.gaierror(_socket.EAI_NONAME,
                                       f"blocked by the test network guard: lookup of {host!r}")
        return real(host, *args, **kwargs)
    lookup._r1_guard = True
    return lookup


def _dns_allowed_name(host) -> bool:
    name = str(host or "").strip().lower().rstrip(".")
    return name in _DNS_ALLOWED or name.endswith(".localhost")


class _RefusingProxy(_threading.Thread):
    """Answers every proxy request with 403 and records its request line."""

    def __init__(self):
        super().__init__(name="test-network-guard-proxy", daemon=True)
        self.server = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        self.server.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(64)
        self.port = self.server.getsockname()[1]

    def run(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            _threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    @staticmethod
    def _serve(conn):
        try:
            conn.settimeout(5)
            data = b""
            while b"\n" not in data and len(data) < 4096:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                data += chunk
            line = data.split(b"\n", 1)[0].decode("latin-1", "replace").strip()
            if line:
                _net_record("proxy", line)
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "allow_network: the test may reach non-loopback addresses (r1 guard off)")
    if getattr(_socket.socket.connect, "_r1_guard", False):
        return
    proxy = _RefusingProxy()
    proxy.start()
    _net_proxy["port"] = proxy.port
    # Reachable from tests whatever name this conftest was imported under.
    _socket._r1_net_guard = SimpleNamespace(violations=_net_violations, lock=_net_lock,
                                            state=_net_state, port=proxy.port)
    url = f"http://127.0.0.1:{proxy.port}"
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        os.environ[name] = url
        os.environ[name.lower()] = url
    for name in ("NO_PROXY", "no_proxy"):
        os.environ[name] = "localhost,127.0.0.1,::1"
    os.environ["JAVA_TOOL_OPTIONS"] = (
        f"-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort={proxy.port} "
        f"-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort={proxy.port} "
        "-Dhttp.nonProxyHosts=localhost|127.0.0.1")
    for attr, kind in (("connect", "connect"), ("connect_ex", "connect")):
        wrapped = _guarded(getattr(_socket.socket, attr), kind)
        wrapped._r1_guard = True
        setattr(_socket.socket, attr, wrapped)
    _socket.socket.sendto = _guard_sendto(_socket.socket.sendto)
    try:
        _DNS_ALLOWED.add(_socket.gethostname().lower())
    except OSError:
        pass
    for attr in ("getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        setattr(_socket, attr, _guard_lookup(getattr(_socket, attr), "dns"))
    _socket.gethostbyaddr = _guard_lookup(_socket.gethostbyaddr, "dns-reverse", address_only=True)


@_pytest.fixture(autouse=True)
def _no_network(request):
    """Fail a test that tried to reach a non-loopback address (r1)."""
    allowed = request.node.get_closest_marker("allow_network") is not None
    with _net_lock:
        start = len(_net_violations)
    _net_state.update(test=request.node.nodeid, allowed=allowed)
    try:
        yield
    finally:
        _net_state.update(test=None, allowed=False)
        with _net_lock:
            new = _net_violations[start:]
        if any(kind != "proxy-client" for _test, kind, _detail in new) and not allowed:
            lines = "\n".join(f"  {kind}: {detail}" for _test, kind, detail in new[:10])
            _pytest.fail(f"test tried to reach the network (r1 guard):\n{lines}", pytrace=False)
