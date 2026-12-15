"""f1: egress-guard export, feed, refresh sidecar, selftest and report.

The unit tests always run. ``test_guard_in_a_network_namespace_lab`` runs the
real ``deploy/egress-guard/guard.sh`` and ``selftest.sh`` against the kernel:
three network namespaces (source, router with the guard's nftables table,
servers), set up with pyroute2. It needs root, nft, nsenter and pyroute2 and
runs only with PROWL_LIVE_NFT=1; nothing is changed outside the namespaces.
"""

import http.server
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import settings
from app.services.agent import egress_guard_export as guard
from app.services.agent import egress_ledger

ROOT = Path(__file__).resolve().parents[2]
GUARD_DIR = ROOT / "deploy" / "egress-guard"
NFT = shutil.which("nft")


def _resolver(table):
    def resolve(host, _port, type=None):  # noqa: A002
        if host not in table:
            raise socket.gaierror("nope")
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0))
                for a in table[host]]
    return resolve


def test_export_never_allowlists_the_never_list():
    table = {"meta.example.com": ["169.254.169.254"], "azure.example.com": ["168.63.129.16"],
             "cgnat.example.com": ["100.64.3.4"], "app.example.com": ["93.184.216.34", "127.0.0.1"]}
    out = guard.resolve(list(table), allow_private=True, resolver=_resolver(table))
    assert out["hosts"] == {"cgnat.example.com": ["100.64.3.4"], "app.example.com": ["93.184.216.34"]}
    reasons = {u["host"]: u["reason"] for u in out["unresolved"]}
    assert "never-reachable" in reasons["meta.example.com"] and "never-reachable" in reasons["azure.example.com"]
    strict = guard.resolve(["cgnat.example.com"], resolver=_resolver(table))
    assert strict["hosts"] == {} and "non-public" in strict["unresolved"][0]["reason"]


def test_scripts_carry_the_never_sets_counters_and_hashes():
    allowlist = guard.resolve(["app.example.com"], resolver=_resolver({"app.example.com": ["93.184.216.34"]}))
    nft = guard.nft_script(allowlist, source_cidr="172.30.250.7/32", mode="log")
    assert f"# scope-hash: {allowlist['scope_hash']}" in nft and "# mode: log" in nft
    assert "169.254.0.0/16" in nft and "168.63.129.16/32" in nft and "100.100.100.200/32" in nft
    # Never-list drops even in log mode; the deny rule only logs.
    assert 'ip daddr @never4 log prefix "PROWL-EGRESS-NEVER " counter name never drop' in nft
    assert 'log prefix "PROWL-EGRESS-DENY " counter name denied accept' in nft
    assert "ip6 daddr" not in nft.split("chain forward")[1]  # a v4 source matches v4 only
    sets = guard.nft_sets_script(allowlist, key="abc")
    assert sets.splitlines()[1] == f"# scope-hash: {allowlist['scope_hash']}"
    assert "# scope-key: abc" in sets and "flush set inet prowl_egress allow4" in sets
    assert "add element inet prowl_egress allow4 { 93.184.216.34 }" in sets
    assert "allow6 {" not in sets.split("flush set inet prowl_egress allow6")[1]
    ipset = guard.ipset_script(allowlist)
    assert "--match-set prowl_allow-never dst -j DROP" in ipset and "169.254.0.0/16" in ipset
    assert guard.scope_key(["b", "a"]) == guard.scope_key(["a", "b", "a"])


@pytest.mark.skipif(not NFT, reason="nft not installed")
@pytest.mark.parametrize("source", ["172.30.250.7/32", "fd00:30::7/128"])
def test_nft_accepts_the_generated_ruleset(source):
    allowlist = guard.resolve(["a.example.com"], resolver=_resolver(
        {"a.example.com": ["93.184.216.34", "2606:2800:220:1::1"]}))
    done = subprocess.run([NFT, "-c", "-f", "-"], input=guard.nft_script(allowlist, source_cidr=source),
                          capture_output=True, text=True)
    if "Operation not permitted" in done.stderr:
        pytest.skip("nft -c needs CAP_NET_ADMIN")
    assert done.returncode == 0, done.stderr


# -- the feed route -------------------------------------------------------------

@pytest.fixture
def feed(monkeypatch):
    from app.api.routes import sandbox_control
    import app.services.platform_audit as platform_audit

    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    real_resolve = guard.resolve
    table = _resolver({"a.example.com": ["93.184.216.34"], "b.example.com": ["93.184.216.35"]})
    monkeypatch.setattr(guard, "resolve", lambda hosts, **kw: real_resolve(hosts, resolver=table, **kw))
    monkeypatch.setattr(settings, "AGENT_EGRESS_GUARD_FEED_TOKEN", "feed-token-" + "x" * 20)
    sandbox_control._feed_last_hash.clear()
    egress_ledger.reset()
    app = FastAPI()
    app.include_router(sandbox_control.router)
    yield SimpleNamespace(client=TestClient(app), audits=audits,
                          auth={"Authorization": "Bearer feed-token-" + "x" * 20})
    egress_ledger.reset()


def test_feed_needs_its_token_and_covers_every_organization(feed, monkeypatch):
    url = "/admin/sandbox/egress-guard/feed"
    assert feed.client.get(url).status_code == 401
    assert feed.client.get(url, headers={"Authorization": "Bearer wrong"}).status_code == 401
    egress_ledger.note_allowlist("s1", ["a.example.com"])
    egress_ledger.record_denial("s1", "x.test", reason="r", source="scope_guard", organization_id=7)
    egress_ledger.note_allowlist("s2", ["b.example.com"])
    egress_ledger.record_denial("s2", "x.test", reason="r", source="scope_guard", organization_id=8)
    response = feed.client.get(url, headers=feed.auth, params={"source_cidr": "172.30.250.7/32"})
    assert response.status_code == 200
    assert "add element inet prowl_egress allow4 { 93.184.216.34, 93.184.216.35 }" in response.text
    key = response.headers["X-Prowl-Scope-Key"]
    assert f"# scope-key: {key}" in response.text
    src = {"source_cidr": "172.30.250.7/32"}
    body = feed.client.get(url, headers=feed.auth, params={"format": "json", **src}).json()
    assert body["scope"] == ["a.example.com", "b.example.com"] and body["scope_key"] == key
    full = feed.client.get(url, headers=feed.auth, params={"format": "nft", "mode": "log", **src})
    assert "table inet prowl_egress {" in full.text and "# mode: log" in full.text
    # Audited once per enforced change, not per poll.
    assert [a for a, _ in feed.audits].count("sandbox.egress_guard.feed") == 1
    monkeypatch.setattr(settings, "AGENT_EGRESS_GUARD_FEED_TOKEN", "")
    assert feed.client.get(url, headers=feed.auth).status_code == 404
    assert feed.client.get(url, headers={"Authorization": "Bearer "}).status_code == 404


def test_feed_long_poll_returns_on_a_scope_change(feed):
    url = "/admin/sandbox/egress-guard/feed"
    egress_ledger.note_allowlist("s1", ["a.example.com"])
    key = feed.client.get(url, headers=feed.auth).headers["X-Prowl-Scope-Key"]
    started = time.monotonic()
    same = feed.client.get(url, headers=feed.auth, params={"wait_scope": key, "timeout": 2})
    assert time.monotonic() - started >= 1.5 and same.headers["X-Prowl-Scope-Key"] == key
    threading.Timer(1.0, lambda: egress_ledger.note_allowlist("s1", ["a.example.com", "b.example.com"])).start()
    started = time.monotonic()
    changed = feed.client.get(url, headers=feed.auth, params={"wait_scope": key, "timeout": 20})
    assert time.monotonic() - started < 10
    assert changed.headers["X-Prowl-Scope-Key"] != key and "93.184.216.35" in changed.text


def test_admin_export_offers_the_set_refresh(feed):
    from app.api.deps import get_db, require_admin
    from app.api.routes import sandbox_control

    app = feed.client.app
    app.dependency_overrides[require_admin] = lambda: SimpleNamespace(
        id=1, organization_id=7, is_superuser=False, username="admin", email="a@example.com")
    app.dependency_overrides[get_db] = lambda: None
    egress_ledger.note_allowlist("s1", ["a.example.com"])
    egress_ledger.record_denial("s1", "x.test", reason="r", source="scope_guard", organization_id=7)
    response = feed.client.get("/admin/sandbox/egress-guard", params={"format": "nft-sets"})
    assert response.status_code == 200 and "allow4 { 93.184.216.34 }" in response.text
    assert sandbox_control  # route module imported


# -- report.sh ---------------------------------------------------------------------

def test_report_summarises_drops(tmp_path):
    log = tmp_path / "kern.log"
    log.write_text(
        "2026-12-15T10:00:00+0000 host kernel: PROWL-EGRESS-DENY IN=br0 OUT=eth0 SRC=172.30.250.7 "
        "DST=203.0.113.9 LEN=60 PROTO=TCP SPT=40000 DPT=443\n"
        "2026-12-15T10:00:05+0000 host kernel: PROWL-EGRESS-DENY IN=br0 OUT=eth0 SRC=172.30.250.7 "
        "DST=203.0.113.9 LEN=60 PROTO=TCP SPT=40001 DPT=443\n"
        "2026-12-15T10:01:00+0000 host kernel: PROWL-EGRESS-NEVER IN=br0 OUT=eth0 SRC=172.30.250.7 "
        "DST=169.254.169.254 LEN=60 PROTO=TCP SPT=40002 DPT=80\n"
        "2026-12-15T10:02:00+0000 host kernel: unrelated line\n")
    env = {**os.environ, "NFT": "/nonexistent-nft"}
    text = subprocess.run(["sh", str(GUARD_DIR / "report.sh"), str(log)], capture_output=True, text=True,
                          env=env, check=True).stdout
    assert "3 dropped connection attempts" in text and "203.0.113.9 TCP/443" in text
    assert "first 2026-12-15T10:00:00+0000 host, last 2026-12-15T10:01:00+0000 host" in text.replace("  ", " ")
    import json

    data = json.loads(subprocess.run(["sh", str(GUARD_DIR / "report.sh"), "--json", str(log)],
                                     capture_output=True, text=True, env=env, check=True).stdout)
    assert data["drops"] == 3 and data["by_kind"] == {"DENY": 2, "NEVER": 1}
    assert data["destinations"][0] == {"destination": "203.0.113.9 TCP/443", "drops": 2}
    empty = subprocess.run(["sh", str(GUARD_DIR / "report.sh"), "-"], input="", capture_output=True, text=True,
                           env=env, check=True).stdout
    assert "0 dropped" in empty


def test_scripts_parse():
    for name in ("guard.sh", "selftest.sh", "report.sh"):
        assert subprocess.run(["sh", "-n", str(GUARD_DIR / name)]).returncode == 0, name


# -- live: network-namespace lab ------------------------------------------------------

LIVE = os.environ.get("PROWL_LIVE_NFT") == "1"


class _Feed(http.server.BaseHTTPRequestHandler):
    directory: Path = Path(".")
    token = ""

    def log_message(self, *_a):
        pass

    def do_GET(self):  # noqa: N802
        if self.headers.get("Authorization") != f"Bearer {self.token}":
            self.send_response(401)
            self.end_headers()
            return
        query = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
        name = "full.nft" if query.get("format") == "nft" else "sets.nft"
        deadline = time.monotonic() + float(query.get("timeout") or 0)
        while query.get("wait_scope") and time.monotonic() < deadline:
            text = (self.directory / name).read_text()
            if f"# scope-key: {query['wait_scope']}\n" not in text:
                break
            time.sleep(0.2)
        body = (self.directory / name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.skipif(not LIVE, reason="PROWL_LIVE_NFT=1 runs the namespace lab (root, nft, pyroute2)")
def test_guard_in_a_network_namespace_lab(tmp_path):
    pyroute2 = pytest.importorskip("pyroute2")
    from pyroute2 import IPRoute, NetNS, netns

    names = {k: f"f1{k}{os.getpid() % 10000}" for k in ("c", "r", "s")}
    for n in names.values():
        if n in netns.listnetns():
            netns.remove(n)
        netns.create(n)
    procs = []
    try:
        ipr = IPRoute()
        ipr.link("add", ifname="f1c0", kind="veth", peer="f1c1")
        ipr.link("add", ifname="f1s0", kind="veth", peer="f1s1")
        for ifname, ns in (("f1c0", names["c"]), ("f1c1", names["r"]), ("f1s1", names["r"]), ("f1s0", names["s"])):
            ipr.link("set", index=ipr.link_lookup(ifname=ifname)[0], net_ns_fd=ns)
        ipr.close()

        def setup(ns, addrs, routes):
            with NetNS(ns) as n:
                n.link("set", index=n.link_lookup(ifname="lo")[0], state="up")
                for ifname, addr, plen in addrs:
                    idx = n.link_lookup(ifname=ifname)[0]
                    n.addr("add", index=idx, address=addr, prefixlen=plen)
                    n.link("set", index=idx, state="up")
                for dst, gw in routes:
                    n.route("add", dst=dst, gateway=gw)

        setup(names["c"], [("f1c0", "10.99.1.2", 24)], [("0.0.0.0/0", "10.99.1.1")])
        setup(names["r"], [("f1c1", "10.99.1.1", 24), ("f1s1", "10.99.2.1", 24)],
              [("169.254.169.254/32", "10.99.2.2")])
        setup(names["s"], [("f1s0", "10.99.2.2", 24), ("f1s0", "10.99.2.3", 24), ("lo", "169.254.169.254", 32)],
              [("0.0.0.0/0", "10.99.2.1")])

        def nsrun(ns):
            return ["nsenter", f"--net=/run/netns/{ns}"]

        subprocess.run(nsrun(names["r"]) + ["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"], check=True)
        server = subprocess.Popen(nsrun(names["s"]) + ["python3", "-m", "http.server", "8080", "--bind", "0.0.0.0"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=tmp_path)
        procs.append(server)
        meta = subprocess.Popen(nsrun(names["s"]) + ["python3", "-m", "http.server", "80", "--bind",
                                                     "169.254.169.254"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=tmp_path)
        procs.append(meta)

        # The feed, inside the router namespace (where the guard runs).
        feed_dir = tmp_path / "feed"
        feed_dir.mkdir()
        token = "lab-feed-token-" + "y" * 16
        (tmp_path / "token").write_text(token)

        def publish(addresses, key, broken=False):
            allowlist = {"hosts": {"lab.test": addresses}, "unresolved": [], "generated_at": "lab"}
            allowlist["scope_hash"] = guard.scope_hash(allowlist)
            full = guard.nft_script(allowlist, source_cidr="10.99.1.2/32", mode="enforce")
            (feed_dir / "full.nft").write_text(full.replace("chain forward {", "chain forward {{{") if broken else full)
            (feed_dir / "sets.nft").write_text(guard.nft_sets_script(allowlist, key=key))

        publish(["10.99.2.2"], "k1")
        feed_script = (
            "import http.server, sys, pathlib\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import test_f1_egress_guard as t\n"
            "t._Feed.directory = pathlib.Path(sys.argv[2]); t._Feed.token = sys.argv[3]\n"
            "http.server.ThreadingHTTPServer(('127.0.0.1', 18080), t._Feed).serve_forever()\n")
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(
            [str(ROOT / "backend"), os.environ.get("PYTHONPATH", "")])}
        procs.append(subprocess.Popen(nsrun(names["r"]) + [os.sys.executable, "-c", feed_script,
                                                           str(Path(__file__).parent), str(feed_dir), token],
                                      env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        state = tmp_path / "state"
        genv = {**os.environ, "GUARD_MODE": "enforce", "GUARD_SOURCE_CIDR": "10.99.1.2/32",
                "GUARD_FEED_URL": "http://127.0.0.1:18080/feed", "GUARD_TOKEN_FILE": str(tmp_path / "token"),
                "GUARD_RULES": str(tmp_path / "no-initial-file.nft"), "GUARD_INTERVAL": "5",
                "GUARD_STATE_DIR": str(state)}
        log = open(tmp_path / "guard.log", "w")

        def start_guard():
            proc = subprocess.Popen(nsrun(names["r"]) + ["sh", str(GUARD_DIR / "guard.sh")], env=genv,
                                    stdout=log, stderr=log)
            procs.append(proc)
            return proc

        def wait_status(prefix, seconds=20):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                text = (state / "status").read_text() if (state / "status").exists() else ""
                if prefix in text:
                    return text
                time.sleep(0.3)
            raise AssertionError(f"status never had {prefix!r}: {text!r}\n{(tmp_path / 'guard.log').read_text()}")

        def probe(target, timeout=1.5):
            host, port = target.split(":")
            code = ("import socket,sys\ntry:\n socket.create_connection((sys.argv[1], int(sys.argv[2])), "
                    "timeout=float(sys.argv[3])).close(); print('connected')\n"
                    "except ConnectionRefusedError: print('refused')\n"
                    "except OSError: print('timeout')\n")
            return subprocess.run(nsrun(names["c"]) + ["python3", "-c", code, host, port, str(timeout)],
                                  capture_output=True, text=True).stdout.strip()

        def selftest(inside, outside):
            return subprocess.run(nsrun(names["r"]) + ["sh", str(GUARD_DIR / "selftest.sh"), "--in", inside,
                                                       "--out", outside, "--timeout", "1.5",
                                                       "--exec", " ".join(nsrun(names["c"]))],
                                  capture_output=True, text=True)

        time.sleep(0.5)
        guard_proc = start_guard()
        wait_status("ok enforce")
        result = selftest("10.99.2.2:8080", "10.99.2.3:8080")
        assert result.returncode == 0, result.stdout + result.stderr
        assert "never counter" in result.stdout and "denied counter" in result.stdout

        # Scope change: the long poll returns, the sets are swapped in place.
        publish(["10.99.2.2", "10.99.2.3"], "k2")
        deadline = time.monotonic() + 15
        while probe("10.99.2.3:8080") != "connected" and time.monotonic() < deadline:
            time.sleep(0.5)
        assert probe("10.99.2.3:8080") == "connected"
        assert probe("169.254.169.254:80") == "timeout"
        report = subprocess.run(nsrun(names["r"]) + ["sh", str(GUARD_DIR / "report.sh"), "-"], input="",
                                capture_output=True, text=True).stdout
        assert "nft counters" in report and "never" in report

        # Fail closed: the guard stops (enforce keeps the table), the ruleset
        # disappears, the feed serves a ruleset nft rejects.
        guard_proc.terminate()
        guard_proc.wait(timeout=10)
        subprocess.run(nsrun(names["r"]) + ["nft", "list", "table", "inet", "prowl_egress"], check=True,
                       capture_output=True)
        subprocess.run(nsrun(names["r"]) + ["nft", "flush", "ruleset"], check=True)
        assert probe("10.99.2.2:8080") == "connected"  # no guard at all
        publish(["10.99.2.2"], "k3", broken=True)
        (state / "status").unlink()
        guard_proc = start_guard()
        wait_status("fail-closed")
        assert probe("10.99.2.2:8080") == "timeout" and probe("10.99.2.3:8080") == "timeout"
        # The feed is fixed: the guard reloads the full ruleset by itself.
        publish(["10.99.2.2"], "k4")
        wait_status("ok enforce", seconds=30)
        assert probe("10.99.2.2:8080") == "connected" and probe("10.99.2.3:8080") == "timeout"
        guard_proc.terminate()
        guard_proc.wait(timeout=10)
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
        for n in names.values():
            try:
                netns.remove(n)
            except Exception:
                pass
        assert pyroute2
