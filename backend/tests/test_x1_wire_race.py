"""x1: raw wire HTTP, synchronized races, the smuggling probe on the pinned path.

Every server here is on loopback: raw socket servers that record the exact
bytes they receive, a CONNECT proxy, an h2c server, and the class-lab wire
twins (a smuggling front/back pair and a coupon race).
"""

from __future__ import annotations

import asyncio
import json
import socket
import socketserver
import threading
import time
from types import SimpleNamespace

import pytest

from app.services.agent import mutation_leases, race_sync, raw_wire
from app.services.agent.assessment_scope import register_scope
from local_harness.benchmark.class_lab_wire import RaceTwin, SmugglingPair


# --------------------------------------------------------------------- helpers

def _manager(*bases):
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    register_scope(manager, *bases)
    return manager


class _Threading(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class RawServer:
    """Records every connection's bytes; answers each request with a fixed
    response (Content-Length framed) once its head arrives."""

    def __init__(self, response: bytes = b"", per_request: bool = True):
        self.connections = []
        self.response = response or (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                     b"X-Order: a\r\n\r\nok")
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                record = {"bytes": b"", "peer": self.client_address}
                outer.connections.append(record)
                self.request.settimeout(2)
                answered = 0
                try:
                    while True:
                        chunk = self.request.recv(65536)
                        if not chunk:
                            return
                        record["bytes"] += chunk
                        heads = record["bytes"].count(b"\r\n\r\n")
                        while per_request and answered < heads:
                            self.request.sendall(outer.response)
                            answered += 1
                except OSError:
                    return

        self.server = _Threading(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ConnectProxy:
    """A loopback HTTP CONNECT proxy that records the authorities it tunnels to."""

    def __init__(self):
        self.tunnels = []
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                client = self.request
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = client.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                line = data.split(b"\r\n", 1)[0].decode()
                method, authority, _ = line.split(" ", 2)
                outer.tunnels.append(authority)
                host, port = authority.rsplit(":", 1)
                upstream = socket.create_connection((host.strip("[]"), int(port)), timeout=5)
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")

                def pump(src, dst):
                    try:
                        while True:
                            chunk = src.recv(65536)
                            if not chunk:
                                break
                            dst.sendall(chunk)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                t = threading.Thread(target=pump, args=(upstream, client), daemon=True)
                t.start()
                pump(client, upstream)
                t.join(timeout=5)
                upstream.close()

        self.server = _Threading(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _pinner_with(monkeypatch, answers):
    """Make the assessment pinner resolve names from ``answers`` (no DNS)."""
    from app.services.agent.assessment_pinning import assessment_pinner

    calls = []

    def resolver(host, port):
        calls.append(host)
        return list(answers[host])

    monkeypatch.setattr(raw_wire, "_pinner", lambda: assessment_pinner(resolver=resolver))
    return calls


@pytest.fixture
def lab_server():
    server = RawServer()
    yield server
    server.close()


# ------------------------------------------------------- 1. security fix (G1)

@pytest.mark.asyncio
async def test_smuggling_refuses_a_name_that_resolves_to_loopback(monkeypatch, lab_server):
    """The old probe connected to the host name directly; now the pinner
    judges the address and nothing is sent."""
    calls = _pinner_with(monkeypatch, {"rebind.example": ["127.0.0.1"]})
    url = f"http://rebind.example:{lab_server.port}/"
    manager = _manager(url)
    out = json.loads(await manager.test_request_smuggling(url, technique="cl_te", timeout=2))
    assert out["success"] is False and out["error"] == "refused"
    assert "loopback" in out["reason"]
    assert calls == ["rebind.example"]
    assert lab_server.connections == []


@pytest.mark.asyncio
async def test_smuggling_refuses_a_name_that_resolves_to_metadata(monkeypatch, lab_server):
    _pinner_with(monkeypatch, {"meta.example": ["169.254.169.254"]})
    url = "http://meta.example/"
    manager = _manager(url)
    out = json.loads(await manager.test_request_smuggling(url, technique="cl_te", timeout=2))
    assert out["success"] is False and out["error"] == "refused"
    assert "never reachable" in out["reason"] or "metadata" in out["reason"]


@pytest.mark.asyncio
async def test_smuggling_refuses_an_roe_excluded_address(monkeypatch, lab_server):
    from app.services.agent import assessment_pinning

    monkeypatch.setattr(assessment_pinning, "_context", lambda: (7, "s"))
    monkeypatch.setattr(assessment_pinning, "_scope_out", lambda org: ["127.0.0.1"])
    monkeypatch.setattr(assessment_pinning, "prime_roe", lambda org: None)
    manager = _manager(lab_server.base)
    out = json.loads(await manager.test_request_smuggling(lab_server.base, technique="cl_te",
                                                          timeout=2))
    assert out["success"] is False and "Rules of Engagement" in out["reason"]
    assert lab_server.connections == []


@pytest.mark.asyncio
async def test_raw_connection_goes_to_the_judged_address_with_the_name_kept(
        monkeypatch, lab_server):
    calls = _pinner_with(monkeypatch, {"twin.localhost": ["127.0.0.1"]})
    url = f"http://twin.localhost:{lab_server.port}/"
    manager = _manager(url)
    out = await manager.send_raw_http(url=url, method="GET", target="/")
    assert out["success"] is True, out
    assert out["connected_address"] == "127.0.0.1"
    assert calls == ["twin.localhost"]  # resolved once
    sent = lab_server.connections[0]["bytes"]
    assert sent.startswith(b"GET / HTTP/1.1\r\nHost: twin.localhost:")
    from app.services.agent.evidence_store import evidence_store

    record = evidence_store(manager).records.get(out["evidence_ids"][0])
    assert record["kind"] == "http_exchange"
    assert record["payload"]["wire"]["connected_address"] == "127.0.0.1"
    assert record["payload"]["request"]["raw"]["text"].startswith("GET / HTTP/1.1")


@pytest.mark.asyncio
async def test_raw_traffic_uses_the_assessment_proxy(monkeypatch, lab_server, tmp_path):
    proxy = ConnectProxy()
    bundle = tmp_path / "ca.pem"
    bundle.write_text("unused for cleartext targets")
    monkeypatch.setenv("AEGIS_ASSESSMENT_PROXY_URL", proxy.url)
    monkeypatch.setenv("AEGIS_ASSESSMENT_CA_BUNDLE", str(bundle))
    try:
        manager = _manager(lab_server.base)
        out = await manager.send_raw_http(url=lab_server.base + "/", method="GET")
        assert out["success"] is True, out
        assert out["via_proxy"] == "assessment"
        assert proxy.tunnels == [f"127.0.0.1:{lab_server.port}"]
        assert lab_server.connections and lab_server.connections[0]["bytes"].startswith(b"GET /")
    finally:
        proxy.close()


@pytest.mark.asyncio
async def test_a_non_http_upstream_proxy_is_refused_not_bypassed(monkeypatch, lab_server):
    from app.services.agent import traffic_shaping

    monkeypatch.setattr(traffic_shaping, "peek_upstream_proxy", lambda: "socks5://127.0.0.1:1")
    manager = _manager(lab_server.base)
    out = await manager.send_raw_http(url=lab_server.base + "/", method="GET")
    assert out["success"] is False and "CONNECT" in out["reason"]
    assert lab_server.connections == []


@pytest.mark.asyncio
async def test_metadata_literal_refused_on_the_proxy_path_too(monkeypatch, tmp_path):
    proxy = ConnectProxy()
    bundle = tmp_path / "ca.pem"
    bundle.write_text("x")
    monkeypatch.setenv("AEGIS_ASSESSMENT_PROXY_URL", proxy.url)
    monkeypatch.setenv("AEGIS_ASSESSMENT_CA_BUNDLE", str(bundle))
    try:
        url = "http://169.254.169.254/latest/meta-data/"
        manager = _manager(url)
        out = await manager.send_raw_http(url=url, method="GET")
        assert out["success"] is False and proxy.tunnels == []
    finally:
        proxy.close()


@pytest.mark.asyncio
async def test_tls_keeps_sni_on_the_pinned_address(monkeypatch):
    import datetime
    import ssl
    import tempfile

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tls.localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    folder = tempfile.mkdtemp()
    with open(f"{folder}/c.pem", "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(f"{folder}/k.pem", "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{folder}/c.pem", f"{folder}/k.pem")
    snis = []
    ctx.sni_callback = lambda _s, server_name, _c: snis.append(server_name)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(2)
    port = sock.getsockname()[1]

    def serve():
        conn, _ = sock.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls:
            data = b""
            while b"\r\n\r\n" not in data:
                data += tls.recv(4096)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntls")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    _pinner_with(monkeypatch, {"tls.localhost": ["127.0.0.1"]})
    url = f"https://tls.localhost:{port}/"
    manager = _manager(url)
    out = await manager.send_raw_http(url=url, method="GET")
    thread.join(timeout=5)
    sock.close()
    assert out["success"] is True and out["responses"][0]["body_preview"] == "tls"
    assert snis == ["tls.localhost"]


# --------------------------------------------------------- 2. raw wire tool

def test_build_request_keeps_order_case_duplicates_and_chunks():
    target = raw_wire.target_of("http://app.test/x")
    data = raw_wire.build_request({
        "method": "POST", "headers": [["x-B", "2"], ["X-a", "1"], ["Content-Length", "3"],
                                      ["Content-Length", "4"]],
        "chunks": ["abc", "de"], "terminate": False}, target)
    head, _, body = data.partition(b"\r\n\r\n")
    assert head.split(b"\r\n")[1:] == [b"Host: app.test", b"x-B: 2", b"X-a: 1",
                                       b"Content-Length: 3", b"Content-Length: 4",
                                       b"Transfer-Encoding: chunked"]
    assert body == b"3\r\nabc\r\n2\r\nde\r\n"
    flags = raw_wire.framing(data)["flags"]
    assert "content_length_and_transfer_encoding" in flags
    assert "conflicting_content_length" in flags
    bare = raw_wire.build_request({"method": "GET", "line_ending": "\n",
                                   "version": "HTTP/1.0"}, target)
    assert bare == b"GET /x HTTP/1.0\nHost: app.test\n\n"
    assert "bare_lf_line_endings" in raw_wire.framing(bare)["flags"]
    assert raw_wire.framing(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")["ambiguous"] is False
    obf = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n"
    assert "obfuscated_header_name" in raw_wire.framing(obf)["flags"]
    with pytest.raises(raw_wire.WireRefused):
        raw_wire.build_request({"raw": "GET / HTTP/1.1\r\nX: \u2603\r\n\r\n"}, target)


def test_parse_content_length_chunked_head_and_close():
    buf = (b"HTTP/1.1 100 Continue\r\n\r\n"
           b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
           b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"
           b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
    first, at = raw_wire.parse_one(buf, 0)
    assert first["interim"] and first["status"] == 100
    second, at = raw_wire.parse_one(buf, at)
    assert second["body"] == b"hello"
    third, at = raw_wire.parse_one(buf, at)
    assert third["body"] == b"abc" and third["trailers"] == ["X-T: 1"]
    head, at2 = raw_wire.parse_one(buf, at, method="HEAD")
    assert head["body"] == b"" and at2 == len(buf)
    closing = b"HTTP/1.0 200 OK\r\n\r\nuntil close"
    assert raw_wire.parse_one(closing, 0)[0] is None
    done, _ = raw_wire.parse_one(closing, 0, eof=True)
    assert done["body"] == b"until close" and done["read_until_close"]


def test_incomplete_chunked_trailers_keep_the_last_chunk_start():
    buf = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwire\r\n0\r\nX-Partial"
    assert raw_wire.parse_one(buf, 0)[0] is None  # still waiting
    parsed, _ = raw_wire.parse_one(buf, 0, eof=True)
    assert parsed["body"] == b"wire" and parsed["incomplete_trailers"] is True
    head_len = buf.index(b"\r\n\r\n") + 4
    assert parsed["last_chunk_start"] == head_len + len(b"4\r\nwire\r\n")
    bad, _ = raw_wire.parse_one(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", 0)
    assert bad["malformed_chunk"] == "zz"
    cut, _ = raw_wire.parse_one(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nabc", 0, eof=True)
    assert cut["incomplete"] and cut["body"] == b"abc"


@pytest.mark.asyncio
async def test_exact_bytes_reach_the_server_and_pipelined_responses_are_split(lab_server):
    manager = _manager(lab_server.base)
    raw = ("POST / HTTP/1.1\r\nHost: x\r\ncontent-LENGTH: 6\r\nTransfer-Encoding: chunked\r\n"
           "\r\n0\r\n\r\nX")
    out = await manager.send_raw_http(url=lab_server.base + "/",
                                      requests=[{"raw": raw}, {"method": "GET", "target": "/w"}])
    assert out["success"] is True, out
    assert lab_server.connections[0]["bytes"] == raw.encode() + (
        f"GET /w HTTP/1.1\r\nHost: 127.0.0.1:{lab_server.port}\r\n\r\n").encode()
    assert [r["status"] for r in out["responses"]] == [200, 200]
    assert len(out["evidence_ids"]) == 2
    from app.services.agent.evidence_store import evidence_store

    first = evidence_store(manager).records.get(out["evidence_ids"][0])["payload"]
    assert first["wire"]["pipelined"] is True
    assert "content_length_and_transfer_encoding" in first["wire"]["framing"]["flags"]
    assert first["response"]["header_list"][1] == ["X-Order", "a"]


@pytest.mark.asyncio
async def test_credentials_in_raw_bytes_are_not_recorded(lab_server):
    manager = _manager(lab_server.base)
    secret = "s3ss10n-" + "x" * 12
    out = await manager.send_raw_http(
        url=lab_server.base + "/",
        raw=f"GET / HTTP/1.1\r\nHost: a\r\nCookie: sid={secret}\r\n\r\n")
    from app.services.agent.evidence_store import evidence_store

    record = evidence_store(manager).records.get(out["evidence_ids"][0])
    assert secret not in json.dumps(record)


@pytest.mark.asyncio
async def test_write_rules_cover_methods_smuggled_lines_and_ambiguous_framing(lab_server):
    manager = _manager(lab_server.base)
    manager._scoped_policy_applied = True
    manager._scoped_allow_writes = False
    ok = await manager.send_raw_http(url=lab_server.base + "/", method="GET")
    assert ok["success"] is True
    post = await manager.send_raw_http(url=lab_server.base + "/", method="POST", body="a=1")
    assert post["success"] is False and "write permission" in post["reason"]
    ambiguous = await manager.send_raw_http(
        url=lab_server.base + "/",
        raw="GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n")
    assert ambiguous["success"] is False and "ambiguous framing" in ambiguous["reason"]
    delete = await manager.send_raw_http(url=lab_server.base + "/",
                                         raw="DELETE /x HTTP/1.1\r\nHost: a\r\n\r\n")
    assert delete["success"] is False
    assert len(lab_server.connections) == 1  # only the GET was sent


@pytest.mark.asyncio
async def test_out_of_scope_url_and_sequence_cap(lab_server):
    manager = _manager("http://elsewhere.test/")
    out = await manager.send_raw_http(url=lab_server.base + "/", method="GET")
    assert out["success"] is False
    manager = _manager(lab_server.base)
    out = await manager.send_raw_http(url=lab_server.base + "/",
                                      requests=[{"method": "GET"}] * 5)
    assert out["success"] is False and "At most" in out["reason"]
    assert lab_server.connections == []


@pytest.mark.asyncio
async def test_request_ceiling_counts_raw_and_race_requests(lab_server):
    from app.services.agent.request_budget import RequestBudget, current_request_budget

    manager = _manager(lab_server.base)
    token = current_request_budget.set(RequestBudget(limit=3, reserve=0))
    try:
        out = await manager.send_raw_http(url=lab_server.base + "/",
                                          requests=[{"method": "GET"}, {"method": "GET"}])
        assert out["success"] is True
        race = json.loads(await manager.test_race_condition(
            lab_server.base + "/", method="GET", concurrency=4))
        assert race["success"] is False and "request ceiling" in race["reason"]
    finally:
        current_request_budget.reset(token)
    assert len(lab_server.connections) == 1


# ------------------------------------------------------------ 4. leases (G12)

def test_mutation_lease_classification():
    is_mutation = mutation_leases.is_mutation
    assert is_mutation("test_request_smuggling", {"url": "https://a.test"})
    assert is_mutation("scoped_race_assigned", {"coverage_cell_id": "c"})
    assert is_mutation("test_race_condition", {"url": "https://a.test/redeem"})
    assert is_mutation("test_race_condition", {"url": "https://a.test/r", "method": "POST",
                                               "reads": {"url": "https://a.test/b"}})
    assert is_mutation("test_race_condition", {"url": "https://a.test/r",
                                               "reads": {"url": "https://a.test/b",
                                                         "method": "GET"}})
    assert not is_mutation("test_race_condition", {"url": "https://a.test/r", "method": "GET"})
    assert not is_mutation("test_race_condition", {"url": "https://a.test/r", "requests": [
        {"method": "GET", "url": "https://a.test/a"}, {"method": "GET", "url": "https://a.test/b"}]})
    assert not is_mutation("send_raw_http", {"url": "https://a.test/", "method": "GET"})
    assert is_mutation("send_raw_http", {"url": "https://a.test/", "method": "PUT"})
    assert is_mutation("send_raw_http", {"url": "https://a.test/", "raw": (
        "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n")})
    assert is_mutation("send_raw_http", {"url": "https://a.test/", "requests": [
        {"method": "GET"}, {"raw": "POST /x HTTP/1.1\r\nHost: a\r\n\r\n"}]})
    assert is_mutation("send_raw_http", {"url": "https://a.test/", "raw_b64": "%%%"})


def test_smuggling_and_scoped_race_take_the_lease_but_skip_the_baseline_gate():
    manager = SimpleNamespace(_evidence_store=SimpleNamespace(_baseline_hosts=set()))
    assert mutation_leases.baseline_refusal(manager, "test_request_smuggling",
                                            {"url": "https://a.test/"}) is None
    refusal = mutation_leases.baseline_refusal(manager, "test_race_condition",
                                               {"url": "https://a.test/redeem"})
    assert refusal and refusal["error"] == "mutation_baseline_missing"


@pytest.mark.asyncio
async def test_parallel_race_waits_for_the_host_lease():
    mutation_leases.reset()
    order = []

    async def call(name):
        async with mutation_leases.mutation_lease("test_race_condition",
                                                  {"url": "https://lease.test/redeem"},
                                                  wait_seconds=5):
            order.append(f"{name}-in")
            await asyncio.sleep(0.05)
            order.append(f"{name}-out")

    async def run(name):
        await asyncio.create_task(call(name))

    await asyncio.gather(run("a"), run("b"))
    assert order in (["a-in", "a-out", "b-in", "b-out"], ["b-in", "b-out", "a-in", "a-out"])


# -------------------------------------------------------------- 3. races

@pytest.mark.asyncio
async def test_synchronized_burst_overruns_the_racy_coupon_and_not_the_locked_one():
    results = {}
    for vulnerable in (True, False):
        twin = RaceTwin(vulnerable)
        try:
            manager = _manager(twin.base)
            unapproved = json.loads(await manager.test_race_condition(
                twin.base + "/api/redeem", body={"code": "LAB-1"},
                cleanup={"method": "DELETE", "url": twin.base + "/api/redemptions/LAB-1"}))
            assert unapproved["success"] is False and "DELETE" in unapproved["reason"]
            manager._approved_delete_paths = {"/api/redemptions/LAB-1"}
            out = json.loads(await manager.test_race_condition(
                twin.base + "/api/redeem", body={"code": "LAB-1"}, concurrency=8,
                reads={"url": twin.base + "/api/balance", "count": 1}, mode="last_byte_h1",
                cleanup={"method": "DELETE", "url": twin.base + "/api/redemptions/LAB-1"}))
            results[vulnerable] = out
        finally:
            twin.close()
    racy, locked = results[True], results[False]
    assert racy["success"] and racy["synchronization"]["mode"] == "last_byte_h1"
    assert racy["synchronization"]["release_spread_ms"] < 50
    assert racy["write_successes"] >= 2 and racy["race_indicators"]
    assert racy["reads"] == 1 and racy["writes"] == 8
    assert locked["write_successes"] == 1 and not locked["race_indicators"]
    assert locked["status_distribution"] == {"write:200": 1, "write:409": 7, "read:200": 1}
    assert racy["cleanup"]["ok"] is True and locked["cleanup"]["ok"] is True


@pytest.mark.asyncio
async def test_race_records_every_exchange_and_a_receipt_and_ledger(monkeypatch):
    ledger = []
    from app.services.agent import class_proof_common

    monkeypatch.setattr(class_proof_common, "ledger",
                        lambda event, tool, **kw: ledger.append((event, tool, kw)) or True)
    twin = RaceTwin(False)
    try:
        manager = _manager(twin.base)
        out = json.loads(await manager.test_race_condition(
            twin.base + "/api/redeem", requests=[
                {"method": "POST", "url": twin.base + "/api/redeem", "body": {"code": "M-1"}},
                {"method": "POST", "url": twin.base + "/api/redeem", "body": {"code": "M-1"}},
                {"method": "POST", "url": twin.base + "/api/redeem", "body": {"code": "M-1"}},
                {"method": "GET", "url": twin.base + "/api/balance"}]))
    finally:
        twin.close()
    from app.services.agent.evidence_store import evidence_store

    store = evidence_store(manager)
    receipt = store.records.get(out["receipt_id"])
    assert receipt["kind"] == "race_sync_probe"
    payload = receipt["payload"]
    assert payload["synchronized"] is True and payload["writes"] == 3 and payload["reads"] == 1
    assert len(payload["exchange_ids"]) == 4
    for eid in payload["exchange_ids"]:
        row = store.records.get(eid)
        assert row["kind"] == "http_exchange" and row["payload"]["wire"]["race"]["burst_id"]
    assert [event for event, *_ in ledger] == ["race_burst", "race_cleanup"]
    assert "no cleanup request given" in ledger[1][2]["detail"]


@pytest.mark.asyncio
async def test_race_refuses_writes_the_run_keeps_closed_and_other_origins():
    twin = RaceTwin(True)
    try:
        manager = _manager(twin.base)
        manager._scoped_policy_applied = True
        manager._scoped_allow_writes = False
        out = json.loads(await manager.test_race_condition(twin.base + "/api/redeem",
                                                           body={"code": "Z"}))
        assert out["success"] is False and "operator-approved" in out["reason"]
        manager = _manager(twin.base, "http://other.test")
        out = json.loads(await manager.test_race_condition(
            twin.base + "/api/redeem", requests=[
                {"method": "GET", "url": twin.base + "/api/balance"},
                {"method": "GET", "url": "http://other.test/x"}]))
        assert out["success"] is False and "same origin" in out["reason"]
    finally:
        twin.close()


def test_race_slot_bounds():
    with pytest.raises(raw_wire.WireRefused):
        race_sync.build_slots(url="http://a.test/x", requests=[{"method": "GET"}] * 31)
    with pytest.raises(raw_wire.WireRefused):
        race_sync.build_slots(url="http://a.test/x", requests=[{"method": "GET"}])
    slots = race_sync.build_slots(url="http://a.test/x", count=3, body={"a": 1},
                                  reads={"url": "http://a.test/b", "count": 2})
    assert [s.role for s in slots] == ["write"] * 3 + ["read"] * 2
    assert slots[0].h1_bytes().endswith(b'\r\n\r\n{"a": 1}')


class H2Server:
    """A prior-knowledge h2c server that notes which streams ended in each read."""

    def __init__(self):
        import h2.config
        import h2.connection
        import h2.events

        self.batches = []
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                conn = h2.connection.H2Connection(
                    config=h2.config.H2Configuration(client_side=False, header_encoding=None))
                conn.initiate_connection()
                self.request.sendall(conn.data_to_send())
                self.request.settimeout(3)
                paths = {}
                ended_total = 0
                try:
                    while True:
                        data = self.request.recv(65536)
                        if not data:
                            return
                        ended = []
                        for event in conn.receive_data(data):
                            if isinstance(event, h2.events.RequestReceived):
                                paths[event.stream_id] = dict(event.headers).get(b":path")
                            elif isinstance(event, h2.events.StreamEnded):
                                ended.append(event.stream_id)
                        if ended:
                            outer.batches.append(ended)
                            for sid in ended:
                                body = json.dumps({"stream": sid,
                                                   "path": paths[sid].decode()}).encode()
                                conn.send_headers(sid, [(b":status", b"200"),
                                                        (b"content-length", str(len(body)).encode())])
                                conn.send_data(sid, body, end_stream=True)
                            ended_total += len(ended)
                        pending = conn.data_to_send()
                        if pending:
                            self.request.sendall(pending)
                except OSError:
                    return

        self.server = _Threading(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.mark.asyncio
async def test_h2_single_packet_releases_every_stream_in_one_write():
    pytest.importorskip("h2")
    server = H2Server()
    try:
        manager = _manager(server.base)
        out = json.loads(await manager.test_race_condition(
            server.base + "/api/redeem", body={"code": "H2"}, concurrency=6,
            reads={"url": server.base + "/api/balance", "count": 2},
            mode="h2_single_packet"))
    finally:
        server.close()
    assert out["success"] is True, out
    assert out["synchronization"]["mode"] == "h2_single_packet"
    assert out["synchronization"]["single_write"] is True
    assert server.batches == [[1, 3, 5, 7, 9, 11, 13, 15]]  # all END_STREAMs in one read
    paths = sorted(json.loads(r["body"])["path"] for r in out["responses"])
    assert paths == ["/api/balance"] * 2 + ["/api/redeem"] * 6


@pytest.mark.asyncio
async def test_auto_mode_on_cleartext_falls_back_to_last_byte():
    twin = RaceTwin(False)
    try:
        manager = _manager(twin.base)
        out = json.loads(await manager.test_race_condition(
            twin.base + "/api/balance", method="GET", concurrency=3))
    finally:
        twin.close()
    assert out["synchronization"]["mode"] == "last_byte_h1"
    assert "cleartext" in out["synchronization"]["fallback_reason"]


# ------------------------------------------- 5. race cells need a sync receipt

@pytest.mark.asyncio
async def test_race_cell_closes_clean_only_on_a_clean_synchronized_receipt():
    twin = RaceTwin(False)
    try:
        manager = _manager(twin.base)
        plain = await manager.send_raw_http(url=twin.base + "/api/balance", method="GET")
        clean = json.loads(await manager.test_race_condition(
            twin.base + "/api/redeem", body={"code": "CLEAN-1"}, concurrency=4))
    finally:
        twin.close()
    common = dict(path="/api/redeem", method="POST", test_type="race_condition")
    refused = json.loads(await manager.record_surface_coverage(
        status="tested_clean", evidence_id=plain["evidence_ids"][0], **common))
    assert "synchronized race receipt" in refused["error"]
    accepted = json.loads(await manager.record_surface_coverage(
        status="tested_clean", evidence_id=clean["receipt_id"], **common))
    assert "error" not in accepted
    wrong_path = json.loads(await manager.record_surface_coverage(
        status="tested_clean", evidence_id=clean["receipt_id"], path="/api/other",
        method="POST", test_type="race_condition"))
    assert "different path" in wrong_path["error"]


def test_clean_receipt_error_rules():
    ok = {"kind": "race_sync_probe", "target": "http://a.test/r", "payload": {
        "synchronized": True, "mode": "last_byte_h1", "writes": 5, "overrun_signal": False,
        "path": "/r"}}
    assert race_sync.clean_receipt_error(ok, path="/r") is None
    racy = json.loads(json.dumps(ok))
    racy["payload"]["overrun_signal"] = True
    assert "overrun" in race_sync.clean_receipt_error(racy, path="/r")
    unsynced = json.loads(json.dumps(ok))
    unsynced["payload"]["mode"] = "gather"
    assert race_sync.clean_receipt_error(unsynced, path="/r")
    old_scoped = {"kind": "scoped_race_probe", "target": "http://a.test/r",
                  "payload": {"proof_confirmed": False, "probe": {"overrun": False}}}
    assert "predates" in race_sync.clean_receipt_error(old_scoped, path="/r")
    old_scoped["payload"]["sync"] = {"synchronized": True, "mode": "last_byte_h1"}
    assert race_sync.clean_receipt_error(old_scoped, path="/r") is None


def test_flag_off_restores_the_old_closing_rule(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_RACE_REQUIRE_SYNC_RECEIPT", False)
    assert race_sync.require_sync_receipt() is False


@pytest.mark.asyncio
async def test_scoped_race_probe_bursts_are_synchronized_and_recorded():
    from app.services.agent.scoped_assessment.race_probe import probe_race

    twin = RaceTwin(True)
    recorded = []
    try:
        proof = await probe_race(
            twin.base + "/api/redeem", twin.base + "/api/balance",
            twin.base + "/api/redemptions/__PROWL_NONCE__", method="POST", field="code",
            allowed_origin=twin.base, state=None, nonce="abc123", concurrency=6,
            on_exchange=lambda slot, result, index, mode: recorded.append((index, mode)) or
            f"ev{index}")
    finally:
        twin.close()
    assert proof["sync"]["synchronized"] is True and proof["sync"]["mode"] == "last_byte_h1"
    assert proof["proof_confirmed"] is True
    assert proof["burst_evidence_ids"] == [f"ev{i}" for i in range(6)]
    assert {mode for _, mode in recorded} == {"last_byte_h1"}


def test_scoped_race_overrun_proof_needs_synchronized_receipts():
    from app.services.agent.proof_policy import validate_proof

    def payload(burst, sync=True):
        return {"operation": "scoped_race_probe", "test_type": "race_condition",
                "field": "code", "method": "POST", "requests_sent": 12, "concurrency": 10,
                "control": {"canary": "s", "successes": 1, "readback_count": 1,
                            "single_use_enforced": True},
                "probe": {"canary": burst, "successes": 4, "readback_count": 4, "overrun": True},
                "cleanup_confirmed": True, "proof_confirmed": True,
                **({"sync": {"synchronized": True, "mode": "last_byte_h1"}} if sync else {})}

    def record(rid, data, created):
        return {"id": rid, "kind": "scoped_race_probe", "payload": data, "created_at": created,
                "target": "http://a.test/api/redeem", "identity": "anonymous"}

    class Store:
        def __init__(self, *rows):
            self.records = {r["id"]: r for r in rows}

    hunter, verifier = record("h", payload("b1"), 1), record("v", payload("b2"), 2)
    cand = SimpleNamespace(target="http://a.test/api/redeem", evidence_ids=["h"],
                           title="Race condition on coupon redemption", description="",
                           vulnerability_class="race_condition")
    proof = {"kind": "scoped_race_overrun", "hunter_artifact_id": "h", "artifact_id": "v"}
    assert validate_proof(Store(hunter, verifier), cand, proof, ["v"])[0]
    old = record("v", payload("b2", sync=False), 2)
    ok, why = validate_proof(Store(hunter, old), cand, proof, ["v"])
    assert not ok and "synchronized" in why


# ---------------------------------------------------- class-lab smuggling twin

@pytest.mark.asyncio
async def test_smuggling_twin_positive_desyncs_and_negative_does_not():
    verdicts = {}
    for vulnerable in (True, False):
        lab = SmugglingPair(vulnerable)
        try:
            manager = _manager(lab.base)
            started = time.monotonic()
            out = json.loads(await manager.test_request_smuggling(
                lab.base + "/", technique="all" if not vulnerable else "cl_te", timeout=2))
            verdicts[vulnerable] = (out, time.monotonic() - started)
        finally:
            lab.close()
    positive, _ = verdicts[True]
    negative, _ = verdicts[False]
    assert positive["success"] is True
    assert positive["verdict"].startswith("DESYNC SHOWN ON OWN CONNECTION")
    diff = positive["differential"][0]
    assert diff["technique"] == "CL.TE" and diff["witness_status"] == 404
    assert diff["control_witness_status"] == 200 and diff["nonce_quoted"] is True
    assert negative["verdict"] == "Not detected" and negative["differential"] == []
    assert all(f["status"] == 400 for f in negative["findings"])
    # Every probe was recorded on the pinned path.
    assert len(positive["evidence_ids"]) >= 6


@pytest.mark.asyncio
async def test_te_cl_is_skipped_after_a_cl_te_signal():
    lab = SmugglingPair(True)
    try:
        manager = _manager(lab.base)
        out = json.loads(await manager.test_request_smuggling(
            lab.base + "/", technique="all", timeout=2, differential="never"))
    finally:
        lab.close()
    assert not any(f["technique"] == "TE.CL" for f in out["findings"])
    assert any("TE.CL timing probe skipped" in note for note in out["notes"])
    assert out["differential"] == []


# ------------------------------------------------- nearby raw socket / TLS bugs

def _tls_listener(common_name="cert.example", sans=("a.example", "b.example")):
    import datetime
    import ssl
    import tempfile

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(0xABC)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    folder = tempfile.mkdtemp()
    with open(f"{folder}/c.pem", "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(f"{folder}/k.pem", "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{folder}/c.pem", f"{folder}/k.pem")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(4)
    accepted = []

    def serve():
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            accepted.append(1)
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    return sock, accepted


def test_ssl_certificate_extraction_is_pinned_and_parses_unverified_certs():
    from app.services.pinned_transport import Pinner
    from app.services.ssl_certificate_service import SSLCertificateService
    from app.services.target_scope import scope_pinner

    sock, accepted = _tls_listener()
    port = sock.getsockname()[1]
    service = SSLCertificateService(timeout=3)
    try:
        # No scope: nothing is connected.
        assert "Refused" in service.extract_certificate("127.0.0.1", port).error
        # The org scope pinner never lets a scan reach loopback.
        scope = SimpleNamespace(check=lambda target: (True, ""))
        refused = service.extract_certificate("127.0.0.1", port, pinner=scope_pinner(scope))
        assert refused.error and "loopback" in refused.error and not accepted
        # A judged address: the certificate is read although it is not
        # validated (getpeercert() used to return {} and nothing was found).
        info = service.extract_certificate("127.0.0.1", port,
                                           pinner=Pinner(lambda host, ip: None))
        assert info.error is None, info.error
        assert info.common_name == "cert.example"
        assert info.domains_found == ["a.example", "b.example", "cert.example"]
        assert info.is_self_signed is True and info.serial_number == "ABC"
    finally:
        sock.close()


def test_revalidation_tcp_check_connects_only_to_judged_addresses(monkeypatch):
    from app.services import finding_revalidation_service as reval
    from app.services import target_scope
    from app.services.pinned_transport import Pinner

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    port = listener.getsockname()[1]
    try:
        scope = SimpleNamespace(check=lambda target: (True, ""))
        assert reval._tcp_open("127.0.0.1", port, 1.0) is False           # no scope
        assert reval._tcp_open("127.0.0.1", port, 1.0, scope=scope) is False  # loopback
        assert reval._tcp_open("169.254.169.254", 80, 1.0, scope=scope) is False
        monkeypatch.setattr(target_scope, "scope_pinner",
                            lambda scope, label="": Pinner(lambda host, ip: None))
        assert reval._tcp_open("127.0.0.1", port, 1.0, scope=scope) is True
    finally:
        listener.close()


@pytest.mark.asyncio
async def test_a_burst_resolves_its_host_once_and_connects_to_the_judged_address(monkeypatch):
    twin = RaceTwin(False)
    port = twin.server.server_port
    calls = _pinner_with(monkeypatch, {"race.localhost": ["127.0.0.1"]})
    try:
        url = f"http://race.localhost:{port}/api/balance"
        manager = _manager(url)
        out = json.loads(await manager.test_race_condition(url, method="GET", concurrency=6))
    finally:
        twin.close()
    assert out["success"] is True and out["slots"] == 6
    assert calls == ["race.localhost"]
    from app.services.agent.evidence_store import evidence_store

    store = evidence_store(manager)
    for row in out["responses"]:
        payload = store.records.get(row["evidence_id"])["payload"]
        assert payload["wire"]["connected_address"] == "127.0.0.1"
        assert payload["request"]["headers"]["Host"] == f"race.localhost:{port}"
