"""f7: sandbox WebSocket frames (T14) and raw TCP capture blobs (T11) become traffic."""

from __future__ import annotations

import base64
import importlib.util
import socket
import sys
import threading
from pathlib import Path

import pytest

from app.models.user import UserRole
from app.services.agent import sandbox_streams
from app.services.agent import traffic_workbench as tw
from app.services.agent.evidence_store import evidence_store

_spec = importlib.util.spec_from_file_location(
    "agent_traffic_t_helpers_f7", Path(__file__).with_name("test_agent_traffic.py"))
helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(helpers)
ORG, SID = helpers.ORG, helpers.SID

_EGRESS = Path(__file__).resolve().parents[1] / "probe_sandbox" / "egress.py"
_espec = importlib.util.spec_from_file_location("probe_egress_f7_t", _EGRESS)
egress = importlib.util.module_from_spec(_espec)
sys.modules["probe_egress_f7_t"] = egress
_espec.loader.exec_module(egress)


@pytest.fixture
def env(monkeypatch, tmp_path):
    return helpers.env.__wrapped__(monkeypatch, tmp_path)


def _relay_ws_record():
    secret = "Bearer " + "q" * 24
    return {
        "url": "wss://app.example.com/live", "status": 101,
        "request_headers": {"Host": "app.example.com", "Authorization": secret},
        "response_headers": {"Upgrade": "websocket"},
        "frames": [
            {"direction": "received", "opcode": 1, "type": "text", "size": 5, "payload": "hello",
             "t_ms": 1, "at": 1.0, "truncated": False},
            {"direction": "sent", "opcode": 1, "type": "text", "size": 30,
             "payload": "token=" + "z" * 24, "t_ms": 2, "at": 1.1, "truncated": False},
            {"direction": "sent", "opcode": 8, "type": "close", "size": 2, "close_code": 1000,
             "t_ms": 3, "at": 1.2, "truncated": False},
        ],
        "frames_dropped": 2, "bytes_up": 40, "bytes_down": 12, "frames_up": 2, "frames_down": 1,
        "opened_at": 1.0, "closed_at": 2.0, "duration_s": 1.0, "close_code": 1000,
        "closed": True, "end_reason": "client closed", "compressed": False,
    }


def _capture_stream(up: bytes, down: bytes):
    return {"host": "db.example.com", "port": 5432, "ip": "203.0.113.5", "bytes_up": len(up),
            "bytes_down": len(down) + 100, "duration_s": 0.5, "opened_at": 1.0,
            "first_up": {"bytes": 4, "text": "PING"}, "first_down": {"bytes": 4, "text": "PONG"},
            "capture": {"up_b64": base64.b64encode(up).decode(),
                        "down_b64": base64.b64encode(down).decode(),
                        "up_truncated": False, "down_truncated": True}}


def test_job_fields_default_websocket_on_capture_off(monkeypatch):
    monkeypatch.setattr("app.services.agent.traffic_shaping_store.org_tcp_capture", lambda org: 0)
    assert sandbox_streams.job_fields(ORG) == {"websocket": True}
    monkeypatch.setattr("app.services.agent.traffic_shaping_store.org_tcp_capture", lambda org: 4096)
    monkeypatch.setattr("app.core.config.settings.AGENT_SANDBOX_WEBSOCKET", False)
    assert sandbox_streams.job_fields(ORG) == {"websocket": False, "tcp_capture": 4096}


def test_effective_tcp_capture_is_off_unless_set(monkeypatch):
    from app.services.agent import traffic_shaping_store as store

    assert store.effective_tcp_capture(None) == 0
    assert store.effective_tcp_capture(0) == 0
    monkeypatch.setattr("app.core.config.settings.AGENT_TCP_CAPTURE_MAX_BYTES", 1000)
    assert store.effective_tcp_capture(5000) == 1000


def test_sandbox_websocket_and_tcp_capture_are_recorded(env):
    up, down = b"\x00\x01login hunter2", bytes(range(200))
    result = {"execution": "isolated", "websockets": [_relay_ws_record()], "websockets_dropped": 0,
              "tcp": {"connections": 1, "streams": [_capture_stream(up, down),
                                                    {"host": "x.example.com", "port": 22}]}}
    with tw.session_context(ORG, SID):
        env.manager._record_sandbox_streams(result)
        store = evidence_store(env.manager)
    # Nothing raw goes back to the model.
    text = repr(result)
    assert "up_b64" not in text and "hello" not in text
    ws_id = result["websockets"][0]["evidence_id"]
    tcp_id = result["tcp"]["streams"][0]["evidence_id"]
    assert "evidence_id" not in result["tcp"]["streams"][1]

    ws = tw.exchange_detail(store, ws_id)
    assert ws["source"] == "websocket" and ws["response"]["status"] == 101
    assert ws["request"]["url"] == "https://app.example.com/live"
    frames = ws["websocket"]["frames"]
    assert [f["direction"] for f in frames] == ["received", "sent", "sent"]
    assert ws["websocket"]["frames_dropped"] == 2 and ws["websocket"]["close_code"] == 1000
    assert ws["websocket"]["origin"] == "sandbox" and ws["websocket"]["bytes_up"] == 40
    # Redacted by the evidence store like any traffic record.
    assert ws["request"]["headers"]["Authorization"] == "[redacted]", repr(ws)[:3000]

    rows = tw.list_exchanges(store, source="websocket")["items"]
    assert [r["evidence_id"] for r in rows] == [ws_id]
    tcp_rows = tw.list_exchanges(store, method="TCP")["items"]
    assert [r["evidence_id"] for r in tcp_rows] == [tcp_id]
    assert tcp_rows[0]["host"] == "db.example.com" and tcp_rows[0]["source"] == "socks_tcp"

    detail = tw.exchange_detail(store, tcp_id)
    assert detail["tcp"]["capture"] == {"up_bytes": len(up), "down_bytes": len(down),
                                        "up_truncated": False, "down_truncated": True,
                                        "available": True}
    # The raw bytes live in the record's blob (not in the JSON record).
    record_file = Path(env.tmp_path) / store.namespace / f"{tcp_id}.json"
    assert b"hunter2" not in record_file.read_bytes()
    assert (Path(env.tmp_path) / store.namespace / f"{tcp_id}.body").exists()
    assert tw.tcp_capture(store, tcp_id, "up") == up
    assert tw.tcp_capture(store, tcp_id, "down") == down
    # HAR stays HTTP only.
    har = tw.har_document(store)
    assert all(not e["request"]["url"].startswith("tcp://") for e in har["log"]["entries"])


def test_capture_routes_are_tenant_checked(env):
    up, down = b"HELO example\r\n", b"\x00\xff" * 10
    result = {"tcp": {"streams": [_capture_stream(up, down)]}}
    with tw.session_context(ORG, SID):
        env.manager._record_sandbox_streams(result)
    tcp_id = result["tcp"]["streams"][0]["evidence_id"]
    client = helpers._client(role=UserRole.VIEWER)
    preview = client.get(f"/agent/sessions/{SID}/traffic/{tcp_id}/tcp-capture",
                         params={"direction": "up"})
    assert preview.status_code == 200, preview.text
    assert preview.json()["text"] == "HELO example\r\n"
    binary = client.get(f"/agent/sessions/{SID}/traffic/{tcp_id}/tcp-capture",
                        params={"direction": "down"}).json()
    assert binary["hex"] == down.hex()
    raw = client.get(f"/agent/sessions/{SID}/traffic/{tcp_id}/tcp-capture",
                     params={"direction": "down", "download": True})
    assert raw.content == down and raw.headers["x-content-type-options"] == "nosniff"
    assert client.get(f"/agent/sessions/foreign/traffic/{tcp_id}/tcp-capture",
                      params={"direction": "up"}).status_code == 404
    assert client.get(f"/agent/sessions/{SID}/traffic/{tcp_id}/tcp-capture",
                      params={"direction": "sideways"}).status_code == 422
    other = env.ids["me"]
    assert client.get(f"/agent/sessions/{SID}/traffic/{other}/tcp-capture",
                      params={"direction": "up"}).status_code == 404


def test_inline_capture_without_evidence_dir(monkeypatch):
    from app.services.agent.evidence_store import EvidenceStore

    monkeypatch.delenv("AEGIS_EVIDENCE_DIR", raising=False)
    store = EvidenceStore(namespace="f7inline0001", organization_id=ORG)
    stream = _capture_stream(b"abc", b"def")
    eid = sandbox_streams.record_tcp_stream(store, stream, stream.pop("capture"))
    assert sandbox_streams.capture_slice(store, eid, "up") == b"abc"
    assert sandbox_streams.capture_slice(store, eid, "down") == b"def"


def test_relay_socks_capture_only_when_asked(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", True)
    server = egress._SocksServer(("127.0.0.1", 0), egress.SocksHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    upstream = socket.socket()
    upstream.bind(("127.0.0.1", 0))
    upstream.listen(4)

    def echo():
        while True:
            try:
                conn, _ = upstream.accept()
            except OSError:
                return
            data = conn.recv(1024)
            conn.sendall(b"OK " + data)
            conn.close()

    threading.Thread(target=echo, daemon=True).start()

    def run(job_capture):
        token = "tok-f7-" + str(job_capture)
        job = {"allowed": ["127.0.0.1"], "oob": [], "log": [], "exchanges": [],
               "recorded_bytes": 0, "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None,
               "max_requests": 10, "sent": 0, "streams": [], "udp": {}, "udp_log": [],
               "udp_count": 0, "tcp_capture": job_capture}
        with egress._jobs_lock:
            egress._jobs[token] = job
        client = socket.create_connection(server.server_address, timeout=5)
        client.sendall(b"\x05\x01\x02")
        assert client.recv(2) == b"\x05\x02"
        client.sendall(b"\x01\x03job" + bytes([len(token)]) + token.encode())
        assert client.recv(2) == b"\x01\x00"
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                       + upstream.getsockname()[1].to_bytes(2, "big"))
        assert client.recv(10)[1] == 0
        client.sendall(b"hello-capture")
        got = b""
        while chunk := client.recv(1024):
            got += chunk
        client.close()
        for _ in range(100):
            if job["streams"]:
                break
            threading.Event().wait(0.02)
        with egress._jobs_lock:
            egress._jobs.pop(token, None)
        return job["streams"][0]

    plain = run(0)
    assert "capture" not in plain and plain["bytes_up"] == len(b"hello-capture")
    captured = run(5)
    assert base64.b64decode(captured["capture"]["up_b64"]) == b"hello"
    assert base64.b64decode(captured["capture"]["down_b64"]) == b"OK he"
    assert captured["capture"]["up_truncated"] and captured["capture"]["down_truncated"]
    server.shutdown()
    upstream.close()


# ------------------------------------------------- s2 (T12): UDP flows


def test_job_fields_add_udp_capture_only_when_set(monkeypatch):
    monkeypatch.setattr("app.services.agent.traffic_shaping_store.org_tcp_capture", lambda org: 0)
    monkeypatch.setattr("app.services.agent.traffic_shaping_store.org_udp_capture", lambda org: 0)
    assert "udp_capture" not in sandbox_streams.job_fields(ORG)
    monkeypatch.setattr("app.services.agent.traffic_shaping_store.org_udp_capture", lambda org: 512)
    assert sandbox_streams.job_fields(ORG)["udp_capture"] == 512


def test_effective_udp_capture_is_off_unless_set(monkeypatch):
    from app.core.config import settings
    from app.services.agent import traffic_shaping_store as store

    monkeypatch.setattr(settings, "AGENT_UDP_CAPTURE_MAX_BYTES", 1000)
    assert store.effective_udp_capture(None) == 0 and store.effective_udp_capture(0) == 0
    assert store.effective_udp_capture(5000) == 1000
    monkeypatch.setattr(settings, "AGENT_UDP_CAPTURE_MAX_BYTES", 10 ** 9)
    assert store.udp_capture_hard_max() == 65535


def test_sandbox_udp_flows_are_recorded_and_listable(env):
    secret = "Bearer " + "k" * 30
    flow = {"host": "dns.example.com", "port": 53, "ip": "203.0.113.53", "first_at": 1.0,
            "last_at": 1.5, "datagrams_up": 2, "datagrams_down": 1, "bytes_up": 60,
            "bytes_down": 80, "previews_dropped": 0,
            "datagrams": [{"dir": "out", "bytes": 30, "at": 1.0, "truncated": False,
                           "text": "hello " + secret, "dns": {"qname": "a.example.com", "qtype": 1}},
                          {"dir": "in", "bytes": 80, "at": 1.1, "truncated": True, "hex": "00ff"},
                          {"dir": "out", "bytes": 30, "at": 1.5, "truncated": False, "text": "bye"}]}
    result = {"execution": "isolated", "udp": {"datagrams": 3, "destinations": [], "log": [],
                                               "flows": [flow, "junk"]}}
    with tw.session_context(ORG, SID):
        env.manager._record_sandbox_streams(result)
        store = evidence_store(env.manager)
    assert "flows" not in result["udp"] and "hello" not in repr(result)
    udp_id = result["udp"]["captured_flows"][0]["evidence_id"]
    rows = tw.list_exchanges(store, method="UDP")["items"]
    assert [r["evidence_id"] for r in rows] == [udp_id]
    assert rows[0]["source"] == "socks_udp" and rows[0]["host"] == "dns.example.com"
    assert [r["evidence_id"] for r in tw.list_exchanges(store, source="socks_udp")["items"]] == [udp_id]
    detail = tw.exchange_detail(store, udp_id)
    view = detail["udp"]
    assert view["datagrams_up"] == 2 and len(view["datagrams"]) == 3
    assert view["datagrams"][0]["dns"]["qname"] == "a.example.com"
    assert "k" * 30 not in repr(detail)  # the evidence store redacts again
    har = tw.har_document(store)
    assert all(not e["request"]["url"].startswith("udp://") for e in har["log"]["entries"])


def test_udp_capture_setting_saves_validates_and_feeds_jobs(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import app.db.database as database
    from app.db.database import Base
    from app.models.agent_traffic_shaping import AgentTrafficSettings, AgentUpstreamProxy
    from app.services.agent import traffic_shaping_store as store

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[AgentTrafficSettings.__table__, AgentUpstreamProxy.__table__])
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", factory)
    store.invalidate()
    with factory() as db:
        assert store.settings_dict(db, 77)["effective_udp_capture_bytes"] == 0
        with pytest.raises(ValueError, match="UDP datagram capture"):
            store.save_settings(db, 77, {"udp_capture_bytes": 10 ** 6}, by="t")
        db.rollback()
        out = store.save_settings(db, 77, {"udp_capture_bytes": 1024}, by="t")
    assert out["udp_capture_bytes"] == 1024 and out["effective_udp_capture_bytes"] == 1024
    assert out["udp_capture_max"] == 4096
    assert store.org_udp_capture(77) == 1024
    with factory() as db:
        store.save_settings(db, 77, {"udp_capture_bytes": None}, by="t")
    assert store.org_udp_capture(77) == 0
    store.invalidate()


def test_streamed_sse_exchange_shows_relay_events(env):
    """s2 (T14): events the relay recorded while streaming, with timing."""
    exchange = {
        "request": {"method": "GET", "url": "https://app.example.com/events", "headers": {},
                    "body": "", "length": 0},
        "response": {"status": 200, "url": "https://app.example.com/events",
                     "headers": {"Content-Type": "text/event-stream"}, "body": "data: a\n\n",
                     "length": 9000,
                     "stream": {"mode": "sse-chunked", "end_reason": "idle timeout",
                                "bytes_down": 9000, "duration_s": 61.0, "body_truncated": False,
                                "events": [{"data": "a", "t_ms": 5, "at": 1.0, "size": 1},
                                           {"event": "tick", "data": "b", "t_ms": 900, "at": 2.0}],
                                "events_dropped": 3}},
    }
    with tw.session_context(ORG, SID):
        index = env.manager._record_probe_exchanges([exchange])
        store = evidence_store(env.manager)
    detail = tw.exchange_detail(store, index[0]["evidence_id"])
    assert [e.get("t_ms") for e in detail["sse_events"]] == [5, 900]
    assert detail["stream"]["end_reason"] == "idle timeout" and detail["stream"]["events"] == 2
    assert detail["stream"]["events_dropped"] == 3
    plain = dict(exchange, response={**exchange["response"], "stream": None})
    with tw.session_context(ORG, SID):
        other = env.manager._record_probe_exchanges([plain])
    detail = tw.exchange_detail(store, other[0]["evidence_id"])
    assert detail["stream"] is None and detail["sse_events"] == [{"data": "a"}]
