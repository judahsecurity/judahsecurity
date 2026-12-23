"""send_raw_http: exact bytes, one connection, scope on every Host header, human-gated."""

import asyncio
import json

import pytest

from app.services.agent import confirmation_service, raw_wire


class Echo:
    """HTTP/1.1 server that answers each request it parses (keep-alive), in order."""

    def __init__(self):
        self.raw = b""

    async def handle(self, reader, writer):
        buffer = b""
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            buffer += chunk
            self.raw += chunk
            while b"\r\n\r\n" in buffer:
                head, _, rest = buffer.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":")[1])
                if len(rest) < length:
                    break
                buffer = rest[length:]
                path = head.split(b" ")[1]
                body = b"seen " + path
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
                             + b"\r\n\r\n" + body)
                await writer.drain()
        writer.close()


async def _with_server(fn):
    server = Echo()
    srv = await asyncio.start_server(server.handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    async with srv:
        result = await fn(port)
    return server, result


def test_pipelined_requests_share_one_connection_and_split_back():
    reqs = [raw_wire.prepare("GET /a HTTP/1.1\nHost: 127.0.0.1\n\n"),
            raw_wire.prepare("GET /b HTTP/1.1\nHost: 127.0.0.1\n\n")]
    server, result = asyncio.run(_with_server(
        lambda port: raw_wire.send_http1(f"http://127.0.0.1:{port}/", reqs, idle=0.3)))
    assert [r["status"] for r in result["responses"]] == [200, 200]
    assert [r["body"] for r in result["responses"]] == [b"seen /a", b"seen /b"]
    assert server.raw == b"".join(reqs)          # byte for byte


def test_exact_bytes_keep_obfuscation():
    raw = raw_wire.prepare("POST / HTTP/1.1\r\nTransfer-Encoding :\tchunked\r\n\r\n",
                           normalize_newlines=False)
    assert b"Transfer-Encoding :\tchunked" in raw
    assert raw_wire.prepare("GET / HTTP/1.1\nHost: a\n\n") == b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"


def test_host_and_method_extraction_covers_smuggled_requests():
    raw = (b"POST / HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 40\r\n"
           b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHOST:evil.test:8080\r\n\r\n")
    assert raw_wire.host_headers(raw) == ["shop.test", "evil.test"]
    assert raw_wire.methods_of(raw) == ["POST", "GET"]


def test_split_responses_handles_chunked_and_partial():
    data = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\n\r\nshort")
    responses, tail = raw_wire.split_responses(data)
    assert responses[0]["body"] == b"abc" and responses[0]["complete"]
    assert responses[1]["status"] == 404 and responses[1]["complete"] is False


def _manager():
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    register_scope(manager, "127.0.0.1", publish=False)
    return manager


def test_tool_refuses_out_of_scope_host_headers_and_deletes(monkeypatch):
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    manager = _manager()
    smuggle = "POST / HTTP/1.1\nHost: 127.0.0.1\n\n0\n\nGET / HTTP/1.1\nHost: evil.test\n\n"
    out = json.loads(asyncio.run(manager.send_raw_http("http://127.0.0.1:9/", raw=smuggle)))
    assert out["error"] == "assessment_scope_denied" and "evil.test" in out["output"]
    out = json.loads(asyncio.run(manager.send_raw_http(
        "http://127.0.0.1:9/", raw="DELETE /x HTTP/1.1\nHost: 127.0.0.1\n\n")))
    assert out["error"] == "delete_needs_approval"
    monkeypatch.setenv("AEGIS_ASSESSMENT_PROXY_URL", "http://proxy.test:8080")
    out = json.loads(asyncio.run(manager.send_raw_http(
        "http://127.0.0.1:9/", raw="GET / HTTP/1.1\nHost: 127.0.0.1\n\n")))
    assert out["error"] == "raw_http_unavailable"


def test_tool_sends_records_evidence_and_reports_responses(monkeypatch):
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    manager = _manager()

    async def call(port):
        return await manager.send_raw_http(
            f"http://127.0.0.1:{port}/", raw_sequence=[
                "GET /one HTTP/1.1\nHost: 127.0.0.1\n\n", "GET /two HTTP/1.1\nHost: 127.0.0.1\n\n"],
            timeout=3)

    _server, text = asyncio.run(_with_server(call))
    out = json.loads(text)
    assert out["success"] and out["requests_sent"] == 2 and out["responses_received"] == 2
    assert out["responses"][1]["body_preview"] == "seen /two"
    from app.services.agent.evidence_store import evidence_store

    record = evidence_store(manager).records[out["evidence_id"]]
    assert record["kind"] == "raw_http_exchange" and record["test_type"] == "raw_http"


def test_every_raw_call_needs_a_person(monkeypatch):
    monkeypatch.setattr(confirmation_service, "_load_policy", lambda org: {
        "tool_confirmation_enabled": False, "agent_autonomous_auto_approve": True,
        "tool_confirmation_reviewer": "ai", "tool_confirmation_policy": {"send_raw_http": "auto"}})
    token = confirmation_service._autonomous_mode.set(True)
    try:
        decision = asyncio.run(confirmation_service.gate(
            "send_raw_http", {"url": "https://shop.test/", "raw": "GET / HTTP/1.1"}, 1, "s"))
    finally:
        confirmation_service._autonomous_mode.reset(token)
    assert decision["decision"] == "confirm" and decision["ai_review"] is False
    assert confirmation_service.remember_key("s", "send_raw_http", {}) is None


def test_h2_request_with_unnormalised_headers(tmp_path):
    """End to end over TLS+ALPN: a connection-specific header that compliant
    clients refuse to send over HTTP/2 (H2.TE) reaches the server as sent."""
    import shutil
    import ssl
    import subprocess

    import h2.config
    import h2.connection
    import h2.events

    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(str(cert), str(key))
    ctx.set_alpn_protocols(["h2"])
    received = {}

    async def handle(reader, writer):
        conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
            client_side=False, header_encoding="utf-8", validate_inbound_headers=False))
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        while True:
            data = await reader.read(65536)
            if not data:
                break
            try:
                events = conn.receive_data(data)
            except Exception:
                break
            for event in events:
                if isinstance(event, h2.events.RequestReceived):
                    received["headers"] = dict(event.headers)
                elif isinstance(event, h2.events.DataReceived):
                    received["body"] = received.get("body", b"") + event.data
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    conn.send_headers(event.stream_id, [(":status", "204")], end_stream=True)
            writer.write(conn.data_to_send())
            await writer.drain()

    async def go():
        srv = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
        port = srv.sockets[0].getsockname()[1]
        async with srv:
            return await raw_wire.send_h2(
                f"https://127.0.0.1:{port}/",
                [(":method", "POST"), (":path", "/x"), (":scheme", "https"),
                 (":authority", f"127.0.0.1:{port}"), ("transfer-encoding", "chunked")],
                b"0\r\n\r\nGET /smuggled HTTP/1.1\r\n\r\n", timeout=5)

    result = asyncio.run(go())
    assert result["connection"] == "h2" and result["responses"][0]["status"] == 204
    assert received["headers"]["transfer-encoding"] == "chunked"
    assert b"GET /smuggled" in received["body"]
    with pytest.raises(ValueError, match="https"):
        asyncio.run(raw_wire.send_h2("http://127.0.0.1:9/", [(":method", "GET")]))
