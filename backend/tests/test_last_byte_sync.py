"""Last-byte sync: requests are held one byte short, then released together."""

import asyncio
import json
import time

import pytest

from app.services.agent import last_byte_sync, request_budget


class Server:
    """HTTP/1.1 server that notes when each full request arrived."""

    def __init__(self, respond=None):
        self.complete_at = []
        self.partial_seen = 0
        self.counter = 0
        self.respond = respond or self._json

    def _json(self, _request: bytes) -> bytes:
        self.counter += 1
        body = json.dumps({"redeemed": True, "n": self.counter}).encode()
        return (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode() + b"\r\n\r\n" + body)

    async def handle(self, reader, writer):
        data = b""
        while b"\r\n\r\n" not in data:
            data += await reader.read(1024)
        head, _, rest = data.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        if len(rest) < length:
            self.partial_seen += 1
        while len(rest) < length:
            rest += await reader.read(1024)
        self.complete_at.append(time.perf_counter())
        writer.write(self.respond(head + b"\r\n\r\n" + rest))
        await writer.drain()
        writer.close()


async def _serve(server):
    srv = await asyncio.start_server(server.handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


def test_burst_holds_every_request_until_release():
    server = Server()

    async def go():
        srv, port = await _serve(server)
        async with srv:
            return await last_byte_sync.burst(
                "POST", f"http://127.0.0.1:{port}/redeem?c=1",
                headers={"Content-Type": "application/json"}, body=b'{"code":"X"}', count=10)

    result = asyncio.run(go())
    assert result["connected"] == 10
    # Every request reached the server one byte short and waited.
    assert server.partial_seen == 10
    statuses = [r["status"] for r in result["responses"]]
    assert statuses == [200] * 10
    assert sorted(json.loads(r["body"])["n"] for r in result["responses"]) == list(range(1, 11))
    assert result["release_skew_ms"] < 50
    assert max(server.complete_at) - min(server.complete_at) < 0.5


def test_burst_counts_against_the_request_ceiling():
    server = Server()
    budget = request_budget.RequestBudget(limit=100, reserve=0)

    async def go():
        token = request_budget.current_request_budget.set(budget)
        try:
            srv, port = await _serve(server)
            async with srv:
                await last_byte_sync.burst("GET", f"http://127.0.0.1:{port}/", count=4)
        finally:
            request_budget.current_request_budget.reset(token)

    asyncio.run(go())
    assert budget.used == 4


def test_request_and_response_framing():
    raw = last_byte_sync.build_request("POST", "https://a.test/p?q=1",
                                       {"Host": "evil", "X-T": "1", "Content-Length": "99"}, b"ab")
    head, _, body = raw.partition(b"\r\n\r\n")
    assert head.startswith(b"POST /p?q=1 HTTP/1.1\r\nHost: a.test\r\n")
    assert b"X-T: 1" in head and b"Content-Length: 2" in head and b"evil" not in head
    assert b"Connection: close" in head and body == b"ab"
    chunked = (b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n"
               b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
    parsed = last_byte_sync.parse_response(chunked)
    assert parsed["status"] == 201 and parsed["body"] == b"hello world"
    assert last_byte_sync.parse_response(b"garbage")["status"] == "error"


def test_proxy_disables_last_byte_sync(monkeypatch):
    monkeypatch.setenv("AEGIS_ASSESSMENT_PROXY_URL", "http://proxy.test:8080")
    assert last_byte_sync.available() is False
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL")
    assert last_byte_sync.available() is True


def test_race_tool_reports_multiple_successes_with_last_byte_sync(monkeypatch):
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    server = Server()

    async def go():
        srv, port = await _serve(server)
        async with srv:
            return await ASMToolsManager.test_race_condition(
                None, url=f"http://127.0.0.1:{port}/redeem", body={"code": "X"},
                concurrency=5, expected_unique_field="redeemed")

    out = json.loads(asyncio.run(go()))
    assert out["sync_mode"] == "last_byte" and "release_skew_ms" in out
    assert out["success_count"] == 5
    assert any("succeeded" in line for line in out["race_indicators"])
