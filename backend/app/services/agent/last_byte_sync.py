"""Last-byte synchronisation for race-condition probes.

Firing N requests with ``asyncio.gather`` over N fresh clients spreads them by
the connection and TLS handshake times, often tens of milliseconds, which is
wider than most race windows. Last-byte sync removes that spread:

1. open every connection (and finish TLS) first;
2. send each request except its final byte, so the server is still waiting;
3. release the final byte on every connection back to back.

The requests then complete within a few hundred microseconds of each other on
the client side. ARTEX's ``RaceHTTP`` wire tool does the same (with an HTTP/2
single-packet variant). This module only speaks HTTP/1.1 with
``Connection: close``.

It sends raw bytes, so it does what Prowl's httpx client hooks would: it draws
each request from the run's request ceiling and records writes. With an
assessment proxy configured the burst cannot be synchronised end to end, so
callers fall back to the ordinary client path (see ``available``).
"""

from __future__ import annotations

import asyncio
import json
import ssl
import time
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import urlsplit

MAX_CONNECTIONS = 50
MAX_RESPONSE_BYTES = 256 * 1024


def available() -> bool:
    """False when target traffic must go through the assessment proxy."""
    try:
        from app.services.agent.assessment_proxy import assessment_proxy_url

        return not assessment_proxy_url()
    except Exception:
        return True


def build_request(method: str, url: str, headers: Mapping[str, str], body: bytes) -> bytes:
    parts = urlsplit(url)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    host = parts.netloc
    lines = [f"{method.upper()} {target} HTTP/1.1", f"Host: {host}"]
    sent = {"host"}
    for name, value in headers.items():
        lower = str(name).lower()
        if lower in ("host", "content-length", "connection", "transfer-encoding"):
            continue
        lines.append(f"{name}: {value}")
        sent.add(lower)
    if body or method.upper() in ("POST", "PUT", "PATCH"):
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace") + body


def parse_response(raw: bytes) -> Dict[str, Any]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    try:
        status = int(lines[0].split(" ", 2)[1])
    except (IndexError, ValueError):
        return {"status": "error", "headers": {}, "body": raw[:500].decode("latin-1", "replace")}
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = _dechunk(body)
    return {"status": status, "headers": headers, "body": body}


def _dechunk(data: bytes) -> bytes:
    out, rest = bytearray(), data
    while rest:
        size_line, sep, rest = rest.partition(b"\r\n")
        if not sep:
            break
        try:
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            break
        if size == 0:
            break
        out += rest[:size]
        rest = rest[size + 2:]
    return bytes(out)


async def _read_all(reader: asyncio.StreamReader, timeout: float) -> bytes:
    data = bytearray()
    deadline = time.monotonic() + timeout
    while len(data) < MAX_RESPONSE_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=remaining)
        except asyncio.TimeoutError:
            break
        if not chunk:
            break
        data += chunk
    return bytes(data)


async def burst(method: str, url: str, *, headers: Optional[Mapping[str, str]] = None,
                body: bytes = b"", count: int = 15, timeout: float = 30.0,
                verify: bool = True) -> Dict[str, Any]:
    """Send ``count`` identical requests with last-byte sync.

    Returns ``{"responses": [...], "release_skew_ms": float, "connected": int}``;
    each response row has ``idx``, ``status``, ``elapsed_s`` (from the release),
    ``body`` (decoded text, capped) and ``headers``.
    """
    from app.services.agent import request_budget

    count = max(2, min(MAX_CONNECTIONS, int(count)))
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("last-byte sync needs an absolute http(s) URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    context = None
    if parts.scheme == "https":
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        # HTTP/1.1 only: the request bytes below are HTTP/1.1.
        context.set_alpn_protocols(["http/1.1"])
    payload = build_request(method, url, dict(headers or {}), body)

    # Every request draws from the run's ceiling before anything is sent.
    for _ in range(count):
        await request_budget.acquire_async()

    async def connect(idx: int):
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(parts.hostname, port, ssl=context,
                                    server_hostname=parts.hostname if context else None),
            timeout=timeout)
        writer.write(payload[:-1])
        await writer.drain()
        return idx, reader, writer

    opened = await asyncio.gather(*(connect(i) for i in range(count)), return_exceptions=True)
    live = [row for row in opened if not isinstance(row, BaseException)]
    errors = [{"idx": i, "status": "error", "elapsed_s": 0.0, "body": str(row)[:200], "headers": {}}
              for i, row in enumerate(opened) if isinstance(row, BaseException)]

    # Release: the final byte on every connection, back to back, no awaits.
    released_at: List[float] = []
    for _idx, _reader, writer in live:
        writer.write(payload[-1:])
        released_at.append(time.perf_counter())
    await asyncio.gather(*(w.drain() for _i, _r, w in live), return_exceptions=True)
    start = released_at[0] if released_at else time.perf_counter()

    async def read(idx: int, reader, writer) -> Dict[str, Any]:
        try:
            raw = await _read_all(reader, timeout)
        finally:
            writer.close()
        parsed = parse_response(raw)
        text = parsed["body"]
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text).decode("utf-8", "replace")
        return {"idx": idx, "status": parsed["status"],
                "elapsed_s": round(time.perf_counter() - start, 4),
                "body": text, "headers": parsed["headers"]}

    responses = list(await asyncio.gather(*(read(*row) for row in live)))
    _record_writes(method, url, responses)
    skew = (released_at[-1] - released_at[0]) * 1000 if len(released_at) > 1 else 0.0
    return {"responses": sorted(responses + errors, key=lambda r: r["idx"]),
            "release_skew_ms": round(skew, 3), "connected": len(live)}


def _record_writes(method: str, url: str, responses: List[Dict[str, Any]]) -> None:
    try:
        from app.services.agent.write_ledger import record_write
    except Exception:
        return
    for row in responses:
        if isinstance(row.get("status"), int):
            body: Any = row.get("body")
            try:
                body = json.loads(body) if isinstance(body, str) and body[:1] in "{[" else body
            except ValueError:
                pass
            record_write(method, url, row["status"], headers=row.get("headers") or {},
                         body=body, source="race_last_byte")


class NotHTTP2(RuntimeError):
    """The server did not negotiate HTTP/2; nothing was sent."""


def http2_supported() -> bool:
    try:
        import h2.connection  # noqa: F401
    except ImportError:
        return False
    return True


async def single_packet(method: str, url: str, *, headers: Optional[Mapping[str, str]] = None,
                        body: bytes = b"", count: int = 15, timeout: float = 30.0,
                        verify: bool = True, prior_knowledge: bool = False) -> Dict[str, Any]:
    """HTTP/2 single-packet burst: ``count`` streams on one connection.

    Every stream's headers (and all of its body but the last byte) go first;
    then the final frame of every stream is written in one send, so they
    arrive in a single TCP packet and the server sees them together. Raises
    ``NotHTTP2`` before anything is sent when HTTP/2 is not negotiated (https)
    and ``prior_knowledge`` is not set (http).
    """
    import h2.config
    import h2.connection
    import h2.events

    from app.services.agent import request_budget

    count = max(2, min(MAX_CONNECTIONS, int(count)))
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("single-packet needs an absolute http(s) URL")
    if parts.scheme == "http" and not prior_knowledge:
        raise NotHTTP2("plain http has no ALPN; HTTP/2 needs prior knowledge")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    context = None
    if parts.scheme == "https":
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["h2"])
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(parts.hostname, port, ssl=context,
                                server_hostname=parts.hostname if context else None),
        timeout=timeout)
    try:
        if context is not None:
            ssl_object = writer.get_extra_info("ssl_object")
            if not ssl_object or ssl_object.selected_alpn_protocol() != "h2":
                raise NotHTTP2("server did not negotiate h2")
        for _ in range(count):
            await request_budget.acquire_async()
        conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
        conn.initiate_connection()
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        base = [(":method", method.upper()), (":path", path), (":scheme", parts.scheme),
                (":authority", parts.netloc)]
        extra = [(str(k).lower(), str(v)) for k, v in (headers or {}).items()
                 if str(k).lower() not in ("host", "connection", "content-length",
                                           "transfer-encoding", "keep-alive", "upgrade")]
        if body:
            extra.append(("content-length", str(len(body))))
        streams: List[int] = []
        for _ in range(count):
            sid = conn.get_next_available_stream_id()
            conn.send_headers(sid, base + extra, end_stream=False)
            if len(body) > 1:
                conn.send_data(sid, body[:-1], end_stream=False)
            streams.append(sid)
        writer.write(conn.data_to_send())
        await writer.drain()
        # Let the held frames land before the final ones, so only the final
        # frames share the release packet.
        await asyncio.sleep(0.05)
        for sid in streams:
            if body:
                conn.send_data(sid, body[-1:], end_stream=True)
            else:
                conn.end_stream(sid)
        final = conn.data_to_send()
        writer.write(final)
        await writer.drain()
        start = time.perf_counter()

        status: Dict[int, Any] = {}
        resp_headers: Dict[int, Dict[str, str]] = {}
        bodies: Dict[int, bytearray] = {sid: bytearray() for sid in streams}
        ended: Dict[int, float] = {}
        deadline = time.monotonic() + timeout
        while len(ended) < len(streams) and time.monotonic() < deadline:
            try:
                data = await asyncio.wait_for(reader.read(65536),
                                              timeout=max(0.01, deadline - time.monotonic()))
            except asyncio.TimeoutError:
                break
            if not data:
                break
            for event in conn.receive_data(data):
                if isinstance(event, h2.events.ResponseReceived):
                    hdrs = {str(k): str(v) for k, v in event.headers}
                    resp_headers[event.stream_id] = {k: v for k, v in hdrs.items()
                                                     if not k.startswith(":")}
                    try:
                        status[event.stream_id] = int(hdrs.get(":status", "0"))
                    except ValueError:
                        status[event.stream_id] = "error"
                elif isinstance(event, h2.events.DataReceived):
                    if event.stream_id in bodies and len(bodies[event.stream_id]) < MAX_RESPONSE_BYTES:
                        bodies[event.stream_id] += event.data
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, (h2.events.StreamEnded, h2.events.StreamReset)):
                    ended.setdefault(event.stream_id, time.perf_counter())
            pending = conn.data_to_send()
            if pending:
                writer.write(pending)
                await writer.drain()
    finally:
        writer.close()
    responses = []
    for idx, sid in enumerate(streams):
        responses.append({
            "idx": idx, "status": status.get(sid, "error"),
            "elapsed_s": round(ended.get(sid, time.perf_counter()) - start, 4),
            "body": bytes(bodies[sid]).decode("utf-8", "replace"),
            "headers": resp_headers.get(sid, {}),
        })
    _record_writes(method, url, responses)
    return {"responses": responses, "release_bytes": len(final), "connected": 1}


__all__ = ["available", "burst", "build_request", "parse_response", "single_packet",
           "http2_supported", "NotHTTP2"]
