"""Send exact HTTP bytes: request smuggling, desync and parser-differential tests.

``test_request_smuggling`` runs two fixed timing probes. Confirming a desync,
or trying TE.TE obfuscation (``Transfer-Encoding : chunked``, tab or
vertical-tab separators, duplicate headers), CL.0 or H2.CL, needs the exact
bytes on the wire and often a second request on the same connection. This
module sends:

* ``http1``: one or more raw HTTP/1.1 requests, byte for byte, on one
  connection (pipelined, in order), and splits whatever comes back into
  responses by Content-Length / chunked framing;
* ``h2``: one HTTP/2 request whose header list is sent as given (no
  normalisation, so a ``content-length`` that disagrees with the body is
  possible).

Guards, the same as every Prowl request: the URL and every ``Host:`` header
in the raw bytes must be in the session scope (checked by the caller), each
request draws from the request ceiling, writes are recorded, and the exchange
is stored as evidence by the caller. Behind an assessment proxy raw bytes
cannot be captured, so the caller refuses.

Idea from ARTEX's wire tools (github.com/BaaRai/ARTEX, wire/rawhttp.go,
agent/wiretools.go); independent implementation.
"""

from __future__ import annotations

import asyncio
import re
import ssl
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

MAX_REQUESTS = 5
MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 512 * 1024
_HOST_HEADER = re.compile(rb"(?im)^[ \t]*host[ \t\x0b\x0c]*:[ \t]*([^\r\n]*)")
_REQUEST_LINE = re.compile(rb"^([A-Z]{3,10}) ")


def host_headers(raw: bytes) -> List[str]:
    """Every Host header value in the raw bytes (smuggled requests included)."""
    out = []
    for value in _HOST_HEADER.findall(raw or b""):
        host = value.decode("latin-1", "replace").strip().split(",")[0].strip()
        host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        if host:
            out.append(host.lower().strip("[]"))
    return out


def methods_of(raw: bytes) -> List[str]:
    """Request methods at the start of each request line found in the bytes."""
    out = []
    for line in (raw or b"").split(b"\n"):
        match = _REQUEST_LINE.match(line.strip(b"\r"))
        if match and b" HTTP/" in line:
            out.append(match.group(1).decode())
    return out


def prepare(raw: str, *, normalize_newlines: bool = True) -> bytes:
    """Text to bytes. Lone LF becomes CRLF unless the caller wants exact bytes."""
    data = raw.encode("latin-1", "replace") if isinstance(raw, str) else bytes(raw)
    if normalize_newlines:
        data = re.sub(rb"(?<!\r)\n", b"\r\n", data)
    return data


def split_responses(buffer: bytes) -> Tuple[List[Dict[str, Any]], bytes]:
    """Parse consecutive HTTP/1.x responses; returns (responses, unparsed tail)."""
    responses: List[Dict[str, Any]] = []
    rest = buffer
    while rest.startswith(b"HTTP/"):
        head, sep, after = rest.partition(b"\r\n\r\n")
        if not sep:
            break
        lines = head.decode("latin-1", "replace").split("\r\n")
        try:
            status = int(lines[0].split(" ", 2)[1])
        except (IndexError, ValueError):
            break
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            name, colon, value = line.partition(":")
            if colon:
                headers[name.strip().lower()] = value.strip()
        if "chunked" in headers.get("transfer-encoding", "").lower():
            body, consumed = _read_chunked(after)
            if consumed is None:
                responses.append({"status": status, "headers": headers, "body": after,
                                  "complete": False})
                return responses, b""
            rest = after[consumed:]
        elif "content-length" in headers:
            try:
                length = int(headers["content-length"])
            except ValueError:
                length = len(after)
            body, rest = after[:length], after[length:]
            if len(body) < length:
                responses.append({"status": status, "headers": headers, "body": body,
                                  "complete": False})
                return responses, b""
        elif status in (204, 304) or 100 <= status < 200:
            body = b""
            rest = after
        else:
            body, rest = after, b""  # read until close
        responses.append({"status": status, "headers": headers, "body": body, "complete": True})
    return responses, rest


def _read_chunked(data: bytes) -> Tuple[bytes, Optional[int]]:
    out, pos = bytearray(), 0
    while True:
        end = data.find(b"\r\n", pos)
        if end < 0:
            return bytes(out), None
        try:
            size = int(data[pos:end].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return bytes(out), None
        pos = end + 2
        if size == 0:
            trailer_end = data.find(b"\r\n", pos)
            return bytes(out), (trailer_end + 2) if trailer_end >= 0 else None
        if len(data) < pos + size + 2:
            return bytes(out), None
        out += data[pos:pos + size]
        pos += size + 2


async def _read_until_idle(reader: asyncio.StreamReader, timeout: float, idle: float) -> bytes:
    data = bytearray()
    deadline = time.monotonic() + timeout
    while len(data) < MAX_RESPONSE_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=min(idle, remaining))
        except asyncio.TimeoutError:
            break
        if not chunk:
            break
        data += chunk
    return bytes(data)


async def send_http1(url: str, requests: Sequence[bytes], *, timeout: float = 10.0,
                     idle: float = 2.0, verify: bool = False,
                     gap: float = 0.0) -> Dict[str, Any]:
    """Send ``requests`` in order on one connection; ``gap`` seconds between them."""
    from app.services.agent import request_budget

    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("an absolute http(s) URL is required")
    if not requests or len(requests) > MAX_REQUESTS:
        raise ValueError(f"send between 1 and {MAX_REQUESTS} requests")
    if sum(len(r) for r in requests) > MAX_REQUEST_BYTES:
        raise ValueError(f"raw requests exceed {MAX_REQUEST_BYTES} bytes")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    context = None
    if parts.scheme == "https":
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["http/1.1"])
    for _ in requests:
        await request_budget.acquire_async()
    started = time.monotonic()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(parts.hostname, port, ssl=context,
                                server_hostname=parts.hostname if context else None),
        timeout=timeout)
    try:
        for index, raw in enumerate(requests):
            writer.write(raw)
            await writer.drain()
            if gap and index < len(requests) - 1:
                await asyncio.sleep(gap)
        buffer = await _read_until_idle(reader, timeout, idle)
    finally:
        writer.close()
    elapsed = round(time.monotonic() - started, 3)
    responses, tail = split_responses(buffer)
    return {"responses": responses, "trailing_bytes": tail[:2048], "raw_bytes": len(buffer),
            "elapsed_s": elapsed, "connection": "single"}


async def send_h2(url: str, headers: Sequence[Tuple[str, str]], body: bytes = b"", *,
                  timeout: float = 10.0, verify: bool = False) -> Dict[str, Any]:
    """One HTTP/2 request with the header list sent as given."""
    import h2.config
    import h2.connection
    import h2.events

    from app.services.agent import request_budget

    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("h2 needs an https URL")
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2"])
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(parts.hostname, parts.port or 443, ssl=context,
                                server_hostname=parts.hostname), timeout=timeout)
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        if not ssl_object or ssl_object.selected_alpn_protocol() != "h2":
            raise ValueError("server did not negotiate HTTP/2")
        await request_budget.acquire_async()
        conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
            client_side=True, header_encoding="utf-8",
            validate_outbound_headers=False, normalize_outbound_headers=False))
        conn.initiate_connection()
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, list(headers), end_stream=not body)
        if body:
            conn.send_data(sid, body, end_stream=True)
        writer.write(conn.data_to_send())
        await writer.drain()
        status, resp_headers, data, reset = 0, {}, bytearray(), ""
        deadline = time.monotonic() + timeout
        done = False
        while not done and time.monotonic() < deadline:
            try:
                chunk = await asyncio.wait_for(reader.read(65536),
                                               timeout=max(0.01, deadline - time.monotonic()))
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            for event in conn.receive_data(chunk):
                if isinstance(event, h2.events.ResponseReceived) and event.stream_id == sid:
                    hdrs = {str(k): str(v) for k, v in event.headers}
                    status = int(hdrs.get(":status", "0") or 0)
                    resp_headers = {k: v for k, v in hdrs.items() if not k.startswith(":")}
                elif isinstance(event, h2.events.DataReceived) and event.stream_id == sid:
                    if len(data) < MAX_RESPONSE_BYTES:
                        data += event.data
                    conn.acknowledge_received_data(event.flow_controlled_length, sid)
                elif isinstance(event, h2.events.StreamReset) and event.stream_id == sid:
                    reset, done = f"RST_STREAM {event.error_code}", True
                elif isinstance(event, h2.events.StreamEnded) and event.stream_id == sid:
                    done = True
                elif isinstance(event, h2.events.ConnectionTerminated):
                    reset, done = f"GOAWAY {event.error_code}", True
            pending = conn.data_to_send()
            if pending:
                writer.write(pending)
                await writer.drain()
    finally:
        writer.close()
    return {"responses": [{"status": status, "headers": resp_headers, "body": bytes(data),
                           "complete": done and not reset}],
            "reset": reset, "connection": "h2"}


__all__ = ["send_http1", "send_h2", "split_responses", "host_headers", "methods_of", "prepare"]
