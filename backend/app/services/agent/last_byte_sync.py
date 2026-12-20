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


__all__ = ["available", "burst", "build_request", "parse_response"]
