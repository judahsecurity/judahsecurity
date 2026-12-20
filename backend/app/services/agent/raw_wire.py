"""Raw HTTP/1.x on the wire for agent tools (x1, T78).

Standard clients (httpx, curl, browsers) normalise what they send: header
order and case, duplicate or conflicting ``Content-Length`` /
``Transfer-Encoding``, obfuscated header bytes, bare LF line endings and
malformed chunks never reach the server. Request smuggling, parser
differentials, vhost routing and response-queue desync can only be shown with
the exact bytes. This module sends them, and every byte goes through the same
gates as the rest of the assessment traffic:

* **One connection path for raw sockets** (:func:`open_connection`). Without a
  proxy the host is resolved once by the assessment pinner
  (``assessment_pinning``: never-list, RoE address exclusions, approval pins,
  loopback names), every address is judged, and the TCP connection goes to a
  judged address; TLS keeps the host name for SNI. With the assessment proxy
  (``AEGIS_ASSESSMENT_PROXY_URL``) or the organization's HTTP upstream proxy
  the connection is an HTTP ``CONNECT`` tunnel through it (the proxy resolves
  the name, as for every other assessment request); TLS through the
  assessment proxy is verified with its CA bundle. An upstream proxy that is
  not plain ``http://`` is refused rather than bypassed.
* **Run gates** (:func:`send_sequence`): the URL is held to the run's scope,
  the pilot first pass refuses raw bytes, every request counts against the
  request ceiling, the per-host egress governor admits the connection, and
  the run's write rules apply to every request line with a write method and
  to any request whose framing is ambiguous (checked as a POST).
* **Recording**: each request/response pair is stored as an ``http_exchange``
  (the parsed view the rest of Prowl reads, plus a ``wire`` block with the
  raw bytes sent and received, bounded and with credential header values
  blanked) and writes go to the write ledger.

Responses are parsed tolerantly (:func:`parse_one`): ``Content-Length``,
chunked (an incomplete trailer section keeps the last chunk's start offset
and the body read so far), read-until-close, ``HEAD`` / 1xx / 204 / 304
without a body; anything that does not parse is kept as raw bytes.

ARTEX's RawHTTP tool was read for the idea only; this is an independent
implementation.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import re
import socket
import ssl
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

MAX_SEQUENCE = 4                      # requests on one connection per call
MAX_REQUEST_BYTES = 64 * 1024         # one request's bytes
MAX_READ_BYTES = 512 * 1024           # bytes read from one connection
RECORD_BYTES = 16 * 1024              # raw bytes kept per side per exchange
BODY_RECORD_CHARS = 64 * 1024         # decoded response body kept per exchange
MAX_TIMEOUT = 30.0
MIN_TIMEOUT = 1.0
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CREDENTIAL_HEADERS = ("cookie", "authorization", "proxy-authorization", "x-api-key",
                      "x-auth-token", "set-cookie")
_REQUEST_LINE = re.compile(rb"(?m)^([A-Za-z]{3,12}) (\S+) HTTP/\d(?:\.\d)?\r?$")
_TOKEN = re.compile(rb"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_CREDENTIAL_LINE = re.compile(
    rb"(?im)^((?:" + b"|".join(h.encode() for h in CREDENTIAL_HEADERS) + rb")[ \t]*:)[^\r\n]*")


class WireRefused(ValueError):
    """A raw request was refused before anything was sent."""


# ---------------------------------------------------------------------------
# Targets and connections
# ---------------------------------------------------------------------------


@dataclass
class WireTarget:
    url: str
    scheme: str
    host: str
    port: int
    path: str

    @property
    def tls(self) -> bool:
        return self.scheme == "https"

    @property
    def origin(self) -> str:
        default = 443 if self.tls else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.tls else 80
        return host if self.port == default else f"{host}:{self.port}"


def target_of(url: str) -> WireTarget:
    raw = str(url or "").strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"https://{raw}"
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise WireRefused("An absolute http(s) URL is required")
    if parts.username or parts.password:
        raise WireRefused("Embedded URL credentials are not allowed")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise WireRefused(f"Invalid port in {raw[:100]}") from exc
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return WireTarget(url=raw, scheme=parts.scheme, host=parts.hostname.lower().rstrip("."),
                      port=int(port), path=path)


def _pinner():
    """The assessment pinner (tests replace this to inject a resolver)."""
    from app.services.agent.assessment_pinning import assessment_pinner

    return assessment_pinner()


def _route() -> Tuple[str, str]:
    """``(proxy_url, kind)``: the assessment proxy, the org's upstream proxy, or ''."""
    from app.services.agent.assessment_proxy import assessment_proxy_url

    proxy = assessment_proxy_url() or ""
    if proxy:
        return proxy, "assessment"
    try:
        from app.services.agent import traffic_shaping

        upstream = traffic_shaping.peek_upstream_proxy() or ""
    except Exception:
        upstream = ""
    return (upstream, "upstream") if upstream else ("", "")


def _tls_context(*, via_assessment_proxy: bool, alpn: Optional[Sequence[str]]) -> ssl.SSLContext:
    if via_assessment_proxy:
        from app.services.agent.assessment_proxy import assessment_ca_bundle, assessment_proxy_url

        bundle = assessment_ca_bundle(assessment_proxy_url())
        ctx = ssl.create_default_context(cafile=bundle if isinstance(bundle, str) else None)
    else:
        # Target probes have always run with unverified TLS (as the httpx
        # probes do without a proxy); SNI still carries the host name.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if alpn:
        ctx.set_alpn_protocols(list(alpn))
    return ctx


def _nodelay(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


def _sni(host: str) -> Optional[str]:
    from app.services.pinned_transport import parse_ip

    return None if parse_ip(host) is not None else host


def _static_refusal(host: str) -> Optional[str]:
    """Checks that need no lookup (used on the proxy path, where the proxy resolves)."""
    from app.services import never_list
    from app.services.pinned_transport import hard_refusal, parse_ip

    if never_list.is_metadata_name(host):
        return f"{host} is a cloud metadata name and is never reachable"
    literal = parse_ip(host)
    if literal is not None:
        why = hard_refusal(literal)
        if why:
            return f"{host} refused: {why} is never reachable"
        from app.services.agent.assessment_pinning import validate

        why = validate(host, literal)
        if why:
            return f"{host} refused: {why}"
    return None


async def _read_head(reader: asyncio.StreamReader, deadline: float) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data and b"\n\n" not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or len(data) > 16384:
            raise WireRefused("The proxy did not answer the CONNECT request")
        chunk = await asyncio.wait_for(reader.read(4096), remaining)
        if not chunk:
            break
        data += chunk
    return data


async def _tunnel(proxy_url: str, target: WireTarget, deadline: float):
    parts = urlsplit(proxy_url)
    if parts.scheme != "http" or not parts.hostname:
        raise WireRefused("Raw wire traffic can only use an http:// proxy (CONNECT); the "
                          "configured proxy is not one, so nothing was sent rather than "
                          "bypassing it")
    proxy_port = parts.port or 8080
    remaining = max(0.1, deadline - time.monotonic())
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(parts.hostname, proxy_port), remaining)
    _nodelay(writer)
    authority = (f"[{target.host}]" if ":" in target.host else target.host) + f":{target.port}"
    writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
    await writer.drain()
    head = await _read_head(reader, deadline)
    line = head.split(b"\n", 1)[0].decode("latin-1", "replace").strip()
    match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", line)
    if not match or not match.group(1).startswith("2"):
        writer.close()
        raise WireRefused(f"The proxy refused the tunnel: {line[:120] or 'no answer'}")
    leftover = head.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in head else b""
    if leftover:
        reader.feed_data(leftover)  # pragma: no cover - proxies do not send early bytes
    return reader, writer


async def open_connection(target: WireTarget, *, timeout: float,
                          alpn: Optional[Sequence[str]] = None,
                          pinner: Any = None) -> Tuple[Any, Any, Dict[str, Any]]:
    """A pinned (or proxied) TCP/TLS stream to ``target``.

    Returns ``(reader, writer, info)``; ``info`` names the address connected
    to, the proxy used, TLS and the negotiated ALPN protocol. Pass one
    ``pinner`` for several connections (a race burst) so the host is
    resolved and judged once for all of them."""
    deadline = time.monotonic() + max(MIN_TIMEOUT, float(timeout))
    proxy, kind = _route()
    info: Dict[str, Any] = {"tls": target.tls, "via_proxy": kind or "", "alpn": ""}
    if proxy:
        why = _static_refusal(target.host)
        if why:
            raise WireRefused(why)
        reader, writer = await _tunnel(proxy, target, deadline)
        info["connected_address"] = ""
        if target.tls:
            ctx = _tls_context(via_assessment_proxy=(kind == "assessment"), alpn=alpn)
            remaining = max(0.1, deadline - time.monotonic())
            await asyncio.wait_for(writer.start_tls(ctx, server_hostname=_sni(target.host)),
                                   remaining)
    else:
        pinner = pinner or _pinner()
        from app.services.pinned_transport import EgressRefused

        try:
            addresses = await pinner.addresses_async(target.host, target.port)
        except EgressRefused as exc:
            raise WireRefused(str(exc)) from None
        ctx = _tls_context(via_assessment_proxy=False, alpn=alpn) if target.tls else None
        last: Optional[BaseException] = None
        reader = writer = None
        for address in addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                kwargs: Dict[str, Any] = {}
                if ctx is not None:
                    kwargs = {"ssl": ctx, "server_hostname": _sni(target.host)}
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, target.port, **kwargs), remaining)
            except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
                last = exc
                continue
            pinner.note(target.host, address)
            info["connected_address"] = address
            break
        if writer is None:
            raise ConnectionError(f"connect to {target.host}:{target.port} failed: "
                                  f"{type(last).__name__ if last else 'no address'}")
    _nodelay(writer)
    ssl_object = writer.get_extra_info("ssl_object")
    if ssl_object is not None:
        info["alpn"] = ssl_object.selected_alpn_protocol() or ""
    return reader, writer, info


async def close_quietly(writer: Any) -> None:
    if writer is None:
        return
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 1.0)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Building requests
# ---------------------------------------------------------------------------


def _bytes_of(value: Any, what: str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    text = "" if value is None else str(value)
    try:
        return text.encode("latin-1")  # one byte per code point 0-255, exact
    except UnicodeEncodeError:
        raise WireRefused(f"{what} must use characters 0-255 (bytes); use raw_b64 for "
                          "anything else") from None


def _header_pairs(headers: Any) -> List[Tuple[bytes, bytes]]:
    pairs: List[Tuple[bytes, bytes]] = []
    if isinstance(headers, dict):
        items: Iterable = headers.items()
    elif isinstance(headers, (list, tuple)):
        items = []
        for item in headers:
            if isinstance(item, dict):
                items.append((item.get("name"), item.get("value")))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                items.append((item[0], item[1]))
            else:
                raise WireRefused("headers must be [name, value] pairs or {name, value} objects")
    elif headers in (None, ""):
        items = []
    else:
        raise WireRefused("headers must be a list of [name, value] pairs or an object")
    for name, value in items:
        if name is None:
            continue
        pairs.append((_bytes_of(name, "Header names"), _bytes_of(value, "Header values")))
    if len(pairs) > 100:
        raise WireRefused("At most 100 headers per request")
    return pairs


def build_request(spec: Any, target: WireTarget, *, extra_headers: Sequence[Tuple[str, str]] = ()
                  ) -> bytes:
    """Exact request bytes from a raw string / ``raw_b64`` or a structured spec.

    Structured: ``method``, ``target`` (request target, default the URL's
    path), ``version`` (``HTTP/1.1``), ``headers`` in the order and case
    given (duplicates kept), ``body``, ``chunks`` (list of chunk data; sent
    chunked unless ``chunked`` is false; ``terminate`` false leaves the body
    open), ``line_ending`` (``\\r\\n`` or ``\\n``), ``host`` (false: no Host
    header is added) and ``content_length`` (``auto``, a number sent as is, or
    null for none)."""
    if isinstance(spec, (str, bytes, bytearray)):
        spec = {"raw": spec}
    if not isinstance(spec, dict):
        raise WireRefused("Each request must be an object or a raw string")
    if spec.get("raw_b64") not in (None, ""):
        try:
            data = base64.b64decode(str(spec["raw_b64"]), validate=True)
        except (ValueError, TypeError):
            raise WireRefused("raw_b64 is not valid base64") from None
    elif spec.get("raw") not in (None, ""):
        data = _bytes_of(spec["raw"], "raw")
    else:
        method = _bytes_of(str(spec.get("method") or "GET").strip(), "method")
        if not _TOKEN.match(method):
            raise WireRefused("method must be a token (letters, digits, -)")
        request_target = _bytes_of(spec.get("target") or target.path, "target")
        version = _bytes_of(spec.get("version") or "HTTP/1.1", "version")
        eol = _bytes_of(spec.get("line_ending") or "\r\n", "line_ending")
        if eol not in (b"\r\n", b"\n"):
            raise WireRefused("line_ending must be \\r\\n or \\n")
        headers = _header_pairs(spec.get("headers"))
        names = {name.strip().lower() for name, _ in headers}
        if spec.get("host", True) is not False and b"host" not in names:
            headers.insert(0, (b"Host", target.authority.encode("ascii")))
        for name, value in extra_headers:
            if name.lower().encode() not in names:
                headers.append((name.encode("latin-1"), value.encode("latin-1")))
        chunks = spec.get("chunks")
        if chunks is not None:
            if not isinstance(chunks, list):
                raise WireRefused("chunks must be a list of strings")
            body = b"".join(b"%x" % len(c) + eol + c + eol
                            for c in (_bytes_of(item, "chunks") for item in chunks))
            if spec.get("terminate", True) is not False:
                body += b"0" + eol + eol
            if spec.get("chunked", True) is not False and b"transfer-encoding" not in names:
                headers.append((b"Transfer-Encoding", b"chunked"))
        else:
            body = _bytes_of(spec.get("body"), "body") if spec.get("body") is not None else b""
        length = spec.get("content_length", "auto")
        if length == "auto":
            if (body or method.upper() in (b"POST", b"PUT", b"PATCH")) and not (
                    names & {b"content-length", b"transfer-encoding"}) and chunks is None:
                headers.append((b"Content-Length", str(len(body)).encode()))
        elif length is not None:
            headers.append((b"Content-Length", _bytes_of(length, "content_length")))
        head = method + b" " + request_target + b" " + version + eol
        head += b"".join(name + b": " + value + eol for name, value in headers)
        data = head + eol + body
    if not data:
        raise WireRefused("Empty request")
    if len(data) > MAX_REQUEST_BYTES:
        raise WireRefused(f"A request is limited to {MAX_REQUEST_BYTES} bytes")
    return data


# ---------------------------------------------------------------------------
# Reading the request back: methods, framing, credentials
# ---------------------------------------------------------------------------


def request_lines(data: bytes) -> List[Tuple[str, str]]:
    """``(METHOD, target)`` of every line in ``data`` shaped like a request line
    (the request itself and any request smuggled inside its body)."""
    return [(m.group(1).decode("ascii", "replace").upper(),
             m.group(2).decode("latin-1", "replace"))
            for m in _REQUEST_LINE.finditer(data[:MAX_REQUEST_BYTES])]


def _split_head(data: bytes) -> Tuple[bytes, bytes, bool]:
    """(head, rest, bare_lf) of one message."""
    crlf = data.find(b"\r\n\r\n")
    lf = data.find(b"\n\n")
    if crlf != -1 and (lf == -1 or crlf < lf):
        return data[:crlf], data[crlf + 4:], False
    if lf != -1:
        return data[:lf], data[lf + 2:], True
    return data, b"", False


def framing(data: bytes) -> Dict[str, Any]:
    """What is unusual about a request's framing (headers of the first message)."""
    head, rest, bare_lf = _split_head(data)
    lines = head.split(b"\n")
    flags: List[str] = []
    if bare_lf or any(not line.endswith(b"\r") for line in lines[:-1] if line):
        flags.append("bare_lf_line_endings")
    cls: List[bytes] = []
    tes: List[bytes] = []
    for line in lines[1:]:
        raw = line.rstrip(b"\r")
        if not raw:
            continue
        if raw[:1] in (b" ", b"\t"):
            flags.append("folded_header")
            continue
        name, sep, value = raw.partition(b":")
        if not sep:
            flags.append("header_without_colon")
            continue
        clean = name.strip().lower()
        if name != name.strip() or not _TOKEN.match(name.strip() or b"-"):
            flags.append("obfuscated_header_name")
        if clean == b"content-length":
            cls.append(value.strip())
        elif clean == b"transfer-encoding":
            tes.append(value)
            if value not in (b" chunked", b"chunked"):
                flags.append("obfuscated_transfer_encoding")
    if cls and tes:
        flags.append("content_length_and_transfer_encoding")
    if len(cls) > 1:
        flags.append("duplicate_content_length" if len(set(cls)) == 1
                     else "conflicting_content_length")
    if len(tes) > 1:
        flags.append("duplicate_transfer_encoding")
    if len(cls) == 1 and not tes and cls[0].isdigit() and len(rest) > int(cls[0]):
        flags.append("bytes_after_declared_body")
    if len(request_lines(data)) > 1:
        flags.append("embedded_request_line")
    flags = list(dict.fromkeys(flags))
    return {"flags": flags, "ambiguous": bool(flags), "content_length": [c.decode("latin-1")
            for c in cls], "transfer_encoding": [t.decode("latin-1").strip() for t in tes]}


def redact_raw(data: bytes) -> bytes:
    return _CREDENTIAL_LINE.sub(rb"\1 [redacted]", data)


def _raw_text(data: bytes, limit: int = RECORD_BYTES) -> Dict[str, Any]:
    clipped = data[:limit]
    return {"text": redact_raw(clipped).decode("latin-1"), "bytes": len(data),
            "truncated": len(data) > limit}


def _sequence_from_args(raw: Any = None, raw_b64: Any = None, requests: Any = None,
                        **structured: Any) -> List[Any]:
    if requests not in (None, ""):
        if not isinstance(requests, list):
            raise WireRefused("requests must be a list")
        return list(requests)
    if raw_b64 not in (None, ""):
        return [{"raw_b64": raw_b64}]
    if raw not in (None, ""):
        return [{"raw": raw}]
    return [{k: v for k, v in structured.items() if v is not None}]


def methods_and_ambiguity(args: Any) -> Tuple[set, bool]:
    """Write methods and ambiguous framing in a ``send_raw_http`` call's arguments
    (used by the mutation-lease classifier; never raises)."""
    args = args if isinstance(args, dict) else {}
    try:
        target = target_of(str(args.get("url") or "http://placeholder.invalid/"))
    except WireRefused:
        target = target_of("http://placeholder.invalid/")
    methods: set = set()
    ambiguous = False
    try:
        keys = ("raw", "raw_b64", "requests", "method", "target", "version", "headers", "body",
                "chunks", "chunked", "terminate", "line_ending", "host", "content_length")
        specs = _sequence_from_args(**{k: args.get(k) for k in keys})
        for spec in specs[:MAX_SEQUENCE + 1]:
            data = build_request(spec, target)
            lines = request_lines(data)
            methods.update(method for method, _ in lines)
            if not lines:
                ambiguous = True  # no readable request line: unknown framing
            if framing(data)["ambiguous"]:
                ambiguous = True
    except Exception:
        return {"UNREAD"}, True
    return methods, ambiguous


def is_mutating_args(args: Any) -> bool:
    methods, ambiguous = methods_and_ambiguity(args)
    return ambiguous or bool(methods - SAFE_METHODS)


# ---------------------------------------------------------------------------
# Parsing responses (tolerant)
# ---------------------------------------------------------------------------


def _line_end(buf: bytes, start: int) -> Tuple[int, int]:
    """(index of the line's end, index after the terminator) or (-1, -1)."""
    at = buf.find(b"\n", start)
    if at == -1:
        return -1, -1
    end = at - 1 if at > start and buf[at - 1:at] == b"\r" else at
    return end, at + 1


def parse_one(buf: bytes, start: int, *, method: str = "GET", eof: bool = False
              ) -> Tuple[Optional[Dict[str, Any]], int]:
    """One response from ``buf[start:]``: ``(response, next_offset)``.

    ``response`` is None when more bytes are needed. With ``eof`` (the
    connection closed or the read timed out) whatever is there is returned,
    marked ``incomplete``."""
    if start >= len(buf):
        return None, start
    head_end = -1
    sep_len = 4
    crlf = buf.find(b"\r\n\r\n", start)
    lf = buf.find(b"\n\n", start)
    if crlf != -1 and (lf == -1 or crlf < lf):
        head_end = crlf
    elif lf != -1:
        head_end, sep_len = lf, 2
    if head_end == -1:
        if not eof:
            return None, start
        return {"status": 0, "incomplete": True, "unparsed": True,
                "raw_start": start, "raw_end": len(buf), "headers": [], "body": b""}, len(buf)
    head = buf[start:head_end].decode("latin-1")
    lines = head.replace("\r\n", "\n").split("\n")
    status_line = lines[0]
    match = re.match(r"^(HTTP/\d(?:\.\d)?)\s+(\d{3})(?:\s+(.*))?$", status_line.strip())
    if not match:
        return {"status": 0, "unparsed": True, "status_line": status_line[:200],
                "raw_start": start, "raw_end": len(buf), "headers": [], "body": b"",
                "incomplete": not eof}, len(buf)
    status = int(match.group(2))
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))
    lower: Dict[str, List[str]] = {}
    for name, value in headers:
        lower.setdefault(name.lower(), []).append(value)
    body_start = head_end + sep_len
    response: Dict[str, Any] = {
        "version": match.group(1), "status": status, "reason": (match.group(3) or "").strip(),
        "headers": headers, "raw_start": start,
    }
    if 100 <= status < 200 and status != 101:
        response.update(body=b"", interim=True, raw_end=body_start)
        return response, body_start
    if method.upper() == "HEAD" or status in (204, 304) or status == 101:
        response.update(body=b"", raw_end=body_start)
        return response, body_start
    te = ",".join(lower.get("transfer-encoding", [])).lower()
    if te and te.replace(" ", "").split(",")[-1] == "chunked":
        return _parse_chunked(buf, body_start, response, eof)
    lengths = lower.get("content-length", [])
    if lengths:
        if len(set(lengths)) > 1:
            response["conflicting_content_length"] = lengths
        try:
            length = int(lengths[0])
        except ValueError:
            length = -1
        if length >= 0:
            end = body_start + length
            if len(buf) >= end:
                response.update(body=buf[body_start:end], raw_end=end)
                return response, end
            if not eof:
                return None, start
            response.update(body=buf[body_start:], raw_end=len(buf), incomplete=True,
                            expected_length=length)
            return response, len(buf)
    # No framing: the body runs to the end of the connection.
    if not eof:
        return None, start
    response.update(body=buf[body_start:], raw_end=len(buf), read_until_close=True)
    return response, len(buf)


def _parse_chunked(buf: bytes, at: int, response: Dict[str, Any], eof: bool
                   ) -> Tuple[Optional[Dict[str, Any]], int]:
    body = bytearray()
    start = response["raw_start"]
    last_chunk_start = at
    while True:
        last_chunk_start = at
        end, after = _line_end(buf, at)
        if end == -1:
            break
        size_text = buf[at:end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            # A malformed size line never becomes valid: stop at it.
            response.update(body=bytes(body), raw_end=len(buf) if eof else at,
                            malformed_chunk=size_text[:40].decode("latin-1"),
                            last_chunk_start=last_chunk_start - start)
            return response, (len(buf) if eof else at)
        if size == 0:
            cursor = after  # trailers until an empty line
            while True:
                t_end, t_after = _line_end(buf, cursor)
                if t_end == -1:
                    if not eof:
                        return None, start
                    # Incomplete trailer section: keep the body read so far
                    # and where the last (zero-size) chunk started.
                    response.update(body=bytes(body), raw_end=len(buf), incomplete=True,
                                    incomplete_trailers=True,
                                    last_chunk_start=last_chunk_start - start)
                    return response, len(buf)
                if t_end == cursor:
                    response.update(body=bytes(body), raw_end=t_after, chunked=True)
                    return response, t_after
                response.setdefault("trailers", []).append(
                    buf[cursor:t_end].decode("latin-1")[:200])
                cursor = t_after
        data_end = after + size
        if len(buf) < data_end:
            if eof:
                body += buf[after:]
            break
        body += buf[after:data_end]
        crlf_end, crlf_after = _line_end(buf, data_end)
        if crlf_end == -1:
            break
        if crlf_end != data_end:
            response["chunk_size_mismatch"] = True
        at = crlf_after
    if not eof:
        return None, start
    response.update(body=bytes(body), raw_end=len(buf), incomplete=True,
                    last_chunk_start=last_chunk_start - start)
    return response, len(buf)


async def read_responses(reader: asyncio.StreamReader, methods: Sequence[str], *,
                         deadline: float, cap: int = MAX_READ_BYTES,
                         started: Optional[float] = None) -> Dict[str, Any]:
    """Read up to ``len(methods)`` final responses in order from ``reader``."""
    buf = b""
    offset = 0
    out: List[Dict[str, Any]] = []
    interim: List[Dict[str, Any]] = []
    eof = timed_out = truncated = False
    first_byte = None
    started = time.monotonic() if started is None else started
    while len(out) < len(methods):
        parsed, nxt = parse_one(buf, offset, method=methods[len(out)])
        if parsed is not None:
            parsed["elapsed_s"] = round(time.monotonic() - started, 3)
            (interim if parsed.get("interim") else out).append(parsed)
            offset = nxt
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            chunk = await asyncio.wait_for(reader.read(65536), remaining)
        except asyncio.TimeoutError:
            timed_out = True
            break
        except (OSError, ssl.SSLError):
            eof = True
            break
        if not chunk:
            eof = True
            break
        if first_byte is None:
            first_byte = time.monotonic() - started
        buf += chunk
        if len(buf) > cap:
            buf = buf[:cap]
            truncated = True
            break
    if len(out) < len(methods) and offset < len(buf):
        parsed, offset = parse_one(buf, offset, method=methods[len(out)], eof=True)
        if parsed is not None:
            parsed["elapsed_s"] = round(time.monotonic() - started, 3)
            out.append(parsed)
    return {"responses": out, "interim": interim, "raw": buf, "tail": buf[offset:],
            "eof": eof, "timed_out": timed_out, "truncated": truncated,
            "first_byte_s": round(first_byte, 3) if first_byte is not None else None,
            "elapsed_s": round(time.monotonic() - started, 3)}


# ---------------------------------------------------------------------------
# Gates, sending and recording
# ---------------------------------------------------------------------------


def check_write_rules(manager: Any, target: WireTarget, data: bytes) -> None:
    """The run's write rules for every request line and for ambiguous framing."""
    from app.services.agent.assessment_scope import assert_method_allowed

    lines = request_lines(data) or [("UNREAD", target.path)]
    ambiguous = framing(data)["ambiguous"]
    for method, request_target in lines:
        path = request_target if request_target.startswith("/") else (
            urlsplit(request_target).path or target.path)
        url = target.origin + (path if path.startswith("/") else "/" + path)
        check = method
        if method in SAFE_METHODS and ambiguous:
            check = "POST"  # ambiguous framing may carry a write past the front end
        elif method == "UNREAD" or not re.fullmatch(r"[A-Z]{3,12}", method):
            check = "POST"
        try:
            assert_method_allowed(manager, url, check)
        except ValueError as exc:
            why = "ambiguous framing" if check != method else method
            raise WireRefused(f"needs write permission ({why}): {exc}") from None


async def admit(manager: Any, url: str, count: int) -> None:
    """Scope, pilot and request-ceiling gates for ``count`` requests to ``url``."""
    from app.services.agent.assessment_scope import assert_url_in_scope
    from app.services.agent.pilot_policy import current_pilot
    from app.services.agent.request_budget import acquire_async

    if current_pilot() is not None:
        raise WireRefused("Raw wire requests are not part of the anonymous pilot first pass")
    try:
        assert_url_in_scope(manager, url)
    except ValueError as exc:
        raise WireRefused(str(exc)) from None
    from app.services.agent.request_budget import active

    budget = active()
    if budget is not None:
        try:
            room = budget._cap() - budget.used
        except Exception:
            room = None
        if room is not None and room < count:
            raise WireRefused(f"request ceiling: {count} request(s) needed, {max(0, room)} left; "
                              "nothing was sent")
    for _ in range(max(1, int(count))):
        await acquire_async()


def _decode(body: bytes) -> str:
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return body.decode("latin-1")


def response_view(parsed: Optional[Dict[str, Any]], raw: bytes) -> Dict[str, Any]:
    if not parsed:
        return {"status": 0, "no_response": True, "headers": {}, "body": "", "length": 0}
    headers = parsed.get("headers") or []
    text = _decode(parsed.get("body") or b"")
    view = {
        "status": int(parsed.get("status") or 0),
        "reason": parsed.get("reason", ""),
        "version": parsed.get("version", ""),
        "headers": {name: value for name, value in headers},
        "header_list": [[name, value] for name, value in headers][:100],
        "body": text[:BODY_RECORD_CHARS],
        "body_preview": text[:4000],
        "length": len(parsed.get("body") or b""),
        "elapsed_s": parsed.get("elapsed_s"),
    }
    for key in ("incomplete", "incomplete_trailers", "last_chunk_start", "malformed_chunk",
                "chunk_size_mismatch", "conflicting_content_length", "unparsed",
                "read_until_close", "status_line", "trailers", "expected_length"):
        if key in parsed:
            view[key] = parsed[key]
    start, end = parsed.get("raw_start", 0), parsed.get("raw_end", len(raw))
    view["raw"] = _raw_text(raw[start:end])
    return view


def _request_view(target: WireTarget, data: bytes, method: str, request_target: str,
                  identity: str) -> Dict[str, Any]:
    head, body, _ = _split_head(data)
    headers: Dict[str, str] = {}
    for line in head.split(b"\n")[1:]:
        name, sep, value = line.rstrip(b"\r").partition(b":")
        if sep:
            headers[name.strip().decode("latin-1")] = value.strip().decode("latin-1")
    path = request_target if request_target.startswith("/") else (
        urlsplit(request_target).path or target.path)
    return {"method": method, "url": target.origin + (path or "/"), "identity": identity,
            "headers": headers, "body": _decode(body[:RECORD_BYTES]), "body_len": len(body),
            "raw": _raw_text(data)}


def record_exchange(manager: Any, target: WireTarget, data: bytes, parsed: Optional[Dict[str, Any]],
                    raw_received: bytes, *, wire: Dict[str, Any], identity: str = "anonymous",
                    hypothesis_id: str = "", coverage_cell_id: str = "",
                    test_type: str = "", source: str = "raw_wire") -> str:
    """Store one raw exchange as ``http_exchange``; returns the evidence id ('' on failure)."""
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.write_ledger import record_write

    lines = request_lines(data)
    method, request_target = lines[0] if lines else ("UNREAD", target.path)
    request = _request_view(target, data, method, request_target, identity)
    response = response_view(parsed, raw_received)
    response["url"] = request["url"]
    exchange = {"request": request, "response": response, "wire": wire, "source": source}
    try:
        evidence_id = evidence_store(manager).record(
            "http_exchange", exchange, target=request["url"], identity=identity,
            hypothesis_id=hypothesis_id, coverage_cell_id=coverage_cell_id,
            test_type=test_type, success=0 < response["status"] < 400)
    except Exception:
        logger.debug("raw wire exchange record failed", exc_info=True)
        return ""
    try:
        record_write(method, request["url"], response["status"] or None,
                     headers=response.get("headers") or {}, body=response.get("body") or "",
                     source=source, evidence_id=evidence_id)
    except Exception:
        logger.debug("raw wire write ledger failed", exc_info=True)
    return evidence_id


@dataclass
class SequenceResult:
    target: WireTarget
    requests: List[bytes]
    read: Dict[str, Any] = field(default_factory=dict)
    info: Dict[str, Any] = field(default_factory=dict)
    evidence_ids: List[str] = field(default_factory=list)
    error: str = ""
    connect_s: float = 0.0

    def response(self, index: int) -> Dict[str, Any]:
        responses = self.read.get("responses") or []
        parsed = responses[index] if index < len(responses) else None
        return response_view(parsed, self.read.get("raw") or b"")


async def send_sequence(manager: Any, url: str, requests: Sequence[bytes], *, timeout: float,
                        identity: str = "anonymous", hypothesis_id: str = "",
                        coverage_cell_id: str = "", test_type: str = "",
                        source: str = "raw_wire", label: str = "",
                        write_rules: bool = True, pinner: Any = None) -> SequenceResult:
    """Send ``requests`` back to back on one pinned connection and read the
    responses in order; record every exchange. Raises :class:`WireRefused`
    before anything is sent when a gate refuses."""
    target = target_of(url)
    if not requests:
        raise WireRefused("No request to send")
    if len(requests) > MAX_SEQUENCE:
        raise WireRefused(f"At most {MAX_SEQUENCE} requests per connection")
    if write_rules:
        for data in requests:
            check_write_rules(manager, target, data)
    await admit(manager, target.url, len(requests))
    timeout = max(MIN_TIMEOUT, min(MAX_TIMEOUT, float(timeout or 10)))
    from app.services.agent.egress_governor import current_governor

    governor = current_governor()
    if governor is not None:
        await governor.acquire_async(target.url)
    result = SequenceResult(target=target, requests=list(requests))
    connection_id = uuid.uuid4().hex[:12]
    first_status: Optional[int] = None
    writer = None
    started = time.monotonic()
    try:
        try:
            reader, writer, info = await open_connection(target, timeout=timeout, pinner=pinner)
        except WireRefused:
            raise
        except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
            result.error = f"connect failed: {type(exc).__name__}: {str(exc)[:200]}"
            result.info = {"via_proxy": _route()[1]}
            return result
        result.info = info
        result.connect_s = round(time.monotonic() - started, 3)
        methods = []
        for data in requests:
            lines = request_lines(data)
            methods.append(lines[0][0] if lines else "GET")
        sent_at = time.monotonic()
        writer.write(b"".join(requests))
        await writer.drain()
        result.read = await read_responses(reader, methods, deadline=sent_at + timeout,
                                           started=sent_at)
    finally:
        await close_quietly(writer)
        if governor is not None:
            responses = result.read.get("responses") or []
            first_status = int(responses[0].get("status") or 0) if responses else None
            governor.release(target.url, first_status)
    raw = result.read.get("raw") or b""
    responses = result.read.get("responses") or []
    for index, data in enumerate(requests):
        parsed = responses[index] if index < len(responses) else None
        wire = {
            "connection_id": connection_id, "sequence_index": index,
            "sequence_length": len(requests), "pipelined": len(requests) > 1,
            "label": label, "via_proxy": result.info.get("via_proxy", ""),
            "connected_address": result.info.get("connected_address", ""),
            "tls": target.tls, "alpn": result.info.get("alpn", ""),
            "framing": framing(data), "timed_out": bool(result.read.get("timed_out"))
            and parsed is None, "connection_closed": bool(result.read.get("eof")),
            "first_byte_s": result.read.get("first_byte_s"),
        }
        if index == len(requests) - 1 and result.read.get("tail"):
            wire["unparsed_tail"] = _raw_text(result.read["tail"], 4096)
        result.evidence_ids.append(record_exchange(
            manager, target, data, parsed, raw, wire=wire, identity=identity,
            hypothesis_id=hypothesis_id, coverage_cell_id=coverage_cell_id,
            test_type=test_type, source=source))
    return result


def summarize(result: SequenceResult) -> Dict[str, Any]:
    out = []
    for index, _data in enumerate(result.requests):
        view = result.response(index)
        out.append({
            "index": index, "evidence_id": result.evidence_ids[index]
            if index < len(result.evidence_ids) else "",
            "status": view.get("status"), "reason": view.get("reason", ""),
            "headers": view.get("header_list", [])[:40],
            "body_preview": (view.get("body") or "")[:1500],
            "length": view.get("length", 0), "elapsed_s": view.get("elapsed_s"),
            **{k: view[k] for k in ("incomplete", "incomplete_trailers", "last_chunk_start",
                                    "malformed_chunk", "unparsed", "no_response",
                                    "conflicting_content_length") if k in view},
        })
    return {
        "url": result.target.url, "connected_address": result.info.get("connected_address", ""),
        "via_proxy": result.info.get("via_proxy", ""), "tls": result.target.tls,
        "requests_sent": len(result.requests) if not result.error else 0,
        "responses": out, "timed_out": bool(result.read.get("timed_out")),
        "connection_closed": bool(result.read.get("eof")),
        "first_byte_s": result.read.get("first_byte_s"),
        "elapsed_s": result.read.get("elapsed_s"),
        "framing": [framing(d)["flags"] for d in result.requests],
        **({"unparsed_tail": _raw_text(result.read["tail"], 2000)["text"]}
           if result.read.get("tail") else {}),
        **({"error": result.error} if result.error else {}),
    }


async def run_tool(manager: Any, url: str = "", raw: Any = None, raw_b64: Any = None,
                   requests: Any = None, method: Any = None, target: Any = None,
                   version: Any = None, headers: Any = None, body: Any = None,
                   chunks: Any = None, chunked: Any = None, terminate: Any = None,
                   line_ending: Any = None, host: Any = None, content_length: Any = "auto",
                   timeout: Any = 10, identity: str = "", hypothesis_id: str = "",
                   coverage_cell_id: str = "", test_type: str = "", **_: Any) -> Dict[str, Any]:
    """The ``send_raw_http`` agent tool."""
    from app.core.config import settings

    if not getattr(settings, "AGENT_RAW_WIRE_TOOL", True):
        return {"success": False, "error": "raw_wire_disabled",
                "reason": "AGENT_RAW_WIRE_TOOL is off"}
    try:
        wire_target = target_of(url)
        specs = _sequence_from_args(
            raw=raw, raw_b64=raw_b64, requests=requests, method=method, target=target,
            version=version, headers=headers, body=body, chunks=chunks, chunked=chunked,
            terminate=terminate, line_ending=line_ending, host=host,
            content_length=content_length)
        if len(specs) > MAX_SEQUENCE:
            raise WireRefused(f"At most {MAX_SEQUENCE} requests per call")
        extra: List[Tuple[str, str]] = []
        label = "anonymous"
        if identity and identity != "anonymous":
            from app.services.agent.assessment_sessions import identity_registry

            try:
                session = identity_registry(manager).resolve(identity, wire_target.url)
            except ValueError as exc:
                raise WireRefused(str(exc)) from None
            extra = [(str(k), str(v)) for k, v in (session.get("headers") or {}).items()]
            cookies = "; ".join(f"{c.get('name')}={c.get('value')}"
                                for c in session.get("cookies") or []
                                if isinstance(c, dict) and c.get("name"))
            if cookies:
                extra.append(("Cookie", cookies))
            label = identity
        built = [build_request(spec, wire_target,
                               extra_headers=extra if isinstance(spec, dict) and not (
                                   spec.get("raw") or spec.get("raw_b64")) else ())
                 for spec in specs]
        result = await send_sequence(manager, wire_target.url, built, timeout=float(timeout or 10),
                                     identity=label, hypothesis_id=hypothesis_id,
                                     coverage_cell_id=coverage_cell_id, test_type=test_type)
    except WireRefused as exc:
        return {"success": False, "error": "refused", "reason": str(exc)[:400]}
    except Exception as exc:  # RequestBudgetExhausted and friends
        return {"success": False, "error": type(exc).__name__, "reason": str(exc)[:300]}
    summary = summarize(result)
    return {"success": not result.error, **summary,
            "evidence_ids": [e for e in result.evidence_ids if e]}


__all__ = [
    "MAX_SEQUENCE", "WireRefused", "WireTarget", "build_request", "framing", "is_mutating_args",
    "open_connection", "parse_one", "read_responses", "record_exchange", "request_lines",
    "run_tool", "send_sequence", "summarize", "target_of",
]
