"""Synchronized race sending (x1, T79).

A burst built from separate connections (``asyncio.gather`` over httpx) starts
each request at a different time: connection set-up, TLS handshakes and
scheduling spread the arrivals over tens of milliseconds, wider than most
check-then-act windows. Two ways to make N requests arrive together:

* **HTTP/1.1 last-byte sync** (``last_byte_h1``): open N pinned connections
  first (TCP and TLS done), write every request except its final byte, wait a
  moment for those bytes to reach the server, then write all the final bytes
  back to back with no await between them. The server can only finish
  parsing each request when its last byte arrives, so all N complete within
  the release spread (reported).
* **HTTP/2 single packet** (``h2_single_packet``): one connection, N streams;
  each stream's headers and all but the last body byte are sent first, then
  every stream's final DATA frame (END_STREAM) goes out in one write. Needs
  the ``h2`` package and a server that speaks HTTP/2 (ALPN ``h2`` over TLS,
  or prior-knowledge h2c over cleartext when asked explicitly). ``auto`` uses
  it when TLS negotiates ``h2`` and falls back to last-byte sync otherwise.

Every connection is opened by ``raw_wire.open_connection`` (assessment
pinning, never-list, RoE exclusions, assessment / upstream proxy through
CONNECT). Slots may differ (a mixed burst: a few redeems and a balance read
on the same barrier). The burst is bounded (``MAX_SLOTS``).

``run_tool`` is the ``test_race_condition`` agent tool: scope and write rules
for every slot, the request ceiling, one egress-governor admission for the
burst, every exchange recorded, a ``race_sync_probe`` receipt naming them, and
run-ledger rows for a state-changing burst (and its cleanup).

ARTEX's RaceHTTP was read for the idea only; independent implementation.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from app.services.agent import raw_wire

logger = logging.getLogger(__name__)

DEFAULT_SLOTS = 10
MAX_SLOTS = 30
MIN_SLOTS = 2
MAX_BODY_BYTES = 16 * 1024
SETTLE_SECONDS = 0.15
MODES = ("auto", "last_byte_h1", "h2_single_packet")
RECEIPT_KIND = "race_sync_probe"
_HOP_BY_HOP = frozenset({"connection", "keep-alive", "proxy-connection", "transfer-encoding",
                         "upgrade", "host", "te"})


def h2_available() -> bool:
    try:
        import h2.connection  # noqa: F401
    except Exception:
        return False
    return True


@dataclass
class Slot:
    method: str
    url: str
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    role: str = "write"

    @property
    def target(self) -> raw_wire.WireTarget:
        return raw_wire.target_of(self.url)

    def h1_bytes(self) -> bytes:
        target = self.target
        lines = [f"{self.method} {target.path} HTTP/1.1", f"Host: {target.authority}"]
        names = {name.lower() for name, _ in self.headers}
        for name, value in self.headers:
            if name.lower() in ("host", "content-length", "transfer-encoding", "connection"):
                continue
            lines.append(f"{name}: {value}")
        if self.body or self.method in ("POST", "PUT", "PATCH"):
            lines.append(f"Content-Length: {len(self.body)}")
        if "connection" not in names:
            lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + self.body


def build_slots(*, url: str, method: str = "POST", count: int = DEFAULT_SLOTS,
                headers: Optional[Dict[str, str]] = None, body: Any = None,
                requests: Optional[List[Dict[str, Any]]] = None,
                reads: Optional[Dict[str, Any]] = None) -> List[Slot]:
    """Slots for one burst: ``requests`` as given, or ``count`` copies of the
    primary request plus ``reads`` (``{"url", "count", "method", "headers"}``)."""
    base_headers = [(str(k), str(v)) for k, v in (headers or {}).items()]

    def encode(value: Any) -> Tuple[bytes, Optional[str]]:
        if value is None or value == "":
            return b"", None
        if isinstance(value, (dict, list)):
            return json.dumps(value).encode(), "application/json"
        data = str(value).encode("utf-8")
        return data, None

    def slot(spec: Dict[str, Any], role: str) -> Slot:
        slot_method = str(spec.get("method") or "GET").upper().strip()
        data, ctype = encode(spec.get("body"))
        if len(data) > MAX_BODY_BYTES:
            raise raw_wire.WireRefused(f"A race slot body is limited to {MAX_BODY_BYTES} bytes")
        slot_headers = list(base_headers) + [(str(k), str(v)) for k, v in
                                             (spec.get("headers") or {}).items()]
        if ctype and not any(k.lower() == "content-type" for k, _ in slot_headers):
            slot_headers.append(("Content-Type", ctype))
        return Slot(method=slot_method, url=str(spec.get("url") or url), headers=slot_headers,
                    body=data, role=role)

    out: List[Slot] = []
    if requests:
        if not isinstance(requests, list):
            raise raw_wire.WireRefused("requests must be a list of request objects")
        for spec in requests:
            if not isinstance(spec, dict):
                raise raw_wire.WireRefused("each request must be an object")
            method_ = str(spec.get("method") or "GET").upper()
            role = str(spec.get("role") or ("read" if method_ in raw_wire.SAFE_METHODS
                                            else "write"))
            out.append(slot(spec, role))
    else:
        count = max(1, int(count or DEFAULT_SLOTS))
        primary = {"method": method or "POST", "url": url, "body": body}
        role = "read" if str(method or "POST").upper() in raw_wire.SAFE_METHODS else "write"
        out.extend(slot(primary, role) for _ in range(count))
        if reads:
            if not isinstance(reads, dict):
                raise raw_wire.WireRefused("reads must be an object {url, count, headers}")
            read_spec = {"method": str(reads.get("method") or "GET"),
                         "url": reads.get("url") or url, "headers": reads.get("headers") or {}}
            out.extend(slot(read_spec, "read")
                       for _ in range(max(1, min(MAX_SLOTS, int(reads.get("count") or 1)))))
    if len(out) < MIN_SLOTS:
        raise raw_wire.WireRefused(f"A race needs at least {MIN_SLOTS} requests")
    if len(out) > MAX_SLOTS:
        raise raw_wire.WireRefused(f"A race burst is limited to {MAX_SLOTS} requests")
    return out


# ---------------------------------------------------------------------------
# Senders
# ---------------------------------------------------------------------------


async def _burst_h1(slots: Sequence[Slot], *, timeout: float) -> Dict[str, Any]:
    pinner = raw_wire._pinner()  # one lookup, judged once, for every connection
    opened = await asyncio.gather(*[
        raw_wire.open_connection(s.target, timeout=timeout, alpn=("http/1.1",), pinner=pinner)
        for s in slots], return_exceptions=True)
    failures = [o for o in opened if isinstance(o, BaseException)]
    if failures:
        for item in opened:
            if not isinstance(item, BaseException):
                await raw_wire.close_quietly(item[1])
        first = failures[0]
        if isinstance(first, raw_wire.WireRefused):
            raise first
        raise ConnectionError(f"pre-connect failed for {len(failures)}/{len(slots)} slots: "
                              f"{type(first).__name__}: {str(first)[:160]}")
    payloads = [s.h1_bytes() for s in slots]
    try:
        for (reader, writer, _info), payload in zip(opened, payloads):
            writer.write(payload[:-1])
        await asyncio.gather(*[item[1].drain() for item in opened])
        await asyncio.sleep(SETTLE_SECONDS)
        released: List[float] = []
        for (reader, writer, _info), payload in zip(opened, payloads):
            writer.write(payload[-1:])
            released.append(time.perf_counter())
        await asyncio.gather(*[item[1].drain() for item in opened], return_exceptions=True)
        release_at = time.monotonic()
        reads = await asyncio.gather(*[
            raw_wire.read_responses(item[0], [s.method], deadline=release_at + timeout,
                                    started=release_at)
            for item, s in zip(opened, slots)])
    finally:
        for item in opened:
            await raw_wire.close_quietly(item[1])
    results = []
    for index, (slot, read) in enumerate(zip(slots, reads)):
        parsed = (read.get("responses") or [None])[0]
        results.append({"parsed": parsed, "raw": read.get("raw") or b"", "sent": payloads[index],
                        "release_offset_ms": round((released[index] - released[0]) * 1000, 3),
                        "connected_address": opened[index][2].get("connected_address", ""),
                        "via_proxy": opened[index][2].get("via_proxy", ""),
                        "timed_out": bool(read.get("timed_out")) and parsed is None})
    spread = (max(released) - min(released)) * 1000 if released else 0.0
    return {"mode": "last_byte_h1", "results": results, "release_spread_ms": round(spread, 3),
            "single_write": False, "connections": len(slots)}


def _h2_headers(slot: Slot) -> List[Tuple[bytes, bytes]]:
    target = slot.target
    headers = [(b":method", slot.method.encode()), (b":scheme", target.scheme.encode()),
               (b":authority", target.authority.encode()), (b":path", target.path.encode("latin-1"))]
    for name, value in slot.headers:
        lower = name.lower()
        if lower in _HOP_BY_HOP or lower == "content-length":
            continue
        headers.append((lower.encode("latin-1"), str(value).encode("latin-1")))
    if slot.body or slot.method in ("POST", "PUT", "PATCH"):
        headers.append((b"content-length", str(len(slot.body)).encode()))
    return headers


async def _burst_h2(slots: Sequence[Slot], *, timeout: float, prior_knowledge: bool
                    ) -> Dict[str, Any]:
    import h2.config
    import h2.connection
    import h2.events

    target = slots[0].target
    if any(raw_wire.target_of(s.url).origin != target.origin for s in slots):
        raise raw_wire.WireRefused("h2_single_packet needs every request on one origin")
    reader, writer, info = await raw_wire.open_connection(target, timeout=timeout, alpn=("h2",))
    try:
        if target.tls and info.get("alpn") != "h2":
            raise H2Unsupported(f"the server did not negotiate h2 (ALPN: "
                                f"{info.get('alpn') or 'none'})")
        if not target.tls and not prior_knowledge:
            raise H2Unsupported("cleartext HTTP/2 needs h2_single_packet explicitly")
        conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
            client_side=True, header_encoding=None))
        conn.initiate_connection()
        streams: Dict[int, int] = {}
        for index, slot in enumerate(slots):
            stream_id = conn.get_next_available_stream_id()
            streams[stream_id] = index
            conn.send_headers(stream_id, _h2_headers(slot), end_stream=False)
            if len(slot.body) > 1:
                conn.send_data(stream_id, slot.body[:-1])
        writer.write(conn.data_to_send())
        await writer.drain()
        # Let the server's SETTINGS arrive (and acknowledge them) before release.
        settle_until = time.monotonic() + SETTLE_SECONDS
        responses: Dict[int, Dict[str, Any]] = {sid: {"headers": [], "body": bytearray(),
                                                      "ended": False, "reset": None}
                                                for sid in streams}

        def handle(events) -> None:
            for event in events:
                sid = getattr(event, "stream_id", None)
                row = responses.get(sid) if sid is not None else None
                if isinstance(event, h2.events.ResponseReceived) and row is not None:
                    row["headers"] = [(k.decode("latin-1"), v.decode("latin-1"))
                                      for k, v in event.headers]
                    row["at"] = time.monotonic()
                elif isinstance(event, h2.events.DataReceived) and row is not None:
                    if len(row["body"]) < raw_wire.MAX_READ_BYTES:
                        row["body"] += event.data
                    conn.acknowledge_received_data(event.flow_controlled_length, sid)
                elif isinstance(event, h2.events.StreamEnded) and row is not None:
                    row["ended"] = True
                elif isinstance(event, h2.events.StreamReset) and row is not None:
                    row["reset"] = int(event.error_code)
                    row["ended"] = True
                elif isinstance(event, h2.events.ConnectionTerminated):
                    for item in responses.values():
                        item["ended"] = True

        while time.monotonic() < settle_until:
            try:
                data = await asyncio.wait_for(reader.read(65536),
                                              max(0.01, settle_until - time.monotonic()))
            except asyncio.TimeoutError:
                break
            if not data:
                break
            handle(conn.receive_data(data))
            pending = conn.data_to_send()
            if pending:
                writer.write(pending)
                await writer.drain()
        for stream_id, index in streams.items():
            conn.send_data(stream_id, slots[index].body[-1:] if slots[index].body else b"",
                           end_stream=True)
        final = conn.data_to_send()
        writer.write(final)  # every END_STREAM frame in one write
        release_at = time.monotonic()
        await writer.drain()
        deadline = release_at + timeout
        while not all(row["ended"] for row in responses.values()):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                data = await asyncio.wait_for(reader.read(65536), remaining)
            except asyncio.TimeoutError:
                break
            if not data:
                break
            handle(conn.receive_data(data))
            pending = conn.data_to_send()
            if pending:
                writer.write(pending)
                await writer.drain()
    finally:
        await raw_wire.close_quietly(writer)
    results = []
    for stream_id, index in streams.items():
        row = responses[stream_id]
        status = 0
        headers = []
        for name, value in row["headers"]:
            if name == ":status":
                status = int(value) if value.isdigit() else 0
            else:
                headers.append((name, value))
        parsed = ({"status": status, "headers": headers, "body": bytes(row["body"]),
                   "version": "HTTP/2", "reason": "", "raw_start": 0, "raw_end": 0,
                   "elapsed_s": round(row.get("at", release_at) - release_at, 3),
                   **({"stream_reset": row["reset"]} if row["reset"] is not None else {}),
                   **({"incomplete": True} if not row["ended"] else {})}
                  if row["headers"] else None)
        results.append({"parsed": parsed, "raw": b"", "sent": slots[index].h1_bytes(),
                        "release_offset_ms": 0.0, "stream_id": stream_id,
                        "connected_address": info.get("connected_address", ""),
                        "via_proxy": info.get("via_proxy", ""),
                        "timed_out": parsed is None})
    return {"mode": "h2_single_packet", "results": results, "release_spread_ms": 0.0,
            "single_write": True, "final_write_bytes": len(final), "connections": 1,
            "alpn": info.get("alpn", "")}


class H2Unsupported(RuntimeError):
    pass


async def send_burst(slots: Sequence[Slot], *, mode: str = "auto", timeout: float = 15.0
                     ) -> Dict[str, Any]:
    """Release ``slots`` together; no gates (callers apply them)."""
    mode = mode if mode in MODES else "auto"
    timeout = max(raw_wire.MIN_TIMEOUT, min(raw_wire.MAX_TIMEOUT, float(timeout or 15)))
    fallback = ""
    if mode in ("auto", "h2_single_packet"):
        tls = slots[0].target.tls
        if not h2_available():
            fallback = "the h2 package is not installed"
        elif mode == "auto" and not tls:
            fallback = "cleartext target: auto mode does not assume h2c"
        else:
            try:
                out = await _burst_h2(slots, timeout=timeout,
                                      prior_knowledge=(mode == "h2_single_packet"))
                out["requested_mode"] = mode
                return out
            except H2Unsupported as exc:
                fallback = str(exc)
    out = await _burst_h1(slots, timeout=timeout)
    out["requested_mode"] = mode
    if fallback and mode != "last_byte_h1":
        out["fallback_reason"] = fallback
    return out


def timing(burst: Dict[str, Any]) -> Dict[str, Any]:
    elapsed = [r["parsed"].get("elapsed_s") for r in burst.get("results") or []
               if r.get("parsed") and isinstance(r["parsed"].get("elapsed_s"), (int, float))]
    return {
        "mode": burst.get("mode"), "release_spread_ms": burst.get("release_spread_ms"),
        "single_write": bool(burst.get("single_write")),
        "response_spread_ms": round((max(elapsed) - min(elapsed)) * 1000, 3) if elapsed else None,
        "connections": burst.get("connections"),
        **({"fallback_reason": burst["fallback_reason"]} if burst.get("fallback_reason") else {}),
    }


# ---------------------------------------------------------------------------
# The test_race_condition tool
# ---------------------------------------------------------------------------


def _json(body: str) -> Any:
    try:
        return json.loads(body)
    except (TypeError, ValueError):
        return None


async def run_tool(manager: Any, url: str = "", method: str = "POST", concurrency: Any = None,
                   body: Any = None, auth_headers: Optional[Dict[str, str]] = None,
                   expected_unique_field: Optional[str] = None, timeout: Any = 20,
                   mode: str = "auto", requests: Optional[List[Dict[str, Any]]] = None,
                   reads: Optional[Dict[str, Any]] = None, identity: str = "",
                   cleanup: Optional[Dict[str, Any]] = None, hypothesis_id: str = "",
                   coverage_cell_id: str = "", **_: Any) -> Dict[str, Any]:
    from app.services.agent import class_proof_common as common
    from app.services.agent.evidence_store import evidence_store

    url = str(url or "").strip()
    if url and not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    try:
        count = max(MIN_SLOTS, min(MAX_SLOTS, int(concurrency or DEFAULT_SLOTS)))
    except (TypeError, ValueError):
        count = DEFAULT_SLOTS
    headers = {"User-Agent": _user_agent(), **{str(k): str(v) for k, v in (auth_headers or {}).items()}}
    label = "anonymous"
    try:
        if identity and identity != "anonymous":
            from app.services.agent.assessment_sessions import identity_registry

            session = identity_registry(manager).resolve(identity, url)
            headers.update({str(k): str(v) for k, v in (session.get("headers") or {}).items()})
            cookies = "; ".join(f"{c.get('name')}={c.get('value')}"
                                for c in session.get("cookies") or []
                                if isinstance(c, dict) and c.get("name"))
            if cookies:
                headers["Cookie"] = cookies
            label = identity
        slots = build_slots(url=url, method=method, count=count, headers=headers, body=body,
                            requests=requests, reads=reads)
        origin = raw_wire.target_of(url or slots[0].url).origin
        for slot in slots:
            target = slot.target
            if target.origin != origin:
                raise raw_wire.WireRefused("Every request of a burst must use the same origin")
            raw_wire.check_write_rules(manager, target, slot.h1_bytes())
        if cleanup:
            if not isinstance(cleanup, dict) or not cleanup.get("url"):
                raise raw_wire.WireRefused("cleanup must be {method, url[, body]}")
            from app.services.agent.assessment_scope import assert_method_allowed, assert_url_in_scope

            assert_url_in_scope(manager, str(cleanup["url"]))
            assert_method_allowed(manager, str(cleanup["url"]),
                                  str(cleanup.get("method") or "POST").upper())
        await raw_wire.admit(manager, slots[0].url, len(slots))
    except raw_wire.WireRefused as exc:
        return {"success": False, "error": "refused", "reason": str(exc)[:400]}
    except ValueError as exc:
        return {"success": False, "error": "refused", "reason": str(exc)[:400]}
    except Exception as exc:
        return {"success": False, "error": type(exc).__name__, "reason": str(exc)[:300]}

    writes = [s for s in slots if s.role == "write" or s.method not in raw_wire.SAFE_METHODS]
    from app.services.agent.egress_governor import current_governor

    governor = current_governor()
    if governor is not None:
        # One admission for the whole burst: the requests must leave together.
        await governor.acquire_async(slots[0].url)
    burst_id = uuid.uuid4().hex[:12]
    started = time.time()
    if writes:
        common.ledger("race_burst", "test_race_condition", target=slots[0].url,
                      detail=f"synchronized burst {burst_id}: {len(writes)} write request(s) "
                             f"({', '.join(sorted({s.method + ' ' + s.target.path for s in writes}))[:180]})")
    try:
        burst = await send_burst(slots, mode=mode, timeout=float(timeout or 20))
    except raw_wire.WireRefused as exc:
        return {"success": False, "error": "refused", "reason": str(exc)[:400]}
    except Exception as exc:
        return {"success": False, "error": type(exc).__name__, "reason": str(exc)[:300]}
    finally:
        if governor is not None:
            governor.release(slots[0].url, None)

    sync = timing(burst)
    rows: List[Dict[str, Any]] = []
    evidence_ids: List[str] = []
    for index, (slot, result) in enumerate(zip(slots, burst["results"])):
        wire = {"race": {"burst_id": burst_id, "slot": index, "role": slot.role,
                         "mode": burst["mode"], "release_offset_ms": result.get("release_offset_ms"),
                         **({"stream_id": result["stream_id"]} if "stream_id" in result else {})},
                "connected_address": result.get("connected_address", ""),
                "via_proxy": result.get("via_proxy", ""), "tls": slot.target.tls,
                "framing": raw_wire.framing(result["sent"])}
        evidence_id = raw_wire.record_exchange(
            manager, slot.target, result["sent"], result.get("parsed"), result.get("raw") or b"",
            wire=wire, identity=label, hypothesis_id=hypothesis_id,
            coverage_cell_id=coverage_cell_id, test_type="race_condition", source="race_sync")
        evidence_ids.append(evidence_id)
        view = raw_wire.response_view(result.get("parsed"), result.get("raw") or b"")
        parsed_body = _json(view.get("body") or "")
        unique = (parsed_body.get(expected_unique_field)
                  if isinstance(parsed_body, dict) and expected_unique_field else None)
        rows.append({"slot": index, "role": slot.role, "method": slot.method,
                     "path": slot.target.path, "status": view.get("status"),
                     "elapsed_s": view.get("elapsed_s"),
                     "release_offset_ms": result.get("release_offset_ms"),
                     "body": (view.get("body") or "")[:300], "unique_field": unique,
                     "evidence_id": evidence_id})

    write_rows = [r for r in rows if r["role"] == "write"]
    successes = [r for r in write_rows if isinstance(r["status"], int) and 200 <= r["status"] < 300]
    uniques = [str(r["unique_field"]) for r in write_rows if r["unique_field"] is not None]
    indicators: List[str] = []
    if len(successes) > 1:
        indicators.append(f"{len(successes)}/{len(write_rows)} write requests succeeded in one "
                          "synchronized burst (a single-use action should allow at most one).")
    if uniques and len(uniques) != len(set(uniques)):
        indicators.append(f"Duplicate values in '{expected_unique_field}' across the burst.")
    statuses = sorted({str(r["status"]) for r in write_rows})
    if len(statuses) > 2:
        indicators.append("More than two distinct statuses across one synchronized burst.")

    cleanup_result: Dict[str, Any] = {}
    if cleanup:
        try:
            exchange = await manager._http_exchange(
                str(cleanup.get("method") or "POST").upper(), str(cleanup["url"]),
                headers=cleanup.get("headers") or None, body=cleanup.get("body"),
                identity=identity or None, use_auth_session=False,
                hypothesis_id=hypothesis_id, coverage_cell_id=coverage_cell_id)
            status = int((exchange.get("response") or {}).get("status") or 0)
            cleanup_result = {"status": status, "ok": 200 <= status < 300,
                              "evidence_id": exchange.get("evidence_id", "")}
        except Exception as exc:
            cleanup_result = {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
    if writes:
        common.ledger("race_cleanup", "test_race_condition", target=slots[0].url,
                      detail=(f"burst {burst_id}: cleanup {cleanup.get('method', 'POST')} "
                              f"{urlsplit(str(cleanup.get('url'))).path} -> "
                              f"{cleanup_result.get('status', cleanup_result.get('error', '?'))}"
                              if cleanup else
                              f"burst {burst_id}: no cleanup request given; "
                              f"{len(successes)} write(s) succeeded and were not undone"))

    receipt = {
        "operation": "race_sync_burst", "test_type": "race_condition", "burst_id": burst_id,
        "url": slots[0].url, "path": raw_wire.target_of(slots[0].url).path,
        "method": slots[0].method, "synchronized": True, **sync,
        "slots": len(slots), "writes": len(write_rows), "reads": len(rows) - len(write_rows),
        "write_successes": len(successes), "status_distribution": _distribution(rows),
        "overrun_signal": bool(indicators), "indicators": indicators,
        "exchange_ids": [e for e in evidence_ids if e], "cleanup": cleanup_result,
        "started_at": started,
    }
    try:
        receipt_id = evidence_store(manager).record(
            RECEIPT_KIND, receipt, target=slots[0].url, identity=label,
            hypothesis_id=hypothesis_id, coverage_cell_id=coverage_cell_id,
            test_type="race_condition", success=bool(indicators))
    except Exception:
        logger.debug("race receipt record failed", exc_info=True)
        receipt_id = ""
    return {
        "success": True, "url": slots[0].url, "receipt_id": receipt_id,
        "synchronization": sync, "slots": len(slots), "writes": len(write_rows),
        "reads": len(rows) - len(write_rows), "write_successes": len(successes),
        "status_distribution": _distribution(rows), "race_indicators": indicators,
        "verdict": ("RACE CONDITION INDICATORS FOUND" if indicators
                    else "No race condition indicators in a synchronized burst"),
        "responses": rows, "cleanup": cleanup_result,
        "next": ("Record the cell with record_surface_coverage(status=tested_clean, "
                 f"evidence_id={receipt_id}) only if the action should be single-use and "
                 "the burst shows it held." if not indicators else
                 "Read the state back (balance, redemptions) to show the overrun persisted, "
                 "then submit with the receipt; the scoped race probe gives a verified proof."),
    }


def exchange_recorder(manager: Any, *, identity: str = "anonymous", coverage_cell_id: str = "",
                      hypothesis_id: str = "", source: str = "scoped_race_probe"):
    """``on_exchange`` callback for the scoped race probe: records one burst slot."""
    burst_id = uuid.uuid4().hex[:12]

    def record(slot: Slot, result: Dict[str, Any], index: int, mode: str) -> str:
        wire = {"race": {"burst_id": burst_id, "slot": index, "role": slot.role, "mode": mode,
                         "release_offset_ms": result.get("release_offset_ms")},
                "connected_address": result.get("connected_address", ""),
                "via_proxy": result.get("via_proxy", ""), "tls": slot.target.tls}
        return raw_wire.record_exchange(
            manager, slot.target, result["sent"], result.get("parsed"), result.get("raw") or b"",
            wire=wire, identity=identity, hypothesis_id=hypothesis_id,
            coverage_cell_id=coverage_cell_id, test_type="race_condition", source=source)

    return record


def _distribution(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for row in rows:
        key = f"{row['role']}:{row['status']}"
        out[key] = out.get(key, 0) + 1
    return out


def _user_agent() -> str:
    try:
        from app.services.agent.tools import _agent_user_agent

        return _agent_user_agent()
    except Exception:
        return "Aegis-Prowl"


# ---------------------------------------------------------------------------
# Coverage: a race cell closes clean only on a synchronized receipt
# ---------------------------------------------------------------------------


def clean_receipt_error(evidence: Optional[Dict[str, Any]], *, path: str = "") -> Optional[str]:
    """Why ``evidence`` cannot close a race_condition cell as tested_clean, or None."""
    if not isinstance(evidence, dict):
        return "race_condition needs a synchronized race receipt (test_race_condition)"
    kind = evidence.get("kind")
    payload = evidence.get("payload") if isinstance(evidence.get("payload"), dict) else {}
    if kind == RECEIPT_KIND:
        if payload.get("synchronized") is not True or payload.get("mode") not in (
                "last_byte_h1", "h2_single_packet"):
            return "the race receipt was not sent synchronized"
        if int(payload.get("writes") or 0) < MIN_SLOTS:
            return "a clean race result needs at least two write requests in the burst"
        if payload.get("overrun_signal") is not False:
            return "the race receipt shows overrun indicators; it cannot close the cell clean"
    elif kind == "scoped_race_probe":
        sync = payload.get("sync") if isinstance(payload.get("sync"), dict) else {}
        if sync.get("synchronized") is not True:
            return "the scoped race probe receipt predates synchronized sending"
        if payload.get("proof_confirmed") is not False or (payload.get("probe") or {}).get(
                "overrun") is not False:
            return "the scoped race probe shows an overrun; it cannot close the cell clean"
    else:
        return ("race_condition cells close tested_clean only with a synchronized race receipt "
                "(test_race_condition or scoped_race_assigned), not a single exchange")
    if path:
        receipt_path = str(payload.get("path") or urlsplit(str(evidence.get("target") or "")).path
                           or "/").split("?", 1)[0]
        if receipt_path != (urlsplit(path).path or path or "/"):
            return "the race receipt is for a different path"
    return None


def require_sync_receipt() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_RACE_REQUIRE_SYNC_RECEIPT", True))
    except Exception:
        return True


__all__ = ["DEFAULT_SLOTS", "MAX_SLOTS", "RECEIPT_KIND", "Slot", "build_slots",
           "clean_receipt_error", "h2_available", "run_tool", "send_burst", "timing"]
