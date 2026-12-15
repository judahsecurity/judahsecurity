"""Sandbox WebSocket and raw TCP traffic into the traffic store (f7: T14, T11).

probe-egress (``probe_sandbox/egress.py``) returns, with each job result:

* ``websockets``: one record per WebSocket the job's tools opened through
  the HTTP proxy (plain ``ws://`` or ``wss://`` behind CONNECT): the upgrade
  request and 101 headers, frames (direction, opcode, size, capped payload,
  timestamps), byte and frame counts, close code. Each becomes one
  ``http_exchange`` evidence record with ``source="websocket"``, the same
  shape as the agent browser's WebSocket records (``websocket_recording.py``),
  so the traffic list, detail and frames tab show both alike. The evidence
  store redacts it like every other record.
* ``tcp.streams[].capture``: when the organization turned raw TCP capture on
  (``agent_traffic_settings.tcp_capture_bytes``; off by default), the first
  bytes of each direction of every SOCKS connection. Each such stream is
  stored as an ``http_exchange`` record with method ``TCP``, URL
  ``tcp://host:port`` and ``source="socks_tcp"`` (byte counts, duration,
  redacted first bytes), and the raw bytes as that record's evidence blob
  (``EvidenceStore.store_body``: sealed with the org key when encryption at
  rest is on, pruned with the record by the traffic retention). Without a
  persistent evidence directory the bytes stay inline in the record.

* ``udp.flows`` (s2, T12): when the organization set a UDP capture size
  (``agent_traffic_settings.udp_capture_bytes``; off by default), the relay
  keeps a capped, redacted preview of every datagram it relayed for the
  job's SOCKS UDP association, grouped per destination. Each flow is stored
  as an ``http_exchange`` record with method ``UDP``, URL
  ``udp://host:port`` and ``source="socks_udp"`` (counts and the previews,
  which the evidence store redacts again like every record).

The raw base64 never reaches the model: the result keeps evidence ids only.

Idea from ARTEX's stream recording (traffic/stream.go) and SOCKS capture;
independent implementation.
"""

from __future__ import annotations

import base64
import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

MAX_SOCKETS = 20
MAX_FRAMES = 500
MAX_CAPTURED_STREAMS = 200
MAX_UDP_FLOWS = 100
MAX_UDP_DATAGRAMS = 50
TCP_BLOB_CONTENT_TYPE = "application/x-prowl-tcp-capture"


def job_fields(organization_id: Any) -> Dict[str, Any]:
    """Fields added to every sandbox job (blocking: org settings, cached)."""
    from app.core.config import settings

    out: Dict[str, Any] = {"websocket": bool(getattr(settings, "AGENT_SANDBOX_WEBSOCKET", True))}
    if not getattr(settings, "AGENT_SANDBOX_HTTP_STREAMING", True):
        out["http_streaming"] = False  # s2: the relay streams unless told not to
    capture = 0
    if organization_id:
        try:
            from app.services.agent.traffic_shaping_store import org_tcp_capture

            capture = int(org_tcp_capture(organization_id))
        except Exception:
            capture = 0
    if capture > 0:
        out["tcp_capture"] = capture
    udp = 0
    if organization_id:
        try:
            from app.services.agent.traffic_shaping_store import org_udp_capture

            udp = int(org_udp_capture(organization_id))
        except Exception:
            udp = 0
    if udp > 0:
        out["udp_capture"] = udp
    return out


def _http_url(ws_url: str) -> str:
    from app.services.agent.websocket_recording import http_url

    return http_url(ws_url)


def _frames(value: Any) -> List[Dict[str, Any]]:
    keep = ("direction", "opcode", "type", "fin", "size", "t_ms", "at", "truncated",
            "payload", "payload_b64", "close_code", "compressed")
    out = []
    for frame in (value or [])[:MAX_FRAMES]:
        if isinstance(frame, dict):
            out.append({k: frame[k] for k in keep if k in frame})
    return out


def record_websocket(store: Any, item: Dict[str, Any], *, tool: str = "sandbox") -> str:
    """Store one relay WebSocket record as evidence; returns its id."""
    ws_url = str(item.get("url") or "")[:2000]
    url = _http_url(ws_url)
    frames = _frames(item.get("frames"))
    sent = sum(1 for f in frames if f.get("direction") == "sent")
    request_headers = item.get("request_headers") if isinstance(item.get("request_headers"), dict) else {}
    response_headers = item.get("response_headers") if isinstance(item.get("response_headers"), dict) else {}
    def _int(name: str) -> int:
        try:
            return int(item.get(name) or 0)
        except (TypeError, ValueError):
            return 0

    exchange = {
        "request": {"method": "GET", "url": url,
                    "headers": request_headers or {"Upgrade": "websocket", "Connection": "Upgrade"},
                    "body": "", "body_len": 0},
        "response": {"status": 101, "url": url, "headers": response_headers or {"Upgrade": "websocket"},
                     "body": "", "body_preview": f"{len(frames)} frames ({sent} sent)",
                     "length": _int("bytes_down")},
        "source": "websocket",
        "websocket": {
            "url": ws_url, "frames": frames, "frames_dropped": _int("frames_dropped"),
            "closed": bool(item.get("closed")), "error": "",
            "end_reason": str(item.get("end_reason") or "")[:80],
            "close_code": item.get("close_code") if isinstance(item.get("close_code"), int) else None,
            "opened_at": item.get("opened_at"), "closed_at": item.get("closed_at"),
            "duration_s": item.get("duration_s"),
            "bytes_up": _int("bytes_up"), "bytes_down": _int("bytes_down"),
            "frames_up": _int("frames_up"), "frames_down": _int("frames_down"),
            "compressed": bool(item.get("compressed")), "tool": tool, "origin": "sandbox",
        },
    }
    # f8: provenance of the upgrade request (the relay's rules and hooks).
    rewritten = item.get("rewritten_by")
    if isinstance(rewritten, list) and rewritten:
        exchange["rewritten_by"] = [r for r in rewritten if isinstance(r, (int, str))][:50]
    from app.services.agent.traffic_shaping import sandbox_provenance

    exchange.update(sandbox_provenance(item))
    return store.record("http_exchange", exchange, target=url, test_type="websocket",
                        success=True)


def _decode(value: Any) -> bytes:
    try:
        return base64.b64decode(str(value or ""), validate=True)
    except (ValueError, TypeError):
        return b""


def _preview_text(value: Any) -> str:
    if isinstance(value, dict):
        if value.get("text") is not None:
            return str(value.get("text"))
        if value.get("hex"):
            return f"[binary, first bytes {value.get('hex')}]"
    return ""


def record_tcp_stream(store: Any, stream: Dict[str, Any], capture: Dict[str, Any],
                      *, tool: str = "sandbox") -> Optional[str]:
    """Store one captured SOCKS connection; the raw bytes go to its blob."""
    host = str(stream.get("host") or "")[:255]
    try:
        port = int(stream.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not host or not 0 < port < 65536:
        return None
    up, down = _decode(capture.get("up_b64")), _decode(capture.get("down_b64"))
    url = f"tcp://{host}:{port}"
    persistent = store._root() is not None
    info = {
        "up_bytes": len(up), "down_bytes": len(down),
        "up_truncated": bool(capture.get("up_truncated")),
        "down_truncated": bool(capture.get("down_truncated")),
        "blob": persistent,
    }
    if not persistent:
        # No evidence directory: keep the (capped) bytes in the record itself.
        info["up_b64"] = base64.b64encode(up).decode("ascii")
        info["down_b64"] = base64.b64encode(down).decode("ascii")
    payload = {
        "request": {"method": "TCP", "url": url, "headers": {},
                    "body": _preview_text(stream.get("first_up")),
                    "body_len": int(stream.get("bytes_up") or 0)},
        "response": {"status": None, "url": url, "headers": {},
                     "body": _preview_text(stream.get("first_down")),
                     "length": int(stream.get("bytes_down") or 0)},
        "source": "socks_tcp",
        "tcp": {"host": host, "port": port, "ip": str(stream.get("ip") or "")[:64],
                "bytes_up": int(stream.get("bytes_up") or 0),
                "bytes_down": int(stream.get("bytes_down") or 0),
                "duration_s": stream.get("duration_s"), "opened_at": stream.get("opened_at"),
                "tool": tool, "capture": info},
    }
    evidence_id = store.record("http_exchange", payload, target=url, test_type="socks_tcp",
                               success=True)
    if persistent:
        try:
            if not store.store_body(evidence_id, up + down, TCP_BLOB_CONTENT_TYPE):
                logger.debug("tcp capture blob not stored")
        except OSError:
            logger.debug("tcp capture blob write failed", exc_info=True)
    return evidence_id


def _datagrams(value: Any) -> List[Dict[str, Any]]:
    out = []
    for item in (value or [])[:MAX_UDP_DATAGRAMS]:
        if not isinstance(item, dict):
            continue
        row: Dict[str, Any] = {"dir": "out" if item.get("dir") == "out" else "in"}
        for key in ("bytes", "at"):
            if isinstance(item.get(key), (int, float)):
                row[key] = item[key]
        row["truncated"] = bool(item.get("truncated"))
        if isinstance(item.get("text"), str):
            row["text"] = item["text"][:65535]
        elif isinstance(item.get("hex"), str):
            row["hex"] = item["hex"][:131070]
        if item.get("redacted"):
            row["redacted"] = True
        if isinstance(item.get("dns"), dict):
            row["dns"] = {k: item["dns"][k] for k in ("qname", "qtype", "rcode", "answers")
                          if k in item["dns"]}
        out.append(row)
    return out


def record_udp_flow(store: Any, flow: Dict[str, Any], *, tool: str = "sandbox") -> Optional[str]:
    """Store one captured SOCKS UDP flow (datagram previews) as evidence (s2, T12)."""
    host = str(flow.get("host") or "")[:255]
    try:
        port = int(flow.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not host or not 0 < port < 65536:
        return None

    def _int(name: str) -> int:
        try:
            return int(flow.get(name) or 0)
        except (TypeError, ValueError):
            return 0

    datagrams = _datagrams(flow.get("datagrams"))
    first_out = next((d for d in datagrams if d["dir"] == "out"), {})
    first_in = next((d for d in datagrams if d["dir"] == "in"), {})
    url = f"udp://{host}:{port}"
    payload = {
        "request": {"method": "UDP", "url": url, "headers": {},
                    "body": _preview_text(first_out), "body_len": _int("bytes_up")},
        "response": {"status": None, "url": url, "headers": {},
                     "body": _preview_text(first_in), "length": _int("bytes_down")},
        "source": "socks_udp",
        "udp": {"host": host, "port": port, "ip": str(flow.get("ip") or "")[:64],
                "datagrams_up": _int("datagrams_up"), "datagrams_down": _int("datagrams_down"),
                "bytes_up": _int("bytes_up"), "bytes_down": _int("bytes_down"),
                "first_at": flow.get("first_at"), "last_at": flow.get("last_at"),
                "previews_dropped": _int("previews_dropped"), "tool": tool,
                "datagrams": datagrams},
    }
    return store.record("http_exchange", payload, target=url, test_type="socks_udp", success=True)


def record_sandbox_streams(manager: Any, result: Dict[str, Any], *, tool: str = "sandbox") -> None:
    """Record a sandbox result's WebSockets and TCP captures; never raises.

    Replaces ``result["websockets"]`` by a short index with evidence ids and
    strips captured bytes from ``result["tcp"]["streams"]`` (each captured
    stream gains ``evidence_id``)."""
    sockets = result.pop("websockets", None)
    dropped = result.pop("websockets_dropped", 0)
    tcp = result.get("tcp") if isinstance(result.get("tcp"), dict) else {}
    streams = tcp.get("streams") if isinstance(tcp.get("streams"), list) else []
    captures = []
    for stream in streams:
        if isinstance(stream, dict) and isinstance(stream.get("capture"), dict):
            captures.append((stream, stream.pop("capture")))
    udp = result.get("udp") if isinstance(result.get("udp"), dict) else {}
    flows = udp.pop("flows", None) if udp else None
    flows = [f for f in flows if isinstance(f, dict)] if isinstance(flows, list) else []
    if not sockets and not captures and not flows:
        return
    try:
        from app.services.agent.evidence_store import evidence_store

        store = evidence_store(manager)
    except Exception:
        logger.debug("evidence store unavailable for sandbox streams", exc_info=True)
        return
    index = []
    for item in (sockets or [])[:MAX_SOCKETS]:
        if not isinstance(item, dict):
            continue
        try:
            evidence_id = record_websocket(store, item, tool=tool)
        except Exception:
            logger.debug("websocket record failed", exc_info=True)
            continue
        index.append({"evidence_id": evidence_id, "url": str(item.get("url") or "")[:300],
                      "frames": len(item.get("frames") or []),
                      "close_code": item.get("close_code")})
    if index or dropped:
        result["websockets"] = index
        if dropped:
            result["websockets_dropped"] = int(dropped)
    for stream, capture in captures[:MAX_CAPTURED_STREAMS]:
        try:
            evidence_id = record_tcp_stream(store, stream, capture, tool=tool)
        except Exception:
            logger.debug("tcp capture record failed", exc_info=True)
            continue
        if evidence_id:
            stream["evidence_id"] = evidence_id
    # s2: the previews stay in the evidence; the model sees flow ids and counts.
    udp_index = []
    for flow in flows[:MAX_UDP_FLOWS]:
        try:
            evidence_id = record_udp_flow(store, flow, tool=tool)
        except Exception:
            logger.debug("udp flow record failed", exc_info=True)
            continue
        if evidence_id:
            udp_index.append({"evidence_id": evidence_id,
                              "url": f"udp://{flow.get('host')}:{flow.get('port')}",
                              "datagrams_up": flow.get("datagrams_up"),
                              "datagrams_down": flow.get("datagrams_down")})
    if udp_index:
        udp["captured_flows"] = udp_index


def capture_slice(store: Any, evidence_id: str, direction: str) -> bytes:
    """The captured bytes of one direction of a stored TCP stream."""
    record = store.records.get(evidence_id) if store is not None else None
    payload = record.get("payload") if isinstance(record, dict) else None
    tcp = payload.get("tcp") if isinstance(payload, dict) else None
    info = tcp.get("capture") if isinstance(tcp, dict) else None
    if not isinstance(info, dict):
        raise LookupError("no capture")
    if direction not in ("up", "down"):
        raise ValueError("direction must be up or down")
    if not info.get("blob"):
        return _decode(info.get(f"{direction}_b64"))
    up_len = int(info.get("up_bytes") or 0)
    data = b"".join(store.iter_body(evidence_id))
    return data[:up_len] if direction == "up" else data[up_len:]


__all__ = ["capture_slice", "job_fields", "record_sandbox_streams", "record_tcp_stream",
           "record_udp_flow", "record_websocket"]
