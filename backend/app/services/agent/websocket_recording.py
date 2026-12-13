"""Record WebSocket conversations into the evidence store (parity T14).

A WebSocket the agent's browser opens (or any tool that speaks WebSocket and
calls ``record_session``) is stored as one ``http_exchange`` record with
``source="websocket"``: the upgrade request, a 101 response, and a
``websocket`` block with the frames (direction, opcode, size, payload capped
and redacted by the evidence store like every other record). It shows up in
the traffic list (filter ``source=websocket``) and its frames in the exchange
detail.

Server-sent events need nothing extra: they are ordinary HTTP responses whose
``text/event-stream`` body the traffic detail parses into events.
"""

from __future__ import annotations

import base64
import time
from typing import Any, Optional

MAX_SOCKETS = 20
MAX_FRAMES = 500
MAX_FRAME_PAYLOAD = 4096


def new_session(url: str) -> dict:
    return {"url": str(url)[:2000], "started": time.monotonic(), "opened_at": time.time(),
            "frames": [], "frames_dropped": 0, "closed": False, "error": ""}


def add_frame(session: dict, direction: str, payload: Any) -> None:
    if len(session["frames"]) >= MAX_FRAMES:
        session["frames_dropped"] += 1
        return
    if isinstance(payload, (bytes, bytearray)):
        data = bytes(payload)
        frame = {"direction": direction, "opcode": 2, "size": len(data),
                 "payload_b64": base64.b64encode(data[:MAX_FRAME_PAYLOAD]).decode("ascii")}
    else:
        text = "" if payload is None else str(payload)
        frame = {"direction": direction, "opcode": 1, "size": len(text.encode("utf-8", "replace")),
                 "payload": text[:MAX_FRAME_PAYLOAD]}
    frame["truncated"] = frame["size"] > MAX_FRAME_PAYLOAD
    frame["t_ms"] = int((time.monotonic() - session["started"]) * 1000)
    session["frames"].append(frame)


def attach_playwright(page: Any, sessions: list, allowed: Optional[Any] = None) -> None:
    """Listen to the page's WebSockets; ``allowed(url)`` filters which are kept."""

    def on_socket(ws: Any) -> None:
        url = getattr(ws, "url", "")
        if allowed is not None:
            try:
                if not allowed(url):
                    return
            except Exception:
                return
        if len(sessions) >= MAX_SOCKETS:
            return
        session = new_session(url)
        sessions.append(session)
        ws.on("framesent", lambda payload: add_frame(session, "sent", payload))
        ws.on("framereceived", lambda payload: add_frame(session, "received", payload))
        ws.on("close", lambda *_: session.update(closed=True))
        ws.on("socketerror", lambda error=None, *_: session.update(error=str(error or "")[:300]))

    page.on("websocket", on_socket)


def http_url(ws_url: str) -> str:
    if ws_url.startswith("wss://"):
        return "https://" + ws_url[6:]
    if ws_url.startswith("ws://"):
        return "http://" + ws_url[5:]
    return ws_url


def record_session(store: Any, session: dict, *, identity: str = "anonymous",
                   source_tool: str = "browser") -> str:
    """Store one WebSocket conversation as evidence; returns its evidence id."""
    frames = session.get("frames") or []
    sent = sum(1 for f in frames if f.get("direction") == "sent")
    url = http_url(str(session.get("url") or ""))
    exchange = {
        "request": {"method": "GET", "url": url, "identity": identity,
                    "headers": {"Upgrade": "websocket", "Connection": "Upgrade"},
                    "body": "", "body_len": 0},
        "response": {"status": 101, "url": url, "headers": {"Upgrade": "websocket"},
                     "body": "", "body_preview": f"{len(frames)} frames ({sent} sent)",
                     "length": sum(int(f.get("size") or 0) for f in frames)},
        "source": "websocket",
        "websocket": {"url": str(session.get("url") or ""), "frames": frames,
                      "frames_dropped": int(session.get("frames_dropped") or 0),
                      "closed": bool(session.get("closed")), "error": session.get("error") or "",
                      "opened_at": session.get("opened_at"), "tool": source_tool},
    }
    return store.record("http_exchange", exchange, target=url, identity=identity,
                        test_type="websocket", success=not session.get("error"))
