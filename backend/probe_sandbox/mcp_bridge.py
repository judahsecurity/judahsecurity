"""stdio <-> HTTP bridge for task-scoped MCP servers (P22).

A stdio MCP server speaks newline-delimited JSON-RPC on stdin/stdout. The
backend's MCP client speaks MCP streamable HTTP (JSON responses). This bridge
sits in probe-runner: ``handle`` takes one JSON-RPC message (or batch) from an
HTTP POST, writes it to the server's stdin and waits for the response with the
same id on stdout.

Channels:

* ``ProcessChannel``: a local subprocess (lab use and tests);
* ``DockerAttachChannel``: the hijacked attach stream of a container started
  with ``OpenStdin`` and no TTY (stdout frames carry an 8-byte header).
"""

from __future__ import annotations

import json
import socket
import struct
import subprocess
import threading
from typing import Any, Callable, Dict, List, Optional

MAX_LINE = 4 * 1024 * 1024


class BridgeError(RuntimeError):
    pass


class ProcessChannel:
    def __init__(self, argv: List[str], env: Optional[Dict[str, str]] = None) -> None:
        self.process = subprocess.Popen(  # noqa: S603 - argv from an admin profile
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)

    def write(self, data: bytes) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def readline(self) -> bytes:
        assert self.process.stdout is not None
        return self.process.stdout.readline(MAX_LINE)

    def close(self) -> None:
        try:
            self.process.kill()
        except OSError:
            pass


class DockerAttachChannel:
    """Demultiplex a non-TTY attach stream (stdout frames only were requested)."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._buffer = b""
        self._wlock = threading.Lock()

    def write(self, data: bytes) -> None:
        with self._wlock:
            self.sock.sendall(data)

    def _frame(self) -> bytes:
        header = self._recv(8)
        if not header:
            return b""
        _stream, size = struct.unpack(">BxxxI", header)
        return self._recv(size)

    def _recv(self, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                return b""
            data += chunk
        return data

    def readline(self) -> bytes:
        while b"\n" not in self._buffer:
            frame = self._frame()
            if not frame:
                line, self._buffer = self._buffer, b""
                return line
            self._buffer += frame
            if len(self._buffer) > MAX_LINE:
                raise BridgeError("MCP server line too long")
        line, _, self._buffer = self._buffer.partition(b"\n")
        return line + b"\n"

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class StdioBridge:
    def __init__(self, channel: Any, on_close: Optional[Callable[[], None]] = None) -> None:
        self.channel = channel
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.closed = False
        self._on_close = on_close
        self._reader = threading.Thread(target=self._read_loop, daemon=True, name="mcp-bridge")
        self._reader.start()

    def _read_loop(self) -> None:
        try:
            while True:
                line = self.channel.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except ValueError:
                    continue  # servers sometimes log to stdout
                if not isinstance(message, dict):
                    continue
                if "method" in message and "id" in message:
                    # Server -> client request (ping, roots/list...): answer here.
                    reply = ({"jsonrpc": "2.0", "id": message["id"], "result": {}}
                             if message.get("method") == "ping" else
                             {"jsonrpc": "2.0", "id": message["id"],
                              "error": {"code": -32601, "message": "not supported by the bridge"}})
                    try:
                        self.channel.write((json.dumps(reply) + "\n").encode())
                    except OSError:
                        break
                    continue
                key = json.dumps(message.get("id"))
                with self._lock:
                    slot = self._pending.get(key)
                if slot is not None:
                    slot["response"] = message
                    slot["event"].set()
        except Exception:
            pass
        finally:
            self.closed = True
            with self._lock:
                for slot in self._pending.values():
                    slot["event"].set()
            if self._on_close:
                self._on_close()

    def _one(self, message: Dict[str, Any], timeout: float) -> Optional[Dict[str, Any]]:
        if self.closed:
            raise BridgeError("MCP server has exited")
        if "id" not in message or message.get("id") is None:
            self.channel.write((json.dumps(message) + "\n").encode())
            return None
        key = json.dumps(message["id"])
        slot = {"event": threading.Event(), "response": None}
        with self._lock:
            self._pending[key] = slot
        try:
            self.channel.write((json.dumps(message) + "\n").encode())
            if not slot["event"].wait(timeout) or slot["response"] is None:
                return {"jsonrpc": "2.0", "id": message["id"],
                        "error": {"code": -32000, "message": "MCP server did not answer in time"
                                  if not self.closed else "MCP server has exited"}}
            return slot["response"]
        finally:
            with self._lock:
                self._pending.pop(key, None)

    def handle(self, body: Any, timeout: float = 60.0) -> Any:
        """One HTTP POST body -> response body (None: accepted notification)."""
        if isinstance(body, list):
            replies = [r for r in (self._one(m, timeout) for m in body[:50] if isinstance(m, dict)) if r]
            return replies or None
        if not isinstance(body, dict):
            raise BridgeError("JSON-RPC message expected")
        return self._one(body, timeout)

    def close(self) -> None:
        self.channel.close()
