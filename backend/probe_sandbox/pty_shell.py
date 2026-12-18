"""Interactive PTY shells for probe-runner (n5, E64). Standard library only.

A shell is a long-lived job: one process on its own pseudo-terminal, started
by the runner with the same unprivileged per-job uid, resource limits, proxy
environment and CA as a one-shot ``sandbox_shell`` job. This module keeps the
bookkeeping that does not depend on how the process was started:

* a bounded output ring per shell (oldest bytes are dropped and counted),
* a single read cursor per shell, so each ``read`` returns what is new,
* per-session and total caps, an idle timeout and a lifetime cap,
* optional ANSI escape stripping of what is returned.

The runner hands ``ShellManager`` a ``spawn`` callable returning a ``Spawned``
(the master fd plus a ``terminate`` that kills and reaps everything the shell
started). Tests pass a spawn that runs ``/bin/sh`` on a real pty as the
current user.
"""

from __future__ import annotations

import errno
import os
import re
import threading
import time
from typing import Callable, Dict, List, Optional

SHELL_ID = re.compile(r"^[A-Za-z0-9_-]{8,80}$")
SESSION_KEY = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_NAME = re.compile(r"[^A-Za-z0-9 _.:-]")

# CSI sequences, OSC sequences (BEL or ST terminated), two-byte escapes and
# stray control characters other than tab / newline.
_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]"
)


def strip_ansi(text: str) -> str:
    """Terminal escapes removed, CRLF folded, bare CR (progress bars) dropped."""
    text = _ANSI.sub("", text.replace("\r\n", "\n"))
    return text.replace("\r", "")


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError:
        value = default
    return max(low, min(value, high))


class Limits:
    def __init__(self) -> None:
        self.per_session = _env_int("PROBE_PTY_MAX_PER_SESSION", 3, 1, 16)
        self.total = _env_int("PROBE_PTY_MAX_TOTAL", 16, 1, 256)
        self.buffer_bytes = _env_int("PROBE_PTY_BUFFER_BYTES", 256 * 1024, 4096, 8 * 1024 * 1024)
        self.idle_seconds = _env_int("PROBE_PTY_IDLE_SECONDS", 600, 5, 24 * 3600)
        self.lifetime_seconds = _env_int("PROBE_PTY_MAX_LIFETIME_SECONDS", 7200, 30, 7 * 24 * 3600)
        self.max_send_bytes = _env_int("PROBE_PTY_MAX_SEND_BYTES", 8000, 1, 64_000)
        self.max_read_bytes = _env_int("PROBE_PTY_MAX_READ_BYTES", 64 * 1024, 1024, 1024 * 1024)


class Spawned:
    """What a spawn returns: the pty master and how to end the shell."""

    def __init__(self, fd: int, pid: int, terminate: Callable[[], dict],
                 poll: Callable[[], Optional[int]]) -> None:
        self.fd = fd
        self.pid = pid
        self.terminate = terminate  # kill + reap every process; idempotent
        self.poll = poll            # exit code or None while running


class ShellError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _poll_ready(items, timeout, writable=False):
    """``select.select`` for a few descriptors, without select's FD_SETSIZE
    limit (s4): in a long-lived process a descriptor numbered 1024 or more
    made ``select`` raise ``ValueError``, which ended the loop as if the peer
    had gone. ``(ready, errored)`` in input order; ``timeout`` in seconds
    (None blocks). A closed descriptor raises as ``select`` would."""
    import errno as _errno
    import select as _select

    poller = _select.poll()
    mask = _select.POLLOUT if writable else (_select.POLLIN | _select.POLLPRI)
    fds = []
    for item in items:
        fd = item if isinstance(item, int) else item.fileno()
        if fd < 0:
            raise ValueError("file descriptor cannot be a negative integer")
        fds.append(fd)
        poller.register(fd, mask)
    wait = None if timeout is None else max(0, int(timeout * 1000 + 0.999))
    events = dict(poller.poll(wait))
    ready, errored = [], []
    for item, fd in zip(items, fds):
        ev = events.get(fd, 0)
        if ev & _select.POLLNVAL:
            raise OSError(_errno.EBADF, "bad file descriptor")
        if ev & _select.POLLERR:
            errored.append(item)
        if ev & (mask | _select.POLLHUP | _select.POLLERR):
            ready.append(item)
    return ready, errored


class Shell:
    def __init__(self, shell_id: str, session_key: str, name: str, spawned: Spawned,
                 buffer_bytes: int, clock: Callable[[], float]) -> None:
        self.id = shell_id
        self.session_key = session_key
        self.name = name
        self.spawned = spawned
        self.clock = clock
        self.created = clock()
        self.last_active = self.created
        self.cap = buffer_bytes
        self.buf = bytearray()
        self.total = 0        # bytes ever produced
        self.cursor = 0       # absolute offset of the next byte to return
        self.eof = False
        self.exit_code: Optional[int] = None
        self.closed = False
        self.bytes_in = 0
        self.lines_sent = 0
        self.cond = threading.Condition()

    # -- output ----------------------------------------------------------
    def feed(self, data: bytes) -> None:
        with self.cond:
            self.buf.extend(data)
            self.total += len(data)
            if len(self.buf) > self.cap:
                del self.buf[: len(self.buf) - self.cap]
            self.cond.notify_all()

    def mark_eof(self) -> None:
        with self.cond:
            self.eof = True
            try:
                self.exit_code = self.spawned.poll()
            except Exception:  # noqa: BLE001
                self.exit_code = None
            self.cond.notify_all()

    def start_reader(self) -> threading.Thread:
        def loop() -> None:
            fd = self.spawned.fd
            while not self.closed:
                try:
                    ready, _ = _poll_ready([fd], 0.5)
                except (OSError, ValueError):
                    break
                if not ready:
                    if self.spawned.poll() is not None and not self._drain(fd):
                        break
                    continue
                try:
                    data = os.read(fd, 65536)
                except OSError as exc:  # EIO: the slave side closed
                    if exc.errno not in (errno.EAGAIN, errno.EINTR):
                        break
                    continue
                if not data:
                    break
                self.feed(data)
            self.mark_eof()

        thread = threading.Thread(target=loop, daemon=True, name=f"pty-{self.id[:12]}")
        thread.start()
        return thread

    def _drain(self, fd: int) -> bool:
        """After the shell exited: read what is left; False when nothing is."""
        try:
            data = os.read(fd, 65536)
        except OSError:
            return False
        if data:
            self.feed(data)
            return True
        return False

    def read(self, wait_ms: int, max_bytes: int, quiet_ms: int = 150) -> dict:
        """New output since the last read. Waits up to ``wait_ms`` for output,
        then keeps collecting until the shell is quiet for ``quiet_ms``."""
        deadline = time.monotonic() + max(0, wait_ms) / 1000.0
        with self.cond:
            while self.total <= self.cursor and not self.eof:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.cond.wait(remaining)
            seen = self.total
            while self.total > self.cursor and not self.eof:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self.total - self.cursor >= max_bytes:
                    break
                self.cond.wait(min(remaining, quiet_ms / 1000.0))
                if self.total == seen:
                    break
                seen = self.total
            start = self.total - len(self.buf)
            dropped = 0
            if self.cursor < start:
                dropped = start - self.cursor
                self.cursor = start
            offset = self.cursor - start
            chunk = bytes(self.buf[offset: offset + max_bytes])
            self.cursor += len(chunk)
            self.last_active = self.clock()
            return {"data": chunk, "dropped_bytes": dropped,
                    "more": self.total > self.cursor, "eof": self.eof and self.total <= self.cursor,
                    "exit_code": self.exit_code}

    # -- input -----------------------------------------------------------
    def write(self, data: bytes, timeout: float = 5.0) -> int:
        fd = self.spawned.fd
        view = memoryview(data)
        written = 0
        deadline = time.monotonic() + timeout
        while written < len(data):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                ready, _ = _poll_ready([fd], remaining, writable=True)
            except (OSError, ValueError):
                break
            if not ready:
                break
            try:
                written += os.write(fd, view[written:])
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EINTR):
                    continue
                break
        self.bytes_in += written
        self.last_active = self.clock()
        return written

    def view(self) -> dict:
        now = self.clock()
        return {"shell_id": self.id, "name": self.name, "created_age_s": round(now - self.created, 1),
                "idle_s": round(now - self.last_active, 1), "alive": not self.eof,
                "exit_code": self.exit_code, "unread_bytes": max(0, self.total - self.cursor),
                "output_bytes": self.total, "bytes_sent": self.bytes_in,
                "lines_sent": self.lines_sent}


class ShellManager:
    """All PTY shells of this runner, keyed by shell id, owned by a session key."""

    def __init__(self, spawn: Callable[[dict], Spawned], limits: Optional[Limits] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.spawn = spawn
        self.limits = limits or Limits()
        self.clock = clock
        self._shells: Dict[str, Shell] = {}
        self._lock = threading.Lock()

    # -- helpers ---------------------------------------------------------
    def _get(self, shell_id: str, session_key: str) -> Shell:
        with self._lock:
            shell = self._shells.get(shell_id)
        # A shell of another session reads as unknown: no oracle across sessions.
        if shell is None or shell.session_key != session_key or shell.closed:
            raise ShellError(404, "no such shell")
        return shell

    def count(self, session_key: Optional[str] = None) -> int:
        with self._lock:
            return sum(1 for s in self._shells.values()
                       if s is not None and not s.closed
                       and (session_key is None or s.session_key == session_key))

    # -- operations ------------------------------------------------------
    def open(self, shell_id: str, session_key: str, req: dict, name: str = "") -> dict:
        if not SHELL_ID.match(shell_id or "") or not SESSION_KEY.match(session_key or ""):
            raise ShellError(400, "invalid shell id or session key")
        name = _NAME.sub("", str(name or ""))[:40]
        with self._lock:
            if shell_id in self._shells:
                raise ShellError(409, "shell id in use")
            live = [s for s in self._shells.values() if s is not None and not s.closed]
            reserved = sum(1 for s in self._shells.values() if s is None)
            if sum(1 for s in live if s.session_key == session_key) >= self.limits.per_session:
                raise ShellError(429, f"at most {self.limits.per_session} open shells per session; "
                                      "close one with shell_close")
            if len(live) + reserved >= self.limits.total:
                raise ShellError(503, "runner shell capacity reached")
            # Reserve the id before the (slow) spawn.
            self._shells[shell_id] = None  # type: ignore[assignment]
        try:
            spawned = self.spawn(req)
        except Exception as exc:
            with self._lock:
                self._shells.pop(shell_id, None)
            raise ShellError(502, f"shell failed to start: {exc}"[:200]) from None
        shell = Shell(shell_id, session_key, name, spawned, self.limits.buffer_bytes, self.clock)
        with self._lock:
            self._shells[shell_id] = shell
        shell.start_reader()
        return {"ok": True, **shell.view()}

    def send(self, shell_id: str, session_key: str, text: str, enter: bool = True) -> dict:
        shell = self._get(shell_id, session_key)
        data = (text or "").encode("utf-8", "replace") + (b"\n" if enter else b"")
        if len(data) > self.limits.max_send_bytes:
            raise ShellError(413, f"input exceeds {self.limits.max_send_bytes} bytes")
        if shell.eof:
            raise ShellError(409, "the shell has exited; read its last output or close it")
        written = shell.write(data)
        shell.lines_sent += 1
        return {"ok": written == len(data), "written": written, **shell.view()}

    def read(self, shell_id: str, session_key: str, wait_ms: int = 1000, max_bytes: int = 16384,
             strip: bool = True) -> dict:
        shell = self._get(shell_id, session_key)
        wait_ms = max(0, min(int(wait_ms or 0), 30_000))
        max_bytes = max(256, min(int(max_bytes or 16384), self.limits.max_read_bytes))
        chunk = shell.read(wait_ms, max_bytes)
        text = chunk.pop("data").decode("utf-8", "replace")
        return {"ok": True, "output": strip_ansi(text) if strip else text, **chunk,
                **shell.view()}

    def close(self, shell_id: str, session_key: str, reason: str = "closed") -> dict:
        shell = self._get(shell_id, session_key)
        return self._end(shell, reason)

    def _end(self, shell: Shell, reason: str) -> dict:
        with self._lock:
            if shell.closed:
                return {"ok": True, "shell_id": shell.id, "reason": reason}
            shell.closed = True
            self._shells.pop(shell.id, None)
        try:
            effect = shell.spawned.terminate() or {}
        except Exception as exc:  # noqa: BLE001 - the record is gone either way
            effect = {"error": str(exc)[:200]}
        with shell.cond:
            shell.cond.notify_all()
        return {"ok": True, "shell_id": shell.id, "reason": reason,
                "reaped_processes": int(effect.get("killed") or 0)}

    def list(self, session_key: str) -> List[dict]:
        with self._lock:
            shells = [s for s in self._shells.values()
                      if s is not None and s.session_key == session_key and not s.closed]
        return [s.view() for s in shells]

    def close_session(self, session_key: str, reason: str = "session ended") -> int:
        with self._lock:
            shells = [s for s in self._shells.values()
                      if s is not None and s.session_key == session_key]
        return sum(1 for s in shells if self._end(s, reason).get("ok"))

    def close_ids(self, shell_ids, reason: str = "cancelled") -> int:
        wanted = set(shell_ids or [])
        with self._lock:
            shells = [s for s in self._shells.values() if s is not None and s.id in wanted]
        return sum(1 for s in shells if self._end(s, reason).get("ok"))

    def reap_idle(self) -> List[str]:
        """Close shells idle past the timeout or older than the lifetime cap,
        and shells whose process exited long ago without being closed."""
        now = self.clock()
        with self._lock:
            shells = [s for s in self._shells.values() if s is not None and not s.closed]
        ended = []
        for shell in shells:
            if now - shell.last_active > self.limits.idle_seconds:
                self._end(shell, "idle timeout")
            elif now - shell.created > self.limits.lifetime_seconds:
                self._end(shell, "lifetime cap")
            else:
                continue
            ended.append(shell.id)
        return ended

    def start_reaper(self, interval: float = 15.0) -> threading.Thread:
        def loop() -> None:
            while True:
                time.sleep(interval)
                try:
                    self.reap_idle()
                except Exception:  # noqa: BLE001 - keep reaping
                    pass

        thread = threading.Thread(target=loop, daemon=True, name="pty-reaper")
        thread.start()
        return thread


__all__ = ["Limits", "Shell", "ShellError", "ShellManager", "Spawned", "strip_ansi"]
