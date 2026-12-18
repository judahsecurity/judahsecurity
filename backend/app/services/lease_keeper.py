"""Heartbeat for fixed-length DB leases held by blocking or async work (q5).

A worker takes a lease with a conditional UPDATE (``lease_owner``,
``lease_until``) and then does work that can outlast it. Without renewal a
second worker can take the expired lease and run the same job at the same
time. :class:`LeaseKeeper` renews the lease from a background thread, so a
blocking job (run in ``asyncio.to_thread``) and an async job are both covered
and the event loop is never blocked:

- every ``interval`` seconds it calls ``renew()`` (a blocking DB call that
  extends the lease and returns whether this worker still owns it) in a
  separate thread, with a timeout;
- the local deadline is the time the last confirmed renewal was *sent*, plus
  the lease length, minus one interval (the first deadline is taken from the
  time the lease was granted);
- it marks the lease lost, and calls ``on_lost(reason)``, when a renewal
  fails, times out or finds the lease gone, or the deadline passes.

Work calls :meth:`LeaseKeeper.check` at its checkpoints (before each unit of
work and before each commit); it raises :class:`LeaseLost` once the lease is
lost or past its local deadline, so the work stops before another worker can
have taken the lease. Async work can also be cancelled from ``on_lost`` with
:func:`cancel_task_threadsafe`.

The pattern follows ``durable_hunt._heartbeat`` (q1); this is the shared form
for the thread-run schedulers.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)


class LeaseLost(RuntimeError):
    """The worker no longer holds the lease; stop and write nothing more."""


class LeaseKeeper:
    def __init__(self, renew: Callable[[], bool], *, lease_seconds: float,
                 interval: Optional[float] = None, timeout: Optional[float] = None,
                 granted_at: Optional[float] = None, name: str = "lease",
                 on_lost: Optional[Callable[[str], Any]] = None):
        self._renew = renew
        self.lease_seconds = float(lease_seconds)
        self.interval = float(interval if interval is not None
                              else max(0.05, min(60.0, self.lease_seconds / 4)))
        # A renewal that cannot finish inside one interval is treated as lost.
        self.timeout = float(timeout if timeout is not None else self.interval)
        self.name = name
        self._on_lost = on_lost
        start = time.monotonic() if granted_at is None else float(granted_at)
        self._deadline = self._deadline_from(start)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._lost: Optional[str] = None
        self._thread: Optional[threading.Thread] = None
        self._pool: Optional[ThreadPoolExecutor] = None
        self.renewals = 0

    def _deadline_from(self, sent_at: float) -> float:
        margin = min(self.interval, self.lease_seconds / 2)
        return sent_at + self.lease_seconds - margin

    # -- state -------------------------------------------------------------

    @property
    def lost(self) -> Optional[str]:
        with self._lock:
            if self._lost is None and time.monotonic() >= self._deadline:
                self._lost = "lease deadline passed without a confirmed renewal"
            return self._lost

    @property
    def deadline(self) -> float:
        return self._deadline

    def check(self) -> None:
        """Raise :class:`LeaseLost` unless the lease is still held."""
        why = self.lost
        if why:
            raise LeaseLost(f"{self.name}: {why}")

    def _lose(self, why: str) -> None:
        with self._lock:
            if self._lost is not None:
                return
            self._lost = why
        logger.warning("%s lost: %s", self.name, why)
        if self._on_lost is not None:
            try:
                self._on_lost(why)
            except Exception:
                logger.debug("lease on_lost callback failed", exc_info=True)

    # -- thread ------------------------------------------------------------

    def start(self) -> "LeaseKeeper":
        if self._thread is None:
            self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"{self.name}-renew")
            self._thread = threading.Thread(target=self._run, name=f"{self.name}-keeper", daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=self.timeout + 1.0)
        if self._pool is not None:
            # A stalled renewal is abandoned, never waited on.
            self._pool.shutdown(wait=False, cancel_futures=True)

    def __enter__(self) -> "LeaseKeeper":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    def _run(self) -> None:
        while not self._stop.is_set():
            now = time.monotonic()
            if now >= self._deadline:
                self._lose("lease deadline passed without a confirmed renewal")
                return
            if self._stop.wait(timeout=max(0.0, min(self.interval, self._deadline - now))):
                return
            now = time.monotonic()
            if now >= self._deadline:
                self._lose("lease deadline passed without a confirmed renewal")
                return
            sent_at = now
            future = self._pool.submit(self._renew)
            try:
                renewed = future.result(timeout=max(0.01, min(self.timeout, self._deadline - now)))
            except FutureTimeout:
                self._lose("lease renewal timed out")
                return
            except Exception as exc:
                logger.debug("%s renewal failed", self.name, exc_info=True)
                self._lose(f"lease renewal failed ({type(exc).__name__})")
                return
            if not renewed:
                self._lose("lease is no longer owned by this worker")
                return
            with self._lock:
                self._deadline = self._deadline_from(sent_at)
                self.renewals += 1


def cancel_task_threadsafe(loop: asyncio.AbstractEventLoop, task: "asyncio.Future") -> Callable[[str], None]:
    """An ``on_lost`` callback that cancels ``task`` on ``loop`` from any thread."""

    def cancel(_why: str) -> None:
        try:
            loop.call_soon_threadsafe(task.cancel)
        except RuntimeError:  # the loop is closed: nothing left to cancel
            pass

    return cancel


__all__ = ["LeaseKeeper", "LeaseLost", "cancel_task_threadsafe"]
