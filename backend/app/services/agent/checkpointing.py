"""In-process LangGraph checkpointer that does not grow without bound.

LangGraph's ``InMemorySaver`` keeps every checkpoint of every thread forever,
plus a serialized copy of each channel value per version. The agent's execution
trace changes on every node, so each step stores another full copy of it:
memory grows with the square of a run's length and is never released after the
run ends.

The agent only ever reads a thread's latest checkpoint (to continue a run, or
to resume after an approval or a question). This saver therefore keeps the
newest ``keep`` checkpoints per thread and namespace, drops the writes and
blobs nothing kept refers to, and deletes threads idle longer than
``idle_ttl_seconds``. An evicted thread behaves like one lost to a backend
restart: the next message starts a fresh graph run, and the durable run
snapshot (run_snapshot.py) restores the engagement state.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver

logger = logging.getLogger(__name__)


class PruningMemorySaver(InMemorySaver):
    def __init__(self, *, keep: int = 2, idle_ttl_seconds: float = 0, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.keep = max(1, int(keep))
        self.idle_ttl_seconds = max(0.0, float(idle_ttl_seconds or 0))
        # (thread, ns, checkpoint_id) -> channel versions, to find live blobs
        self._versions: dict[tuple, dict] = {}
        # (thread, ns) -> blob keys written for it
        self._blob_keys: dict[tuple, set] = {}
        self._last_used: dict[str, float] = {}
        self._lock = threading.RLock()

    # put/put_writes are what both the sync and async APIs end up calling.
    def put(self, config, checkpoint, metadata, new_versions):
        with self._lock:
            result = super().put(config, checkpoint, metadata, new_versions)
            thread_id = config["configurable"]["thread_id"]
            ns = config["configurable"].get("checkpoint_ns", "")
            self._versions[(thread_id, ns, checkpoint["id"])] = dict(
                checkpoint.get("channel_versions") or {})
            self._blob_keys.setdefault((thread_id, ns), set()).update(
                (thread_id, ns, channel, version) for channel, version in new_versions.items())
            self._touch(thread_id)
            self._prune(thread_id, ns)
            return result

    def put_writes(self, config, writes, task_id, task_path=""):
        with self._lock:
            super().put_writes(config, writes, task_id, task_path)
            self._touch(config["configurable"]["thread_id"])

    def get_tuple(self, config):
        thread_id = (config.get("configurable") or {}).get("thread_id")
        if thread_id in self._last_used:
            self._last_used[thread_id] = time.monotonic()
        return super().get_tuple(config)

    def delete_thread(self, thread_id: str) -> None:
        with self._lock:
            super().delete_thread(thread_id)
            self._last_used.pop(thread_id, None)
            for key in [k for k in self._versions if k[0] == thread_id]:
                del self._versions[key]
            for key in [k for k in self._blob_keys if k[0] == thread_id]:
                del self._blob_keys[key]

    def _touch(self, thread_id: str) -> None:
        now = time.monotonic()
        self._last_used[thread_id] = now
        if not self.idle_ttl_seconds:
            return
        idle = [t for t, used in self._last_used.items()
                if t != thread_id and now - used > self.idle_ttl_seconds]
        for stale in idle:
            logger.info("Evicting agent checkpoint thread %s (idle > %.0fs)",
                        stale, self.idle_ttl_seconds)
            self.delete_thread(stale)

    def _prune(self, thread_id: str, ns: str) -> None:
        checkpoints = self.storage.get(thread_id, {}).get(ns)
        if not checkpoints or len(checkpoints) <= self.keep:
            return
        # Checkpoint ids are time-ordered (uuid6); the saver relies on that too.
        ordered = sorted(checkpoints)
        kept = ordered[-self.keep:]
        for checkpoint_id in ordered[:-self.keep]:
            del checkpoints[checkpoint_id]
            self.writes.pop((thread_id, ns, checkpoint_id), None)
            self._versions.pop((thread_id, ns, checkpoint_id), None)
        live = {
            (thread_id, ns, channel, version)
            for checkpoint_id in kept
            for channel, version in self._versions.get((thread_id, ns, checkpoint_id), {}).items()
        }
        keys = self._blob_keys.get((thread_id, ns), set())
        for key in keys - live:
            self.blobs.pop(key, None)
        keys &= live

    def stats(self) -> dict:
        """Sizes for diagnostics: threads, checkpoints and stored bytes."""
        with self._lock:
            blob_bytes = sum(len(v[1]) for v in self.blobs.values()
                             if isinstance(v, tuple) and len(v) > 1)
            return {
                "threads": len(self.storage),
                "checkpoints": sum(len(ns) for t in self.storage.values() for ns in t.values()),
                "blobs": len(self.blobs),
                "blob_bytes": blob_bytes,
            }
