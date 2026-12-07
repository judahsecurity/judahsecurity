"""LangGraph checkpointer for interactive agent runs.

When the app database is Postgres, checkpoints are stored there through
LangGraph's ``AsyncPostgresSaver``, so a run paused for approval or a question,
or cut off mid-run, resumes from its last checkpoint after the backend
restarts. If Postgres is not the database, or the saver cannot be set up, the
process uses in-memory checkpoints instead and a restart loses them.

The orchestrator compiles its graph with :func:`get_checkpointer` after
awaiting :func:`init_checkpointer`, which the API also calls at startup.

What is persisted is the full ``AgentState`` (see ``state.py``): messages,
execution trace, tool results, engagement brain and ``auth_session``. Resolved
LLM API keys are never in state (``AgentOrchestrator._resolve_llm``).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Optional

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver

from app.core.config import settings
from app.db.url import libpq_database_url

logger = logging.getLogger(__name__)

_POOL_MAX_SIZE = 10
_POOL_OPEN_TIMEOUT_SECONDS = 10.0

_memory = MemorySaver()
_saver: Optional[BaseCheckpointSaver] = None
_pool: Any = None
_failed = False
_lock: Optional[asyncio.Lock] = None


def _strip_nul(value: Any) -> Any:
    return value.replace("\x00", "") if isinstance(value, str) and "\x00" in value else value


def _postgres_saver_class():
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

    class NulSafeAsyncPostgresSaver(AsyncPostgresSaver):
        """Strip NUL from inline string channels before they reach ``jsonb``.

        ``AsyncPostgresSaver`` writes str/int/float/bool channel values inline
        in a ``jsonb`` column, which rejects ``\\u0000``. Tool output can carry
        NUL bytes into string channels (briefs, completion reasons); without
        this one such value would fail the checkpoint write and the run.
        Non-primitive values are msgpack blobs in ``bytea`` and are unaffected.
        """

        async def aput(self, config, checkpoint, metadata, new_versions):
            values = checkpoint.get("channel_values") or {}
            if any(isinstance(v, str) and "\x00" in v for v in values.values()):
                checkpoint = {
                    **checkpoint,
                    "channel_values": {k: _strip_nul(v) for k, v in values.items()},
                }
            return await super().aput(config, checkpoint, metadata, new_versions)

    return NulSafeAsyncPostgresSaver


async def open_postgres_checkpointer(database_url: str) -> tuple[BaseCheckpointSaver, Any]:
    """Open a pool, create the checkpoint tables if missing, return (saver, pool).

    ``setup()`` is idempotent: it runs LangGraph's own checkpoint migrations,
    tracked in ``checkpoint_migrations``.
    """
    from psycopg.rows import dict_row
    from psycopg_pool import AsyncConnectionPool

    pool = AsyncConnectionPool(
        conninfo=libpq_database_url(database_url),
        max_size=_POOL_MAX_SIZE,
        # AsyncPostgresSaver requires autocommit and dict rows; prepare_threshold=0
        # keeps it working behind PgBouncer in transaction mode.
        kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},
        open=False,
    )
    try:
        await pool.open(wait=True, timeout=_POOL_OPEN_TIMEOUT_SECONDS)
        saver = _postgres_saver_class()(pool)
        await saver.setup()
    except BaseException:
        await pool.close()
        raise
    return saver, pool


def get_checkpointer() -> BaseCheckpointSaver:
    """The saver graphs compile with: Postgres once opened, else in-memory."""
    return _saver if _saver is not None else _memory


def active_backend() -> str:
    return "postgres" if _saver is not None else "memory"


def postgres_database() -> bool:
    """Whether the app database is Postgres (checkpoints and snapshots go there)."""
    return str(settings.DATABASE_URL or "").strip().lower().startswith("postgres")


async def init_checkpointer() -> BaseCheckpointSaver:
    """Open the checkpointer once per process and return it.

    Without a Postgres database this returns the in-memory saver without
    importing psycopg or connecting anywhere. With one, a connection or setup
    failure is logged and the process falls back to in-memory checkpoints
    rather than refusing to start (the agent still works; runs just do not
    survive a restart). It is not retried until the process restarts.
    """
    global _saver, _pool, _failed, _lock
    if not postgres_database() or _saver is not None or _failed:
        return get_checkpointer()
    if _lock is None:
        _lock = asyncio.Lock()
    async with _lock:
        if _saver is not None or _failed:
            return get_checkpointer()
        try:
            _saver, _pool = await open_postgres_checkpointer(settings.DATABASE_URL)
            logger.info("Agent checkpointer: postgres (checkpoint tables ready)")
        except Exception as exc:
            _failed = True
            logger.error(
                "Postgres checkpointer setup failed "
                "(%s: %s); falling back to in-memory checkpoints. Interrupted runs "
                "will not survive a restart until this is fixed.",
                type(exc).__name__, exc,
            )
    return get_checkpointer()


async def close_checkpointer() -> None:
    """Close the Postgres pool on shutdown. Safe to call when none is open."""
    global _saver, _pool, _failed
    pool, _saver, _pool, _failed = _pool, None, None, False
    if pool is not None:
        try:
            await pool.close()
        except Exception:
            logger.debug("checkpointer pool close failed", exc_info=True)
