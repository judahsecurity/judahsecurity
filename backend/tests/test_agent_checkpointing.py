"""The agent's in-process checkpointer keeps memory bounded without losing state."""

from typing import Any, List, TypedDict

import pytest
from langgraph.graph import END, StateGraph

from app.services.agent import checkpointing
from app.services.agent.checkpointing import PruningMemorySaver


class S(TypedDict, total=False):
    trace: List[Any]
    i: int
    stop_at: int


def _graph(saver):
    g = StateGraph(S)
    g.add_node("think", lambda s: {"i": s.get("i", 0) + 1})
    g.add_node("execute", lambda s: {"trace": (s.get("trace") or []) + [{"out": "x" * 4000, "i": s["i"]}]})
    g.set_entry_point("think")
    g.add_edge("think", "execute")
    g.add_conditional_edges("execute", lambda s: END if s["i"] >= s["stop_at"] else "think")
    return g.compile(checkpointer=saver)


def _cfg(thread="t"):
    return {"configurable": {"thread_id": thread}, "recursion_limit": 10_000}


def _stored(saver):
    return saver.stats()["blob_bytes"]


@pytest.mark.asyncio
async def test_long_run_keeps_full_state_with_linear_memory():
    saver = PruningMemorySaver(keep=2)
    app = _graph(saver)
    await app.ainvoke({"stop_at": 60}, _cfg())
    state = (await app.aget_state(_cfg())).values
    assert state["i"] == 60 and [step["i"] for step in state["trace"]] == list(range(1, 61))

    stats = saver.stats()
    assert stats["checkpoints"] == 2
    live_bytes = 60 * 4000
    # Plain MemorySaver holds ~60 copies of the growing trace here (~7 MB).
    assert stats["blob_bytes"] < 3 * live_bytes


@pytest.mark.asyncio
async def test_plain_memory_saver_grows_quadratically_for_comparison():
    from langgraph.checkpoint.memory import MemorySaver

    plain = MemorySaver()
    await _graph(plain).ainvoke({"stop_at": 60}, _cfg())
    plain_bytes = sum(len(v[1]) for v in plain.blobs.values())

    pruned = PruningMemorySaver(keep=2)
    await _graph(pruned).ainvoke({"stop_at": 60}, _cfg())
    assert plain_bytes > 10 * _stored(pruned)


@pytest.mark.asyncio
async def test_next_invocation_continues_from_the_kept_checkpoint():
    saver = PruningMemorySaver(keep=1)
    app = _graph(saver)
    await app.ainvoke({"stop_at": 5}, _cfg())
    await app.ainvoke({"stop_at": 9}, _cfg())
    state = (await app.aget_state(_cfg())).values
    assert state["i"] == 9 and len(state["trace"]) == 9


@pytest.mark.asyncio
async def test_idle_threads_are_evicted_and_active_ones_kept(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(checkpointing.time, "monotonic", lambda: now[0])
    saver = PruningMemorySaver(keep=2, idle_ttl_seconds=3600)
    app = _graph(saver)
    await app.ainvoke({"stop_at": 3}, _cfg("old"))
    now[0] += 1800
    await app.ainvoke({"stop_at": 3}, _cfg("recent"))
    now[0] += 2000  # "old" idle 3800s, "recent" idle 2000s
    await app.ainvoke({"stop_at": 3}, _cfg("new"))

    assert set(saver.storage) == {"recent", "new"}
    assert all(key[0] != "old" for key in saver.blobs)
    assert not (await app.aget_state(_cfg("old"))).values
    assert (await app.aget_state(_cfg("recent"))).values["i"] == 3


@pytest.mark.asyncio
async def test_reading_a_thread_counts_as_use(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(checkpointing.time, "monotonic", lambda: now[0])
    saver = PruningMemorySaver(idle_ttl_seconds=100)
    app = _graph(saver)
    await app.ainvoke({"stop_at": 2}, _cfg("a"))
    now[0] = 90
    await app.aget_state(_cfg("a"))
    now[0] = 150
    await app.ainvoke({"stop_at": 2}, _cfg("b"))
    assert "a" in saver.storage


@pytest.mark.asyncio
async def test_no_ttl_keeps_threads_and_delete_cleans_bookkeeping():
    saver = PruningMemorySaver(idle_ttl_seconds=0)
    app = _graph(saver)
    for thread in ("a", "b"):
        await app.ainvoke({"stop_at": 3}, _cfg(thread))
    assert set(saver.storage) == {"a", "b"}
    saver.delete_thread("a")
    assert set(saver.storage) == {"b"}
    assert all(k[0] == "b" for k in saver._versions)
    assert all(k[0] == "b" for k in saver._blob_keys)
    assert set(saver._last_used) == {"b"}


def test_orchestrator_uses_the_pruning_saver():
    from app.services.agent import orchestrator

    assert isinstance(orchestrator.checkpointer, PruningMemorySaver)
    assert orchestrator.checkpointer.keep >= 1
