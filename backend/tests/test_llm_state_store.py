"""Provider breakers and rotation cursors persist through the LLM state store."""

import fnmatch
import time

import pytest
from app.services.agent import llm_state_store, model_router
from app.services.agent.llm_state_store import (
    NAMESPACE,
    NullLLMStateStore,
    RedisLLMStateStore,
    rotation_scope_key,
    set_llm_state_store,
)


class FakeRedis:
    """Just the Redis surface the store uses, with TTLs recorded."""

    def __init__(self):
        self.data = {}
        self.ttl_ms = {}
        self.fail = False

    def _check(self):
        if self.fail:
            raise ConnectionError("redis down")

    def hgetall(self, name):
        self._check()
        return dict(self.data.get(name) or {})

    def hset(self, name, mapping):
        self._check()
        self.data.setdefault(name, {}).update({k: str(v) for k, v in mapping.items()})

    def pexpire(self, name, ms):
        self.ttl_ms[name] = ms

    def pipeline(self):
        outer = self

        class Pipe:
            def __init__(self):
                self.ops = []

            def hset(self, *a, **k):
                self.ops.append(("hset", a, k))

            def pexpire(self, *a, **k):
                self.ops.append(("pexpire", a, k))

            def execute(self):
                outer._check()
                for name, a, k in self.ops:
                    getattr(outer, name)(*a, **k)

        return Pipe()

    def delete(self, *names):
        self._check()
        for n in names:
            self.data.pop(n, None)

    def get(self, name):
        self._check()
        return self.data.get(name)

    def set(self, name, value, px=None):
        self._check()
        self.data[name] = str(value)
        self.ttl_ms[name] = px

    def incr(self, name):
        self._check()
        self.data[name] = str(int(self.data.get(name) or 0) + 1)
        return int(self.data[name])

    def scan_iter(self, match, count=None):
        self._check()
        return [k for k in list(self.data) if fnmatch.fnmatch(k, match)]


@pytest.fixture
def fake():
    client = FakeRedis()
    set_llm_state_store(RedisLLMStateStore("redis://fake", client=client))
    model_router.reset_provider_breakers()
    model_router.reset_provider_rotation()
    yield client
    set_llm_state_store(None)


def test_trip_is_persisted_with_ttl_equal_to_window(fake):
    model_router._PROVIDER_BREAKERS.trip("anthropic:m|abc")
    name = f"{NAMESPACE}:breaker:anthropic:m|abc"
    assert fake.data[name]["trips"] == "1"
    assert fake.ttl_ms[name] == 60_000
    model_router._PROVIDER_BREAKERS.trip("anthropic:m|abc")
    assert fake.ttl_ms[name] == 300_000


def test_restarted_process_sees_open_breaker(fake):
    model_router._PROVIDER_BREAKERS.trip("openai:gpt|k1")
    fresh = model_router._ProviderBreakers()  # a new process
    assert fresh.is_open("openai:gpt|k1")
    # Escalation continues from the persisted trip count.
    fresh.trip("openai:gpt|k1")
    assert fake.ttl_ms[f"{NAMESPACE}:breaker:openai:gpt|k1"] == 300_000


def test_reset_deletes_persisted_breaker(fake):
    model_router._PROVIDER_BREAKERS.trip("k|1")
    model_router._PROVIDER_BREAKERS.reset("k|1")
    assert f"{NAMESPACE}:breaker:k|1" not in fake.data
    assert not model_router._ProviderBreakers().is_open("k|1")


def test_expired_persisted_breaker_is_closed(fake):
    fake.data[f"{NAMESPACE}:breaker:k|old"] = {"trips": "2", "open_until": str(time.time() - 1)}
    assert not model_router._ProviderBreakers().is_open("k|old")


def test_unavailable_redis_degrades_to_memory(fake):
    fake.fail = True
    breakers = model_router._ProviderBreakers()
    breakers.trip("k|down")  # no exception
    assert breakers.is_open("k|down")  # in-memory still works
    breakers.reset("k|down")
    assert not breakers.is_open("k|down")
    rotation = model_router._ProviderRotation()
    assert [rotation.pick(("o", "s", "t"), [True, True], store_key="o:t:x") for _ in range(3)] == [0, 1, 0]


def test_down_backoff_skips_redis(fake, monkeypatch):
    store = llm_state_store.get_llm_state_store()
    fake.fail = True
    assert store.get_cursor("x") is None
    calls = []
    monkeypatch.setattr(fake, "get", lambda name: calls.append(name))
    assert store.get_cursor("x") is None
    assert calls == []  # within the backoff window Redis is not touched


def test_rotation_cursor_survives_restart_and_is_per_org(fake):
    key = rotation_scope_key(7, "session-a", "offensive")
    assert key.startswith("7:offensive:") and "session-a" not in key
    first = model_router._ProviderRotation()
    assert first.pick((7, "session-a", "offensive"), [True, True], store_key=key) == 0
    assert fake.data[f"{NAMESPACE}:rot:{key}"] == "1"
    restarted = model_router._ProviderRotation()
    assert restarted.pick((7, "session-a", "offensive"), [True, True], store_key=key) == 1
    other_org = rotation_scope_key(8, "session-a", "offensive")
    assert restarted.pick((8, "session-a", "offensive"), [True, True], store_key=other_org) == 0


def test_reset_helpers_clear_only_their_namespace(fake):
    model_router._PROVIDER_BREAKERS.trip("k|z")
    model_router._PROVIDER_ROTATION.pick((1, "s", "t"), [True, True], store_key="1:t:s")
    fake.data["unrelated"] = "keep"
    model_router.reset_provider_rotation()
    assert not any(":rot:" in k for k in fake.data)
    assert any(":breaker:" in k for k in fake.data)
    model_router.reset_provider_breakers()
    assert set(fake.data) == {"unrelated"}


def test_store_selection(monkeypatch):
    set_llm_state_store(None)
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.setattr(llm_state_store.settings, "AGENT_LLM_STATE_REDIS_URL", None, raising=False)
    monkeypatch.setattr(llm_state_store.settings, "AGENT_LLM_STATE_STORE", "auto", raising=False)
    assert isinstance(llm_state_store.get_llm_state_store(), NullLLMStateStore)
    set_llm_state_store(None)
    monkeypatch.setenv("REDIS_URL", "redis://example:6379/0")
    assert isinstance(llm_state_store.get_llm_state_store(), RedisLLMStateStore)
    set_llm_state_store(None)
    monkeypatch.setattr(llm_state_store.settings, "AGENT_LLM_STATE_STORE", "memory", raising=False)
    assert isinstance(llm_state_store.get_llm_state_store(), NullLLMStateStore)
    set_llm_state_store(None)


def test_rotation_is_shared_live_between_workers(fake):
    key = rotation_scope_key(7, "session-a", "offensive")
    worker_a = model_router._ProviderRotation()
    worker_b = model_router._ProviderRotation()
    scope = (7, "session-a", "offensive")
    picks = [w.pick(scope, [True, True], store_key=key) for w in (worker_a, worker_b, worker_a, worker_b)]
    # Without a shared counter both workers would start at A.
    assert picks == [0, 1, 0, 1]
    # An unavailable provider is skipped without breaking the sequence.
    assert worker_a.pick(scope, [False, True], store_key=key) == 1
