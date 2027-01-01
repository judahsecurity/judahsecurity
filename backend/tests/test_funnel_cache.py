"""The prioritization funnel is cached per organization, and works without Redis."""

from types import SimpleNamespace

import pytest

from app.api.routes import vulnerabilities as routes
from app.core import cache


class FakeRedis:
    def __init__(self):
        self.data, self.ttls = {}, {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, ex):
        self.data[key], self.ttls[key] = value, ex


class BrokenRedis:
    calls = 0

    def get(self, key):
        self.calls += 1
        raise ConnectionError("down")

    set = get


class FakeDb:
    """Counts .all(); every builder method returns the same query."""

    def __init__(self):
        self.loads = 0

    def __getattr__(self, name):
        return lambda *args, **kwargs: self

    def all(self):
        self.loads += 1
        return [("critical", "P0", 9.5, {}, None, None, self.loads)]


@pytest.fixture(autouse=True)
def redis_client(monkeypatch):
    client = FakeRedis()
    monkeypatch.setenv("REDIS_URL", "redis://unused")
    monkeypatch.setattr(cache, "_client", client)
    monkeypatch.setattr(cache, "_down_until", 0.0)
    monkeypatch.setattr(routes.settings, "FUNNEL_CACHE_SECONDS", 60)
    return client


def funnel(db, org=None, superuser=False, asked=None, out_of_scope=False):
    user = SimpleNamespace(is_superuser=superuser, organization_id=org)
    return routes.get_prioritization_funnel(out_of_scope, asked, db, user)


def test_second_view_is_served_from_cache_with_the_same_body(redis_client):
    db = FakeDb()
    first = funnel(db, org=1)
    assert funnel(db, org=1) == first
    assert db.loads == 1
    assert list(redis_client.ttls.values()) == [60]


def test_organizations_and_filters_never_share_an_entry():
    db = FakeDb()
    funnel(db, org=1)
    funnel(db, org=2)
    funnel(db, org=1, out_of_scope=True)
    funnel(db, superuser=True)
    assert db.loads == 4
    # Asking for another organization does not change a regular user's entry.
    funnel(db, org=1, asked=2)
    assert db.loads == 4
    # A superuser looking at organization 2 sees what organization 2 sees.
    assert funnel(db, superuser=True, asked=2) == funnel(db, org=2)
    assert db.loads == 4


def test_user_without_an_organization_never_reads_the_cache():
    db = FakeDb()
    funnel(db, superuser=True)
    assert funnel(db)["summary"]["input_total"] == 0


def test_redis_failure_falls_back_and_backs_off(monkeypatch):
    broken = BrokenRedis()
    monkeypatch.setattr(cache, "_client", broken)
    db = FakeDb()
    funnel(db, org=1)
    funnel(db, org=1)
    assert (db.loads, broken.calls) == (2, 1)


def test_zero_seconds_turns_it_off(monkeypatch, redis_client):
    monkeypatch.setattr(routes.settings, "FUNNEL_CACHE_SECONDS", 0)
    db = FakeDb()
    funnel(db, org=1)
    funnel(db, org=1)
    assert db.loads == 2 and not redis_client.data
