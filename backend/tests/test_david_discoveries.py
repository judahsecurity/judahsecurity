"""What a David run adds to the inventory: only hosts in its scope, only for the
session's organization, nothing that a person excluded."""

import asyncio

import pytest

from app.models.asset import Asset, AssetStatus, AssetType
from app.models.port_service import PortService
from app.models.sitemap_entry import SitemapEntry
from app.models.technology import Technology, asset_technologies
from app.services import david_bridge, david_discoveries, david_inventory, rest_inventory_service
from tests.test_david_inventory import asset, db  # noqa: F401 - a fixture

SCOPE = ["app.example.com", "*.shop.example.com"]


def host(name="app.example.com", **extra):
    return {"host": name, "origins": [f"https://{name}"], "technologies": [], "endpoints": [],
            "login_pages": [], **extra}


def endpoint(url, method="GET", params=(), status=200):
    return {"method": method, "url": url, "params": list(params), "status": status}


def save(db, *hosts, names=(), org=1):  # noqa: F811
    return david_discoveries.save(db, org, SCOPE, {"hosts": list(hosts), "named_hosts": list(names)})


def values(db, org=1):  # noqa: F811
    return sorted(a.value for a in db.query(Asset).filter_by(organization_id=org))


def full():
    return host(
        origins=["http://app.example.com:8080", "https://app.example.com"],
        technologies=[{"name": "nginx", "version": "1.18.0"}, {"name": "Apache httpd", "version": None}],
        endpoints=[
            endpoint("http://app.example.com:8080/api/orders/{id}", "POST", ["qty", "a b"], 401),
            endpoint("https://app.example.com/about?token=s3cret"),
            endpoint("https://evil.net/x"),
        ],
        login_pages=["https://app.example.com/login", "https://evil.net/login"],
    )


def test_a_new_host_is_saved_and_a_later_pentest_starts_from_it(db):  # noqa: F811
    saved = save(db, full())
    assert saved == {"hosts": 1, "endpoints": 2, "technologies": 2, "named": 0, "failed": 0}
    a = db.query(Asset).one()
    assert (a.asset_type, a.status, a.discovery_source) == (AssetType.SUBDOMAIN, AssetStatus.VERIFIED, "david")
    assert a.is_live and a.live_url == "https://app.example.com" and a.has_login_portal
    assert sorted(p.port for p in db.query(PortService)) == [443, 8080]
    assert "s3cret" not in repr([e.to_dict() for e in db.query(SitemapEntry)])

    known = david_inventory.build(db, 1, SCOPE)["hosts"][0]
    assert {"name": "nginx", "version": "1.18.0"} in known["technologies"]
    assert known["login_pages"] == ["https://app.example.com/login"]
    urls = {(e["method"], e["url"], tuple(e["params"])) for e in known["endpoints"]}
    assert ("POST", "http://app.example.com:8080/api/orders/{id}", ("qty",)) in urls
    assert ("GET", "https://app.example.com/about", ()) in urls


def test_saving_again_adds_nothing_and_keeps_what_was_there(db):  # noqa: F811
    a = asset(db, "App.example.com", live_url="https://app.example.com:9443", description="ours",
              login_portals=[{"url": "https://app.example.com/old"}])
    t = Technology(name="Nginx", slug="nginx")
    db.add(t)
    db.flush()
    db.execute(asset_technologies.insert().values(asset_id=a.id, technology_id=t.id, version="1.17.0"))
    db.commit()
    assert save(db, full())["hosts"] == 0
    again = save(db, full())
    assert set(again.values()) == {0} and david_discoveries.summary(again) == ""
    db.refresh(a)
    assert a.live_url == "https://app.example.com:9443" and a.description == "ours"
    assert [p["url"] for p in a.login_portals] == ["https://app.example.com/old", "https://app.example.com/login"]
    versions = [v for (v,) in db.query(asset_technologies.c.version).filter_by(technology_id=t.id)]
    assert versions == ["1.18.0"]


def test_only_the_scope_and_only_this_organization(db):  # noqa: F811
    asset(db, "app.example.com", org=2)
    asset(db, "no.shop.example.com", in_scope=False)
    save(db, host(), host("a.shop.example.com"), host("no.shop.example.com"), host("db.example.com"),
         host("app.example.com.evil.net"), {"host": 5}, "x")
    assert values(db) == ["a.shop.example.com", "app.example.com", "no.shop.example.com"]
    assert db.query(Asset).filter_by(organization_id=2).one().is_live is False
    assert db.query(Asset).filter_by(value="no.shop.example.com").one().is_live is False


def test_names_are_added_only_below_a_domain_of_the_organization(db):  # noqa: F811
    asset(db, "example.com", AssetType.DOMAIN)
    asset(db, "partner.example.com", in_scope=False)
    asset(db, "other.net", AssetType.DOMAIN, org=2)
    saved = save(db, names=["new.example.com", "new.example.com", "x.partner.example.com", "a.other.net",
                            "co.uk", "10.0.0.1"])
    assert saved["named"] == 1
    a = db.query(Asset).filter_by(value="new.example.com").one()
    assert (a.status, a.root_domain, a.is_live) == (AssetStatus.UNVERIFIED, "example.com", False)
    assert "not contacted" in david_discoveries.summary(saved)


def test_an_api_description_is_not_fetched(db, monkeypatch):  # noqa: F811
    fetched = []
    monkeypatch.setattr(rest_inventory_service, "fetch_and_store_spec", lambda *a, **k: fetched.append(a))
    save(db, host(endpoints=[endpoint("https://app.example.com/api/openapi.json")]))
    assert db.query(SitemapEntry).count() == 1 and fetched == []


def test_one_bad_host_does_not_stop_the_others(db, monkeypatch):  # noqa: F811
    real = david_discoveries._save_ports

    def fail(session, a, origins):
        if a.value == "app.example.com":
            raise RuntimeError("no")
        real(session, a, origins)

    monkeypatch.setattr(david_discoveries, "_save_ports", fail)
    saved = save(db, host(), host("a.shop.example.com"))
    assert saved["failed"] == 1 and values(db) == ["a.shop.example.com"]
    assert "could not be saved" in david_discoveries.summary(saved)


def run(**extra):
    r = david_bridge.DavidRun(session_id="d1", organization_id=3, user_id=7, token="t" * 40, **extra)
    david_bridge._runs["d1"] = r
    return r


@pytest.fixture
def stored(monkeypatch):
    calls = []

    def store(*args):
        calls.append(args)
        return "Added to Judah's inventory: 1 new host."

    monkeypatch.setattr(david_discoveries, "store", store)
    yield calls
    david_bridge._runs.clear()


@pytest.mark.asyncio
async def test_the_end_of_a_run_saves_once_and_says_so(stored):
    r = run(scope=SCOPE)
    done = {"type": "done", "answer": "Nothing.", "organization_id": 9, "discoveries": {"hosts": [host()]}}
    await asyncio.gather(*(david_bridge.handle_events("d1", r.token, [done], None) for _ in range(2)))
    assert stored == [(3, SCOPE, {"hosts": [host()]})]
    answer = await david_bridge.wait("d1", timeout_s=1)
    assert answer["answer"] == "Nothing.\n\nAdded to Judah's inventory: 1 new host."


@pytest.mark.asyncio
async def test_a_backend_that_was_away_saves_them_too(stored, monkeypatch):
    r = run(scope=SCOPE)

    async def status(_sid):
        return {"status": "finished", "done": {"answer": "A", "discoveries": {"hosts": [host()]}}}

    monkeypatch.setattr(david_bridge, "status", status)
    await david_bridge._recover(r, 0)
    assert len(stored) == 1 and r.finished.is_set()


@pytest.mark.asyncio
async def test_a_resumed_run_takes_its_scope_from_david(stored, monkeypatch):
    async def status(_sid):
        return {"status": "stopped", "scope": SCOPE}

    async def request(_run, _by):
        pass

    monkeypatch.setattr(david_bridge, "enabled", lambda: True)
    monkeypatch.setattr(david_bridge, "status", status)
    monkeypatch.setattr(david_bridge, "_request_resume", request)
    r = await david_bridge.resume(session_id="d1", organization_id=3, user_id=7, resumed_by="u")
    assert r.scope == SCOPE
