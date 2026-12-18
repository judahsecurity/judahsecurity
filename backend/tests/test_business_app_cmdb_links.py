"""Linking assets to business applications from ServiceNow CMDB relationships
(mocked Table API)."""

import asyncio

import pytest

pytest.importorskip("sqlalchemy")
httpx = pytest.importorskip("httpx")

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

import app.models  # noqa: E402,F401
from app.db.database import Base  # noqa: E402
from app.models.asset import Asset, AssetType  # noqa: E402
from app.models.business_application import BusinessApplication  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.models.servicenow_integration import ServiceNowIntegration  # noqa: E402
from app.services import business_app_cmdb_links as links  # noqa: E402
from app.services.business_app_cmdb_links import asset_keys, ci_keys, cmdb_owns  # noqa: E402
from app.services.business_app_sync import sync_business_apps  # noqa: E402


def _ref(v):
    return {"value": v, "display_value": v}


def _app(sys_id, crit, name=None):
    return {"sys_id": _ref(sys_id), "number": _ref(f"APM-{sys_id}"), "name": _ref(name or sys_id),
            "business_criticality": {"value": crit[0], "display_value": crit}}


class FakeCmdb:
    """ServiceNow Table API: business apps, cmdb_rel_ci and cmdb_ci."""

    def __init__(self, apps, rels, cis, *, deny=()):
        self.apps, self.rels, self.cis, self.deny = apps, rels, cis, set(deny)
        self.calls = []

    def handler(self, request):
        table = request.url.path.rsplit("/", 1)[-1]
        params = dict(request.url.params)
        self.calls.append((table, params))
        if table in self.deny:
            return httpx.Response(403, json={"error": "denied"})
        offset, limit = int(params.get("sysparm_offset", 0)), int(params.get("sysparm_limit", 1000))
        query = params.get("sysparm_query", "")
        if table == "cmdb_ci_business_app":
            rows = self.apps
        elif table == "cmdb_rel_ci":
            parents = set(query.removeprefix("parentIN").split(","))
            rows = [{"parent": p, "child": c} for p, c in self.rels if p in parents]
        elif table == "cmdb_ci":
            ids = set(query.removeprefix("sys_idIN").split(","))
            rows = [{"sys_id": k, **v} for k, v in self.cis.items() if k in ids]
        else:
            return httpx.Response(404)
        return httpx.Response(200, json={"result": rows[offset : offset + limit]})

    def client(self):
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))


@pytest.fixture()
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine)()
    s.add(Organization(id=1, name="Acme"))
    s.add(Organization(id=2, name="Other"))
    s.add(ServiceNowIntegration(organization_id=1, webhook_url="https://acme.service-now.com/api/x/notify",
                                username="svc", table_name="incident"))
    s.commit()
    yield s
    s.close()


def add_asset(db, value, org=1, asset_type=AssetType.SUBDOMAIN, **kw):
    asset = Asset(organization_id=org, name=kw.pop("name", value), value=value, asset_type=asset_type, **kw)
    db.add(asset)
    db.flush()
    return asset


# Payments (tier 1) → payments service → web01 (10.0.0.5) and the shop LB.
# Marketing (tier 3) → marketing service → web01 too, and cms.acme.com.
APPS = [_app("pay", "1 - most critical", "Payments"), _app("mkt", "3 - less critical", "Marketing")]
RELS = [
    ("pay", "svc-pay"), ("svc-pay", "web01"), ("svc-pay", "lb-shop"),
    ("mkt", "svc-mkt"), ("svc-mkt", "web01"), ("svc-mkt", "cms"),
]
CIS = {
    "svc-pay": {"name": "Payments service", "sys_class_name": "cmdb_ci_service_discovered"},
    "svc-mkt": {"name": "Marketing service", "sys_class_name": "cmdb_ci_service_discovered"},
    "web01": {"name": "web01", "host_name": "web01", "ip_address": "10.0.0.5",
              "sys_class_name": "cmdb_ci_linux_server"},
    "lb-shop": {"name": "shop-vip", "fqdn": "Shop.Acme.com.", "sys_class_name": "cmdb_ci_lb_service"},
    "cms": {"name": "cms", "host_name": "cms", "dns_domain": "acme.com", "sys_class_name": "cmdb_ci_win_server"},
}


def run_sync(db, cmdb):
    result = asyncio.run(sync_business_apps(db, 1, client=cmdb.client()))
    db.commit()
    return result


def app_of(db, asset):
    db.refresh(asset)
    if asset.business_app_id is None:
        return None
    return db.query(BusinessApplication).get(asset.business_app_id).external_id


def test_links_assets_by_ip_and_fqdn_and_prefers_the_most_critical_app(db):
    web = add_asset(db, "10.0.0.5", asset_type=AssetType.IP_ADDRESS)
    shop = add_asset(db, "https://shop.acme.com/login", asset_type=AssetType.URL)
    cms = add_asset(db, "cms.acme.com")
    short = add_asset(db, "web01")  # bare host names never match
    db.commit()

    result = run_sync(db, FakeCmdb(APPS, RELS, CIS))

    assert result["synced"] == 2
    assert app_of(db, web) == "pay"  # serves both; Payments is tier 1
    assert app_of(db, shop) == "pay"
    assert app_of(db, cms) == "mkt"  # host_name + dns_domain
    assert app_of(db, short) is None
    assert web.business_app_link_source == "cmdb"
    detail = web.metadata_["business_app_cmdb"]
    assert len(detail["app_ids"]) == 2
    assert detail["via"] == [{"ci": "web01", "class": "cmdb_ci_linux_server"}]
    stats = result["links"]
    assert (stats["linked"], stats["multiple_apps"], stats["complete"]) == (3, 1, True)
    assert sorted(stats["touched_asset_ids"]) == sorted([web.id, shop.id, cms.id])


def test_never_overwrites_an_analyst_link(db):
    other = BusinessApplication(organization_id=1, source="servicenow", external_id="hr", name="HR")
    db.add(other)
    db.flush()
    manual = add_asset(db, "10.0.0.5", asset_type=AssetType.IP_ADDRESS,
                       business_app_id=other.id, business_app_link_source="manual")
    legacy = add_asset(db, "shop.acme.com", business_app_id=other.id)  # linked before CMDB linking
    cleared = add_asset(db, "cms.acme.com", business_app_link_source="manual")  # analyst cleared it
    db.commit()

    result = run_sync(db, FakeCmdb(APPS, RELS, CIS))

    assert app_of(db, manual) == "hr"
    assert app_of(db, legacy) == "hr"
    assert app_of(db, cleared) is None
    assert result["links"]["kept_analyst_link"] == 3
    assert not cmdb_owns(manual) and not cmdb_owns(legacy) and not cmdb_owns(cleared)


def test_stale_cmdb_link_is_cleared_after_a_complete_walk(db):
    web = add_asset(db, "10.0.0.5", asset_type=AssetType.IP_ADDRESS)
    db.commit()
    run_sync(db, FakeCmdb(APPS, RELS, CIS))
    assert app_of(db, web) == "pay"

    # web01 moved off both services
    rels = [r for r in RELS if r[1] != "web01"]
    result = run_sync(db, FakeCmdb(APPS, rels, CIS))
    assert app_of(db, web) is None
    assert web.business_app_link_source is None
    assert "business_app_cmdb" not in (web.metadata_ or {})
    assert result["links"]["unlinked"] == 1


def test_incomplete_walk_never_unlinks(db, monkeypatch):
    web = add_asset(db, "10.0.0.5", asset_type=AssetType.IP_ADDRESS)
    db.commit()
    run_sync(db, FakeCmdb(APPS, RELS, CIS))
    monkeypatch.setattr(links, "MAX_CIS", 0)  # every walk now counts as truncated
    result = run_sync(db, FakeCmdb(APPS, [r for r in RELS if r[1] != "web01"], CIS))
    assert result["links"]["complete"] is False
    assert app_of(db, web) == "pay"


def test_missing_cmdb_access_keeps_apps_and_links(db):
    web = add_asset(db, "10.0.0.5", asset_type=AssetType.IP_ADDRESS)
    db.commit()
    run_sync(db, FakeCmdb(APPS, RELS, CIS))
    result = run_sync(db, FakeCmdb(APPS, RELS, CIS, deny={"cmdb_rel_ci"}))
    assert result["synced"] == 2
    assert "cmdb_rel_ci" in result["links"]["error"]
    assert app_of(db, web) == "pay"


def test_walk_stops_at_other_business_apps_and_at_max_depth(db, monkeypatch):
    # Payments consumes Marketing; Marketing's servers are not Payments'.
    rels = [("pay", "mkt"), ("mkt", "svc-mkt"), ("svc-mkt", "cms"),
            ("pay", "a"), ("a", "b"), ("b", "c"), ("c", "deep")]
    cis = {**CIS, "deep": {"name": "deep.acme.com"}, "c": {"name": "c.acme.com"}}
    cms = add_asset(db, "cms.acme.com")
    deep = add_asset(db, "deep.acme.com")
    third = add_asset(db, "c.acme.com")
    db.commit()
    run_sync(db, FakeCmdb(APPS, rels, cis))
    assert app_of(db, cms) == "mkt"
    assert app_of(db, third) == "pay"  # 3 hops
    assert app_of(db, deep) is None  # 4 hops, past MAX_DEPTH


def test_links_stay_inside_the_organization(db):
    theirs = add_asset(db, "10.0.0.5", org=2, asset_type=AssetType.IP_ADDRESS)
    db.commit()
    run_sync(db, FakeCmdb(APPS, RELS, CIS))
    assert app_of(db, theirs) is None


def test_keys():
    assert ci_keys({"ip_address": "10.0.0.5, 10.0.0.6", "host_name": "web01", "dns_domain": "corp.example"}) == {
        "10.0.0.5", "10.0.0.6", "web01.corp.example"}
    assert ci_keys({"name": "Payments service"}) == set()

    class A:
        value, name, ip_address, ip_addresses = "https://App.Example.com:8443/x", "app", "1.2.3.4", ["1.2.3.4", "bad"]
    assert asset_keys(A) == {"app.example.com", "1.2.3.4"}
