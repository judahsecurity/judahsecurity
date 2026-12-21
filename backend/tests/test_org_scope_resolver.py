"""The org scope resolver behind AGENT_ENFORCE_ORG_SCOPE (on by default)."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models.organization import Organization  # noqa: F401 - resolve FK metadata
from app.models.asset import Asset, AssetType
from app.models.netblock import Netblock
from app.services import aegis_bootstrap
from app.services.aegis_bootstrap import _AssetTableScopeResolver, _split_scope_key


def _db(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    Asset.__table__.create(engine)
    Netblock.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", factory)
    with factory() as session:
        session.add_all([
            Asset(name="root", asset_type=AssetType.DOMAIN, value="example.com",
                  root_domain="example.com", organization_id=1),
            Asset(name="app", asset_type=AssetType.URL, value="https://portal.other.test/login",
                  organization_id=1),
            Asset(name="ip", asset_type=AssetType.IP_ADDRESS, value="203.0.113.7",
                  organization_id=1),
            Asset(name="range", asset_type=AssetType.IP_RANGE, value="198.51.100.0/28",
                  organization_id=1),
            Asset(name="tenant2", asset_type=AssetType.DOMAIN, value="tenant2.test",
                  root_domain="tenant2.test", organization_id=2),
            Netblock(organization_id=1, inetnum="192.0.2.0 - 192.0.2.255",
                     start_ip="192.0.2.0", end_ip="192.0.2.255", in_scope=True),
            Netblock(organization_id=1, inetnum="192.0.3.0 - 192.0.3.255",
                     start_ip="192.0.3.0", end_ip="192.0.3.255",
                     cidr_notation="192.0.3.0/24", in_scope=False),
        ])
        session.commit()
    return factory


def test_enforced_by_default():
    assert Settings.model_fields["AGENT_ENFORCE_ORG_SCOPE"].default is True


def test_split_scope_key():
    assert _split_scope_key("app.example.com:8443") == ("app.example.com", 8443)
    assert _split_scope_key("app.example.com") == ("app.example.com", None)
    assert _split_scope_key("2001:db8::1") == ("2001:db8::1", None)
    assert _split_scope_key("[2001:db8::1]") == ("2001:db8::1", None)


def test_hosts_ports_urls_and_tenants(monkeypatch):
    _db(monkeypatch)
    r = _AssetTableScopeResolver()
    assert r.is_in_scope("example.com", org_id=1)
    assert r.is_in_scope("api.example.com", org_id=1)
    # Lictor keeps an explicit port on the key; it must not cause a block.
    assert r.is_in_scope("api.example.com:8443", org_id=1)
    assert r.is_in_scope("portal.other.test", org_id=1)
    assert not r.is_in_scope("other.test", org_id=1)
    assert not r.is_in_scope("notexample.com", org_id=1)
    # Another tenant's asset is out of scope.
    assert not r.is_in_scope("tenant2.test", org_id=1)
    assert r.is_in_scope("tenant2.test", org_id=2)


def test_ip_assets_ranges_and_netblocks(monkeypatch):
    _db(monkeypatch)
    r = _AssetTableScopeResolver()
    assert r.is_in_scope("203.0.113.7", org_id=1)
    assert not r.is_in_scope("203.0.113.8", org_id=1)
    assert r.is_in_scope("198.51.100.5:443", org_id=1)
    assert not r.is_in_scope("198.51.100.20", org_id=1)
    assert r.is_in_scope("192.0.2.200", org_id=1)
    # A netblock marked out of scope does not authorise its IPs.
    assert not r.is_in_scope("192.0.3.10", org_id=1)
    assert not r.is_in_scope("192.0.2.200", org_id=2)


def test_lookup_failure_fails_closed(monkeypatch):
    import app.db.database as database

    def broken():
        raise RuntimeError("db down")

    monkeypatch.setattr(database, "SessionLocal", broken)
    assert aegis_bootstrap._AssetTableScopeResolver().is_in_scope("example.com", org_id=1) is False
