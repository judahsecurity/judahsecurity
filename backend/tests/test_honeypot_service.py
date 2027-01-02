"""Honeypot verdicts from stored ports and technologies."""

import asyncio
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers every mapper
from app.db.database import Base
from app.models.asset import Asset, AssetType
from app.models.port_service import PortService, PortState
from app.models.technology import Technology
from app.services import honeypot_service as hp
from app.services.agent.governance import hooks
from app.services.agent.governance.risk_scorer import CallContext, assess as risk


def port(number, service=None, **fields):
    base = {"service_product": None, "service_version": None, "service_extra_info": None,
            "banner": None, "ssl_cert_subject": None, "ssl_cert_issuer": None,
            "state": PortState.OPEN, "metadata_": {}}
    return SimpleNamespace(port=number, service_name=service, **{**base, **fields})


def ids(verdict):
    return {s["id"] for s in verdict["signals"]}


MANY = ["ftp", "telnet", "microsoft-ds", "ms-sql-s", "mysql", "redis", "sip", "mqtt"]


@pytest.mark.parametrize("ports, technologies", [
    ([port(443, "https", service_product="nginx")], ["Nginx", "React", "Honeypot for Contact Form 7"]),
    # A web page about honeypots, with an anti-spam field.
    ([port(80, "http", banner="<h1>Running Cowrie</h1><input name=honeypot>")], []),
    # An old server is only old.
    ([port(22, "ssh", service_product="OpenSSH", service_version="6.0p1 Debian 4+deb7u2")], []),
    # Two machines behind one address, one of them old.
    ([port(22, "ssh", service_product="OpenSSH", service_version="6.0p1 Debian 4+deb7u2"),
      port(80, "http", service_product="Microsoft IIS httpd")], []),
    # A firewall that answers on every port: names guessed from port numbers.
    ([port(i, s) for i, s in enumerate(MANY + ["modbus"], 1)], []),
    # Closed ports do not count.
    ([port(22, "ssh", service_product="Cowrie honeypot sshd", state=PortState.CLOSED)], []),
    # A portal in front of a few gateways.
    ([], ["Citrix Gateway", "FortiGate", "Outlook Web App"]),
])
def test_ordinary_hosts_are_not_flagged(ports, technologies):
    assert hp.assess(ports, technologies) is None


def test_named_products_and_built_in_identities():
    v = hp.assess([port(2222, "ssh", service_product="Cowrie honeypot sshd")])
    assert v["level"] == "likely" and ids(v) == {"honeypot_product"}
    assert ids(hp.assess([], ["Dionaea"])) == {"honeypot_product"}
    v = hp.assess([port(102, "iso-tsap", metadata_={"scanner_scripts": {"s7-info": "Plant: Mouser Factory"}})])
    assert v["level"] == "possible" and ids(v) == {"honeypot_default"}
    assert hp.assess([port(443, "https", ssl_cert_issuer="O=Nepenthes Development Team")])


def test_weak_signs_flag_together():
    many = [port(i, s, service_product="x") for i, s in enumerate(MANY, 1)]
    assert hp.assess(many) is None
    v = hp.assess(many + [port(502, "modbus", service_product="x")])
    assert ids(v) == {"many_services", "industrial_mix"}
    v = hp.assess(many + [port(21, "ftp", banner="220 Welcome to the ftp service")])
    assert ids(v) == {"many_services", "default_banner"}


def test_every_gateway_at_once():
    v = hp.assess([], ["Citrix Gateway", "FortiGate", "F5 BigIP", "SonicWall", "Cisco ASA"])
    assert v["level"] == "likely" and ids(v) == {"product_mix"}


@pytest.fixture
def db(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    from app.models.technology import asset_technologies

    Base.metadata.create_all(engine, tables=[
        Asset.__table__, PortService.__table__, Technology.__table__, asset_technologies])
    maker = sessionmaker(bind=engine)
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", maker)
    monkeypatch.setattr(hp, "_cache", {})
    with maker() as s:
        ip = Asset(name="192.0.2.7", value="192.0.2.7", asset_type=AssetType.IP_ADDRESS, organization_id=1)
        ip.port_services = [PortService(port=22, service_name="ssh",
                                        service_product="Cowrie honeypot sshd", banner="EVIL TEXT")]
        s.add_all([
            ip,
            Asset(name="Trap.acme.com", value="Trap.acme.com", asset_type=AssetType.SUBDOMAIN,
                  organization_id=1, ip_addresses=["192.0.2.7"]),
            Asset(name="www.acme.com", value="www.acme.com", asset_type=AssetType.SUBDOMAIN, organization_id=1),
        ])
        s.commit()
    return maker


def test_lookup_follows_the_address_and_keeps_to_the_organization(db):
    hosts = ["trap.acme.com", "192.0.2.7", "www.acme.com", "unknown.acme.com"]
    assert set(hp.lookup(1, hosts)) == {"trap.acme.com", "192.0.2.7"}
    assert hp.lookup(2, hosts) == {} and hp.lookup(None, hosts) == {}
    note = hp.briefing(1, hosts)
    assert "trap.acme.com: likely honeypot" in note and "EVIL" not in note
    assert hp.briefing(1, ["www.acme.com"]) == ""


def test_a_failed_lookup_is_not_remembered_as_clean(db, monkeypatch):
    import app.db.database as database

    def down():
        raise RuntimeError("database down")

    with monkeypatch.context() as m:
        m.setattr(database, "SessionLocal", down)
        assert hp.lookup(1, ["trap.acme.com"]) == {}
    assert hp.lookup(1, ["trap.acme.com"])


def test_risk_score_needs_a_second_signal():
    ctx = CallContext(honeypots={"trap.acme.com": "a scanner identified honeypot software"})
    v = risk("execute_curl", {"url": "https://trap.acme.com/"}, ctx)
    assert v.has("possible_honeypot") and v.level == "medium" and not v.requires_approval
    v = risk("execute_sqlmap", {"args": "-u https://trap.acme.com/ --os-shell"}, ctx)
    assert v.requires_approval
    assert not risk("execute_curl", {"url": "https://www.acme.com/"}, ctx).has("possible_honeypot")


def test_the_agents_calls_are_scored_with_it(db, monkeypatch):
    monkeypatch.setattr(hooks, "_context_ids", lambda: {
        "run_id": "", "session_id": "", "organization_id": 1, "user_id": 1})
    monkeypatch.setattr(hooks, "_record_verdict", lambda *a: None)
    verdict = asyncio.run(hooks.pre_tool_call(None, "execute_curl", {"url": "https://trap.acme.com/"}))
    assert verdict.has("possible_honeypot")


def test_query_assets_and_the_asset_page_show_it(db, monkeypatch):
    from app.api.routes.assets import build_asset_response
    from app.services.agent import tools

    monkeypatch.setattr(tools, "SessionLocal", db)
    monkeypatch.setattr(tools, "get_tenant_context", lambda: (1, 1))
    out = asyncio.run(tools.ASMToolsManager.query_assets(SimpleNamespace()))
    assert out.count("LIKELY HONEYPOT") == 1 and "EVIL" not in out
    with db() as s:
        by_value = {a.value: build_asset_response(a) for a in s.query(Asset).all()}
    assert by_value["192.0.2.7"]["honeypot"]["level"] == "likely"
    assert by_value["www.acme.com"]["honeypot"] is None
