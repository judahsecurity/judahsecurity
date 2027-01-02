"""David and the asset graph: what a run is given at the start, what its memory
events add, and that both stay inside the run's organization."""

import json

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.db.database as database
from app.core.config import settings
from app.services import app_graph as ag
from app.services import david_bridge, david_memory
from app.services.agent import run_control  # noqa: F401  (loads the models' relations)

HOST = "shop.test"


@pytest.fixture
def db(monkeypatch):
    from app.models.app_graph import AppGraphEdge, AppGraphNode
    from app.models.asset import Asset, AssetType
    from app.models.vulnerability import Vulnerability

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (AppGraphNode, AppGraphEdge, Asset, Vulnerability):
        model.__table__.create(engine)
    maker = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", maker)
    session = maker()
    session.add_all([
        Asset(id=5, organization_id=1, name=HOST, value=HOST, asset_type=AssetType.DOMAIN),
        Asset(id=6, organization_id=2, name=HOST, value=HOST, asset_type=AssetType.DOMAIN),
    ])
    session.commit()
    yield session
    session.close()


def _event(**node):
    base = {"method": "GET", "path": "/api/orders/{id}", "kind": "api", "parameters": ["expand"],
            "statuses": {"alice": 200, "anonymous": 401},
            "tests": [{"test": "idor", "parameter": "endpoint", "outcome": "tested_clean",
                       "identity": "alice", "at": "2026-12-01T10:00:00+00:00"}]}
    return [{"host": HOST, "nodes": [{**base, **node}], "edges": [
        {"rel": "defines", "src": "GET /app.js", "dst": "* /api/internal/export"},
        {"rel": "defines", "src": "GET /app.js", "dst": "POST /api/orders"},
        {"rel": "redirects_to", "src": "GET /old", "dst": "GET /login"}]}]


def test_what_one_run_reports_the_next_one_is_given(db):
    assert david_memory.load(1, [HOST]) == []
    assert david_memory.save(1, "run-1", _event()) == 1
    # Reported again at the end of the run: nothing doubles.
    david_memory.save(1, "run-1", _event())

    nodes, edges = ag.load_asset_graph(db, 1, 5)
    assert set(nodes) == {"GET /api/orders/{id}", "GET /app.js", "POST /api/orders", "GET /old", "GET /login"}
    assert nodes["GET /api/orders/{id}"]["tests"]["idor:endpoint"]["session"] == "run-1"
    assert len(edges) == 3
    # The platform agent's planner reads the same graph.
    facts = {f["key"]: f["summary"] for f in ag.facts_from_graph(
        ag.build_graph({}, None, None, nodes, edges), session_id="prowl-1")}
    assert "Earlier run on this host: idor" in facts["graph:earlier:GET /api/orders/{id}:idor:endpoint"]
    assert "graph:hidden:/api/internal/export" in facts

    [known] = david_memory.load(1, [HOST, "www." + HOST, "other.test"])
    assert known["host"] == HOST
    by_path = {(e["method"], e["path"]): e for e in known["endpoints"]}
    assert by_path["GET", "/api/orders/{id}"]["parameters"] == ["expand"]
    assert by_path["GET", "/api/orders/{id}"]["statuses"] == {"alice": 200, "anonymous": 401}
    assert (None, "/api/internal/export") in by_path and ("GET", "/app.js") not in by_path
    assert known["tests"] == [{"method": "GET", "path": "/api/orders/{id}", "test": "idor",
                               "parameter": "endpoint", "outcome": "tested_clean", "identity": "alice",
                               "at": "2026-12-01T10:00:00+00:00"}]
    assert any("/api/internal/export" in f for f in known["facts"])
    assert not any(f.startswith("Earlier run") for f in known["facts"])


def test_memory_stays_in_the_organization(db):
    david_memory.save(1, "run-1", _event())
    assert david_memory.load(2, [HOST]) == []
    assert ag.load_asset_graph(db, 2, 6) == ({}, [])
    # A host nobody owns gets no graph and no asset.
    assert david_memory.save(3, "run-1", _event()) == 0


def test_findings_come_with_their_status(db):
    from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus

    db.add_all([
        Vulnerability(id=1, title="Verbose errors", severity=Severity.LOW, asset_id=5),
        Vulnerability(id=2, title="SQL injection", severity=Severity.HIGH, asset_id=5,
                      affected_component=f"https://{HOST}/item/12?id=secret"),
        Vulnerability(id=3, title="Not real", severity=Severity.MEDIUM, asset_id=5,
                      status=VulnerabilityStatus.FALSE_POSITIVE),
        Vulnerability(id=4, title="Of another organization", severity=Severity.HIGH, asset_id=6)])
    db.commit()
    [known] = david_memory.load(1, [HOST])
    assert known["findings"] == [
        {"title": "SQL injection", "severity": "high", "status": "open", "endpoint": "/item/{id}"},
        {"title": "Not real", "severity": "medium", "status": "false_positive", "endpoint": ""},
        {"title": "Verbose errors", "severity": "low", "status": "open", "endpoint": ""}]


@pytest.mark.parametrize("node", [
    {"path": "/x?token=abc"}, {"path": "/a b"}, {"path": "relative"}, {"path": "/%27"}, {"path": None},
    {"path": "/" + "x" * 600}, {"method": "GET /x"}, {"method": "*"}, {"path": "/logo.png"}])
def test_what_is_no_endpoint_is_dropped(node):
    entry = _event(**node)[0]
    entry["edges"] = [{"rel": "deletes", "src": "GET /a", "dst": "GET /b"}, "x", {"rel": "defines"}]
    assert david_memory.graph_from_event(entry, "s") == {"nodes": {}, "edges": []}


def test_odd_fields_are_dropped_and_ids_collapsed():
    graph = david_memory.graph_from_event(_event(
        path="/api/orders/77", kind="weird", parameters=["ok", "a=b", 5, "<x>"],
        statuses={"alice": "200", "bob": 200, "eve": 9999},
        tests=[{"test": "sqli", "outcome": "hacked"}, {"test": "Bad Name", "outcome": "finding"},
               {"test": "xss", "parameter": "a b", "outcome": "inconclusive"}, 7])[0], "s")
    node = graph["nodes"]["GET /api/orders/{id}"]
    assert (node["kind"], node["parameters"], node["statuses"]) == ("page", ["ok"], {"bob": 200})
    assert list(node["tests"]) == ["xss:endpoint"]
    assert david_memory.save(1, "s", "nonsense") == 0
    assert david_memory.save(1, "s", [1, None]) == 0


def test_a_wide_scope_stays_small_and_the_first_host_comes_first(db, monkeypatch):
    from app.models.asset import Asset, AssetType

    db.add(Asset(id=7, organization_id=1, name="api." + HOST, value="api." + HOST, asset_type=AssetType.DOMAIN))
    db.commit()
    for host in (HOST, "api." + HOST):
        nodes = [{"method": "GET", "path": f"/{word}", "kind": "api"} for word in ("a", "b", "c")]
        david_memory.save(1, "r", [{"host": host, "nodes": nodes}])
    monkeypatch.setattr(david_memory, "MAX_ENDPOINTS_TOTAL", 4)
    known = david_memory.load(1, ["api." + HOST, HOST])
    assert [(k["host"], len(k["endpoints"])) for k in known] == [("api." + HOST, 3), (HOST, 1)]


def test_no_memory_without_the_graph_or_the_database(db, monkeypatch):
    david_memory.save(1, "run-1", _event())
    monkeypatch.setattr(settings, "AGENT_APP_GRAPH", False)
    assert david_memory.load(1, [HOST]) == [] and david_memory.save(1, "r", _event()) == 0
    monkeypatch.setattr(settings, "AGENT_APP_GRAPH", True)

    def broken():
        raise RuntimeError("no database")

    monkeypatch.setattr(database, "SessionLocal", broken)
    assert david_memory.load(1, [HOST]) == [] and david_memory.save(1, "r", _event()) == 0


@pytest.mark.asyncio
async def test_the_bridge_gives_and_takes_memory(db, monkeypatch):
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_URL", "http://david:8790")
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_TOKEN", "svc-token-0123456789-abcdef")
    david_bridge._runs.clear()
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(202, json={})

    async def start(session_id, inventory=None):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await david_bridge.start(session_id=session_id, organization_id=1, user_id=7,
                                            authorized_by="u", target=HOST, goal="g", client=client,
                                            inventory=inventory)

    async def send(_session, _msg):
        raise AssertionError("memory is not shown on the page")

    run = await start("s1")
    # The organization is the run's, whatever an event says.
    event = {"type": "memory", "organization_id": 2, "hosts": _event()}
    assert await david_bridge.handle_events("s1", run.token, [event], send) == 1
    await start("s2")
    await start("s3", {"hosts": []})
    david_bridge._runs.clear()
    # A black-box run knows the target and scope alone; a pentest is told.
    assert "memory" not in bodies[0] and "memory" not in bodies[1]
    assert bodies[2]["memory"][0]["tests"][0]["test"] == "idor"
    assert ag.load_asset_graph(db, 2, 6) == ({}, [])
