"""Application graph: edges from the map, test status, facts for the planner,
persistence per asset, live statuses and the export."""

from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.services import app_graph as ag

T = "https://shop.test"


def _map():
    return {
        "target": T + "/", "scope": T,
        "pages_visited": [T + "/", T + "/catalog?category=Gin", T + "/my-account"],
        "discovered_links": [
            {"url": T + "/catalog?category=Gin", "query_keys": ["category"], "source_path": "/"},
            {"url": T + "/catalog/product?productId=1", "query_keys": ["productId"], "source_path": "/catalog"},
            {"url": T + "/catalog/product?productId=2", "query_keys": ["productId"], "source_path": "/blog"},
            {"url": "https://cdn.other.example/x", "source_path": "/"},
        ],
        "forms": [{"page": T + "/catalog/product", "action": T + "/catalog/product/stock",
                   "method": "POST", "inputs": ["productId", "storeId"]}],
        "api_endpoints": [{"host": "shop.test", "method": "POST", "path": "/catalog/product/stock"},
                          {"host": "shop.test", "method": "GET", "path": "/api/orders/7"},
                          {"host": "shop.test", "method": "GET", "path": "/api/fetch?url=x"}],
        "page_requests": [
            {"page": "/catalog/product", "rel": "calls", "method": "POST", "path": "/catalog/product/stock"},
            {"page": "/cart", "rel": "calls", "method": "POST", "path": "/catalog/product/stock"},
            {"page": "/", "rel": "loads_script", "method": "GET", "path": "/resources/js/app.js"},
        ],
        "api_samples": [{"method": "GET", "url": T + "/api/orders", "action_ref": "r-1",
                         "headers": {"content-type": "application/json"}}],
        "action_checkpoints": [{"ref": "r-1", "kind": "click", "before_path": "/my-account",
                                "after_path": "/my-account"}],
        "js_endpoint_sources": [{"endpoint": "/api/internal/export", "scripts": [T + "/resources/js/app.js"]},
                                {"endpoint": "/catalog/product/stock", "scripts": [T + "/resources/js/app.js"]}],
        "value_flows": [{"value_type": "numeric_id", "producer": "GET /api/orders", "field": "orders[].id",
                         "consumer": "GET /api/orders/{id}", "location": "path segment 3", "seen": 2}],
        "js_files": [T + "/resources/js/app.js"],
    }


def test_shapes_collapse_ids():
    assert ag.path_shape("https://shop.test/api/orders/21?x=1") == "/api/orders/{id}"
    assert ag.node_label("post", "/catalog/product/stock/") == "POST /catalog/product/stock"


def test_edges_from_the_map():
    edges = ag.edges_from_map(_map())
    rels = {(e["rel"], e["src"], e["dst"]) for e in edges}
    assert ("links_to", "GET /", "GET /catalog") in rels
    assert ("submits", "GET /catalog/product", "POST /catalog/product/stock") in rels
    assert ("calls", "GET /cart", "POST /catalog/product/stock") in rels
    assert ("loads_script", "GET /", "GET /resources/js/app.js") in rels
    # Older maps: an API sample's action maps to the page it was clicked on.
    assert ("calls", "GET /my-account", "GET /api/orders") in rels
    assert ("defines", "GET /resources/js/app.js", "* /api/internal/export") in rels
    assert ("flows_value", "GET /api/orders", "GET /api/orders/{id}") in rels
    # Other hosts never become nodes.
    assert not any("cdn.other" in e["dst"] for e in edges)


def test_facts_show_paths_and_what_is_untested():
    brain = {"coverage_cells": [
        {"id": "c1", "method": "GET", "path": "/catalog", "parameter": "query:category",
         "test_type": "sqli", "first_pass_outcome": "tested_clean"}]}
    graph = ag.build_graph(_map(), brain, {"statuses": {
        "GET /my-account": {"user_a": 200, "anonymous": 302},
        "GET /admin": {"anonymous": 401, "user_a": 200, "unknown": 200}}},
        session_id="s1")
    facts = {f["key"]: f["summary"] for f in ag.facts_from_graph(graph, session_id="s1")}
    chain = facts["graph:chain:GET /api/orders:orders[].id"]
    assert "GET /api/orders/{id}" in chain and "IDOR" in chain
    assert "POST /catalog/product/stock is reached from 2 pages" in facts["graph:hub:POST /catalog/product/stock"]
    assert "never seen in traffic" in facts["graph:hidden:/api/internal/export"]
    # Named in JS *and* seen in traffic: not hidden.
    assert "graph:hidden:/catalog/product/stock" not in facts
    assert "url" in facts["graph:reach:GET /api/fetch"]
    assert "login boundary" in facts["graph:authz:GET /admin"]
    # Tests from this session are not "earlier runs".
    assert not any(k.startswith("graph:earlier:") for k in facts)


def test_tested_consumers_and_unknown_identities_do_not_raise_leads():
    brain = {"coverage_cells": [
        {"id": "c2", "method": "GET", "path": "/api/orders/{id}", "parameter": "path",
         "test_type": "idor", "status": "tested"}]}
    graph = ag.build_graph(_map(), brain, {"statuses": {"GET /x": {"unknown": 200, "anonymous": 200}}})
    facts = {f["key"]: f["summary"] for f in ag.facts_from_graph(graph)}
    assert "every consumer" in facts["graph:chain:GET /api/orders:orders[].id"]
    assert "graph:authz:GET /x" not in facts


@pytest.fixture
def db():
    from app.models.app_graph import AppGraphEdge, AppGraphNode

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    AppGraphNode.__table__.create(engine)
    AppGraphEdge.__table__.create(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def test_saved_graph_carries_earlier_runs_into_the_next(db):
    asset = SimpleNamespace(id=5)
    first_brain = {"coverage_cells": [
        {"id": "c1", "method": "GET", "path": "/catalog", "parameter": "query:category",
         "test_type": "sqli", "first_pass_outcome": "tested_clean"}],
        "candidates": [{"id": "cand-1", "target": T + "/catalog/product/stock", "status": "inconclusive",
                        "vulnerability_class": "xxe", "parameter": "body_xml:document"}]}
    result = ag.sync_asset_graph(db, 1, asset, _map(), brain=first_brain,
                                 live={"statuses": {"GET /admin": {"anonymous": 401}}, "edges": []},
                                 session_id="run-1")
    db.commit()
    assert result["nodes_added"] > 5 and result["edges_added"] >= 8
    # Saving again adds nothing new.
    assert ag.sync_asset_graph(db, 1, asset, _map(), brain=first_brain, session_id="run-1") == \
        {"nodes_added": 0, "edges_added": 0}
    db.commit()

    nodes, edges = ag.load_asset_graph(db, 1, 5)
    assert nodes["GET /catalog"]["tests"]["sqli:query:category"]["outcome"] == "tested_clean"
    assert nodes["GET /admin"]["statuses"] == {"anonymous": 401}
    assert any(c["id"] == "cand-1" for c in nodes["GET /catalog/product/stock"]["candidates"])
    # A later run (new session, nothing tested yet) is told what was already done.
    later = ag.build_graph(_map(), {}, None, nodes, edges, session_id="run-2")
    facts = {f["key"]: f["summary"] for f in ag.facts_from_graph(later, session_id="run-2")}
    assert "Earlier run on this host: sqli on GET /catalog" in \
        facts["graph:earlier:GET /catalog:sqli:query:category"]
    # Another organization sees nothing.
    assert ag.load_asset_graph(db, 2, 5) == ({}, [])


def test_neighborhood_for_a_worker():
    brain = {"coverage_cells": [{"id": "c3", "method": "POST", "path": "/catalog/product/stock",
                                 "parameter": "body_xml:document", "test_type": "xxe",
                                 "first_pass_outcome": "inconclusive"}]}
    text = ag.neighborhood(ag.build_graph(_map(), brain), T + "/catalog/product/stock")
    assert "POST /catalog/product/stock (form)" in text or "POST /catalog/product/stock (api)" in text
    assert "submits from GET /catalog/product" in text and "calls from GET /cart" in text
    assert "productId" in text and "xxe:body_xml:document -> inconclusive" in text
    assert ag.neighborhood(ag.build_graph(_map()), T + "/nowhere") == ""


def test_live_traffic_feeds_statuses_and_redirects(monkeypatch):
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.setattr(settings, "AGENT_APP_GRAPH", True, raising=False)
    manager = ASMToolsManager()
    register_scope(manager, "shop.test")
    ag.observe_exchange(manager, "GET", T + "/my-account", 302, identity="anonymous",
                        location="/login")
    ag.observe_exchange(manager, "GET", T + "/my-account", 200, identity="user_a")
    ag.observe_exchange(manager, "GET", "https://evil.example/x", 200)
    snap = ag.live_graph(manager).snapshot()
    assert snap["statuses"] == {"GET /my-account": {"anonymous": 302, "user_a": 200}}
    assert snap["edges"][0]["rel"] == "redirects_to" and snap["edges"][0]["dst"] == "GET /login"
    monkeypatch.setattr(settings, "AGENT_APP_GRAPH", False, raising=False)
    ag.observe_exchange(manager, "GET", T + "/other", 200)
    assert "GET /other" not in ag.live_graph(manager).snapshot()["statuses"]


def test_crawl_page_requests_reach_the_map():
    from app.services.agent.capability_map import (
        build_capability_map_from_crawl, merge_capability_maps,
    )
    from app.services.deep_crawl_service import CrawlResult

    crawl = CrawlResult(target=T, scope="shop.test")
    crawl.page_requests = {("/catalog/product", "calls", "POST", "/catalog/product/stock"),
                           ("/", "calls", "GET", "/resources/img/logo.png")}
    crawl.js_endpoint_sources = {"/api/internal/export": {T + "/resources/js/app.js"}}
    cmap = build_capability_map_from_crawl(crawl).to_dict()
    assert cmap["page_requests"] == [{"page": "/catalog/product", "rel": "calls", "method": "POST",
                                      "path": "/catalog/product/stock"}]
    assert cmap["js_endpoint_sources"][0]["endpoint"] == "/api/internal/export"
    merged = merge_capability_maps(cmap, {"page_requests": [{"page": "/cart", "rel": "calls",
                                                             "method": "POST", "path": "/x"}]})
    assert len(merged["page_requests"]) == 2


def test_export_has_a_graph_section():
    from scripts.export_agent_run import _graph_summary

    summary = _graph_summary(_map(), {}, "s")
    assert summary["edges_by_relation"]["flows_value"] == 1 and summary["nodes"] > 5
    assert any("Id chain" in fact for fact in summary["facts"])


# -- step 2: identities and stored input ------------------------------------------------

def test_written_values_are_distinctive_fields_only():
    pairs = dict(ag.written_values("postId=1&comment=prowlcanary7781+hello&name=tester42&email=a%40b.example"))
    assert pairs["comment"] == "prowlcanary7781 hello" and pairs["name"] == "tester42"
    assert "postId" not in pairs  # too short to recognise
    assert dict(ag.written_values('{"review":{"text":"Great gin, canary z91kq"},"ok":true}')) == \
        {"review.text": "Great gin, canary z91kq"}
    assert dict(ag.written_values("<stockCheck><note>xmlcanary55aa</note></stockCheck>")) == \
        {"note": "xmlcanary55aa"}


def test_a_value_written_here_and_shown_there_becomes_a_renders_edge():
    graph = ag.LiveGraph()
    body = "postId=3&comment=prowlcanary7781&name=tester42"
    # The write's own response echoing the value is not a render.
    assert graph.find_renders("POST", T + "/post/comment", 302, body) == []
    graph.remember_write("POST", T + "/post/comment", 302, body, identity="user_a")
    assert graph.find_renders("POST", T + "/post/comment", 200, "prowlcanary7781") == []
    page = "<p>tester42</p><p>prowlcanary7781</p>"
    found = graph.find_renders("GET", T + "/post?postId=3", 200, page, identity="anonymous")
    assert {(e["src"], e["dst"], e["detail"]["field"]) for e in found} == {
        ("POST /post/comment", "GET /post", "comment"), ("POST /post/comment", "GET /post", "name")}
    # Seen once; error pages and failed writes don't count.
    assert graph.find_renders("GET", T + "/post?postId=3", 200, page, identity="anonymous") == []
    assert graph.remember_write("POST", T + "/x", 500, "a=zzzzzzzz9") == 0
    assert graph.find_renders("GET", T + "/err", 500, "prowlcanary7781") == []


def test_stored_input_and_single_identity_facts():
    live = ag.LiveGraph()
    live.remember_write("POST", T + "/post/comment", 302, "comment=prowlcanary7781", identity="user_a")
    live.find_renders("GET", T + "/post?postId=3", 200, "x prowlcanary7781 y", identity="anonymous")
    live.observe("GET", T + "/api/orders/9", 200, identity="user_a")
    live.observe("GET", T + "/catalog", 200, identity="anonymous")
    graph = ag.build_graph(_map(), {}, live.snapshot())
    facts = {f["key"]: f["summary"] for f in ag.facts_from_graph(graph)}
    stored = facts["graph:renders:POST /post/comment:GET /post"]
    assert "another identity sees it" in stored and "canary" in stored
    single = facts["graph:single:GET /api/orders/{id}"]
    assert "only requested as user_a" in single and "anonymous" in single
    # Stored input comes first when the list is capped.
    assert ag.facts_from_graph(graph)[0]["key"].startswith("graph:renders:")


def test_exchange_hook_and_crawl_identity(monkeypatch):
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.setattr(settings, "AGENT_APP_GRAPH", True, raising=False)
    manager = ASMToolsManager()
    register_scope(manager, "shop.test")
    ag.observe_exchange(manager, "POST", T + "/post/comment", 302,
                        request_body=b"comment=prowlcanary7781", identity="user_a")
    found = ag.observe_exchange(manager, "GET", T + "/post?postId=3", 200,
                                response_body="... prowlcanary7781 ...", identity="user_b")
    assert found and found[0]["detail"] == {"field": "comment", "written_as": "user_a",
                                            "shown_to": "user_b"}
    edges = ag.edges_from_map({"target": T, "page_requests": [
        {"page": "/my-account", "rel": "calls", "method": "GET", "path": "/api/orders",
         "identity": "user_a"}]})
    assert edges[0]["identity"] == "user_a"

    from app.services.agent.capability_map import build_capability_map_from_crawl
    from app.services.deep_crawl_service import CrawlResult

    crawl = CrawlResult(target=T, scope="shop.test")
    crawl.page_requests = {("/my-account", "calls", "GET", "/api/orders", "user_a")}
    assert build_capability_map_from_crawl(crawl).page_requests[0]["identity"] == "user_a"


def test_every_edge_endpoint_is_a_node_and_api_samples_are_api():
    live = ag.LiveGraph()
    live.remember_write("POST", T + "/post/comment", 302, "comment=prowlcanary7781", identity="user_a")
    live.find_renders("GET", T + "/post?postId=3", 200, "prowlcanary7781", identity="anonymous")
    graph = ag.build_graph(_map(), {}, live.snapshot())
    assert graph["nodes"]["POST /post/comment"]["kind"] == "form"
    assert graph["nodes"]["GET /api/orders"]["kind"] == "api"
    # Paths named in JS without a method stay edge-only ("* /x").
    assert not any(label.startswith("* ") for label in graph["nodes"])
    # One stored-input lead per write/page pair, every field listed.
    live.remember_write("POST", T + "/post/comment", 302, "name=tester42zz", identity="user_a")
    live.find_renders("GET", T + "/post?postId=3", 200, "tester42zz", identity="anonymous")
    facts = [f for f in ag.facts_from_graph(ag.build_graph(_map(), {}, live.snapshot()))
             if f["key"].startswith("graph:renders:")]
    assert len(facts) == 1 and "comment, name" in facts[0]["summary"]


# -- findings on nodes ------------------------------------------------------------------

def test_match_finding_prefers_the_candidate_then_the_named_endpoint():
    labels = ["GET /catalog/product", "POST /catalog/product/stock", "GET /api/orders/{id}"]
    candidates = {"cand-1": "POST /catalog/product/stock"}
    assert ag.match_finding(labels, candidates, "cand-1", "") == ["POST /catalog/product/stock"]
    assert ag.match_finding(labels, candidates, "", "GET https://shop.test/api/orders/21?x=1") == \
        ["GET /api/orders/{id}"]
    assert ag.match_finding(labels, candidates, "", "POST /catalog/product/stock (storeId)") == \
        ["POST /catalog/product/stock"]
    assert ag.match_finding(labels, candidates, "", "the stock checker at /catalog/product") == \
        ["GET /catalog/product"]
    assert ag.match_finding(labels, candidates, "unknown", "jQuery 1.8.2") == []


def test_findings_by_node_reads_saved_findings(db):
    from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus

    Vulnerability.__table__.create(db.get_bind())
    db.add_all([
        Vulnerability(id=1, title="XXE in stock check", severity=Severity.HIGH, asset_id=5,
                      metadata_={"trace": {"candidate_id": "cand-1"},
                                 "agent_detection": {"session_id": "run-1"}}),
        Vulnerability(id=2, title="Reflected XSS", severity=Severity.MEDIUM, asset_id=5,
                      affected_component="GET /catalog/product?productId=1"),
        Vulnerability(id=3, title="Not real", severity=Severity.CRITICAL, asset_id=5,
                      affected_component="/catalog/product", status=VulnerabilityStatus.FALSE_POSITIVE),
        Vulnerability(id=4, title="Other asset", severity=Severity.LOW, asset_id=6,
                      affected_component="/catalog/product"),
    ])
    db.commit()
    nodes = {"POST /catalog/product/stock": {"candidates": [{"id": "cand-1"}]},
             "GET /catalog/product": {"candidates": []}}
    found = ag.findings_by_node(db, 5, nodes)
    assert [f["id"] for f in found["POST /catalog/product/stock"]] == [1]
    assert found["POST /catalog/product/stock"][0] == {
        "id": 1, "title": "XXE in stock check", "severity": "high", "status": "open",
        "session_id": "run-1", "verification_level": ""}
    assert [f["id"] for f in found["GET /catalog/product"]] == [2]
