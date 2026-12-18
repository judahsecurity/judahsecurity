"""g1: read-only analyzers over recorded traffic (surface, AI surface, object
flow, blind diff), the traffic index duration column and actor fingerprints."""

import asyncio
import json

import pytest


@pytest.fixture
def store(tmp_path, monkeypatch):
    from app.services.agent.evidence_store import EvidenceStore

    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    return EvidenceStore(namespace="g1-analyzers")


def rec(store, method, url, *, status=200, body="", req_body="", headers=None,
        resp_headers=None, identity="anonymous", elapsed=0.05, test_type="", source=None,
        preview_only=False):
    response = {"status": status, "headers": resp_headers or {}, "length": len(body),
                "elapsed_s": elapsed}
    if preview_only:
        response["body_preview"] = body
    else:
        response["body"] = body
    payload = {"request": {"method": method, "url": url, "headers": headers or {},
                           "body": req_body},
               "response": response}
    if source:
        payload["source"] = source
    return store.record("http_exchange", payload, target=url, identity=identity,
                        test_type=test_type)


# ------------------------------------------------------------ index + actors


def test_index_records_elapsed_ms_and_skips_streams(store):
    a = rec(store, "GET", "https://a.test/x", elapsed=1.234)
    ws = rec(store, "GET", "wss://a.test/ws", elapsed=9.0, test_type="websocket")
    durations = store.index().elapsed_ms([a, ws])
    assert durations[a] == 1234 and durations[ws] is None


def test_index_scan_includes_subdomains_only(store):
    rec(store, "GET", "https://a.test/one")
    rec(store, "GET", "https://api.a.test/two")
    rec(store, "GET", "https://evil-a.test/three")
    rows = store.index().scan("a.test")["rows"]
    assert sorted(r["host"] for r in rows) == ["a.test", "api.a.test"]
    capped = store.index().scan("a.test", limit=1)
    assert capped["truncated"] is True and len(capped["rows"]) == 1


def test_actor_fingerprint_is_keyed_and_never_holds_the_value(store):
    from app.services.agent.traffic_analyzers import actor_fingerprint, record_actor

    token = "Bearer " + "t" * 30
    one = rec(store, "GET", "https://a.test/me", headers={"Authorization": token})
    two = rec(store, "GET", "https://a.test/me", headers={"Authorization": token})
    other = rec(store, "GET", "https://a.test/me", headers={"Authorization": "Bearer " + "u" * 30})
    anon = rec(store, "GET", "https://a.test/me")
    named = rec(store, "GET", "https://a.test/me", identity="alice",
                headers={"Cookie": "sid=abc"})
    r = {i: store._get_record(i) for i in (one, two, other, anon, named)}
    assert r[one]["actor_fp"] == r[two]["actor_fp"] != r[other]["actor_fp"]
    assert r[one]["actor_fp"].startswith("cred:")
    assert "t" * 30 not in json.dumps(r[one])
    assert record_actor(r[anon]) == "anonymous"
    assert record_actor(r[named]) == "id:alice"
    assert actor_fingerprint({"Authorization": token}, "ns1") != actor_fingerprint(
        {"Authorization": token}, "ns2")


def test_peek_record_does_not_grow_the_cache(store):
    first = rec(store, "GET", "https://a.test/a")
    store._records.clear()
    assert store.peek_record(first)["id"] == first
    assert first not in store._records
    assert store.peek_record("not-an-id") is None


# ------------------------------------------------------------ traffic surface


def test_traffic_surface_groups_routes_names_only(store):
    from app.services.agent.traffic_surface import traffic_surface

    rec(store, "GET", "https://a.test/api/orders/17?page=2&sort=asc",
        resp_headers={"Content-Type": "application/json"}, body='{"id": 17}')
    rec(store, "GET", "https://a.test/api/orders/18?q=secretvalue", status=404,
        headers={"Authorization": "Bearer " + "z" * 20},
        resp_headers={"Content-Type": "application/json; charset=utf-8"})
    rec(store, "POST", "https://api.a.test/login", req_body="user=bob&password=hunter2",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        resp_headers={"Content-Type": "text/html"})
    rec(store, "POST", "https://a.test/api/items", req_body=json.dumps({"name": "x", "qty": 3}),
        resp_headers={"Content-Type": "application/json"}, status=201)
    out = traffic_surface(store, "https://a.test/")
    assert out["ok"] and out["scanned"] == 4 and out["route_count"] == 3 + 0
    by = {(r["method"], r["template"]): r for r in out["routes"]}
    orders = by[("GET", "/api/orders/{id}")]
    assert orders["count"] == 2 and orders["statuses"] == [200, 404]
    assert orders["query_params"] == ["page", "q", "sort"]
    assert orders["content_types"] == ["application/json"]
    assert orders["auth_headers"] == ["authorization"]
    assert by[("POST", "/login")]["body_params"] == ["password", "user"]
    assert by[("POST", "/api/items")]["body_params"] == ["name", "qty"]
    text = json.dumps(out)
    assert "secretvalue" not in text and "hunter2" not in text and "z" * 20 not in text
    assert set(out["hosts"]) == {"a.test", "api.a.test"}
    assert traffic_surface(store, "")["ok"] is False


def test_traffic_surface_limit(store):
    from app.services.agent.traffic_surface import traffic_surface

    for i in range(5):
        rec(store, "GET", f"https://a.test/p{i}")
    out = traffic_surface(store, "a.test", limit=2)
    assert len(out["routes"]) == 2 and out["routes_truncated"] is True


# ------------------------------------------------------------ tool wiring


def _ctx(session_id="g1s"):
    from app.services.agent.tools import set_tenant_context

    set_tenant_context(1, 7, session_id=session_id)


def test_analyzer_tools_registered_documented_framed():
    from app.services.agent.content_shield import TARGET_CONTENT_TOOLS, INTERNAL_STATE_TOOLS
    from app.services.agent.prompts import TOOL_PHASE_MAP, all_tool_docs
    from app.services.agent.tools import ASMToolsManager
    from app.services.agent.traffic_analyzer_tools import TRAFFIC_ANALYZER_TOOLS

    tools = ASMToolsManager().tools
    docs = all_tool_docs()
    for name in TRAFFIC_ANALYZER_TOOLS:
        assert name in tools, name
        assert "informational" in TOOL_PHASE_MAP[name], name
        assert name in docs, name
        assert name in TARGET_CONTENT_TOOLS and name not in INTERNAL_STATE_TOOLS


def test_traffic_surface_tool_needs_session(tmp_path, monkeypatch):
    from app.services.agent.tools import ASMToolsManager, current_session_id

    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))

    async def _go():
        current_session_id.set(None)
        manager = ASMToolsManager()
        refused = json.loads(await manager.traffic_surface(host="a.test"))
        _ctx()
        manager = ASMToolsManager()
        from app.services.agent.evidence_store import evidence_store

        rec(evidence_store(manager), "GET", "https://a.test/x")
        ok = json.loads(await manager.traffic_surface(host="a.test"))
        return refused, ok

    refused, ok = asyncio.run(_go())
    assert refused["ok"] is False
    assert ok["ok"] and ok["routes"][0]["template"] == "/x"


# ------------------------------------------------------------ AI surface


def test_ai_surface_classifies_chat_mcp_rag_and_tools(store):
    from app.services.agent.ai_surface import ai_surface

    key = "Bearer " + "k" * 24
    rec(store, "POST", "https://ai.a.test/v1/chat/completions",
        headers={"Authorization": key, "Content-Type": "application/json"},
        req_body=json.dumps({"model": "gpt-4o-mini",
                             "messages": [{"role": "user", "content": "secret question"}],
                             "tools": [{"type": "function", "function": {"name": "lookup_order",
                                                                          "parameters": {}}}]}),
        body=json.dumps({"model": "gpt-4o-mini", "choices": [
            {"message": {"role": "assistant", "content": "private answer"},
             "finish_reason": "stop"}]}),
        resp_headers={"Content-Type": "application/json"})
    rec(store, "POST", "https://a.test/mcp",
        req_body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        body=json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"tools": [
            {"name": "read_file", "inputSchema": {}}]}}),
        resp_headers={"Content-Type": "application/json", "Mcp-Session-Id": "abc"})
    rec(store, "POST", "https://a.test/api/ask", req_body=json.dumps({"question": "hi"}),
        body=json.dumps({"answer": "x", "citations": [{"doc": 1}]}))
    rec(store, "GET", "https://a.test/documents/12")
    out = ai_surface(store, "a.test")
    assert out["ok"] and set(out["categories"]) == {"llm_chat", "mcp_server", "rag_ingest",
                                                    "agent_tools"}
    by = {r["template"]: r for r in out["endpoints"]}
    chat = by["/v1/chat/completions"]
    assert {"llm_chat", "agent_tools"} <= set(chat["categories"])
    assert chat["auth_headers"] == ["authorization"]
    mcp = by["/mcp"]
    assert "mcp_server" in mcp["categories"] and "mcp_rpc:tools/list" in mcp["indicators"]
    # weak path on a host that has a strong signal is kept, marked weak
    assert any(i.startswith("weak_path:") for i in by["/documents/{id}"]["indicators"])
    assert by["/api/ask"]["message_field"] == "question"
    assert out["observed_models"] == ["gpt-4o-mini"]
    assert set(out["observed_tools"]) == {"lookup_order", "read_file"}
    tools = [r["tool"] for r in out["recommended_tools"]]
    assert "execute_llm_red_team" in tools and "execute_garak" in tools
    red = next(r for r in out["recommended_tools"] if r["tool"] == "execute_llm_red_team")
    assert "tool_enumeration" in red["args"]["categories"]
    assert {v["category"] for v in out["test_vectors"]} == set(out["categories"])
    text = json.dumps(out)
    assert "secret question" not in text and "private answer" not in text and "k" * 24 not in text


def test_ai_surface_weak_paths_alone_are_not_ai(store):
    from app.services.agent.ai_surface import ai_surface

    rec(store, "POST", "https://mail.test/api/chat", req_body=json.dumps({"to": "bob"}),
        body=json.dumps({"messages": ["hello"]}))
    rec(store, "GET", "https://mail.test/documents/4", body="<html></html>")
    rec(store, "GET", "https://mail.test/quiz", body=json.dumps({"choices": ["a", "b"]}))
    out = ai_surface(store, "mail.test")
    assert out["ok"] and out["endpoints"] == [] and out["categories"] == []
    assert "No AI" in out["note"]


def test_ai_surface_sse_stream_and_messages_list_hint(store):
    from app.services.agent.ai_surface import ai_surface

    rec(store, "POST", "https://bot.test/api/chat",
        req_body=json.dumps({"messages": [{"role": "user", "content": "x"}]}),
        body='data: {"choices":[{"delta":{"content":"hi"}}]}\n\ndata: {"tool_calls":[]}\n\n',
        resp_headers={"Content-Type": "text/event-stream"})
    out = ai_surface(store, "bot.test")
    route = out["endpoints"][0]
    assert route["streaming"] and "sse:token_stream" in route["indicators"]
    assert "agent_tools" in route["categories"]
    red = next(r for r in out["recommended_tools"] if r["tool"] == "execute_llm_red_team")
    assert "message_field" not in red["args"] and "garak" in red["note"]


# ------------------------------------------------------------ object flow


def _orders(store):
    alice = {"Authorization": "Bearer " + "a" * 30}
    bob = {"Authorization": "Bearer " + "b" * 30}
    carol = {"Cookie": "sid=" + "c" * 20}
    oid = "3f2b8c1e-9a4d-4e21-8f00-1234567890ab"
    rec(store, "POST", "https://shop.test/api/orders", headers=alice, status=201,
        req_body=json.dumps({"item": "x"}),
        body=json.dumps({"order": {"id": oid, "total": 3}, "token": "tok_" + "9" * 20}),
        resp_headers={"Location": "/api/orders/" + oid})
    rec(store, "GET", f"https://shop.test/api/orders/{oid}", headers=alice)
    rec(store, "GET", f"https://shop.test/api/orders/{oid}", headers=bob,
        body=json.dumps({"id": oid}))
    rec(store, "DELETE", f"https://shop.test/api/orders/{oid}", headers=alice, status=204)
    rec(store, "GET", "https://shop.test/api/me", headers=carol, body="{}")
    # a 4xx producer is never tracked
    rec(store, "GET", "https://shop.test/api/users", headers=alice, status=403,
        body=json.dumps({"user_id": 98765}))
    rec(store, "GET", "https://shop.test/api/profile?user_id=98765", headers=bob)
    return oid


def test_object_flow_leads_rank_and_flags(store):
    from app.services.agent.object_flow import object_flow

    oid = _orders(store)
    out = object_flow(store, "shop.test")
    assert out["ok"] and len(out["observed_actors"]) == 3
    kinds = [lead["kind"] for lead in out["leads"]]
    assert kinds[0] == "cross_actor_2xx_overlap"
    first = out["leads"][0]
    assert first["consumer_route"] == "GET /api/orders/{id}" and first["consumer_location"] == "path"
    assert first["producer_route"] == "POST /api/orders" and first["id_type"] == "uuid"
    assert any(a != first["producer_actor"] for a in first["consumer_actors"])
    deletes = [lead for lead in out["leads"] if lead["consumer_route"].startswith("DELETE")]
    assert deletes and all(lead["state_changing"] for lead in deletes)
    assert all(lead["kind"] == "cross_actor_untested" for lead in deletes)
    assert "created for this test" in deletes[0]["next_step"]
    assert not any(lead["consumer_route"].startswith("GET /api/profile") for lead in out["leads"])
    text = json.dumps(out)
    assert oid not in text and "9" * 20 not in text and "a" * 30 not in text


def test_object_flow_same_actor_and_empty_host(store):
    from app.services.agent.object_flow import object_flow

    rec(store, "GET", "https://solo.test/api/items", body=json.dumps({"items": [{"id": 4242}]}))
    rec(store, "GET", "https://solo.test/api/items/4242")
    out = object_flow(store, "solo.test")
    assert [lead["kind"] for lead in out["leads"]] == ["same_actor"]
    assert out["leads"][0]["producer_field"] == "items[].id"
    assert object_flow(store, "none.test")["leads"] == []
    assert object_flow(store, "")["ok"] is False


# ------------------------------------------------------------ blind diff

PAGE = "<html><body><h1>Items</h1><ul><li>alpha one</li><li>beta two</li></ul>{}</body></html>"


def _page(store, extra="", status=200, elapsed=0.1, url="https://b.test/items?id=1"):
    return rec(store, "GET", url, status=status, body=PAGE.format(extra),
               resp_headers={"Content-Type": "text/html"}, elapsed=elapsed)


def test_blind_diff_boolean_split_needs_stable_baseline_and_false_ids(store):
    from app.services.agent.blind_diff import blind_diff

    b1, b2 = _page(store), _page(store)
    t1, t2 = _page(store), _page(store)
    f1 = rec(store, "GET", "https://b.test/items?id=1", status=200,
             body="<html><body><p>No results</p></body></html>",
             resp_headers={"Content-Type": "text/html"})
    out = blind_diff(store, [b1, b2], [t1, t2], [f1])
    assert out["ok"] and out["boolean"]["baseline_stable"] is True
    assert out["boolean"]["boolean_anomaly"] is True
    one_base = blind_diff(store, [b1], [t1], [f1])
    assert one_base["boolean"]["boolean_anomaly"] is False
    assert "at least 2 baselines" in one_base["boolean"]["summary"]
    divergence = blind_diff(store, [b1, b2], [f1])
    assert divergence["boolean"]["boolean_anomaly"] is False
    assert "false_ids" in divergence["boolean"]["summary"]


def test_blind_diff_timing_thresholds(store):
    from app.services.agent.blind_diff import blind_diff

    base = [_page(store, elapsed=0.2), _page(store, elapsed=0.3)]
    slow = [_page(store, elapsed=5.2), _page(store, elapsed=5.4)]
    out = blind_diff(store, base, slow)
    assert out["timing"]["consistent_delay"] is True and out["timing"]["delta_ms"] >= 1500
    jitter = [_page(store, elapsed=1.2), _page(store, elapsed=5.4)]
    assert blind_diff(store, base, jitter)["timing"]["consistent_delay"] is False
    single = blind_diff(store, base, slow[:1])["timing"]
    assert single["consistent_delay"] is False and single["samples_ok"] is False
    # 3x multiplier: a slow baseline needs a bigger delta than 1.5 s
    slow_base = [_page(store, elapsed=1.0), _page(store, elapsed=1.0)]
    probes = [_page(store, elapsed=3.1), _page(store, elapsed=3.2)]
    timing = blind_diff(store, slow_base, probes)["timing"]
    assert timing["required_delta_ms"] == 3000 and timing["consistent_delay"] is False
    untimed = [_page(store, elapsed=None), _page(store, elapsed=0.2)]
    assert "no timing verdict" in blind_diff(store, untimed, slow)["timing"]["summary"]


def test_blind_diff_reflection_contexts(store):
    from app.services.agent.blind_diff import blind_diff, reflection_context

    canary = "zq81k'\"<>"
    base = [_page(store), _page(store)]
    html = (f"<html><body><p>hi {canary}</p><input value=\"{canary}\">"
            f"<script>var a = '{canary}';</script><!-- {canary} -->"
            "<p>zq81k&#39;&quot;&lt;&gt;</p></body></html>")
    probe = rec(store, "GET", "https://b.test/items?id=1", body=html,
                resp_headers={"Content-Type": "text/html", "X-Echo": canary})
    js = rec(store, "GET", "https://b.test/items?id=1", body=json.dumps({"q": "zq81k'\"<>"}),
             resp_headers={"Content-Type": "application/json"})
    out = blind_diff(store, base, [probe, js], canary=canary)["reflection"]
    contexts = [h["context"] for h in out["hits"]]
    for ctx in ("response_header", "html_text", "html_attr_double", "script", "html_comment",
                "json"):
        assert ctx in contexts, ctx
    verbatim = next(h for h in out["hits"] if h["context"] == "html_text" and not h["transformed"])
    assert set(verbatim["unescaped_meta"]) == {"'", '"', "<", ">"}
    encoded = [h for h in out["hits"] if h["transformed"]]
    assert encoded and encoded[0]["unescaped_meta"] == []
    in_json = next(h for h in out["hits"] if h["context"] == "json")
    assert in_json["transformed"] and in_json["unescaped_meta"] == ["'", "<", ">"]
    assert reflection_context("<a href='x", 9, False, []) == "html_attr_single"
    assert reflection_context("<a href=x", 8, False, []) == "html_attr_unquoted"


def test_blind_diff_input_errors(store):
    from app.services.agent.blind_diff import blind_diff

    one = _page(store)
    assert blind_diff(store, [], [one])["ok"] is False
    assert blind_diff(store, [one], ["f" * 32])["ok"] is False
    assert blind_diff(store, [one] * 1, [one] * 1)["ok"] is True
    assert blind_diff(store, [str(i) for i in range(11)], [one])["ok"] is False
    assert blind_diff(store, f"{one}, {one}", one)["ok"] is True


# ------------------------------------------------------------ ai_app_security pack


def test_ai_app_security_pack_loads_and_is_wired():
    from app.services.agent.fireteam_service import DEFAULT_SPECIALISTS
    from app.services.agent.skill_md import list_skill_packs, load_skill_md
    from app.services.agent.specialist_skills import SPECIALIST_SKILL_PACKS

    assert "ai_app_security" in list_skill_packs()
    pack = load_skill_md("ai_app_security")
    assert pack["name"] == "ai_app_security" and len(pack["description"]) > 30
    body = pack["body"]
    for topic in ("RAG", "MCP", "Indirect prompt injection", "out-of-band canary",
                  "Is the refusal enforced on the server?"):
        assert topic in body, topic
    assert "ai_surface" in SPECIALIST_SKILL_PACKS["agent_tools"]
    profile = next(p for p in DEFAULT_SPECIALISTS if p.name == "agent_tools")
    assert {"ai_surface", "load_skill"} <= set(profile.allowed_tools)
