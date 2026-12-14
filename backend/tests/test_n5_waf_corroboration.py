"""WAF-event corroboration of a run (n5, T62)."""

from __future__ import annotations

import base64
import csv
import io
import json
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.user import User, UserRole  # noqa: F401 - FK metadata
from app.models.agent_conversation import AgentConversation
from app.services.agent import waf_corroboration as waf

EGRESS = "198.51.100.20"
T0 = 1_797_242_400.0  # 2026-12-14T10:00:00Z


def _events(*items, **doc):
    return waf.parse_events({"schema": waf.SCHEMA, "events": list(items), **doc})


def _req(rid, offset, method="GET", url="https://shop.example.com/search?q=1"):
    return {"id": rid, "time": T0 + offset, "method": method, "url": url}


def test_example_document_parses():
    path = Path(__file__).resolve().parents[2] / "docs" / "examples" / "prowl-waf-events.json"
    parsed = waf.parse_events(json.loads(path.read_text()))
    assert len(parsed["events"]) == 3 and parsed["skipped"] == 0
    assert [e["action"] for e in parsed["events"]] == ["blocked", "challenged", "logged"]
    assert parsed["hosts"] == ["api.example.com", "shop.example.com"]
    assert parsed["from"] == T0


def test_labels():
    events = _events(
        {"id": "e1", "time": T0 + 10.5, "host": "shop.example.com", "method": "GET",
         "path": "/search", "client_ip": EGRESS, "action": "block", "rule_id": "942100",
         "rule": "SQLi"},
        {"id": "e2", "time": T0 + 20.2, "host": "shop.example.com", "path": "/cart",
         "action": "log", "rule_id": "941100"},                       # no method, no IP
        {"id": "e3", "time": T0 + 100, "host": "shop.example.com", "method": "GET",
         "path": "/late", "client_ip": EGRESS, "action": "challenge"},
        {"id": "e4", "time": T0 + 30, "host": "shop.example.com", "method": "GET",
         "path": "/other-ip", "client_ip": "203.0.113.9", "action": "block"},
        {"id": "e5", "time": T0 + 200, "host": "shop.example.com", "method": "GET",
         "path": "/end", "client_ip": EGRESS, "action": "log"},
    )
    requests = [
        _req("r1", 10, url="https://shop.example.com/search?q=%27"),   # corroborated
        _req("r1b", 10.2, url="https://shop.example.com/search?q=2"),  # same event used once
        _req("r2", 20, url="https://shop.example.com/cart"),           # candidate
        _req("r3", 60, url="https://shop.example.com/late"),           # outside window
        _req("r4", 30, url="https://shop.example.com/other-ip"),       # IP conflicts -> unmatched
        _req("r5", 40, url="https://shop.example.com/admin"),          # unmatched
        _req("r6", 40, url="https://api.example.com/v1"),              # host not covered
        _req("r7", 9999, url="https://shop.example.com/search"),       # outside data range
        {"id": "r8", "method": "GET", "url": "https://shop.example.com/x"},  # no time
    ]
    result = waf.correlate(requests, events, egress_ips=[EGRESS], window_seconds=5)
    labels = {r["id"]: r["label"] for r in result["rows"]}
    assert labels == {"r1": "corroborated", "r1b": "unmatched", "r2": "candidate",
                      "r3": "outside_window", "r4": "unmatched", "r5": "unmatched",
                      "r6": "unresolved", "r7": "unresolved", "r8": "unresolved"}
    rows = {r["id"]: r for r in result["rows"]}
    assert rows["r1"]["rule_id"] == "942100" and rows["r1"]["action"] == "blocked"
    assert rows["r1"]["delta_s"] == 0.5
    assert "no method" in rows["r2"]["reason"]
    assert rows["r3"]["event_id"] == "e3"
    summary = result["summary"]
    assert summary["labels"] == {"corroborated": 1, "candidate": 1, "outside_window": 1,
                                 "unmatched": 3, "unresolved": 3}
    assert summary["judged_requests"] == 6
    assert summary["detection_coverage"] == round(1 / 6, 4)
    assert summary["by_action"]["blocked"]["corroborated"] == 1
    assert summary["by_action"]["logged"]["candidate"] == 1
    assert summary["by_rule"][0]["rule_id"] in ("942100", "941100")
    assert summary["events"] == {"total": 5, "matched": 2, "unmatched": 3,
                                 "unmatched_from_egress_ips": 2, "skipped_invalid": 0}


def test_without_egress_ips_nothing_is_corroborated():
    events = _events({"id": "e1", "time": T0, "host": "shop.example.com", "method": "GET",
                      "path": "/search", "client_ip": EGRESS, "action": "block"})
    result = waf.correlate([_req("r1", 0)], events, egress_ips=[])
    assert result["rows"][0]["label"] == "candidate"
    assert "no egress IPs" in result["rows"][0]["reason"]


def test_method_mismatch_and_query_option():
    events = _events({"id": "e1", "time": T0, "host": "shop.example.com", "method": "POST",
                      "path": "/search", "query": "q=1", "client_ip": EGRESS, "action": "log"})
    assert waf.correlate([_req("r1", 0)], events, egress_ips=[EGRESS])["rows"][0]["label"] == "unmatched"
    events = waf.parse_events({"events": [
        {"time": T0, "host": "shop.example.com", "method": "GET", "path": "/search", "query": "q=2",
         "client_ip": EGRESS}]}, include_query=True)
    rows = waf.correlate([_req("r1", 0)], events, egress_ips=[EGRESS], include_query=True)["rows"]
    assert rows[0]["label"] == "unmatched"  # q=1 vs q=2


def test_requests_from_har_and_list_and_bad_input():
    har = {"log": {"entries": [{"startedDateTime": "2026-12-14T10:00:01.000Z",
                                "request": {"method": "GET", "url": "https://shop.example.com/a"},
                                "response": {"status": 200}, "_prowl_evidence_id": "ev1"}]}}
    rows = waf.requests_from_document(har)
    assert rows[0]["id"] == "ev1" and waf.parse_time(rows[0]["time"]) == T0 + 1
    assert waf.requests_from_document([{"time": T0, "method": "GET", "url": "https://x/"}])[0]["id"] == "r0"
    with pytest.raises(waf.WafInputError):
        waf.requests_from_document({"nope": 1})
    with pytest.raises(waf.WafInputError):
        waf.parse_events({"schema": "other.v9", "events": []})
    assert waf.parse_events([{"time": "bad", "host": "h"}, "x"])["skipped"] == 2


def test_csv_export_neutralises_formulas():
    rows = [{"id": "=cmd()", "time": "t", "method": "GET", "host": "h", "path": "/p",
             "status": 200, "source": "", "label": "unmatched", "reason": "+x", "event_id": "",
             "action": "", "rule_id": "@r", "rule": "-r", "client_ip": "", "delta_s": -1.5}]
    parsed = list(csv.reader(io.StringIO(waf.to_csv(rows))))
    assert parsed[0] == list(waf.CSV_COLUMNS)
    assert parsed[1][0] == "'=cmd()" and parsed[1][8] == "'+x" and parsed[1][-1] == "-1.5"


def test_action_normalisation():
    assert [waf.normalize_action(a) for a in
            ("block", "deny_custom_12", "jschallenge", "managed_challenge", "alert", "skip",
             "", "weird")] == ["blocked", "blocked", "challenged", "challenged", "logged",
                               "allowed", "logged", "other"]


# --- connectors ------------------------------------------------------------------

def test_cloudflare_fetch(monkeypatch):
    from app.services import cloudflare_waf_service

    async def zones(self):
        return [{"id": "z1", "name": "example.com"}, {"id": "z2", "name": "other.org"}], None

    monkeypatch.setattr(cloudflare_waf_service.CloudflareClient, "list_zones", zones)
    seen = []

    def handler(request: httpx.Request):
        body = json.loads(request.content)
        seen.append(body["variables"])
        assert request.headers["Authorization"] == "Bearer cf-test-token"
        return httpx.Response(200, json={"data": {"viewer": {"zones": [{"firewallEventsAdaptive": [
            {"action": "block", "clientIP": EGRESS, "clientRequestHTTPHost": "shop.example.com",
             "clientRequestHTTPMethodName": "GET", "clientRequestPath": "/search",
             "clientRequestQuery": "?q=1", "datetime": "2026-12-14T10:00:10Z",
             "rayName": "ray1", "ruleId": "942100", "source": "waf", "description": "SQLi",
             "edgeResponseStatus": 403}]}]}}, "errors": None})

    monkeypatch.setattr(waf, "_transport", httpx.MockTransport(handler))
    integration = SimpleNamespace(get_api_token=lambda: "cf-test-token", zones=[])
    import asyncio

    doc = asyncio.run(waf.fetch_cloudflare(integration, start=T0, end=T0 + 60,
                                           hosts=["shop.example.com"]))
    assert doc["zones"] == ["example.com"] and len(seen) == 1
    assert seen[0]["zoneTag"] == "z1" and seen[0]["filter"]["clientRequestHTTPHost_in"] == ["shop.example.com"]
    parsed = waf.parse_events(doc)
    assert parsed["events"][0]["rule_id"] == "942100" and parsed["events"][0]["action"] == "blocked"
    result = waf.correlate([_req("r1", 10)], parsed, egress_ips=[EGRESS])
    assert result["rows"][0]["label"] == "corroborated"


def _b64(text):
    return base64.b64encode(quote(text).encode()).decode()


def test_akamai_siem_fetch(monkeypatch):
    record = {"attackData": {"clientIP": EGRESS,
                             "rules": f"{_b64('950002')};{_b64('3000005')}",
                             "ruleActions": f"{_b64('alert')};{_b64('deny')}",
                             "ruleMessages": f"{_b64('System Command Access')};{_b64('Bot')}"},
              "httpMessage": {"start": str(int(T0 + 5)), "host": "shop.example.com",
                              "method": "POST", "path": "/login", "query": "", "status": "403",
                              "requestId": "abc"}}
    body = json.dumps(record) + "\n" + json.dumps({"total": 1, "offset": "x"}) + "\n"

    def handler(request: httpx.Request):
        assert "/siem/v1/configs/42" in str(request.url)
        assert request.headers["Authorization"].startswith("EG1-HMAC-SHA256 ")
        return httpx.Response(200, text=body)

    monkeypatch.setattr(waf, "_transport", httpx.MockTransport(handler))
    integration = SimpleNamespace(api_host="akab-test.luna.akamaiapis.net",
                                  get_client_token=lambda: "ct", get_client_secret=lambda: "cs",
                                  get_access_token=lambda: "at")
    import asyncio

    doc = asyncio.run(waf.fetch_akamai(integration, start=T0, end=T0 + 60, config_ids=["42"]))
    parsed = waf.parse_events(doc)
    event = parsed["events"][0]
    # The strongest action of the record represents it.
    assert (event["rule_id"], event["action"], event["method"]) == ("3000005", "blocked", "POST")
    rows = waf.correlate([_req("r1", 5, "POST", "https://shop.example.com/login")], parsed,
                         egress_ips=[EGRESS])["rows"]
    assert rows[0]["label"] == "corroborated"


# --- API ----------------------------------------------------------------------------

@pytest.fixture
def api(monkeypatch, tmp_path):
    from app.api.deps import get_current_active_user, get_current_user
    from app.api.routes import agent_waf
    from app.db.database import get_db
    from app.models.akamai_integration import AkamaiWafIntegration
    from app.models.cloudflare_integration import CloudflareWafIntegration
    from app.services.agent import traffic_workbench as tw
    from app.services.agent.traffic_index import TrafficIndex

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (AgentConversation, CloudflareWafIntegration, AkamaiWafIntegration):
        model.__table__.create(engine)
    from tests.test_agent_traffic import _create_run_owner_tables

    _create_run_owner_tables(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(AgentConversation(session_id="s1", user_id=7, organization_id=12, messages=[],
                                 mode="agent"))
        db.add(AgentConversation(session_id="foreign", user_id=9, organization_id=99, messages=[],
                                 mode="agent"))
        db.commit()
    index = TrafficIndex(None)
    for n, path in enumerate(["/search", "/admin"]):
        index.add({"id": f"{n:032x}", "created_at": T0 + 10 * (n + 1), "identity": "",
                   "payload": {"request": {"method": "GET", "url": f"https://shop.example.com{path}"},
                               "response": {"status": 200, "body": ""}}})
    store = SimpleNamespace(index=lambda: index)
    monkeypatch.setattr(tw, "session_store", lambda org, sid, manager=None: store)
    audits = []
    from app.services import platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    app = FastAPI()
    app.include_router(agent_waf.router)

    def test_db():
        with factory() as db:
            yield db

    state = {"role": UserRole.ANALYST}

    def user():
        return SimpleNamespace(id=7, organization_id=12, role=state["role"], is_superuser=False,
                               email="a@example.com")

    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_user] = user
    app.dependency_overrides[get_current_active_user] = user
    return SimpleNamespace(client=TestClient(app), audits=audits, state=state)


def _upload(window=5):
    return {"source": "upload", "window_seconds": window, "egress_ips": [EGRESS],
            "events": {"schema": waf.SCHEMA, "hosts": ["shop.example.com"],
                       "window": {"from": T0, "to": T0 + 60}, "events": [
                {"id": "e1", "time": T0 + 10.4, "host": "shop.example.com", "method": "GET",
                 "path": "/search", "client_ip": EGRESS, "action": "block", "rule_id": "942100"}]}}


def test_session_endpoint_json_and_csv(api):
    response = api.client.post("/agent/sessions/s1/waf-corroboration", json=_upload())
    assert response.status_code == 200, response.text
    body = response.json()
    assert {r["path"]: r["label"] for r in body["rows"]} == {"/search": "corroborated",
                                                            "/admin": "unmatched"}
    assert body["summary"]["by_action"]["blocked"]["corroborated"] == 1
    assert api.audits[-1][0] == "agent.waf_corroboration.run"
    csv_response = api.client.post("/agent/sessions/s1/waf-corroboration?format=csv", json=_upload())
    assert csv_response.headers["content-type"].startswith("text/csv")
    assert "corroborated" in csv_response.text and csv_response.text.startswith("id,time,method")


def test_session_endpoint_scoping_and_roles(api):
    assert api.client.post("/agent/sessions/foreign/waf-corroboration",
                           json=_upload()).status_code == 404
    assert api.client.post("/agent/sessions/s1/waf-corroboration",
                           json={"source": "upload"}).status_code == 422
    assert api.client.post("/agent/sessions/s1/waf-corroboration",
                           json={"source": "cloudflare"}).status_code == 404  # no connection
    api.state["role"] = UserRole.VIEWER
    assert api.client.post("/agent/sessions/s1/waf-corroboration",
                           json=_upload()).status_code == 403
    sources = api.client.get("/agent/waf-corroboration/sources").json()
    assert sources["sources"] == [] and sources["schema"] == waf.SCHEMA


def test_export_endpoint(api):
    payload = {**_upload(), "requests": [
        {"id": "x1", "time": T0 + 10, "method": "GET", "url": "https://shop.example.com/search"}]}
    body = api.client.post("/agent/waf-corroboration", json=payload).json()
    assert body["rows"][0]["label"] == "corroborated" and body["target"] == "export"
    assert api.client.post("/agent/waf-corroboration", json=_upload()).status_code == 422
